//! Per-ceremony audit (ADR 0014 section 12).
//!
//! Every authentication and registration builds one [`CeremonyAudit`]. It carries what the
//! operation records of that ceremony share (the session identity hash, the daemon-assigned request
//! ID, the deployment axes, the matched rule, the credential and the counters) and is the only
//! thing that writes them:
//!
//! - a refusal before the reservation is one `policy.deny` record ([`CeremonyAudit::deny`]);
//! - the durable reservation is one `policy.allow` record ([`CeremonyAudit::reserve`]), written
//!   before any key use (invariant 16); a failed write blocks key use;
//! - every reservation is closed by exactly one `operation.terminal` record, written by
//!   [`CeremonyAudit::conclude`] at the single exit point of the ceremony, or by the drop guard if
//!   the ceremony unwinds before it gets there. After the reservation a failure no longer writes a
//!   `policy.deny`: it is noted and becomes the terminal record's failure class, so a new early
//!   return after the reservation cannot skip the terminal record.
//!
//! Locking (`LOCKING.md`, rule 5): the audit gate is a terminal leaf and may be called with any
//! lock held. This module takes no lock of its own: its state is a `RefCell` that only the
//! ceremony's own thread touches, and the live epochs it reads are atomics.

use std::cell::RefCell;
use std::sync::Arc;
use std::time::Instant;

use log::warn;
use rand::RngCore;

use passless_core::agent::config::{ANY_RP_ID, CredentialSelection};
use passless_core::agent::protocol::ProtocolError;
use passless_core::agent::{
    AgentMode, CredentialRef, ExternalPrincipal, MatchedRule, ProfileId, RuleIdentity,
};
use passless_core::metrics::{CeremonyAction, OperationResult};

use super::audit::{AuditError, AuditGate};
use super::audit_events::{
    AuditAction, BackendKind, CredentialScope, OperationRecord, OperationTerminalBuilder,
    PolicyAllowBuilder, PolicyDenyBuilder, PolicyDenyReason, RuleGrantSource,
};
use super::deployment::PrincipalRelationship;
use super::granted_rules::RequestSource;
use super::policy_engine::PolicyRuntime;
use super::refusal_ledger::{RefusalKey, RefusalLedger, SummaryTemplate};
use super::session::AgentSession;
use super::sign_ins::{Ceremony, Progress};

/// What an audit record says about where an operation ran (ADR 0014 sections 5 and 13): the two
/// deployment axes and the backend. Every field is null when unknown.
#[derive(Clone, Debug, Default)]
pub struct AuditDeployment {
    /// `same-user` or `isolated`.
    pub mode: Option<String>,
    /// `shared-uid` or `distinct-uid`, from the principal UID against the daemon UID.
    pub principal_relationship: Option<String>,
    /// The storage kind: `local`, `pass` or `tpm` (the human backend's kind for a same-user
    /// profile, the profile's own storage for an isolated one).
    pub backend: Option<String>,
    /// `software` or the portable key provider's name (`tpm`).
    pub key_provider: Option<String>,
}

impl AuditDeployment {
    pub fn new(
        mode: AgentMode,
        relationship: PrincipalRelationship,
        backend: BackendKind,
        key_provider: &dyn soft_fido2::CredentialKeyProvider,
    ) -> Self {
        let provider_id = key_provider.provider_id();
        let key_provider = if provider_id.is_software() {
            "software".to_string()
        } else {
            // A provider ID is a short ASCII name; anything else is reported as `other`.
            let id = provider_id.as_bytes();
            if !id.is_empty()
                && id.len() <= 32
                && id
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                String::from_utf8_lossy(id).into_owned()
            } else {
                "other".to_string()
            }
        };
        Self {
            mode: Some(mode.to_string()),
            principal_relationship: Some(relationship.as_str().to_string()),
            backend: Some(backend.as_str().to_string()),
            key_provider: Some(key_provider),
        }
    }
}

/// What a ceremony's records say about its request: the RP ID and the origin context. On the proxy
/// path the browser never supplies a top origin, so it is recorded as null.
#[derive(Clone, Copy)]
pub(crate) struct AuditTarget<'a> {
    pub rp_id: &'a str,
    pub origin: Option<&'a str>,
    pub top_origin: Option<&'a str>,
    pub cross_origin: Option<bool>,
    pub audit: &'a CeremonyAudit,
}

impl<'a> AuditTarget<'a> {
    pub fn of_request(
        audit: &'a CeremonyAudit,
        rp_id: &'a str,
        origin: &'a str,
        top_origin: Option<&'a str>,
        cross_origin: bool,
    ) -> Self {
        Self {
            rp_id,
            origin: Some(origin),
            top_origin,
            cross_origin: Some(cross_origin),
            audit,
        }
    }

    /// A record about an RP only (a refused request whose origin is not known).
    pub fn rp_only(audit: &'a CeremonyAudit, rp_id: &'a str) -> Self {
        Self {
            rp_id,
            origin: None,
            top_origin: None,
            cross_origin: None,
            audit,
        }
    }
}

/// The request an open reservation was made for, kept so the terminal record can be written from
/// anywhere (including a drop guard).
struct Reservation {
    rp_id: String,
    origin: Option<String>,
    top_origin: Option<String>,
    cross_origin: Option<bool>,
}

#[derive(Default)]
struct State {
    rule: Option<String>,
    grant_source: Option<RuleGrantSource>,
    escalation_id: Option<String>,
    /// What approved the operation, when it ran on an escalation approval or a pre-approval.
    approval_source: Option<RequestSource>,
    credential_ref: Option<CredentialRef>,
    credential_scope: Option<CredentialScope>,
    selection_rule: Option<String>,
    counter_before: Option<u32>,
    counter_after: Option<u32>,
    /// The first failure noted after the reservation.
    failure: Option<PolicyDenyReason>,
    /// The refusal before it.
    refusal: Option<PolicyDenyReason>,
    /// Where an agent that waits for this ceremony learns its result.
    awaited: Option<Ceremony>,
    /// Set while a reservation is open: its terminal record is still owed.
    reservation: Option<Reservation>,
}

/// The audit of one ceremony. See the module documentation.
pub(crate) struct CeremonyAudit {
    gate: Arc<AuditGate>,
    policy_runtime: Arc<PolicyRuntime>,
    deployment: AuditDeployment,
    session_id_hash: String,
    /// The external principal of the bearer's principal session (audit schema 7).
    external_principal: Option<ExternalPrincipal>,
    request_id: String,
    profile_id: ProfileId,
    action: AuditAction,
    /// The session's refusal ledger (review M2).
    refusals: Arc<RefusalLedger>,
    state: RefCell<State>,
}

impl CeremonyAudit {
    pub fn new(
        gate: &Arc<AuditGate>,
        policy_runtime: &Arc<PolicyRuntime>,
        deployment: &AuditDeployment,
        session: &AgentSession,
        profile_id: &ProfileId,
        action: AuditAction,
    ) -> Self {
        let mut id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut id);
        Self {
            gate: gate.clone(),
            policy_runtime: policy_runtime.clone(),
            deployment: deployment.clone(),
            session_id_hash: session.audit_id_hash(),
            external_principal: session.external_principal().cloned(),
            request_id: format!("req-{}", hex::encode(id)),
            profile_id: profile_id.clone(),
            action,
            refusals: session.refusals().clone(),
            state: RefCell::new(State::default()),
        }
    }

    /// Record the rule that decided (`exact` or `*`, as in the granted-rules store; the record's
    /// `rp_id` names an exact rule's RP) and its grant source.
    pub fn matched(&self, matched: &MatchedRule) {
        let mut state = self.state.borrow_mut();
        state.rule = match matched.rule {
            RuleIdentity::Exact(_) => Some("exact".to_string()),
            RuleIdentity::Wildcard => Some(ANY_RP_ID.to_string()),
            RuleIdentity::None => None,
        };
        state.grant_source = state.rule.as_ref().map(|_| {
            if matched.granted {
                RuleGrantSource::Granted
            } else {
                RuleGrantSource::Config
            }
        });
    }

    /// The ceremony's `request_id` (the one its operation records carry).
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// Record the escalation the ceremony waits on.
    pub fn escalation(&self, escalation_id: &str) {
        self.state.borrow_mut().escalation_id = Some(escalation_id.to_string());
        self.progress(Progress::Asking);
    }

    /// An agent waits for the result of this ceremony.
    pub fn awaited(&self, ceremony: Option<Ceremony>) {
        self.state.borrow_mut().awaited = ceremony;
    }

    /// It has a replay key of its own and goes on.
    pub fn running(&self) {
        self.progress(Progress::Running);
    }

    /// It gets the outcome of an earlier request, which counts instead of it.
    pub fn duplicate(&self) {
        self.state.borrow_mut().awaited = None;
    }

    fn progress(&self, progress: Progress) {
        if let Some(ceremony) = &self.state.borrow().awaited {
            ceremony.set(progress);
        }
    }

    /// Record that the operation runs on an approval raised by `source` (audit schema version
    /// 5): an approved escalation the ceremony waited on, or a consumed pre-approval.
    pub fn approval_source(&self, source: RequestSource) {
        self.state.borrow_mut().approval_source = Some(source);
        self.running();
    }

    /// Record the credential the operation selected, how it was selected and the counter before.
    pub fn selected(
        &self,
        credential_ref: Option<CredentialRef>,
        selection: Option<&CredentialSelection>,
        counter_before: Option<u32>,
    ) {
        let mut state = self.state.borrow_mut();
        state.credential_ref = credential_ref;
        state.selection_rule = selection.map(ToString::to_string);
        state.counter_before = counter_before;
    }

    /// Record the credential the operation selected through a named selection (such as the
    /// session's account choice) rather than the rule's `credential_selection`.
    pub fn selected_as(
        &self,
        credential_ref: Option<CredentialRef>,
        selection_rule: &str,
        counter_before: Option<u32>,
    ) {
        let mut state = self.state.borrow_mut();
        state.credential_ref = credential_ref;
        state.selection_rule = Some(selection_rule.to_string());
        state.counter_before = counter_before;
    }

    /// Record where the candidate credentials come from (audit schema version 4).
    pub fn credential_scope(&self, scope: CredentialScope) {
        self.state.borrow_mut().credential_scope = Some(scope);
    }

    /// Record the credential a registration created.
    pub fn created(&self, credential_ref: CredentialRef) {
        self.state.borrow_mut().credential_ref = Some(credential_ref);
    }

    /// Record the signature counter after key use.
    pub fn counter_after(&self, counter: u32) {
        self.state.borrow_mut().counter_after = Some(counter);
    }

    /// Note a failure after the reservation (the first one wins). It becomes the terminal record's
    /// failure class; nothing is written until [`Self::conclude`].
    pub fn fail(&self, failure: PolicyDenyReason) {
        let mut state = self.state.borrow_mut();
        state.failure.get_or_insert(failure);
    }

    fn base(&self, state: &State, target: &Reservation) -> OperationRecord {
        OperationRecord::new(self.profile_id.clone(), self.action, &target.rp_id)
            .origin_context(
                target.origin.as_deref(),
                target.top_origin.as_deref(),
                target.cross_origin,
            )
            .session(
                Some(self.session_id_hash.clone()),
                Some(self.request_id.clone()),
            )
            .escalation(state.escalation_id.clone())
            .deployment(
                self.deployment.mode.clone(),
                self.deployment.principal_relationship.clone(),
                self.deployment.backend.clone(),
                self.deployment.key_provider.clone(),
            )
            .epochs(
                self.policy_runtime.revocation_epoch(&self.profile_id),
                self.policy_runtime.grant_epoch(),
            )
            .matched(state.rule.clone(), state.grant_source)
            .credential(state.credential_ref.clone(), state.selection_rule.clone())
            .credential_scope(state.credential_scope)
            .approval_source(state.approval_source)
            .counters(state.counter_before, state.counter_after)
            .external_principal(self.external_principal.clone())
    }

    fn snapshot(target: &AuditTarget) -> Reservation {
        Reservation {
            rp_id: target.rp_id.to_string(),
            origin: target.origin.map(str::to_string),
            top_origin: target.top_origin.map(str::to_string),
            cross_origin: target.cross_origin,
        }
    }

    /// A refusal. Before the reservation it is a `policy.deny` record (or `policy.replay_served`
    /// for a duplicate that was served); after it, the failure is only noted and the terminal
    /// record carries it.
    ///
    /// Refusals are coalesced per `(session, RP ID, action, reason)` (review M2): the first
    /// [`super::refusal_ledger::FULL_RECORDS_PER_WINDOW`] of a window are written in full, the rest
    /// are counted and written as one summary (`suppressed`), so a page that loops a refused
    /// request cannot flood the fsynced log. A served duplicate (`ReplayServed`) is not a
    /// refusal and keeps its own per-key cap.
    pub fn deny(&self, target: &AuditTarget, reason: PolicyDenyReason) {
        let event = {
            let mut state = self.state.borrow_mut();
            if state.reservation.is_some() {
                state.failure.get_or_insert(reason);
                return;
            }
            state.refusal = Some(reason);
            // Those that are not written in full count too.
            self.count(reason.into());
            let op = self.base(&state, &Self::snapshot(target));
            drop(state);
            if reason != PolicyDenyReason::ReplayServed {
                let key = RefusalKey::new(self.action, target.rp_id, reason);
                let admission = self.refusals.admit(key, Instant::now(), || {
                    // A summary may span several origins: it names none.
                    SummaryTemplate {
                        gate: self.gate.clone(),
                        profile_id: self.profile_id.clone(),
                        op: op.clone().origin_context(None, None, None),
                    }
                });
                // Pending summaries first, so the log stays in order.
                for summary in admission.summaries {
                    summary.write();
                }
                if !admission.write_in_full {
                    return;
                }
            }
            PolicyDenyBuilder::new(self.profile_id.clone(), self.action, target.rp_id, reason)
                .operation(op)
                .build()
        };
        let _ = self.gate.record(event);
    }

    /// Write the durable reservation (`policy.allow`) before key use. On success the ceremony owes
    /// exactly one terminal record. A failed write means no reservation: the caller must not use
    /// a key.
    pub fn reserve(&self, target: &AuditTarget) -> Result<(), ProtocolError> {
        let principal = self.external_principal.as_ref();
        if let Err(reached) = self.gate.begin(&self.profile_id, principal) {
            self.count(OperationResult::Busy);
            self.fail(PolicyDenyReason::QuotaReached);
            return Err(reached.into());
        }
        let event = {
            let state = self.state.borrow();
            let op = self.base(&state, &Self::snapshot(target));
            PolicyAllowBuilder::new(self.profile_id.clone(), self.action, target.rp_id)
                .evidence_sources("allow", "agent", "agent")
                .operation(op)
                .build()
        };
        let written = self.gate.record(event);
        // A reservation that is durable but was not acknowledged (the directory fsync or the
        // anchor update failed after the frame was synced) is still a reservation: it is on
        // disk, so its terminal record is owed. The attempt will probably fail on the broken
        // circuit; the next start's recovery closes it (`recover_orphan_reservations`). Key use
        // is blocked either way.
        let durable = matches!(written, Ok(_) | Err(AuditError::DurableUnacknowledged(_)));
        if durable {
            self.state.borrow_mut().reservation = Some(Self::snapshot(target));
        }
        written.map(|_| ()).map_err(|_| {
            ProtocolError::new(
                passless_core::agent::protocol::ErrorCode::Internal,
                "audit record failed",
                passless_core::agent::protocol::RecommendedAction::Retry,
            )
        })
    }

    /// The single exit point: close the open reservation, if any, with its terminal record. The
    /// result comes from the ceremony's outcome and the failure noted on the way.
    pub fn conclude<T>(&self, outcome: &Result<T, ProtocolError>) {
        let failure = match outcome {
            Ok(_) => None,
            Err(_) => Some(
                self.state
                    .borrow()
                    .failure
                    .unwrap_or(PolicyDenyReason::InternalFailure),
            ),
        };
        self.terminal(failure);
        self.tell(outcome.is_ok());
    }

    /// The agent that waits for this ceremony learns how it ended.
    fn tell(&self, succeeded: bool) {
        let mut state = self.state.borrow_mut();
        let Some(ceremony) = state.awaited.take() else {
            return;
        };
        let reason = state.failure.or(state.refusal);
        ceremony.set(if succeeded {
            Progress::PasskeyUsed
        } else {
            Progress::Refused(reason.unwrap_or(PolicyDenyReason::InternalFailure))
        });
    }

    fn count(&self, result: OperationResult) {
        let action = match self.action {
            AuditAction::Register => CeremonyAction::Register,
            AuditAction::Authenticate => CeremonyAction::Authenticate,
        };
        self.gate.metrics().ceremony(action, result);
    }

    fn terminal(&self, failure: Option<PolicyDenyReason>) {
        let event = {
            let mut state = self.state.borrow_mut();
            let Some(reservation) = state.reservation.take() else {
                return;
            };
            let result = failure.map_or(OperationResult::Success, OperationResult::from);
            self.count(result);
            let op = self.base(&state, &reservation);
            OperationTerminalBuilder::new(op, failure).build()
        };
        if let Err(e) = self.gate.record(event) {
            // The audit gate has failed: agent support is degraded until an administrator repairs
            // it (ADR 0014 section 12); the human path is not affected.
            warn!(
                "agent audit: the terminal record of {} could not be written: {}",
                self.request_id, e
            );
        }
    }
}

impl Drop for CeremonyAudit {
    /// A ceremony that unwinds with its reservation open still owes the terminal record.
    fn drop(&mut self) {
        self.terminal(Some(PolicyDenyReason::Abandoned));
        self.tell(false);
    }
}

/// How many of the newest audit segments the recovery scan covers. A crash leaves its orphan at the
/// tail of the log, and opening the gate (or the first records of the next run) may rotate to a
/// new segment, so two segments always reach the previous run's tail. An older orphan is not
/// recovered; the audit log still shows it as a reservation with no terminal record.
pub const RECOVERY_SCAN_SEGMENTS: usize = 2;

/// Close the reservations that a daemon exit or a kill left open (ADR 0014 section 12): every
/// `policy.allow` record in the newest [`RECOVERY_SCAN_SEGMENTS`] segments without an
/// `operation.terminal` record of the same request ID gets one, with the reservation's fields
/// copied, `result = error` and `failure_class = abandoned`. Run once at start, before the new run
/// writes anything of its own. Returns how many terminal records were written.
///
/// A failure to scan or to write is logged and stops the recovery: the gate is then broken (agent
/// support is degraded until an administrator repairs it), and the next start scans again.
pub fn recover_orphan_reservations(gate: &AuditGate) -> usize {
    let orphans = match gate.open_reservations(RECOVERY_SCAN_SEGMENTS) {
        Ok(orphans) => orphans,
        Err(e) => {
            warn!("agent audit: the scan for open reservations failed: {}", e);
            return 0;
        }
    };
    let mut closed = 0;
    for orphan in orphans {
        let Some(terminal) = orphan.abandoned_terminal() else {
            continue;
        };
        match gate.record(terminal) {
            Ok(_) => closed += 1,
            Err(e) => {
                warn!(
                    "agent audit: an abandoned reservation could not be closed: {}",
                    e
                );
                break;
            }
        }
    }
    if closed > 0 {
        warn!(
            "agent audit: closed {} operation reservation(s) that the previous run left open",
            closed
        );
    }
    closed
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::agent::audit::test_support::read_audit_events;
    use crate::agent::audit_events::{AuditEvent, OperationRecord, OperationTerminalBuilder};

    fn reservation(request_id: &str, rp_id: &str) -> AuditEvent {
        let profile = ProfileId::new("test-profile").unwrap();
        let op = OperationRecord::new(profile.clone(), AuditAction::Authenticate, rp_id)
            .session(Some("ab".repeat(32)), Some(request_id.to_string()))
            .matched(Some("exact".to_string()), Some(RuleGrantSource::Config))
            .credential(
                Some(CredentialRef::with_default_domain(b"credential")),
                Some("single".to_string()),
            )
            .counters(Some(7), None);
        PolicyAllowBuilder::new(profile, AuditAction::Authenticate, rp_id)
            .evidence_sources("allow", "agent", "agent")
            .operation(op)
            .build()
    }

    /// A genuine (success) terminal record of the reservation `request_id`.
    fn terminal(request_id: &str, rp_id: &str) -> AuditEvent {
        let profile = ProfileId::new("test-profile").unwrap();
        OperationTerminalBuilder::new(
            OperationRecord::new(profile, AuditAction::Authenticate, rp_id)
                .session(None, Some(request_id.to_string())),
            None,
        )
        .build()
    }

    fn records<'a>(events: &'a [serde_json::Value], kind: &str) -> Vec<&'a serde_json::Value> {
        events.iter().filter(|e| e["kind"] == kind).collect()
    }

    #[test]
    fn a_reservation_left_open_by_a_dead_daemon_is_closed_at_the_next_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit");
        {
            let gate = AuditGate::open(&path).unwrap();
            // One ceremony finished; one was killed between its reservation and its terminal.
            gate.record(reservation("req-done", "done.example"))
                .unwrap();
            gate.record(terminal("req-done", "done.example")).unwrap();
            gate.record(reservation("req-killed", "killed.example"))
                .unwrap();
        }
        let gate = AuditGate::open(&path).unwrap();
        assert_eq!(recover_orphan_reservations(&gate), 1);
        let events = read_audit_events(&path);
        let terminals = records(&events, "operation.terminal");
        assert_eq!(terminals.len(), 2, "{events:#?}");
        let recovered = terminals
            .iter()
            .find(|t| t["request_id"] == "req-killed")
            .expect("the orphan got a terminal record");
        assert_eq!(recovered["result"], "error");
        assert_eq!(recovered["failure_class"], "abandoned");
        // The reservation's fields are copied.
        assert_eq!(recovered["rp_id"], "killed.example");
        assert_eq!(recovered["session_id_hash"], "ab".repeat(32));
        assert_eq!(recovered["rule"], "exact");
        assert_eq!(recovered["grant_source"], "config");
        assert_eq!(recovered["selection_rule"], "single");
        assert_eq!(recovered["counter_before"], 7);
        assert!(recovered["counter_after"].is_null());
        assert_eq!(recovered["decision"], "allow");
        // The finished ceremony is untouched, and a second start finds nothing more to close.
        assert_eq!(
            terminals
                .iter()
                .filter(|t| t["request_id"] == "req-done")
                .count(),
            1
        );
        assert_eq!(recover_orphan_reservations(&gate), 0);
    }

    #[test]
    fn recovery_scans_only_the_newest_segments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit");
        {
            // Tiny segments: every record or two rotates.
            let gate = AuditGate::open_with_max_size(&path, 600).unwrap();
            gate.record(reservation("req-ancient", "ancient.example"))
                .unwrap();
            for i in 0..12 {
                let id = format!("req-{i}");
                gate.record(reservation(&id, "x.example")).unwrap();
                gate.record(terminal(&id, "x.example")).unwrap();
            }
            gate.record(reservation("req-recent", "recent.example"))
                .unwrap();
        }
        let segments = std::fs::read_dir(&path)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("audit-"))
            .count();
        assert!(
            segments > RECOVERY_SCAN_SEGMENTS,
            "the log rotated: {segments} segments"
        );
        let gate = AuditGate::open_with_max_size(&path, 600).unwrap();
        assert_eq!(recover_orphan_reservations(&gate), 1);
        let events = read_audit_events(&path);
        let ids: Vec<_> = records(&events, "operation.terminal")
            .iter()
            .filter(|t| t["failure_class"] == "abandoned")
            .map(|t| t["request_id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            ids,
            vec!["req-recent".to_string()],
            "the ancient orphan is beyond the bound"
        );
    }

    #[test]
    fn a_durable_but_unacknowledged_reservation_stays_open_and_is_recovered() {
        use crate::agent::audit::{FailAt, FaultPoint};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit");
        {
            let gate = AuditGate::open_with_faults(
                &path,
                8 * 1024 * 1024,
                Box::new(FailAt(FaultPoint::FsyncDir)),
            )
            .unwrap();
            let err = gate
                .record(reservation("req-unacked", "unacked.example"))
                .unwrap_err();
            assert!(matches!(err, AuditError::DurableUnacknowledged(_)), "{err}");
            assert!(gate.is_circuit_broken(), "the gate stops accepting records");
        }
        // The frame is on disk although the write was not acknowledged: recovery closes it.
        assert_eq!(records(&read_audit_events(&path), "policy.allow").len(), 1);
        let gate = AuditGate::open(&path).unwrap();
        assert_eq!(recover_orphan_reservations(&gate), 1);
        let events = read_audit_events(&path);
        let terminals = records(&events, "operation.terminal");
        assert_eq!(terminals.len(), 1);
        assert_eq!(terminals[0]["request_id"], "req-unacked");
        assert_eq!(terminals[0]["failure_class"], "abandoned");
    }
}
