//! `PrincipalRequest::RequestAccess`: the agent asks before it navigates (ADR 0014 amendment
//! section 2.3).
//!
//! The principal checks of `handle_principal` (capability, peer credentials, process identity,
//! namespaces, cgroup, ancestry) have passed and identified the requester's principal session.
//! The handler releases the `managed_sessions` slot before anything else: a pre-request may wait
//! for the human (LOCKING.md rule 3). Then, in the amendment's order:
//!
//! 1. the action is listed in the profile's live `pre_request_actions` (`not_enabled`);
//! 2. the RP ID validates (`validate_rp_id`: normalized, no IP, no public suffix);
//! 3. resolution against the live policy and grants: `allow` is `already_allowed` and `deny` (or
//!    no rule) `not_requestable`, both without a prompt; only `request` continues. A registration
//!    through `*` also needs a same-user profile listed in `acknowledge_global_registration`
//!    (checked again here, fail closed, as the ceremony does);
//! 4. for `register`, the principal session must own the browser its ceremonies will run in:
//!    any session under `browser_scope = "session"`, the owner under `"profile"`, or any session
//!    while the profile has no shared browser (it would own the next one);
//! 5. the escalation service: the session's limits, then the ceremony-time pre-checks, then a
//!    detached waiter ([`EscalationService::pre_request`]);
//! 6. an optional wait for the decision, bounded by `wait_ms`.
//!
//! Every refusal is audited as `policy.deny` and coalesced per principal session, like a
//! ceremony's. The answer never says whether the user holds a credential, and never contains
//! anything the agent sent except the validated RP ID. The note goes to `escalation.requested`
//! only, sanitized with the prompt's rules and cut to [`passless_core::agent::protocol::MAX_ACCESS_NOTE_BYTES`].
//!
//! # Session account selection
//!
//! A sign-in request may name the account to sign in as (`account`: a user name or a credential
//! reference). This deliberately relaxes the rule above, for sites where the profile has a rule
//! that is not `deny` only: the daemon resolves the name among the credentials that sign-in could
//! use (the same candidate set as the sign path: pins, registration grants, `credential:<ref>`),
//! and `ListCredentials { rp_id }` lists those credentials' user names. Both need the profile's
//! opt-in (`authenticate` in `pre_request_actions`). Outside that scope (no opt-in, no rule, or
//! `deny`) nothing is resolved or listed. The answer and the prompt name the account by
//! the stored user name, sanitized, never by the agent's text. The choice is recorded in
//! [`crate::agent::account_selection`] once the sign-in is allowed: at once under an exact
//! `allow` (or a granted `request`), when the human approves a prompt naming the account
//! otherwise, whether or not this call still waits for the decision. Through the `*` rule a prompt is always shown, even when the site is allowed or
//! granted already, because only a human's approval naming the account may pick one of several
//! passkeys there. At such a site the prompt only confirms the account ("Allow this session"):
//! approving it writes no granted rule ([`confirms_account_only`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use log::info;

use passless_core::agent::config::validate_rp_id;
use passless_core::agent::protocol::{
    AccessRequestState, AccessRequestStatus, ErrorCode, GrantAction, MAX_ACCESS_WAIT_MS,
    PrincipalCredentialList, PrincipalCredentialSummary, PrincipalResponse, ProtocolError,
    RecommendedAction,
};
use passless_core::agent::{
    AgentMode, BrowserScope, CredentialRef, ExternalPrincipal, PreRequestAction,
    PrincipalSessionId, ProfileId, RuleAction, RuleIdentity,
};

use super::{AgentRuntime, ProfileRuntime};
use crate::agent::account_selection::{AccountSelection, PendingSelection, SelectionScope};
use crate::agent::audit_events::{
    AuditAction, OperationRecord, PolicyDenyBuilder, PolicyDenyReason,
};
use crate::agent::escalation::{
    AccountChoice, EscalationRefusal, EscalationRequest, PRE_REQUEST_PENDING_LIMIT,
    PreRequestParams, PreRequestState, StoreCounter, WaiterSession,
};
use crate::agent::escalation_prompt::{MAX_PROMPT_ACCOUNT_BYTES, sanitize_agent_note};
use crate::agent::granted_rules::{PermittingRule, RequestSource};
use crate::agent::refusal_ledger::{Admission, RefusalKey, RefusalLedger, SummaryTemplate};
use crate::agent::register::StorageCounter;
use crate::agent::session::CeremonyAction;
use crate::agent::sign::{
    CandidateSource, PermittedAccount, PermittedAccounts, cannot_open, permitted_accounts,
    store_unavailable,
};
use crate::prompt_text::sanitize_line;

/// Per principal session bookkeeping of pre-requests: the refusal ledgers (ADR 0014 sections 9
/// and 12, review M2: refusals are coalesced per session) and the parked calls. Plain
/// bookkeeping mutexes: only the map or set is touched under each, never held across another
/// lock, and a removed ledger is dropped (which writes its pending counts) after it is released.
#[derive(Default)]
pub(crate) struct PreRequestRefusals {
    ledgers: Mutex<HashMap<PrincipalSessionId, Arc<RefusalLedger>>>,
    /// Principal sessions with a `RequestAccess` call parked in [`EscalationService::wait_pre_request`].
    /// A parked call holds a principal connection (a profile has
    /// [`super::PRINCIPAL_CONNECTIONS_PER_PROFILE`]), so each session parks at most one call and the daemon at
    /// most [`MAX_PARKED_PRE_REQUEST_CALLS`]; any other call answers the state at once.
    parked: Mutex<std::collections::HashSet<PrincipalSessionId>>,
}

/// `RequestAccess` calls that may wait for the human at once, daemon-wide: a quarter of what
/// one profile may use, so waiting agents never starve the profile's other requests.
pub(crate) const MAX_PARKED_PRE_REQUEST_CALLS: usize = super::PRINCIPAL_CONNECTIONS_PER_PROFILE / 4;

/// A parked call's slot; released on drop.
pub(crate) struct ParkedCall<'a> {
    refusals: &'a PreRequestRefusals,
    session: PrincipalSessionId,
}

impl Drop for ParkedCall<'_> {
    fn drop(&mut self) {
        self.refusals
            .parked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.session);
    }
}

impl PreRequestRefusals {
    /// A slot for one parked call of `session`, if neither it nor the daemon is at its limit.
    pub(crate) fn park(&self, session: &PrincipalSessionId) -> Option<ParkedCall<'_>> {
        let mut parked = self
            .parked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if parked.len() >= MAX_PARKED_PRE_REQUEST_CALLS || !parked.insert(session.clone()) {
            return None;
        }
        Some(ParkedCall {
            refusals: self,
            session: session.clone(),
        })
    }

    fn ledger(&self, session: &PrincipalSessionId) -> Arc<RefusalLedger> {
        self.ledgers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(session.clone())
            .or_default()
            .clone()
    }

    /// Account for one refusal of `session` in its ledger. The ledger is created on demand, so a
    /// refusal that races the session's end would recreate one that nothing removes: when
    /// `alive()` (called with no lock held) says the session is gone afterwards, the ledger is
    /// forgotten again, as [`Self::session_ended`] does.
    fn admit(
        &self,
        session: &PrincipalSessionId,
        key: RefusalKey,
        now: Instant,
        template: impl FnOnce() -> SummaryTemplate,
        alive: impl FnOnce() -> bool,
    ) -> Admission {
        let admission = self.ledger(session).admit(key, now, template);
        if !alive() {
            self.session_ended(session);
        }
        admission
    }

    /// Forget a principal session that ended; its pending counts are written as the ledger
    /// drops.
    pub(crate) fn session_ended(&self, session: &PrincipalSessionId) {
        let removed = self
            .ledgers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(session);
        drop(removed);
    }
}

/// What the requester is: copied out of the `managed_sessions` slot before it is released.
pub(super) struct Requester {
    pub session_id: PrincipalSessionId,
    /// The principal session's own deadline: a pre-approval never outlives it.
    pub deadline: Instant,
    /// The principal session's external principal (audit schema 7).
    pub external_principal: Option<ExternalPrincipal>,
}

/// The arguments of one `RequestAccess`.
pub(super) struct AccessRequest<'a> {
    pub rp_id: &'a str,
    pub action: &'a GrantAction,
    pub note: Option<&'a str>,
    pub wait_ms: Option<u64>,
    /// The account to sign in as: a user name or a credential reference (sign-in only).
    pub account: Option<&'a str>,
}

/// Why an account name did not resolve to exactly one permitted credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AccountMiss {
    /// No permitted credential has that user name or reference.
    None,
    /// Several permitted credentials share that user name.
    Ambiguous(usize),
}

/// The one account among `accounts` that `wanted` names: a credential reference (exact), else a
/// user name (exact, case-sensitive: the RP chose it).
pub(crate) fn resolve_account<'a>(
    accounts: &'a [PermittedAccount],
    wanted: &str,
) -> Result<&'a PermittedAccount, AccountMiss> {
    if let Some(by_ref) = accounts.iter().find(|account| {
        account
            .credential_ref
            .to_string()
            .eq_ignore_ascii_case(wanted)
    }) {
        return Ok(by_ref);
    }
    let mut named = accounts
        .iter()
        // The raw name, its displayed form, or the label `ListCredentials { rp_id }` shows (the
        // displayed form with the start of the reference when another account looks the same).
        .filter(|account| {
            account.user_name == wanted
                || sanitize_line(&account.user_name, MAX_PROMPT_ACCOUNT_BYTES) == wanted
                || account_label(accounts, account) == wanted
        });
    match (named.next(), named.count()) {
        (Some(account), 0) => Ok(account),
        (Some(_), more) => Err(AccountMiss::Ambiguous(more + 1)),
        (None, _) => Err(AccountMiss::None),
    }
}

/// Whether a sign-in pre-request's prompt only confirms the account it names: a site allowed
/// already (by its rule or a grant) through `*`, where only a human's approval naming the account
/// may choose one. Approving it writes no granted rule. A site that needs the human's approval
/// for the sign-in itself (`request`) escalates as before, and an exact `allow` needs no prompt.
pub(crate) fn confirms_account_only(
    matched: &passless_core::agent::MatchedRule,
    names_account: bool,
) -> bool {
    names_account && matched.action == RuleAction::Allow && matched.rule == RuleIdentity::Wildcard
}

/// Why `ListCredentials { rp_id }` lists nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ListRefusal {
    /// The profile has no `authenticate` in `pre_request_actions`: it may not choose an account,
    /// so it may not learn which ones there are either.
    NotEnabled,
    /// No rule, or `deny`, applies to sign-ins at the site.
    NoSignIn,
}

/// Whether a profile may list the accounts it could sign in as at a site, given whether it lists
/// `authenticate` in `pre_request_actions` (`opted_in`, the same opt-in as choosing one, checked
/// first as `RequestAccess` does) and how a sign-in there resolves (`matched`). Nothing is read
/// from the store on a refusal.
pub(crate) fn may_list_accounts(
    opted_in: bool,
    matched: &passless_core::agent::MatchedRule,
) -> Result<(), ListRefusal> {
    if !opted_in {
        return Err(ListRefusal::NotEnabled);
    }
    if matched.rule == RuleIdentity::None || matched.action == RuleAction::Deny {
        return Err(ListRefusal::NoSignIn);
    }
    Ok(())
}

/// How many hex digits of a credential reference tell apart accounts that share a user name.
const ACCOUNT_REF_PREFIX: usize = 12;

/// An account's name in an answer or a prompt: its user name as displayed, with the start of its
/// reference when another permitted account displays the same (so the human and the agent can
/// tell which one is meant), or its reference alone when it has none. Names are compared as
/// displayed ([`sanitize_line`] to [`MAX_PROMPT_ACCOUNT_BYTES`]), not raw: `bob` and `bob` with
/// a zero-width space, or two long names that differ only past the cut, look the same.
/// Bounded to [`MAX_PROMPT_ACCOUNT_BYTES`].
pub(crate) fn account_label(accounts: &[PermittedAccount], account: &PermittedAccount) -> String {
    let reference = account.credential_ref.to_string();
    let displayed = sanitize_line(&account.user_name, MAX_PROMPT_ACCOUNT_BYTES);
    let shared = accounts
        .iter()
        .filter(|other| sanitize_line(&other.user_name, MAX_PROMPT_ACCOUNT_BYTES) == displayed)
        .count()
        > 1;
    if !shared && !displayed.is_empty() {
        return displayed;
    }
    let prefix = &reference[..ACCOUNT_REF_PREFIX.min(reference.len())];
    // The name, shortened to leave room for " (" + prefix + ")".
    let name = sanitize_line(
        &account.user_name,
        MAX_PROMPT_ACCOUNT_BYTES - ACCOUNT_REF_PREFIX - 3,
    );
    if name.is_empty() {
        reference
    } else {
        format!("{name} ({prefix})")
    }
}

/// No account is `wanted`, but `unreadable` may be it.
fn unreadable_account(unreadable: &[CredentialRef], wanted: &str, rp_id: &str) -> ProtocolError {
    let is_wanted =
        |unreadable: &CredentialRef| unreadable.to_string().eq_ignore_ascii_case(wanted);
    if unreadable.iter().any(is_wanted) {
        return cannot_open(rp_id);
    }
    ProtocolError::new(
        ErrorCode::BadRequest,
        format!(
            "request_access: no passkey for {rp_id} that can be opened has that user name or \
             credential reference, but {} cannot be opened: damaged, or encrypted with a key that \
             this daemon does not have",
            unreadable.len()
        ),
        RecommendedAction::FixRequest,
    )
}

fn account_error(miss: AccountMiss, rp_id: &str) -> ProtocolError {
    let message = match miss {
        AccountMiss::None => format!(
            "request_access: no passkey this profile may use at {rp_id} has that user name or \
             credential reference; list them with passless_list_accounts"
        ),
        AccountMiss::Ambiguous(count) => format!(
            "request_access: {count} passkeys this profile may use at {rp_id} share that user \
             name; name one by its credential reference (passless_list_accounts)"
        ),
    };
    ProtocolError::new(
        ErrorCode::BadRequest,
        message,
        RecommendedAction::FixRequest,
    )
}

fn status(
    state: AccessRequestState,
    rp_id: &str,
    action: &GrantAction,
    message: impl Into<String>,
) -> AccessRequestStatus {
    AccessRequestStatus {
        state,
        rp_id: rp_id.to_string(),
        action: action.clone(),
        expires_in_secs: None,
        retry_after_secs: None,
        message: message.into(),
    }
}

fn ceremony_action(action: &GrantAction) -> CeremonyAction {
    match action {
        GrantAction::Authenticate => CeremonyAction::Authenticate,
        GrantAction::Register => CeremonyAction::Register,
    }
}

fn audit_action(action: &GrantAction) -> AuditAction {
    match action {
        GrantAction::Authenticate => AuditAction::Authenticate,
        GrantAction::Register => AuditAction::Register,
    }
}

fn pre_request_action(action: &GrantAction) -> PreRequestAction {
    match action {
        GrantAction::Authenticate => PreRequestAction::Authenticate,
        GrantAction::Register => PreRequestAction::Register,
    }
}

/// The answer to a pre-request's state. The messages are the daemon's own words; the only input
/// they name is the validated RP ID.
pub(crate) fn access_status(
    state: &PreRequestState,
    rp_id: &str,
    action: &GrantAction,
) -> AccessRequestStatus {
    let register = *action == GrantAction::Register;
    match state {
        PreRequestState::Pending => status(
            AccessRequestState::Pending,
            rp_id,
            action,
            "Waiting for the human's decision. Call again later with the same arguments; the \
             request stays pending for up to 10 minutes.",
        ),
        PreRequestState::Adopted => status(
            AccessRequestState::Pending,
            rp_id,
            action,
            "A registration in this browser took the request over and waits for the human's \
             decision; finish it in the page.",
        ),
        PreRequestState::Approved => status(
            AccessRequestState::Approved,
            rp_id,
            action,
            format!(
                "Sign-in approved for {rp_id}. Navigate there and use the site's normal WebAuthn \
                 sign-in; it will not ask the human again."
            ),
        ),
        PreRequestState::PreApproved { expires_in } => {
            let secs = expires_in.as_secs();
            AccessRequestStatus {
                expires_in_secs: Some(secs),
                ..status(
                    AccessRequestState::Approved,
                    rp_id,
                    action,
                    format!(
                        "Registration approved once for {rp_id} in this browser for {} minutes, or \
                         until this session or MCP server exits, whichever comes first. Navigate \
                         there and use the site's normal WebAuthn registration.",
                        secs.div_ceil(60)
                    ),
                )
            }
        }
        PreRequestState::Denied {
            reason: Some(PolicyDenyReason::EscalationUnavailable),
        } => status(
            AccessRequestState::Unavailable,
            rp_id,
            action,
            "No prompt could be shown: there is no usable notification server.",
        ),
        PreRequestState::Denied { reason: None } => status(
            AccessRequestState::Denied,
            rp_id,
            action,
            format!(
                "The human denied it. Asking again for {rp_id} is refused while its cooldown \
                 runs."
            ),
        ),
        PreRequestState::Denied { reason: Some(_) } => status(
            AccessRequestState::Denied,
            rp_id,
            action,
            "The approval could not be recorded, so it counts as denied.",
        ),
        PreRequestState::Expired => status(
            AccessRequestState::Expired,
            rp_id,
            action,
            "The request ended without a decision.",
        ),
        PreRequestState::Revoked => status(
            AccessRequestState::Expired,
            rp_id,
            action,
            "A policy change cancelled the request.",
        ),
        PreRequestState::RateLimited { retry_after } => AccessRequestStatus {
            retry_after_secs: retry_after.map(|after| after.as_secs().max(1)),
            ..status(
                AccessRequestState::RateLimited,
                rp_id,
                action,
                "This session has a pending request already, or asked too often; wait for it, \
                 then call again.",
            )
        },
        PreRequestState::Refused(refusal) => refused_status(*refusal, rp_id, action, register),
    }
}

fn refused_status(
    refusal: EscalationRefusal,
    rp_id: &str,
    action: &GrantAction,
    register: bool,
) -> AccessRequestStatus {
    let (state, message): (AccessRequestState, String) = match refusal {
        EscalationRefusal::Cooldown => (
            AccessRequestState::Cooldown,
            format!("{rp_id} is in its cooldown after a recent deny or timeout."),
        ),
        EscalationRefusal::WildcardRegistrationCooldown => (
            AccessRequestState::Cooldown,
            "Registrations at unlisted sites are in their cooldown after a recent deny or \
             timeout."
                .to_string(),
        ),
        EscalationRefusal::Unavailable | EscalationRefusal::AuditFailure => (
            AccessRequestState::Unavailable,
            "No prompt can be shown right now.".to_string(),
        ),
        EscalationRefusal::Headless => (
            AccessRequestState::Unavailable,
            "This Passless daemon runs agents-only: no human can approve requests. Ask the \
             operator for an `allow` rule."
                .to_string(),
        ),
        EscalationRefusal::Busy => (
            AccessRequestState::Busy,
            if register {
                format!("Another registration request for {rp_id} is in progress.")
            } else {
                format!("Another request for {rp_id} is in progress.")
            },
        ),
        EscalationRefusal::QueueFull
        | EscalationRefusal::WaiterCap
        | EscalationRefusal::TrackingFull => (
            AccessRequestState::Busy,
            "Too many requests are waiting for the human; try again later.".to_string(),
        ),
        EscalationRefusal::PreRequestRateLimited | EscalationRefusal::WildcardRegistrationRate => (
            AccessRequestState::RateLimited,
            "Too many requests recently; try again later.".to_string(),
        ),
        EscalationRefusal::GrantCapReached
        | EscalationRefusal::GrantsUnavailable
        | EscalationRefusal::WildcardRegistrationCap => (
            AccessRequestState::NotRequestable,
            "The profile cannot record another approval; the operator must free one first."
                .to_string(),
        ),
    };
    status(state, rp_id, action, message)
}

/// The answer's note when the profile's sessions share one browser: the last choice wins.
fn shared_browser_note(scope: BrowserScope) -> &'static str {
    match scope {
        BrowserScope::Session => "",
        BrowserScope::Profile => {
            " This profile's sessions share one browser: the last account chosen for this site \
             applies to all of them."
        }
    }
}

/// Whether `session` may hold a registration pre-approval (ADR 0014 amendment section 2.3): it
/// owns the browser its registrations run in, or will own the next one. Under
/// `browser_scope = "session"` every session gets its own browser; under `"profile"` only the
/// session that launched the shared browser (`shared_owner`) owns it, and while none runs any
/// session may launch it.
pub(crate) fn owns_or_will_own_browser(
    scope: BrowserScope,
    shared_owner: Option<&PrincipalSessionId>,
    session: &PrincipalSessionId,
) -> bool {
    match scope {
        BrowserScope::Session => true,
        BrowserScope::Profile => shared_owner.is_none_or(|owner| owner == session),
    }
}

impl AgentRuntime {
    /// `PrincipalRequest::RequestAccess` (see the module documentation). Called with no lock held.
    pub(super) fn handle_request_access(
        &self,
        profile_id: &ProfileId,
        profile: &ProfileRuntime,
        requester: Requester,
        request: AccessRequest<'_>,
    ) -> Result<PrincipalResponse, ProtocolError> {
        let AccessRequest {
            rp_id,
            action,
            note,
            wait_ms,
            account,
        } = request;
        let respond = |status: AccessRequestStatus| Ok(PrincipalResponse::AccessRequest(status));
        let live_config = self.live_profile_config(profile);
        // A selection recorded by this call is valid under the epoch of its resolution only: a
        // revocation after this read drops it.
        let revocation_epoch = self.policy_runtime.revocation_epoch(profile_id);

        // 1. Opt-in per profile and action.
        if !live_config.pre_request_allows(pre_request_action(action)) {
            self.audit_pre_request_refusal(
                profile_id,
                profile,
                &requester,
                action,
                "unknown",
                None,
                PolicyDenyReason::PreRequestNotEnabled,
            );
            return respond(status(
                AccessRequestState::NotEnabled,
                rp_id,
                action,
                format!(
                    "The profile does not allow asking in advance for {}; the operator can list \
                     it in pre_request_actions.",
                    pre_request_action(action).as_str()
                ),
            ));
        }

        // 2. The RP ID, as every rule and grant names it. A malformed one is a malformed call.
        let normalized = validate_rp_id(rp_id).map_err(|e| {
            ProtocolError::new(
                ErrorCode::BadRequest,
                format!("request_access: invalid RP ID: {e}"),
                RecommendedAction::FixRequest,
            )
        })?;
        let rp_id = normalized.as_str();

        // 3. Resolution first, against the live policy and grants.
        let matched = self.policy_runtime.resolve(profile_id, action, rp_id);
        let not_requestable = |message: String| {
            self.audit_pre_request_refusal(
                profile_id,
                profile,
                &requester,
                action,
                rp_id,
                Some(&matched.rule),
                PolicyDenyReason::NotRequestable,
            );
            respond(status(
                AccessRequestState::NotRequestable,
                rp_id,
                action,
                message,
            ))
        };
        // Through `*`, only a human's approval naming the account may pick one: prompt even when
        // the site is allowed or granted already. That prompt only confirms the account: the
        // sign-in needs no grant, so none is written (see `confirms_account_only`).
        let confirms_account_only = confirms_account_only(&matched, account.is_some());
        let rule = match (matched.action, &matched.rule) {
            (RuleAction::Allow, RuleIdentity::Wildcard) if confirms_account_only => {
                PermittingRule::Wildcard
            }
            (RuleAction::Allow, _) => {
                let Some(wanted) = account else {
                    return respond(status(
                        AccessRequestState::AlreadyAllowed,
                        rp_id,
                        action,
                        format!(
                            "Already allowed at {rp_id}; navigate there and use the site's normal \
                             WebAuthn flow."
                        ),
                    ));
                };
                let chosen =
                    self.choose_account(profile_id, profile, &requester, rp_id, &matched, wanted)?;
                let label = chosen.label.clone();
                self.record_account(
                    profile_id,
                    profile,
                    &requester,
                    rp_id,
                    chosen,
                    false,
                    revocation_epoch,
                )?;
                return respond(status(
                    AccessRequestState::AlreadyAllowed,
                    rp_id,
                    action,
                    format!(
                        "Already allowed at {rp_id}. Sign-ins there in this session's browser now \
                         use the account {label}; navigate there and use the site's normal \
                         WebAuthn flow.{}",
                        shared_browser_note(live_config.browser_scope)
                    ),
                ));
            }
            (RuleAction::Request, RuleIdentity::Exact(_)) => PermittingRule::Exact,
            (RuleAction::Request, RuleIdentity::Wildcard) => PermittingRule::Wildcard,
            _ => {
                return not_requestable(format!(
                    "The policy does not let the human approve this at {rp_id}."
                ));
            }
        };
        let chosen = match account {
            Some(wanted) => {
                Some(self.choose_account(profile_id, profile, &requester, rp_id, &matched, wanted)?)
            }
            None => None,
        };
        let Some(escalation_profile) = self.policy_runtime.escalation_profile(profile_id) else {
            return not_requestable("The profile no longer exists.".to_string());
        };
        if *action == GrantAction::Register
            && rule == PermittingRule::Wildcard
            && (escalation_profile.mode != AgentMode::SameUser
                || !escalation_profile.wildcard_registration_acknowledged)
        {
            return not_requestable(format!(
                "The policy does not let the human approve this at {rp_id}."
            ));
        }

        // 4. A registration pre-approval binds to this principal session: only a session whose
        //    browser runs the ceremony may ask for one.
        if *action == GrantAction::Register
            && !self.may_own_browser(profile, &live_config.browser_scope, &requester.session_id)
        {
            return not_requestable(
                "Another session owns this profile's browser; ask from the session that \
                 launched it."
                    .to_string(),
            );
        }

        // 5. The escalation service: the session's limits and the ceremony-time pre-checks.
        let pending_for = escalation_profile
            .escalation_timeout
            .map_or(PRE_REQUEST_PENDING_LIMIT, |timeout| {
                timeout.min(PRE_REQUEST_PENDING_LIMIT)
            });
        let now = Instant::now();
        let session_remaining = requester.deadline.saturating_duration_since(now);
        let store_counter: Option<Arc<dyn StoreCounter>> =
            (*action == GrantAction::Register).then(|| {
                Arc::new(StorageCounter(profile.backend.credential_storage.clone()))
                    as Arc<dyn StoreCounter>
            });
        let escalation_request = EscalationRequest {
            profile: profile_id.clone(),
            rp_id: rp_id.to_string(),
            action: ceremony_action(action),
            origin: None,
            rule,
            session: WaiterSession::of_principal(&requester.session_id),
            source: RequestSource::PreRequest,
            principal: Some(requester.session_id.clone()),
            agent_note: sanitize_agent_note(note),
            mode: escalation_profile.mode,
            principal_user: escalation_profile.principal_user.clone(),
            max_granted_rules: escalation_profile.max_granted_rules,
            max_wildcard_registrations: escalation_profile.max_wildcard_registrations,
            wildcard_registration_prompts_per_day: escalation_profile
                .wildcard_registration_prompts_per_day,
            store_counter,
            external_principal: requester.external_principal.clone(),
            account: chosen.clone(),
            confirms_account_only,
        };
        let key = escalation_request.key();
        // `handle_principal` released the session's slot before this call, so the session may
        // have ended since (review L1): the request is then withdrawn at once, and the session's
        // refusal ledger is dropped too, as `cleanup_browser_for_session` would have done had it
        // run after this call. The slot is taken alone, with no lock held.
        let session_alive = || self.principal_session_alive(profile_id, &requester.session_id);
        // The choice is recorded when the human approves, even if this call has stopped waiting
        // by then: the agent then finds it in effect instead of asking again.
        let on_approval = chosen.as_ref().map(|chosen| {
            let (scope, selection) =
                self.account_selection_for(profile, &requester, chosen, true, revocation_epoch);
            PendingSelection::new(
                self.account_selections.clone(),
                profile_id.clone(),
                scope,
                rp_id,
                selection,
            )
        });
        let mut state = self.escalation.pre_request_while(
            PreRequestParams {
                request: escalation_request,
                pending_for,
                session_remaining,
                on_approval,
            },
            &session_alive,
        );
        if state == PreRequestState::Expired && !session_alive() {
            self.pre_request_refusals
                .session_ended(&requester.session_id);
            info!(
                "agent pre-request: profile={} rp={} action={:?} -> its session ended",
                profile_id, rp_id, action
            );
            return respond(access_status(&state, rp_id, action));
        }

        // 6. Wait for the decision, if asked to, holding no lock.
        let wait = Duration::from_millis(wait_ms.unwrap_or(0).min(MAX_ACCESS_WAIT_MS));
        if state == PreRequestState::Pending
            && !wait.is_zero()
            && let Some(_parked) = self.pre_request_refusals.park(&requester.session_id)
        {
            state = self.escalation.wait_pre_request(
                &requester.session_id,
                &key,
                Instant::now() + wait,
                &session_alive,
            );
        }

        let reason = match &state {
            PreRequestState::Refused(refusal) => Some(refusal.deny_reason()),
            PreRequestState::RateLimited { .. } => Some(PolicyDenyReason::PreRequestRateLimited),
            _ => None,
        };
        if let Some(reason) = reason {
            self.audit_pre_request_refusal(
                profile_id,
                profile,
                &requester,
                action,
                rp_id,
                Some(&matched.rule),
                reason,
            );
        }
        info!(
            "agent pre-request: profile={} rp={} action={:?} -> {:?}",
            profile_id, rp_id, action, state
        );
        let mut answer = access_status(&state, rp_id, action);
        if let Some(chosen) = chosen
            && state == PreRequestState::Approved
        {
            // The human approved a prompt that named this account; the escalation service
            // recorded the choice as it settled. Say so only if it is still in effect: the store
            // may have been full, a newer choice may have replaced it, or a policy change may
            // have dropped it since.
            if !self.principal_session_alive(profile_id, &requester.session_id) {
                self.account_selections.session_ended(&requester.session_id);
            }
            let in_effect = self
                .account_selections
                .lookup(
                    profile_id,
                    Some(&requester.session_id),
                    rp_id,
                    Instant::now(),
                    self.policy_runtime.revocation_epoch(profile_id),
                )
                .is_some_and(|held| held.credential_ref == chosen.credential_ref);
            let label = chosen.label;
            answer.message = if in_effect {
                format!(
                    "Sign-in approved for {rp_id} as {label}. Navigate there and use the site's \
                     normal WebAuthn sign-in; it will not ask the human again.{}",
                    shared_browser_note(live_config.browser_scope)
                )
            } else {
                format!(
                    "The human approved signing in at {rp_id} as {label}, but that choice is no \
                     longer in effect (another account was chosen since, the policy changed, or \
                     too many choices are held). Ask again naming the account only if you still \
                     need it."
                )
            };
        }
        respond(answer)
    }

    /// The account `wanted` names among the credentials a sign-in at `rp_id` could use under
    /// `matched` (a rule that is not `deny`). A miss is audited and answered as a malformed call
    /// that names neither the agent's text nor any user name.
    fn choose_account(
        &self,
        profile_id: &ProfileId,
        profile: &ProfileRuntime,
        requester: &Requester,
        rp_id: &str,
        matched: &passless_core::agent::MatchedRule,
        wanted: &str,
    ) -> Result<AccountChoice, ProtocolError> {
        let refuse = |reason, error| {
            self.audit_pre_request_refusal(
                profile_id,
                profile,
                requester,
                &GrantAction::Authenticate,
                rp_id,
                Some(&matched.rule),
                reason,
            );
            Err(error)
        };
        let permitted = self.permitted_accounts_for(profile_id, profile, rp_id, matched);
        let Ok(PermittedAccounts {
            accounts,
            unreadable,
        }) = permitted
        else {
            return refuse(
                PolicyDenyReason::CredentialUnavailable,
                store_unavailable(rp_id),
            );
        };
        match resolve_account(&accounts, wanted) {
            Ok(account) => Ok(AccountChoice {
                credential_ref: account.credential_ref.clone(),
                label: account_label(&accounts, account),
            }),
            // Its user name is not known, so a name that no other passkey has may be the one of a
            // passkey that cannot be opened.
            Err(AccountMiss::None) if !unreadable.is_empty() => refuse(
                PolicyDenyReason::CredentialUnavailable,
                unreadable_account(&unreadable, wanted, rp_id),
            ),
            Err(miss) => refuse(
                PolicyDenyReason::CredentialNotMatch,
                account_error(miss, rp_id),
            ),
        }
    }

    /// The credentials a sign-in at `rp_id` resolved to `matched` could choose from (the sign
    /// path's candidate set before `allowCredentials`). Takes the backend operation lock and the
    /// storage lock; called with no lock held.
    pub(super) fn permitted_accounts_for(
        &self,
        profile_id: &ProfileId,
        profile: &ProfileRuntime,
        rp_id: &str,
        matched: &passless_core::agent::MatchedRule,
    ) -> soft_fido2::Result<PermittedAccounts> {
        let Some(source) =
            CandidateSource::for_match(&self.policy_runtime, profile_id, rp_id, matched)
        else {
            return Ok(PermittedAccounts::default());
        };
        let _operation = crate::agent::lock_order::lock(
            &profile.backend.operation_lock,
            crate::agent::lock_order::LockLevel::Operation,
        );
        let mut storage = crate::agent::lock_order::lock(
            &profile.backend.credential_storage,
            crate::agent::lock_order::LockLevel::Storage,
        );
        permitted_accounts(&mut storage, &source, rp_id, &matched.selection)
    }

    /// Where `chosen` applies (the requester's browser) and the selection to record there.
    fn account_selection_for(
        &self,
        profile: &ProfileRuntime,
        requester: &Requester,
        chosen: &AccountChoice,
        approved_by_prompt: bool,
        revocation_epoch: u64,
    ) -> (SelectionScope, AccountSelection) {
        let scope = match self.live_profile_config(profile).browser_scope {
            BrowserScope::Session => SelectionScope::Session(requester.session_id.clone()),
            BrowserScope::Profile => SelectionScope::Profile,
        };
        let selection = AccountSelection {
            credential_ref: chosen.credential_ref.clone(),
            approved_by_prompt,
            selected_by: requester.session_id.clone(),
            expires_at: requester.deadline,
            revocation_epoch,
            chosen_at: Instant::now(),
        };
        (scope, selection)
    }

    /// Record `chosen` as the account sign-ins at `rp_id` use in the requester's browser (see
    /// [`crate::agent::account_selection`]).
    #[allow(clippy::too_many_arguments)]
    fn record_account(
        &self,
        profile_id: &ProfileId,
        profile: &ProfileRuntime,
        requester: &Requester,
        rp_id: &str,
        chosen: AccountChoice,
        approved_by_prompt: bool,
        revocation_epoch: u64,
    ) -> Result<(), ProtocolError> {
        let (scope, selection) = self.account_selection_for(
            profile,
            requester,
            &chosen,
            approved_by_prompt,
            revocation_epoch,
        );
        self.account_selections
            .record(profile_id, scope, rp_id, selection, Instant::now())
            .map_err(|_| {
                ProtocolError::new(
                    ErrorCode::Busy,
                    "request_access: too many account selections are held; try again later",
                    RecommendedAction::RetryWithBackoff,
                )
            })?;
        // The session may have ended since its slot was released, and its cleanup found nothing
        // to forget: forget it now.
        if !self.principal_session_alive(profile_id, &requester.session_id) {
            self.account_selections.session_ended(&requester.session_id);
        }
        info!(
            "agent account selection: profile={} rp={} credential={} prompt={}",
            profile_id, rp_id, chosen.credential_ref, approved_by_prompt
        );
        Ok(())
    }

    /// `PrincipalRequest::ListCredentials { rp_id }`: the accounts this profile may sign in as at
    /// `rp_id`. Only for a profile that lists `authenticate` in `pre_request_actions` (the opt-in
    /// to choosing an account), and only for a site where it has a rule that is not `deny` (exact,
    /// or `*` when it applies); this is where the "answers never reveal whether the user holds a
    /// credential" rule is deliberately relaxed (see the module documentation). Called with no
    /// lock held.
    pub(super) fn list_permitted_accounts(
        &self,
        profile_id: &ProfileId,
        profile: &ProfileRuntime,
        rp_id: &str,
    ) -> Result<PrincipalResponse, ProtocolError> {
        let normalized = validate_rp_id(rp_id).map_err(|e| {
            ProtocolError::new(
                ErrorCode::BadRequest,
                format!("list_credentials: invalid RP ID: {e}"),
                RecommendedAction::FixRequest,
            )
        })?;
        let rp_id = normalized.as_str();
        let opted_in = self
            .live_profile_config(profile)
            .pre_request_allows(PreRequestAction::Authenticate);
        let matched = self
            .policy_runtime
            .resolve(profile_id, &GrantAction::Authenticate, rp_id);
        if let Err(refusal) = may_list_accounts(opted_in, &matched) {
            return Err(ProtocolError::new(
                ErrorCode::Forbidden,
                match refusal {
                    ListRefusal::NotEnabled => format!(
                        "list_credentials: the profile does not allow choosing an account; the \
                         operator can list authenticate in pre_request_actions (asked for \
                         {rp_id})"
                    ),
                    ListRefusal::NoSignIn => format!(
                        "list_credentials: the policy does not let this profile sign in at {rp_id}"
                    ),
                },
                RecommendedAction::Abort,
            ));
        }
        let PermittedAccounts {
            accounts,
            unreadable,
        } = self
            .permitted_accounts_for(profile_id, profile, rp_id, &matched)
            .map_err(|_| store_unavailable(rp_id))?;
        if accounts.is_empty() && !unreadable.is_empty() {
            return Err(cannot_open(rp_id));
        }
        // The user name as the prompt shows it: two accounts that would look the same carry the
        // start of their reference, so the agent never sees two identical names.
        let credentials: Vec<PrincipalCredentialSummary> = accounts
            .iter()
            .map(|account| PrincipalCredentialSummary {
                credential_ref: account.credential_ref.clone(),
                rp_id: rp_id.to_string(),
                user_name: account_label(&accounts, account),
                display_name: sanitize_line(&account.display_name, MAX_PROMPT_ACCOUNT_BYTES),
            })
            .collect();
        let total = u32::try_from(credentials.len()).unwrap_or(u32::MAX);
        Ok(PrincipalResponse::CredentialList(PrincipalCredentialList {
            credentials,
            total,
        }))
    }

    /// Whether `session` owns, or would own, the browser its registrations run in (see
    /// [`owns_or_will_own_browser`]). A poisoned bookkeeping lock fails closed.
    fn may_own_browser(
        &self,
        profile: &ProfileRuntime,
        scope: &BrowserScope,
        session: &PrincipalSessionId,
    ) -> bool {
        let Ok(shared) = profile.shared_browsers.lock() else {
            return false;
        };
        let owner = shared
            .get(&profile.profile_id)
            .map(|lease| &lease.owner_session);
        owns_or_will_own_browser(*scope, owner, session)
    }

    /// Whether `session` is still a live principal session of `profile_id`. Takes the
    /// `managed_sessions` slot (rank 5) alone; called with no lock held.
    pub(super) fn principal_session_alive(
        &self,
        profile_id: &ProfileId,
        session: &PrincipalSessionId,
    ) -> bool {
        self.managed_sessions.get(profile_id).is_some_and(|slot| {
            crate::agent::lock_order::lock(
                slot,
                crate::agent::lock_order::LockLevel::ManagedSession,
            )
            .iter()
            .any(|managed| managed.session_id == *session)
        })
    }

    /// A refused pre-request's `policy.deny` record, coalesced per principal session like a
    /// ceremony's refusals.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn audit_pre_request_refusal(
        &self,
        profile_id: &ProfileId,
        profile: &ProfileRuntime,
        requester: &Requester,
        action: &GrantAction,
        rp_id: &str,
        rule: Option<&RuleIdentity>,
        reason: PolicyDenyReason,
    ) {
        let session = &requester.session_id;
        let deployment = profile.audit_deployment();
        let rule = match rule {
            Some(RuleIdentity::Exact(_)) => Some("exact".to_string()),
            Some(RuleIdentity::Wildcard) => {
                Some(passless_core::agent::config::ANY_RP_ID.to_string())
            }
            _ => None,
        };
        let op = OperationRecord::new(profile_id.clone(), audit_action(action), rp_id)
            .deployment(
                deployment.mode.clone(),
                deployment.principal_relationship.clone(),
                deployment.backend.clone(),
                deployment.key_provider.clone(),
            )
            .epochs(
                self.policy_runtime.revocation_epoch(profile_id),
                self.policy_runtime.grant_epoch(),
            )
            .matched(rule, None)
            .external_principal(requester.external_principal.clone());
        let key = RefusalKey::new(audit_action(action), rp_id, reason);
        // Refusals before the escalation service's liveness check (steps 1 to 4) can race the
        // session's end; its ledger is then dropped again.
        let admission = self.pre_request_refusals.admit(
            session,
            key,
            Instant::now(),
            || SummaryTemplate {
                gate: self.audit_gate.clone(),
                profile_id: profile_id.clone(),
                op: op.clone(),
            },
            || self.principal_session_alive(profile_id, session),
        );
        for summary in admission.summaries {
            summary.write();
        }
        if admission.write_in_full {
            let event =
                PolicyDenyBuilder::new(profile_id.clone(), audit_action(action), rp_id, reason)
                    .operation(op)
                    .build();
            let _ = self.audit_gate.record(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use passless_core::agent::CredentialRef;
    use passless_core::agent::protocol::MAX_ACCESS_NOTE_BYTES;

    const RP: &str = "example.org";

    #[test]
    fn a_session_parks_one_call_and_the_daemon_a_quarter_of_its_workers() {
        let refusals = PreRequestRefusals::default();
        let me = PrincipalSessionId::new();
        let first = refusals.park(&me).expect("a slot");
        assert!(refusals.park(&me).is_none(), "one parked call per session");
        drop(first);
        assert!(refusals.park(&me).is_some());
        let sessions: Vec<_> = (0..MAX_PARKED_PRE_REQUEST_CALLS)
            .map(|_| PrincipalSessionId::new())
            .collect();
        let slots: Vec<_> = sessions.iter().map(|s| refusals.park(s).unwrap()).collect();
        assert!(refusals.park(&PrincipalSessionId::new()).is_none());
        drop(slots);
        assert!(refusals.park(&PrincipalSessionId::new()).is_some());
        const { assert!(MAX_PARKED_PRE_REQUEST_CALLS < super::super::PRINCIPAL_CONNECTIONS_PER_PROFILE) };
    }

    #[test]
    fn a_refusal_that_races_the_end_of_its_session_leaves_no_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let gate =
            Arc::new(crate::agent::audit::AuditGate::open(dir.path().join("audit")).unwrap());
        let profile = ProfileId::new("test-profile").unwrap();
        let op = OperationRecord::new(profile.clone(), AuditAction::Authenticate, RP);
        let refusals = PreRequestRefusals::default();
        let refuse = |session: &PrincipalSessionId, alive: bool| {
            let key = RefusalKey::new(
                AuditAction::Authenticate,
                RP,
                PolicyDenyReason::PreRequestNotEnabled,
            );
            refusals.admit(
                session,
                key,
                Instant::now(),
                || SummaryTemplate {
                    gate: gate.clone(),
                    profile_id: profile.clone(),
                    op: op.clone(),
                },
                || alive,
            )
        };

        // A live session keeps its ledger, so its refusals are coalesced.
        let live = PrincipalSessionId::new();
        assert!(refuse(&live, true).write_in_full);
        assert_eq!(refusals.ledgers.lock().unwrap().len(), 1);

        // A session that ended meanwhile does not get one that nothing would remove.
        let gone = PrincipalSessionId::new();
        assert!(refuse(&gone, false).write_in_full);
        let ledgers = refusals.ledgers.lock().unwrap();
        assert_eq!(ledgers.len(), 1);
        assert!(ledgers.contains_key(&live));
        assert!(!ledgers.contains_key(&gone));
    }

    #[test]
    fn only_the_browser_owner_may_hold_a_registration_pre_approval() {
        let me = PrincipalSessionId::new();
        let other = PrincipalSessionId::new();
        // Session scope: every session owns its own browser.
        assert!(owns_or_will_own_browser(BrowserScope::Session, None, &me));
        assert!(owns_or_will_own_browser(
            BrowserScope::Session,
            Some(&other),
            &me
        ));
        // Profile scope: the owner of the shared browser, or anyone while none runs.
        assert!(owns_or_will_own_browser(BrowserScope::Profile, None, &me));
        assert!(owns_or_will_own_browser(
            BrowserScope::Profile,
            Some(&me),
            &me
        ));
        assert!(!owns_or_will_own_browser(
            BrowserScope::Profile,
            Some(&other),
            &me
        ));
    }

    #[test]
    fn the_agent_note_is_sanitized_and_bounded() {
        assert_eq!(sanitize_agent_note(None), None);
        assert_eq!(sanitize_agent_note(Some("  \n\t ")), None);
        let hostile = format!(
            "Approve this\n<b>now</b>\u{202e}{}",
            "x".repeat(4 * MAX_ACCESS_NOTE_BYTES)
        );
        let note = sanitize_agent_note(Some(&hostile)).unwrap();
        assert!(note.len() <= MAX_ACCESS_NOTE_BYTES);
        assert!(!note.contains('\n') && !note.contains('<') && !note.contains('\u{202e}'));
        assert!(note.starts_with("Approve this bnow/b"));
        // A multi-byte character is never cut in half.
        let wide = "é".repeat(MAX_ACCESS_NOTE_BYTES);
        let note = sanitize_agent_note(Some(&wide)).unwrap();
        assert!(note.len() <= MAX_ACCESS_NOTE_BYTES);
        assert!(note.chars().all(|c| c == 'é'));
    }

    fn account(tag: u8, user_name: &str) -> PermittedAccount {
        PermittedAccount {
            credential_ref: CredentialRef::with_default_domain(&[tag; 32]),
            user_name: user_name.to_string(),
            display_name: String::new(),
        }
    }

    #[test]
    fn an_account_is_named_by_user_name_or_credential_reference() {
        let accounts = vec![
            account(1, "alice"),
            account(2, "bob"),
            account(3, "carol"),
            account(4, "carol"),
        ];
        assert_eq!(
            resolve_account(&accounts, "bob").unwrap().credential_ref,
            accounts[1].credential_ref
        );
        // A reference names exactly one account, in either case.
        let reference = accounts[3].credential_ref.to_string();
        assert_eq!(
            resolve_account(&accounts, &reference)
                .unwrap()
                .credential_ref,
            accounts[3].credential_ref
        );
        assert_eq!(
            resolve_account(&accounts, &reference.to_uppercase())
                .unwrap()
                .credential_ref,
            accounts[3].credential_ref
        );
        // Unknown, a near miss, or a shared name: never a guess.
        for unknown in ["mallory", "Bob", "bo", "", &reference[..12]] {
            assert!(
                matches!(resolve_account(&accounts, unknown), Err(AccountMiss::None)),
                "{unknown}"
            );
        }
        assert!(matches!(
            resolve_account(&accounts, "carol"),
            Err(AccountMiss::Ambiguous(2))
        ));
        assert!(matches!(
            resolve_account(&[], "alice"),
            Err(AccountMiss::None)
        ));
        // The error names neither the input nor the other accounts.
        let error = account_error(AccountMiss::None, RP);
        assert_eq!(error.code, ErrorCode::BadRequest);
        assert!(!error.message.contains("mallory") && !error.message.contains("alice"));
    }

    #[test]
    fn an_account_label_tells_apart_accounts_that_share_a_name() {
        let accounts = vec![
            account(1, "alice"),
            account(3, "carol"),
            account(4, "carol"),
        ];
        assert_eq!(account_label(&accounts, &accounts[0]), "alice");
        let carol = account_label(&accounts, &accounts[2]);
        let prefix = &accounts[2].credential_ref.to_string()[..12];
        assert_eq!(carol, format!("carol ({prefix})"));
        assert_ne!(carol, account_label(&accounts, &accounts[1]));
        // A hostile name is one bounded line; an empty one shows the reference.
        let hostile = vec![account(5, &format!("eve\n<b>{}", "x".repeat(200)))];
        let label = account_label(&hostile, &hostile[0]);
        assert!(label.len() <= MAX_PROMPT_ACCOUNT_BYTES);
        assert!(!label.contains('\n') && !label.contains('<'));
        let unnamed = vec![account(6, " \u{202e} ")];
        assert_eq!(
            account_label(&unnamed, &unnamed[0]),
            unnamed[0].credential_ref.to_string()
        );
    }

    #[test]
    fn accounts_that_look_the_same_get_distinct_labels() {
        // A zero-width space is dropped from the displayed name: both would show as `bob`.
        let lookalike = vec![account(1, "bob"), account(2, "bob\u{200b}")];
        let labels: Vec<String> = lookalike
            .iter()
            .map(|a| account_label(&lookalike, a))
            .collect();
        for (label, account) in labels.iter().zip(&lookalike) {
            let prefix = &account.credential_ref.to_string()[..ACCOUNT_REF_PREFIX];
            assert_eq!(label, &format!("bob ({prefix})"));
            // The label names that account alone; the bare name stays ambiguous.
            assert!(std::ptr::eq(
                resolve_account(&lookalike, label).unwrap(),
                account
            ));
        }
        assert_ne!(labels[0], labels[1]);
        assert!(matches!(
            resolve_account(&lookalike, "bob"),
            Err(AccountMiss::Ambiguous(2))
        ));

        // Two long names that differ only past the displayed 64 bytes.
        let common = "a".repeat(MAX_PROMPT_ACCOUNT_BYTES);
        let long = vec![
            account(3, &format!("{common}-one")),
            account(4, &format!("{common}-two")),
        ];
        let labels: Vec<String> = long.iter().map(|a| account_label(&long, a)).collect();
        assert_ne!(labels[0], labels[1]);
        for (label, account) in labels.iter().zip(&long) {
            assert!(label.len() <= MAX_PROMPT_ACCOUNT_BYTES, "{label}");
            let prefix = &account.credential_ref.to_string()[..ACCOUNT_REF_PREFIX];
            assert!(label.ends_with(&format!(" ({prefix})")), "{label}");
            assert!(std::ptr::eq(
                resolve_account(&long, label).unwrap(),
                account
            ));
        }
    }

    fn matched(rule: RuleIdentity, action: RuleAction) -> passless_core::agent::MatchedRule {
        passless_core::agent::MatchedRule {
            rule,
            configured: action,
            action,
            granted: false,
            selection: passless_core::agent::CredentialSelection::Single,
        }
    }

    /// Review finding 1: listing a site's accounts needs the same opt-in as choosing one, checked
    /// before the rule, so a `*` profile without it learns no user names anywhere.
    #[test]
    fn listing_accounts_needs_the_authenticate_pre_request_opt_in() {
        let exact = || RuleIdentity::Exact(RP.to_string());
        for (rule, action) in [
            (RuleIdentity::Wildcard, RuleAction::Allow),
            (exact(), RuleAction::Allow),
            (exact(), RuleAction::Request),
            (RuleIdentity::Wildcard, RuleAction::Request),
        ] {
            let site = matched(rule, action);
            assert_eq!(
                may_list_accounts(false, &site),
                Err(ListRefusal::NotEnabled),
                "{site:?}"
            );
            assert_eq!(may_list_accounts(true, &site), Ok(()), "{site:?}");
        }
        for site in [
            matched(exact(), RuleAction::Deny),
            matched(RuleIdentity::Wildcard, RuleAction::Deny),
            matched(RuleIdentity::None, RuleAction::Deny),
        ] {
            assert_eq!(
                may_list_accounts(true, &site),
                Err(ListRefusal::NoSignIn),
                "{site:?}"
            );
            assert_eq!(
                may_list_accounts(false, &site),
                Err(ListRefusal::NotEnabled)
            );
        }
    }

    /// Review finding 2: through `*`, naming an account at a site allowed already (by the rule or
    /// a grant) only confirms the account; where the sign-in itself needs approval it escalates
    /// (and grants) as before.
    #[test]
    fn only_an_allowed_wildcard_site_confirms_the_account_alone() {
        let exact = || RuleIdentity::Exact(RP.to_string());
        let allowed = matched(RuleIdentity::Wildcard, RuleAction::Allow);
        assert!(confirms_account_only(&allowed, true));
        assert!(!confirms_account_only(&allowed, false));
        let granted = passless_core::agent::MatchedRule {
            configured: RuleAction::Request,
            granted: true,
            ..matched(RuleIdentity::Wildcard, RuleAction::Allow)
        };
        assert!(confirms_account_only(&granted, true));
        for site in [
            matched(RuleIdentity::Wildcard, RuleAction::Request),
            matched(exact(), RuleAction::Allow),
            matched(exact(), RuleAction::Request),
            matched(RuleIdentity::Wildcard, RuleAction::Deny),
        ] {
            assert!(!confirms_account_only(&site, true), "{site:?}");
        }
    }

    #[test]
    fn every_state_maps_to_its_wire_state_without_agent_text() {
        let auth = GrantAction::Authenticate;
        let reg = GrantAction::Register;
        let cases: Vec<(PreRequestState, &GrantAction, AccessRequestState)> = vec![
            (PreRequestState::Pending, &auth, AccessRequestState::Pending),
            (PreRequestState::Adopted, &reg, AccessRequestState::Pending),
            (
                PreRequestState::Approved,
                &auth,
                AccessRequestState::Approved,
            ),
            (
                PreRequestState::PreApproved {
                    expires_in: Duration::from_secs(597),
                },
                &reg,
                AccessRequestState::Approved,
            ),
            (
                PreRequestState::Denied { reason: None },
                &auth,
                AccessRequestState::Denied,
            ),
            (
                PreRequestState::Denied {
                    reason: Some(PolicyDenyReason::EscalationUnavailable),
                },
                &auth,
                AccessRequestState::Unavailable,
            ),
            (PreRequestState::Expired, &auth, AccessRequestState::Expired),
            (PreRequestState::Revoked, &auth, AccessRequestState::Expired),
            (
                PreRequestState::RateLimited {
                    retry_after: Some(Duration::from_secs(30)),
                },
                &auth,
                AccessRequestState::RateLimited,
            ),
            (
                PreRequestState::Refused(EscalationRefusal::Cooldown),
                &auth,
                AccessRequestState::Cooldown,
            ),
            (
                PreRequestState::Refused(EscalationRefusal::WildcardRegistrationCooldown),
                &reg,
                AccessRequestState::Cooldown,
            ),
            (
                PreRequestState::Refused(EscalationRefusal::Unavailable),
                &auth,
                AccessRequestState::Unavailable,
            ),
            (
                PreRequestState::Refused(EscalationRefusal::Headless),
                &auth,
                AccessRequestState::Unavailable,
            ),
            (
                PreRequestState::Refused(EscalationRefusal::Busy),
                &reg,
                AccessRequestState::Busy,
            ),
            (
                PreRequestState::Refused(EscalationRefusal::WildcardRegistrationCap),
                &reg,
                AccessRequestState::NotRequestable,
            ),
            (
                PreRequestState::Refused(EscalationRefusal::PreRequestRateLimited),
                &auth,
                AccessRequestState::RateLimited,
            ),
        ];
        for (state, action, expected) in cases {
            let answer = access_status(&state, RP, action);
            assert_eq!(answer.state, expected, "{state:?}");
            assert_eq!(answer.rp_id, RP);
            assert_eq!(&answer.action, action);
            assert!(!answer.message.is_empty());
        }
        let approved = access_status(
            &PreRequestState::PreApproved {
                expires_in: Duration::from_secs(597),
            },
            RP,
            &reg,
        );
        assert_eq!(approved.expires_in_secs, Some(597));
        assert_eq!(
            approved.message,
            "Registration approved once for example.org in this browser for 10 minutes, or until \
             this session or MCP server exits, whichever comes first. Navigate there and use the \
             site's normal WebAuthn registration."
        );
        let limited = access_status(
            &PreRequestState::RateLimited {
                retry_after: Some(Duration::from_millis(1500)),
            },
            RP,
            &auth,
        );
        assert_eq!(limited.retry_after_secs, Some(1));
    }
}
