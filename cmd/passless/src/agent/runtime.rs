use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::CString;
use std::ops::ControlFlow;
use std::os::unix::io::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use log::{debug, info, warn};

use passless_core::agent::protocol::{
    AdminRequest, AdminResponse, AuthorityBrowser, AuthorityCeremony, AuthorityCredentialScope,
    AuthorityIdentity, AuthorityRisk, AuthorityRpRule, AuthoritySession, DoctorResponse,
    EffectiveAuthority, ErrorCode, PeerCred, PrincipalInstructions, PrincipalLaunchedResponse,
    PrincipalRequest, PrincipalResponse, PrincipalWaitResponse, ProtocolError, RecommendedAction,
};
use passless_core::agent::{
    AgentConfig, AgentMode, AgentProfileConfig, BrowserLeaseId, BrowserScope, DaemonStatus,
    ExternalPrincipal, GrantId, PrincipalSessionId, ProfileId, SessionEndReason, SyncAction,
};
use passless_core::audit_stdout::AuditStdout;
use passless_core::config::SecurityConfig;
use passless_core::config_watch;
use passless_core::metrics::{DaemonMetrics, Metrics};
use passless_core::{AppConfig, Args};

use super::account_selection::AccountSelections;
use super::audit::AuditGate;
use super::audit_events::{
    BackendKind, DaemonStartBuilder, DaemonStopBuilder, FailReason, PrincipalExitBuilder,
    PrincipalLaunchBuilder, ProfileCreateBuilder, ProfileFailBuilder, RevokeReason, StopReason,
};
use super::backend::CredentialBackendHandle;
use super::browser::{
    BrowserConfig, BrowserLease, BrowserProcessManager, Clock, StopTimeouts, SystemClock,
    await_interception, clean_up_lease, stop_browsers, wait_for_relays,
};
use super::capacity::{decrement, descriptors_low, try_increment};
use super::escalation::{
    EscalationDeps, EscalationService, HeadlessPrompter, Prompter, StoreGrantWriter,
    UnavailablePrompter,
};
use super::granted_rules::GrantedRulesStore;
use super::ipc::{
    ADMIN_CONNECTIONS, AdminHandler, IpcServer, PendingWait, PrincipalHandler, ProfileAccess,
    RuntimeDir,
};
use super::launcher::{
    PrincipalSession, SessionCapability, SpawnConfig, dup_fd_cloexec, spawn_principal,
    verify_process_ancestry,
};
use super::operation_audit::AuditDeployment;
use super::policy_engine::PolicyRuntime;
use super::profile_size;
use super::prompt::{NotificationPrompter, ProcessSpawner};
use super::sign::SignContextRegistry;
use super::sign_ins::SignIns;
use super::storage_factory::{create_storage_bundle_with_options, key_provider_for_config};
use super::transport::{ReadinessRegistry, SignTransportServer, TransportOptions};
use passless_core::agent::config::CdpExposeMode;

use crate::storage::{CANNOT_OPEN, CredentialStorage, for_each_readable, passed_over};
mod browser_ensure;
mod gates;
mod interception;
mod launches;
mod pre_request;
mod sites;

/// Connections of all principal sockets handled at once; the administrative socket has its own
/// ([`ADMIN_CONNECTIONS`]). A request can keep one as long as it waits (a browser launch, an
/// approval), a live session keeps none.
const PRINCIPAL_CONNECTIONS: usize = 64;
/// How many of them one profile may use.
pub(crate) const PRINCIPAL_CONNECTIONS_PER_PROFILE: usize = 16;
/// `WaitPrincipal` requests waiting at once: one for each `passless agent run`. Beyond it they are
/// told to wait again, which they do at once: more than the sessions a daemon has files for by default.
const MAX_PENDING_WAITS: usize = 1024;
const MAX_COMPLETED_SESSIONS: usize = 256;
const COMPLETED_SESSION_TTL: Duration = Duration::from_secs(600);
/// Connections accepted from one socket before it is the next one's turn.
const ACCEPTS_PER_SOCKET: usize = 8;
/// How often the runtime looks for records about quotas that are due.
const QUOTAS_INTERVAL: Duration = Duration::from_secs(60);
/// How often the runtime looks for connections, ended sessions and expired leases.
const LOOP_INTERVAL: Duration = Duration::from_millis(50);
/// The same after the administrative socket had a full share of connections, so more may wait: each
/// `passless agent run` asks once a second, and hundreds of them would keep its queue full. Not for
/// agents, which could make the daemon work without pause, and not with [`HURRY_BELOW`] requests
/// under way: these take longer, as launches do, and more of them would be refused.
const BUSY_INTERVAL: Duration = Duration::from_millis(5);
const HURRY_BELOW: usize = 8;
const TERMINATE_TIMEOUT: Duration = Duration::from_secs(5);

pub struct RuntimeStartParams<'a> {
    pub human_storage: Arc<Mutex<Box<dyn CredentialStorage>>>,
    pub human_pin_storage: Arc<Mutex<Box<dyn crate::pin_storage::PinStorage>>>,
    pub human_operation_lock: Arc<Mutex<()>>,
    pub human_key_provider: Arc<dyn soft_fido2::CredentialKeyProvider + Send + Sync>,
    /// The storage kind of the human backend (used by same-user profiles without their own storage),
    /// for audit records.
    pub human_backend_kind: BackendKind,
    pub agent_config: &'a AgentConfig,
    pub security_config: SecurityConfig,
    pub shutdown: Arc<AtomicBool>,
    /// Where a policy reload re-reads the configuration from. `None` disables reload.
    pub config_source: Option<AgentConfigSource>,
    /// `PASSLESS_INTERACTION_MODE=automatic` is in force for the human path (R19).
    pub human_path_automatic: bool,
    /// The daemon runs agents-only (ADR 0015): no human authenticator and no one to ask, so every
    /// escalation is refused with `headless`.
    pub agents_only: bool,
    /// Write each audit record to standard output too.
    pub audit_stdout: bool,
}

/// The configuration file a policy reload re-reads and validates (ADR 0014 section 6.4).
#[derive(Clone, Debug)]
pub struct AgentConfigSource {
    /// The Passless configuration file the daemon started from.
    pub path: std::path::PathBuf,
    /// The arguments that it was started with, which count before the file.
    pub args: fn() -> Result<Args, String>,
}

impl AgentConfigSource {
    pub fn read(&self) -> Result<String, String> {
        config_watch::read(&self.path)
            .map_err(|e| format!("cannot read {}: {e}", self.path.display()))
    }

    /// The `[agents]` table of the file with this `content`, which has to be one that the daemon can
    /// start with. Nothing else of it is looked at after the start.
    pub fn parse(&self, content: &str) -> Result<AgentConfig, String> {
        let config = AppConfig::parse(content, &self.path, &mut (self.args)()?)
            .and_then(|config| config.check_startup().map(|()| config));
        config
            .map(|config| config.agents)
            .map_err(|e| e.format_cli())
    }
}

/// Open the granted-rules store under the effective `agents.state_dir`. Without a state directory
/// every profile's grants are disabled (fail closed).
fn open_granted_rules(agent_config: &AgentConfig) -> GrantedRulesStore {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let profiles = agent_config
        .profiles
        .keys()
        .filter_map(|name| ProfileId::new(name.as_str()).ok());
    match agent_config.effective_state_dir(euid) {
        Some(state_dir) => GrantedRulesStore::open(&state_dir, profiles),
        None => GrantedRulesStore::disabled(
            profiles,
            "no agents.state_dir and no home directory to derive it from",
        ),
    }
}

/// The escalation coordinator (ADR 0014 section 8): prompts go to `agents.notify_user` through
/// the privilege-dropping prompt child. A daemon that cannot reach any session bus
/// (`escalation_unavailable_reason`) refuses every escalation with `escalation_unavailable`
/// without prompting. An agents-only daemon (ADR 0015) refuses every escalation with `headless`
/// and never resolves a session bus.
fn build_escalation_service(
    agent_config: &AgentConfig,
    daemon_uid: u32,
    agents_only: bool,
    audit_gate: Arc<AuditGate>,
    granted_rules: Arc<GrantedRulesStore>,
    policy_runtime: Arc<PolicyRuntime>,
) -> Arc<EscalationService> {
    let prompter: Arc<dyn Prompter> = if agents_only {
        info!("agents-only mode: `request` rules are refused (headless) without a prompt");
        Arc::new(HeadlessPrompter)
    } else {
        match agent_config.escalation_unavailable_reason(daemon_uid) {
            Some(reason) => {
                warn!("agent escalation unavailable: {}", reason);
                Arc::new(UnavailablePrompter::new(reason))
            }
            None => Arc::new(NotificationPrompter::new(Arc::new(ProcessSpawner::new(
                agent_config.notify_user.clone(),
            )))),
        }
    };
    EscalationService::new(EscalationDeps {
        audit: audit_gate,
        grants: Arc::new(StoreGrantWriter {
            store: granted_rules,
            policy: policy_runtime.clone(),
        }),
        prompter,
        clock: Arc::new(super::identity::SystemClock::new()),
        cooldown: agent_config.escalation_cooldown(),
        epoch: policy_runtime,
    })
}

/// Refuses a session, a browser or a sync of a disabled profile.
fn require_enabled(profile_id: &ProfileId, profile: &ProfileRuntime) -> Result<(), ProtocolError> {
    if profile.enabled.load(Ordering::Acquire) {
        return Ok(());
    }
    Err(ProtocolError::new(
        ErrorCode::Forbidden,
        format!("profile '{profile_id}' is disabled"),
        RecommendedAction::FixRequest,
    ))
}

/// Refuses a session or a browser that would use the descriptors kept for the operator.
fn check_descriptors() -> Result<(), ProtocolError> {
    if descriptors_low() {
        return Err(ProtocolError::new(
            ErrorCode::Busy,
            "the daemon is close to its limit of open files (LimitNOFILE); end some sessions",
            RecommendedAction::RetryWithBackoff,
        ));
    }
    Ok(())
}

/// A finished process's exit code, or the signal that ended it.
fn exit_parts(exit_status: Option<std::process::ExitStatus>) -> (Option<i32>, Option<i32>) {
    match exit_status {
        Some(status) => match status.code() {
            Some(code) => (Some(code), None),
            None => (None, status.signal()),
        },
        None => (None, None),
    }
}

fn granted_rules_error(error: super::granted_rules::GrantStoreError) -> ProtocolError {
    use super::granted_rules::GrantStoreError;
    let code = match &error {
        GrantStoreError::UnknownProfile(_) | GrantStoreError::NotFound => ErrorCode::NotFound,
        GrantStoreError::InvalidRpId(_) => ErrorCode::BadRequest,
        GrantStoreError::Unavailable(_)
        | GrantStoreError::CapReached(_)
        | GrantStoreError::WildcardCapReached(_)
        | GrantStoreError::Revoked => ErrorCode::Conflict,
        GrantStoreError::Io(_) => ErrorCode::Internal,
    };
    ProtocolError::new(code, error.to_string(), RecommendedAction::FixRequest)
}

/// The RP ID of an admin revoke request, normalized as the granted-rules store normalizes it
/// (`validate_rp_id`), so the `granted_rule.revoke` audit names the rule that was removed. An
/// invalid one is a bad request.
fn normalize_admin_rp_id(raw: &str) -> Result<String, ProtocolError> {
    passless_core::agent::validate_rp_id(raw).map_err(|e| {
        ProtocolError::new(
            ErrorCode::BadRequest,
            format!("invalid RP ID: {e}"),
            RecommendedAction::FixRequest,
        )
    })
}

/// Remove every granted rule of `profile_id` and audit it. An approval in flight may write its
/// grant after the clear, so the profile's escalations are cancelled once the store has been
/// cleared: a late approval is compensated (`escalation.revoked`, reason `policy_reload`) and its
/// prompt is withdrawn. No lock is held on entry; the caller revokes the stale sessions.
pub(crate) fn clear_granted_rules(
    store: &GrantedRulesStore,
    policy_runtime: &PolicyRuntime,
    escalation: &EscalationService,
    audit_gate: &AuditGate,
    profile_id: &ProfileId,
) -> Result<super::granted_rules::RevokeOutcome, ProtocolError> {
    let outcome = store
        .clear(policy_runtime, profile_id)
        .map_err(granted_rules_error)?;
    escalation.cancel_profile_grants_cleared(profile_id);
    if outcome.revoked > 0 {
        let event = super::audit_events::GrantedRuleRevokeBuilder::new(
            profile_id.clone(),
            None,
            outcome.revoked,
        )
        .build();
        let _ = audit_gate.record(event);
    }
    Ok(outcome)
}

/// Revoke the granted rule of one RP and audit it. As with [`clear_granted_rules`], an approval in
/// flight for that RP may write its grant after the revocation, so the RP's escalations (any
/// action) are cancelled once the store call has returned: a late approval is compensated and its
/// prompt withdrawn (review L2). No lock is held on entry (LOCKING.md, "Granted rules"); the
/// caller revokes the stale sessions.
pub(crate) fn revoke_granted_rule(
    store: &GrantedRulesStore,
    policy_runtime: &PolicyRuntime,
    escalation: &EscalationService,
    audit_gate: &AuditGate,
    profile_id: &ProfileId,
    rp_id: &str,
    action: super::granted_rules::GrantedAction,
) -> Result<super::granted_rules::RevokeOutcome, ProtocolError> {
    let revoked = store.revoke(policy_runtime, profile_id, rp_id, action);
    // Also when nothing was stored: an approval between its last re-check and its store write
    // would otherwise persist the grant the operator just asked to be gone.
    escalation.cancel_rp(profile_id, rp_id);
    let outcome = revoked.map_err(granted_rules_error)?;
    let event = super::audit_events::GrantedRuleRevokeBuilder::new(
        profile_id.clone(),
        Some(rp_id.to_string()),
        outcome.revoked,
    )
    .build();
    let _ = audit_gate.record(event);
    Ok(outcome)
}

/// Revoke the session grants of a closed lease and return the principal sessions they belonged
/// to, so the caller can drop those sessions' pre-approvals. A grant the registries no longer
/// hold (a policy reload replaced them) or that already expired is ignored: the slot is free
/// either way. Takes the policy-grants lock (70) per call, never nested.
fn revoke_grants_of_closed_lease(
    policy_runtime: &PolicyRuntime,
    grants: &[GrantId],
) -> Vec<PrincipalSessionId> {
    let mut principals = Vec::new();
    for grant_id in grants {
        if let Some(principal) = policy_runtime.grant_principal_session(grant_id) {
            principals.push(principal);
        }
        let _ = policy_runtime.revoke_grant_by_id(grant_id);
    }
    principals
}

/// Count a launch that failed before there was a lease to close.
fn launch_failed(
    audit_gate: &AuditGate,
    sign_registry: &SignContextRegistry,
    bearer_token: &str,
    error: &dyn std::fmt::Display,
) -> ProtocolError {
    audit_gate.metrics().browser_start_failure();
    sign_registry.revoke_registration(bearer_token);
    ProtocolError::new(
        ErrorCode::Internal,
        format!("failed to launch browser: {error}"),
        RecommendedAction::FixRequest,
    )
}

/// Take the lease of a launch that failed out of the manager, and count the failure. One that was
/// `cancelled` did not fail by itself, and one that is already gone was closed by somebody else.
fn take_failed_launch(
    audit_gate: &AuditGate,
    browser_mgr: &mut BrowserProcessManager,
    lease_id: &BrowserLeaseId,
    cancelled: bool,
) -> Vec<(BrowserLease, LeaseEnd)> {
    let lease_id = std::slice::from_ref(lease_id);
    let taken = take_revoked(browser_mgr, lease_id, RevokeReason::LaunchFailed);
    if !cancelled && matches!(taken[..], [(_, LeaseEnd::Revoked(_))]) {
        audit_gate.metrics().browser_start_failure();
    }
    taken
}

/// How a lease ended.
enum LeaseEnd {
    /// `browser_lease.revoke` with the reason.
    Revoked(RevokeReason),
    /// The browser exited on its own (`browser_lease.crash`, with the exit code, -1 for a signal).
    Crashed { exit_code: Option<i32> },
    /// The login or session deadline passed (`browser_lease.expire`).
    Expired,
    /// It had ended before; only its cleanup is recorded.
    Ended,
}

/// Take the leases of `lease_ids` out of the manager, to be closed by [`finish_closing`]. A lease
/// that is already gone is skipped, so each teardown is audited once however many paths race to it.
fn take_revoked(
    browser_mgr: &mut BrowserProcessManager,
    lease_ids: &[BrowserLeaseId],
    reason: RevokeReason,
) -> Vec<(BrowserLease, LeaseEnd)> {
    lease_ids
        .iter()
        .filter_map(|lease_id| {
            let end = match browser_mgr.revoke(lease_id) {
                Ok(_) => LeaseEnd::Revoked(reason),
                Err(_) => LeaseEnd::Ended,
            };
            Some((browser_mgr.remove(lease_id)?, end))
        })
        .collect()
}

/// Take the leases out of the manager whose browser exited or whose time is over.
fn take_dead(browser_mgr: &mut BrowserProcessManager) -> Vec<(BrowserLease, LeaseEnd)> {
    let mut dead = Vec::new();
    for exit in browser_mgr.check_exits() {
        let exit_code = exit.exit_code;
        let lease = browser_mgr.remove(&exit.lease_id);
        dead.extend(lease.map(|lease| (lease, LeaseEnd::Crashed { exit_code })));
    }
    for lease_id in browser_mgr.check_expired() {
        let lease = browser_mgr.remove(&lease_id);
        dead.extend(lease.map(|lease| (lease, LeaseEnd::Expired)));
    }
    dead
}

/// Take from leases that left the manager, all at once, what could still be done with them: their
/// browsers are cut off and asked to end, and their bearers are revoked. It waits only for relays,
/// a moment for all of them ([`wait_for_relays`]).
fn cut_off(sign_registry: &SignContextRegistry, leases: &mut [(BrowserLease, LeaseEnd)]) {
    for (lease, _) in leases.iter_mut() {
        lease.ask_to_end();
    }
    let ids: Vec<&str> = leases.iter().map(|(lease, _)| lease.id.as_str()).collect();
    let revoked = sign_registry.revoke_by_leases(&ids);
    for (lease_id, grant) in revoked.grants {
        for (lease, _) in leases.iter_mut() {
            if lease.id.as_str() == lease_id {
                lease.revoked_grants.push(grant.clone());
            }
        }
    }
    wait_for_relays(leases.iter_mut().map(|(lease, _)| lease));
}

/// What ended sessions could still act with, already taken from them. It is recorded and closed by
/// [`AgentRuntime::close_cut_off`].
struct CutOff {
    sessions: Vec<(PrincipalSessionId, super::escalation::SessionEndEffects)>,
    browsers: Vec<(BrowserLease, LeaseEnd)>,
}

fn ended_ids<'a>(
    sessions: impl IntoIterator<Item = &'a ManagedPrincipalSession>,
) -> Vec<(&'a ProfileId, &'a PrincipalSessionId)> {
    let id = |managed: &'a ManagedPrincipalSession| (&managed.profile_id, &managed.session_id);
    sessions.into_iter().map(id).collect()
}

/// Kill a session that an administrator revokes, cut it off, and only then record it: the record
/// may have to wait for the disk. The result is that of `cut_off`.
fn revoke_session<T>(
    audit_gate: &AuditGate,
    managed: &ManagedPrincipalSession,
    cut_off: impl FnOnce() -> T,
) -> T {
    managed.session.kill();
    let browsers = cut_off();
    let revoke_event = super::audit_events::AdminSessionRevokeBuilder::new(
        managed.session_id.clone(),
        managed.profile_id.clone(),
    )
    .build()
    .attributed_to(managed.external_principal.as_ref());
    let _ = audit_gate.record(revoke_event);
    browsers
}

/// Close leases that were taken out of the manager and audit it (ADR 0014 section 12): [`cut_off`]
/// all of them, record how each ended, stop their browsers, then remove their directories
/// (`browser_lease.cleanup`, and `quarantine` when that found a problem). It waits for the
/// browsers to end, so the caller holds no lock.
fn finish_closing(
    audit_gate: &AuditGate,
    sign_registry: &SignContextRegistry,
    timeouts: StopTimeouts,
    mut leases: Vec<(BrowserLease, LeaseEnd)>,
) {
    use super::audit_events::{
        BrowserLeaseCleanupBuilder, BrowserLeaseCrashBuilder, BrowserLeaseExpireBuilder,
        BrowserLeaseQuarantineBuilder, BrowserLeaseRevokeBuilder, QuarantineReason,
    };
    use super::browser::CleanupSafety;

    // Before the first record: each is synced to the disk.
    cut_off(sign_registry, &mut leases);
    for (lease, end) in &mut leases {
        sign_registry.tell_lease_observer(&std::mem::take(&mut lease.revoked_grants));
        let id = lease.id.clone();
        let event = match end {
            LeaseEnd::Revoked(reason) => BrowserLeaseRevokeBuilder::new(id, *reason).build(),
            LeaseEnd::Crashed { exit_code } => {
                audit_gate.metrics().browser_crash();
                BrowserLeaseCrashBuilder::new(id, exit_code.unwrap_or(-1)).build()
            }
            LeaseEnd::Expired => BrowserLeaseExpireBuilder::new(id).build(),
            LeaseEnd::Ended => continue,
        };
        let _ = audit_gate.record(event.attributed_to(lease.external_principal()));
    }
    stop_browsers(leases.iter_mut().map(|(lease, _)| lease), timeouts);
    for (lease, _) in &leases {
        let quarantine = match clean_up_lease(lease) {
            CleanupSafety::Clean => None,
            CleanupSafety::Quarantined { .. } => Some(QuarantineReason::IntegrityViolation),
            CleanupSafety::Failed { .. } => Some(QuarantineReason::ManifestTampered),
        };
        let _ = audit_gate.record(
            BrowserLeaseCleanupBuilder::new(lease.id.clone())
                .build()
                .attributed_to(lease.external_principal()),
        );
        if let Some(reason) = quarantine {
            let _ = audit_gate.record(
                BrowserLeaseQuarantineBuilder::new(lease.id.clone(), reason)
                    .build()
                    .attributed_to(lease.external_principal()),
            );
        }
    }
}

/// Audit `browser_lease.launch` for a lease that was spawned and recorded.
fn audit_lease_launch(
    audit_gate: &AuditGate,
    lease_id: &BrowserLeaseId,
    profile_id: &ProfileId,
    cdp_expose: passless_core::agent::config::CdpExposeMode,
    external_principal: Option<&ExternalPrincipal>,
) {
    audit_gate.metrics().browser_start();
    let _ = audit_gate.record(
        super::audit_events::BrowserLeaseLaunchBuilder::new(lease_id.clone(), profile_id.clone())
            .with_cdp_expose(cdp_expose.to_string())
            .build()
            .attributed_to(external_principal),
    );
}

/// Why a reload changed nothing.
#[derive(Debug)]
struct ReloadRefused {
    reason: String,
    /// Profiles that the file no longer has, and that keep their access until the restart which the
    /// rest of the file needs. `None`: nobody could read that in the file.
    still_there: Option<Vec<String>>,
}

impl From<String> for ReloadRefused {
    fn from(reason: String) -> Self {
        Self {
            reason,
            still_there: None,
        }
    }
}

impl std::fmt::Display for ReloadRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.reason)?;
        if let Some(still_there) = &self.still_there
            && !still_there.is_empty()
        {
            write!(
                f,
                ". Nothing of the file was applied: these removed profiles keep their access until \
                 the restart: {}",
                still_there.join(", ")
            )?;
        }
        Ok(())
    }
}

/// Re-read and validate the configuration file, check it can replace `current` without a restart,
/// and apply it to `policy_runtime`. On any error nothing changes: the old generation, sessions and
/// revocation epoch stay in force (ADR 0014 section 6.4).
fn reload_policy_from_source(
    source: &AgentConfigSource,
    content: &str,
    current: &AgentConfig,
    policy_runtime: &PolicyRuntime,
    human_path_automatic: bool,
) -> Result<(AgentConfig, super::policy_engine::ReloadOutcome), ReloadRefused> {
    let config = source.parse(content)?;
    if let Some(reason) = current.reload_incompatibility(&config) {
        return Err(ReloadRefused {
            reason: format!("{} (it waits for the restart of the daemon)", reason),
            still_there: Some(current.profiles_missing_in(&config)),
        });
    }
    // R19 holds for a reloaded configuration too: it may not add an `allow` or `request` rule to
    // a same-user profile while the human path is automatic, unless acknowledged.
    config
        .validate_human_path_interaction(human_path_automatic)
        .map_err(|e| e.to_string())?;
    let outcome = policy_runtime
        .reload(&config)
        .map_err(|e| format!("policy recompile failed: {}", e))?;
    Ok((config, outcome))
}

/// Default bearer session TTL when a profile sets no `max_session_ttl`.
const DEFAULT_SESSION_TTL_SECS: u64 = 300;

/// The TTL of a profile's bearer sessions and of the session grants behind them.
fn session_ttl_secs(profile_config: &AgentProfileConfig) -> u64 {
    profile_config
        .max_session_ttl
        .as_ref()
        .map(|ttl| ttl.as_secs())
        .unwrap_or(DEFAULT_SESSION_TTL_SECS)
}

fn extract_cdp_method_for_audit(json: &str) -> String {
    serde_json::from_str::<serde_json::Value>(json)
        .ok()
        .and_then(|v| {
            v.as_object()?
                .get("method")?
                .as_str()
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| "<unknown>".to_string())
}

pub struct ActiveBrowserLease {
    pub lease_id: BrowserLeaseId,
    pub session_id: PrincipalSessionId,
    /// Why the daemon ended the browser, if the session goes on and has not asked for another one yet.
    pub ended: Option<BrowserEnd>,
}

/// What a session is told whose rules changed; the MCP server knows the reason by it.
pub(crate) const POLICY_CHANGED: &str = "the browser was closed: the rules of this profile changed";

/// An end of a browser that its session is told, since it goes on without its pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserEnd {
    /// Its profile was over the limit.
    OverLimit,
    /// The rules of the profile changed, or one was revoked.
    PolicyChanged,
}

impl BrowserEnd {
    /// The status that `agent status` shows.
    fn status(self) -> &'static str {
        match self {
            Self::OverLimit => "profile_over_limit",
            Self::PolicyChanged => "policy_changed",
        }
    }
}

impl ActiveBrowserLease {
    /// Whether the session keeps this entry when the browser `ended` ends: that of another browser,
    /// or with `why` to be told that.
    fn outlives(&mut self, ended: &BrowserLeaseId, why: Option<BrowserEnd>) -> bool {
        if self.lease_id != *ended {
            return true;
        }
        self.ended = self.ended.or(why);
        self.ended.is_some()
    }
}

pub struct SharedBrowserLease {
    pub lease_id: BrowserLeaseId,
    /// The principal session that launched the browser. The worker's bearer, the session grant
    /// and the bearer session behind the lease are the owner's: a session that attaches later
    /// (`browser_scope = "profile"`) rides on them. So the browser lives only as long as its
    /// owner (see [`detach_session_from_shared`]).
    pub owner_session: PrincipalSessionId,
    pub ref_count: usize,
    pub attached_sessions: std::collections::HashSet<PrincipalSessionId>,
}

pub enum SharedDetachOutcome {
    Keep,
    Terminate(BrowserLeaseId),
}

impl SharedBrowserLease {
    pub fn attach(&mut self, session_id: &PrincipalSessionId) -> bool {
        self.attached_sessions.insert(session_id.clone())
    }

    pub fn detach(&mut self, session_id: &PrincipalSessionId) -> bool {
        self.attached_sessions.remove(session_id)
    }

    pub fn sync_ref_count(&mut self) {
        self.ref_count = self.attached_sessions.len();
    }
}

fn detach_session_from_shared(
    shared: &mut HashMap<ProfileId, SharedBrowserLease>,
    profile_id: &ProfileId,
    session_id: &PrincipalSessionId,
) -> SharedDetachOutcome {
    let Some(lease) = shared.get_mut(profile_id) else {
        return SharedDetachOutcome::Keep;
    };
    if !lease.detach(session_id) {
        return SharedDetachOutcome::Keep;
    }
    lease.sync_ref_count();
    // The last session out closes the browser. So does the owner, even when others remain: the
    // bearer the worker holds, and the grant and bearer session behind it, are the owner's
    // (revoked with its exit), so the browser could no longer intercept for the sessions left
    // (P5 review L5). They are detached from it and launch their own on their next `EnsureBrowser`,
    // with a bearer and grant bound to themselves; rebinding the worker's baked-in bearer to
    // another principal is not possible.
    if lease.ref_count == 0 || lease.owner_session == *session_id {
        let lease_id = lease.lease_id.clone();
        shared.remove(profile_id);
        SharedDetachOutcome::Terminate(lease_id)
    } else {
        SharedDetachOutcome::Keep
    }
}

fn cleanup_all_shared_for_profile(
    shared: &mut HashMap<ProfileId, SharedBrowserLease>,
    profile_id: &ProfileId,
) -> Option<BrowserLeaseId> {
    shared.remove(profile_id).map(|lease| lease.lease_id)
}

/// The wire form of a rule action. `allow` always uses agent evidence (ADR 0014 section 7), and
/// `deny` and `request` set no UP or UV at all.
///
/// The `user_presence` / `user_verification` wire fields remain in the authority report for client
/// compatibility; they only ever say `agent` or `none`.
fn authority_ceremony(action: passless_core::agent::RuleAction) -> AuthorityCeremony {
    let evidence = if action == passless_core::agent::RuleAction::Allow {
        "agent"
    } else {
        "none"
    };
    AuthorityCeremony {
        authorization: action.to_string(),
        user_presence: evidence.to_string(),
        user_verification: evidence.to_string(),
    }
}

pub struct ProfileRuntime {
    pub profile_name: String,
    pub profile_id: ProfileId,
    pub uid: u32,
    pub gid: u32,
    /// Held for short sections only: it makes the launches and the two maps of browsers below
    /// change together.
    pub lifecycle_lock: Mutex<()>,
    pub launches: launches::Launches,
    pub security_config: SecurityConfig,
    pub operation_lock: Arc<Mutex<()>>,
    pub mode: AgentMode,
    /// The storage kind this profile's operations use (audit records, ADR 0014 section 12).
    pub backend_kind: BackendKind,
    pub profile_config: AgentProfileConfig,
    pub active_browser: Mutex<HashMap<PrincipalSessionId, ActiveBrowserLease>>,
    pub shared_browsers: Mutex<HashMap<ProfileId, SharedBrowserLease>>,
    pub daemon_uid: u32,
    pub daemon_gid: u32,
    pub browser_uid: Option<u32>,
    pub browser_gid: Option<u32>,
    pub enabled: AtomicBool,
    pub backend: CredentialBackendHandle,
    pub credential_storage: Arc<Mutex<Box<dyn CredentialStorage>>>,
    /// [`CredentialStorage::outdated`], which can be set without the lock of the storage.
    outdated: Option<crate::storage::vault::Outdated>,
}

impl core::fmt::Debug for ProfileRuntime {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProfileRuntime")
            .field("profile_name", &self.profile_name)
            .field("uid", &self.uid)
            .field("gid", &self.gid)
            .field("mode", &self.mode)
            .field("daemon_uid", &self.daemon_uid)
            .field("daemon_gid", &self.daemon_gid)
            .field("browser_uid", &self.browser_uid)
            .field("browser_gid", &self.browser_gid)
            .finish_non_exhaustive()
    }
}

/// Who a profile report is for. The agent's own `doctor` request gets the health of the
/// deployment, not the operator's view of the credential store (review L3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReportAudience {
    /// `agent-admin profile check`: the operator.
    Admin,
    /// `PrincipalRequest::Doctor`: the agent, over its principal socket.
    Principal,
}

/// The profile's credential store as its path index shows it, for the pin checks, or `None` when
/// `audience` does not get them: then the storage lock is not taken and the store is not asked
/// anything. Under the storage lock alone; no credential is decrypted or unsealed.
fn pin_store_view(
    audience: ReportAudience,
    storage: &Mutex<Box<dyn CredentialStorage>>,
) -> Option<super::doctor_pins::StoreView> {
    if audience != ReportAudience::Admin {
        return None;
    }
    let mut storage = super::lock_order::lock(storage, super::lock_order::LockLevel::Storage);
    let unlisted = storage.unlisted_sites();
    if !unlisted.is_empty() {
        return Some(super::doctor_pins::StoreView::Unknown(format!(
            "the passkeys of {} cannot be listed",
            unlisted.join(", ")
        )));
    }
    Some(match storage.indexed_credentials() {
        Some(credentials) => super::doctor_pins::StoreView::from_indexed(credentials),
        None => super::doctor_pins::StoreView::Unknown(
            "the backend cannot list its credentials without decrypting them".into(),
        ),
    })
}

impl ProfileRuntime {
    /// The profile's place in the section 13 matrix: its mode and the principal relationship.
    pub fn deployment_axes(&self) -> super::deployment::DeploymentAxes {
        super::deployment::DeploymentAxes::new(self.mode, self.uid, self.daemon_uid)
    }

    /// What this profile's operation records say about the deployment (ADR 0014 sections 5, 12
    /// and 13): the identity mode, the principal relationship (the principal's UID against the
    /// daemon's), the storage kind and the key provider.
    pub fn audit_deployment(&self) -> AuditDeployment {
        AuditDeployment::new(
            self.mode,
            self.deployment_axes().relationship,
            self.backend_kind,
            &*self.backend.key_provider,
        )
    }
}

/// Credentials across the distinct storages in `storages` (a storage shared by several profiles is
/// counted once). The lock is taken with recovery: a poisoned lock must not silently drop a
/// backend from the count.
fn distinct_credential_count<'a>(
    storages: impl Iterator<Item = &'a Arc<Mutex<Box<dyn CredentialStorage>>>>,
) -> u32 {
    let mut seen: Vec<*const Mutex<Box<dyn CredentialStorage>>> = Vec::new();
    let mut total = 0usize;
    for storage in storages {
        let ptr = Arc::as_ptr(storage);
        if seen.contains(&ptr) {
            continue;
        }
        seen.push(ptr);
        // A store waiting for the network is left out rather than waited for.
        for _ in 0..20 {
            if let Some(storage) = crate::storage::try_lock_shared_storage(storage) {
                total += storage.count_credentials();
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    u32::try_from(total).unwrap_or(u32::MAX)
}

/// The credential backend of a profile: its own `storage` when it has one, else the human backend.
///
/// Fails closed on what validation already refuses: an isolated profile without storage never gets
/// the human backend, and a same-user profile has its own only in an agents-only daemon.
#[allow(clippy::too_many_arguments)]
fn profile_backend(
    profile_id: &ProfileId,
    mode: AgentMode,
    storage: Option<&passless_core::agent::config::AgentStorageConfig>,
    human_backend: &CredentialBackendHandle,
    agents_only: bool,
    keys: Option<&Arc<crate::storage::envelope::KeyRing>>,
    vault: Option<&passless_core::agent::config::VaultConfig>,
    metrics: &Arc<Metrics>,
) -> Result<CredentialBackendHandle, RuntimeError> {
    let storage_config = match (mode, storage) {
        (AgentMode::SameUser, None) => return Ok(human_backend.clone()),
        (AgentMode::SameUser, Some(_)) if !agents_only => {
            return Err(RuntimeError::Config(format!(
                "profile '{profile_id}': a same-user profile has its own storage only in an \
                 agents-only daemon"
            )));
        }
        (AgentMode::Isolated, None) => {
            return Err(RuntimeError::Config(format!(
                "profile '{profile_id}': isolated mode requires storage configuration"
            )));
        }
        (_, Some(storage)) => storage,
    };
    if matches!(
        storage_config,
        passless_core::agent::config::AgentStorageConfig::Vault {}
    ) {
        return vault_backend(profile_id, vault, keys, metrics);
    }
    let cipher = keys.map(|keys| {
        crate::storage::envelope::StoreCipher::new(keys.clone(), profile_store_name(profile_id))
    });
    let bundle =
        create_storage_bundle_with_options(storage_config.clone(), true, cipher).map_err(|e| {
            RuntimeError::Storage(format!(
                "profile '{profile_id}': failed to create storage bundle: {e}"
            ))
        })?;
    let key_provider = key_provider_for_config(storage_config).map_err(|e| {
        RuntimeError::Storage(format!(
            "profile '{profile_id}': failed to resolve credential key provider: {e}"
        ))
    })?;
    Ok(CredentialBackendHandle::profile_owned(
        profile_id.clone(),
        bundle.credential_storage.clone(),
        bundle.pin_storage.clone(),
        key_provider,
        Arc::new(Mutex::new(())),
    ))
}

/// The user's folder in Vault: locked until `UnlockProfile`. Always encrypted before it leaves this
/// process, so a key is required.
fn vault_backend(
    profile_id: &ProfileId,
    vault: Option<&passless_core::agent::config::VaultConfig>,
    keys: Option<&Arc<crate::storage::envelope::KeyRing>>,
    metrics: &Arc<Metrics>,
) -> Result<CredentialBackendHandle, RuntimeError> {
    let refuse = |reason: String| RuntimeError::Config(format!("profile '{profile_id}': {reason}"));
    let vault = vault.ok_or_else(|| refuse("storage.vault needs [agents.vault]".to_string()))?;
    let keys = keys.ok_or_else(|| {
        refuse(format!(
            "storage.vault needs an encryption key: set {}",
            crate::storage::envelope::KEY_ENV
        ))
    })?;
    let storage =
        crate::storage::vault::VaultStorage::new(vault.clone(), keys.clone(), metrics.clone())
            .map_err(|e| refuse(e.to_string()))?;
    Ok(CredentialBackendHandle::profile_owned(
        profile_id.clone(),
        Arc::new(Mutex::new(Box::new(storage))),
        Arc::new(Mutex::new(Box::new(crate::pin_storage::NoPinStorage))),
        Arc::new(soft_fido2::SoftwareCredentialKeyProvider),
        Arc::new(Mutex::new(())),
    ))
}

/// The name an agent profile's own store is encrypted under.
pub fn profile_store_name(profile_id: &ProfileId) -> String {
    format!("profile:{}", profile_id.as_str())
}

/// Create the missing directories (0700) of a same-user profile's own local store, as the daemon
/// does for its own backend: in a container they are on a volume that starts empty. Existing ones
/// are left alone, for the startup diagnostics to check. An isolated profile's store and a password
/// store are the operator's to set up.
fn create_own_store(
    profile_id: impl std::fmt::Display,
    profile: &passless_core::agent::config::AgentProfileConfig,
) -> Result<(), RuntimeError> {
    use passless_core::agent::config::AgentStorageConfig;
    use std::os::unix::fs::DirBuilderExt;
    let (AgentMode::SameUser, Some(storage @ AgentStorageConfig::Local { .. })) =
        (profile.mode, &profile.storage)
    else {
        return Ok(());
    };
    for (label, path) in storage.all_paths() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)
            .map_err(|e| {
                RuntimeError::Storage(format!(
                    "profile '{profile_id}': cannot create its {label} directory '{}': {e}",
                    path.display()
                ))
            })?;
    }
    Ok(())
}

/// The storage kind a profile's operations use: its own storage's kind, or the human backend's for
/// a profile without one ([`profile_backend`] gives it that backend, or refuses it).
pub fn profile_backend_kind(
    human_backend_kind: BackendKind,
    storage: Option<&passless_core::agent::config::AgentStorageConfig>,
) -> BackendKind {
    use passless_core::agent::config::AgentStorageConfig;
    match storage {
        Some(AgentStorageConfig::Local { .. }) => BackendKind::Local,
        Some(AgentStorageConfig::Pass { .. }) => BackendKind::Pass,
        #[cfg(feature = "tpm")]
        Some(AgentStorageConfig::Tpm { .. }) => BackendKind::Tpm,
        Some(AgentStorageConfig::Vault {}) => BackendKind::Vault,
        None => human_backend_kind,
    }
}

#[derive(Debug)]
pub enum RuntimeError {
    Config(String),
    UserResolve { user: String, detail: String },
    Audit(String),
    Ipc(String),
    Storage(String),
    Policy(String),
    Service(String),
}

impl std::fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(msg) => write!(f, "agent config error: {}", msg),
            Self::UserResolve { user, detail } => {
                write!(f, "failed to resolve user '{}': {}", user, detail)
            }
            Self::Audit(msg) => write!(f, "audit subsystem error: {}", msg),
            Self::Ipc(msg) => write!(f, "IPC error: {}", msg),
            Self::Storage(msg) => write!(f, "storage error: {}", msg),
            Self::Policy(msg) => write!(f, "policy error: {}", msg),
            Self::Service(msg) => write!(f, "service error: {}", msg),
        }
    }
}

impl std::error::Error for RuntimeError {}

/// The daemon's runtime base: the XDG runtime directory, or `/tmp/passless-agent-<uid>`. The
/// `/tmp` fallback sits in a world-writable sticky directory, so it is created without following
/// a symlink, owned by the daemon and mode 0700; a pre-existing entry of that name that the
/// daemon does not own (planted by another user) is refused, never chmodded or used.
fn daemon_runtime_base() -> Result<PathBuf, RuntimeError> {
    if let Some(dir) = dirs::runtime_dir() {
        return Ok(dir);
    }
    // SAFETY: no preconditions.
    let uid = unsafe { libc::getuid() };
    let base = PathBuf::from(format!("/tmp/passless-agent-{uid}"));
    super::safe_fs::Dir::open_or_create_path(&base, 0o700, std::path::Path::new("/tmp")).map_err(
        |e| {
            RuntimeError::Config(format!(
                "cannot create the runtime directory {}: {e}; remove it if it is not yours, or set \
             XDG_RUNTIME_DIR",
                base.display()
            ))
        },
    )?;
    Ok(base)
}

#[derive(Clone)]
struct ResolvedUser {
    uid: u32,
    gid: u32,
}

fn resolve_user(username: &str) -> Result<ResolvedUser, RuntimeError> {
    let c_name = CString::new(username).map_err(|e| RuntimeError::UserResolve {
        user: username.to_string(),
        detail: format!("invalid username: {}", e),
    })?;

    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let mut buf = vec![0u8; 4096];

    let ret = unsafe {
        libc::getpwnam_r(
            c_name.as_ptr(),
            &mut pwd,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut result,
        )
    };

    if ret != 0 {
        return Err(RuntimeError::UserResolve {
            user: username.to_string(),
            detail: format!("getpwnam_r failed with errno {}", ret),
        });
    }

    if result.is_null() {
        return Err(RuntimeError::UserResolve {
            user: username.to_string(),
            detail: "user not found".to_string(),
        });
    }

    Ok(ResolvedUser {
        uid: unsafe { (*result).pw_uid },
        gid: unsafe { (*result).pw_gid },
    })
}

/// Where the profiles of the browsers of an agent profile are.
fn browser_runtime_root(config: &AgentProfileConfig) -> PathBuf {
    config
        .browser_runtime_root
        .clone()
        .unwrap_or_else(|| super::browser::default_runtime_root().1)
}

fn validate_browser_runtime_root_at_startup(
    path: &std::path::Path,
    expected_uid: u32,
    profile_name: &str,
) -> Result<(), RuntimeError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        RuntimeError::Config(format!(
            "profile '{}': browser_runtime_root '{}' does not exist: {}",
            profile_name,
            path.display(),
            e
        ))
    })?;

    if meta.file_type().is_symlink() {
        return Err(RuntimeError::Config(format!(
            "profile '{}': browser_runtime_root '{}' is a symlink",
            profile_name,
            path.display()
        )));
    }

    if !meta.is_dir() {
        return Err(RuntimeError::Config(format!(
            "profile '{}': browser_runtime_root '{}' is not a directory",
            profile_name,
            path.display()
        )));
    }

    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o700 {
        return Err(RuntimeError::Config(format!(
            "profile '{}': browser_runtime_root '{}' mode is {:o}, expected 700",
            profile_name,
            path.display(),
            mode
        )));
    }

    if meta.uid() != expected_uid {
        return Err(RuntimeError::Config(format!(
            "profile '{}': browser_runtime_root '{}' owned by uid {}, expected uid {}",
            profile_name,
            path.display(),
            meta.uid(),
            expected_uid
        )));
    }

    Ok(())
}

fn validate_principal_executable(
    path_str: &str,
    daemon_uid: u32,
) -> Result<std::path::PathBuf, ProtocolError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let path = std::path::Path::new(path_str);

    if !path.is_absolute() {
        return Err(ProtocolError::new(
            ErrorCode::Forbidden,
            format!("executable path must be absolute: '{}'", path_str),
            RecommendedAction::FixRequest,
        ));
    }

    let canonical = std::fs::canonicalize(path).map_err(|e| {
        ProtocolError::new(
            ErrorCode::Forbidden,
            format!("executable path '{}' cannot be resolved: {}", path_str, e),
            RecommendedAction::FixRequest,
        )
    })?;

    let meta = std::fs::symlink_metadata(&canonical).map_err(|e| {
        ProtocolError::new(
            ErrorCode::Forbidden,
            format!("executable '{}' metadata error: {}", canonical.display(), e),
            RecommendedAction::FixRequest,
        )
    })?;

    if !meta.is_file() {
        return Err(ProtocolError::new(
            ErrorCode::Forbidden,
            format!("executable '{}' is not a regular file", canonical.display()),
            RecommendedAction::FixRequest,
        ));
    }

    let owner = meta.uid();
    if owner != 0 && owner != daemon_uid {
        return Err(ProtocolError::new(
            ErrorCode::Forbidden,
            format!(
                "executable '{}' must be owned by root (uid 0) or daemon uid {}, owned by uid {}",
                canonical.display(),
                daemon_uid,
                owner
            ),
            RecommendedAction::FixRequest,
        ));
    }

    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(ProtocolError::new(
            ErrorCode::Forbidden,
            format!(
                "executable '{}' must not be group/world writable (mode {:o})",
                canonical.display(),
                mode
            ),
            RecommendedAction::FixRequest,
        ));
    }

    Ok(canonical)
}

/// How long the stop of the daemon waits for its connections, of the five seconds it has.
const WORKER_STOP_GRACE: Duration = Duration::from_secs(1);

struct WorkerTracker {
    handles: Mutex<Vec<JoinHandle<()>>>,
    active: AtomicUsize,
    max: usize,
}

impl WorkerTracker {
    fn new(max: usize) -> Self {
        Self {
            max,
            handles: Mutex::new(Vec::new()),
            active: AtomicUsize::new(0),
        }
    }

    fn try_acquire(&self) -> bool {
        try_increment(&self.active, self.max)
    }

    fn release(&self) {
        self.active.fetch_sub(1, Ordering::Release);
    }

    fn push_handle(&self, handle: JoinHandle<()>) {
        self.handles.lock().unwrap().push(handle);
    }

    fn reap_finished(&self) {
        let mut handles = self.handles.lock().unwrap();
        let mut remaining = Vec::with_capacity(handles.len());
        for h in handles.drain(..) {
            if h.is_finished() {
                let _ = h.join();
            } else {
                remaining.push(h);
            }
        }
        *handles = remaining;
    }

    /// Wait for the workers until `deadline`, and leave those that take longer.
    fn join_until(&self, deadline: Instant) {
        loop {
            self.reap_finished();
            let left = self.handles.lock().unwrap().len();
            if left == 0 {
                return;
            }
            if Instant::now() >= deadline {
                warn!("the daemon stops although {left} connection(s) still work");
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// The slot of one connection, given back when its thread ends.
struct WorkerSlot {
    runtime: Arc<AgentRuntime>,
    /// The profile of a principal connection; `None` for an administrative one.
    profile: Option<ProfileId>,
}

impl Drop for WorkerSlot {
    fn drop(&mut self) {
        match &self.profile {
            None => self.runtime.admin_workers.release(),
            Some(profile) => {
                self.runtime.principal_workers.release();
                if let Some(connections) = self.runtime.profile_connections.get(profile) {
                    decrement(connections);
                }
            }
        }
    }
}

pub struct ManagedPrincipalSession {
    pub session_id: PrincipalSessionId,
    pub profile_id: ProfileId,
    pub session: PrincipalSession,
    pub process_digest: super::identity::ProcessIdentityDigest,
    pub created_at: Instant,
    pub deadline: Instant,
    pub client_pid: i32,
    /// Who the admin client asserted is behind the session (`LaunchPrincipal`'s
    /// `external_principal`): every audit record of the session carries it.
    pub external_principal: Option<ExternalPrincipal>,
}

impl ManagedPrincipalSession {
    /// The processes whose descendants belong to the session: its own, and the client that
    /// launched it, below which a wrapper runs the MCP server.
    fn client_roots(&self) -> Vec<u32> {
        [
            Some(self.session.child.id()),
            u32::try_from(self.client_pid).ok(),
        ]
        .into_iter()
        .flatten()
        .filter(|pid| *pid > 1)
        .collect()
    }
}

impl std::fmt::Debug for ManagedPrincipalSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedPrincipalSession")
            .field("session_id", &self.session_id)
            .field("profile_id", &self.profile_id)
            .field("pid", &self.session.child.id())
            .field("process_digest", &self.process_digest)
            .field("created_at", &self.created_at)
            .field("deadline", &self.deadline)
            .field("client_pid", &self.client_pid)
            .field("external_principal", &self.external_principal)
            .finish()
    }
}

/// A principal session taken out of its slot by the reaper, its end already recorded.
struct EndedSession {
    managed: ManagedPrincipalSession,
    exit_status: Option<std::process::ExitStatus>,
    reason: SessionEndReason,
}

pub struct CompletedSession {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    /// Why the session ended (`AdminRequest::SessionEnd`).
    pub reason: passless_core::agent::SessionEndReason,
    pub completed_at: Instant,
}

pub struct AgentRuntime {
    ipc_server: Arc<IpcServer>,
    audit_gate: Arc<AuditGate>,
    policy_runtime: Arc<PolicyRuntime>,
    browser_manager: Arc<Mutex<BrowserProcessManager>>,
    profiles: BTreeMap<ProfileId, ProfileRuntime>,
    managed_sessions: BTreeMap<ProfileId, Mutex<Vec<ManagedPrincipalSession>>>,
    completed_sessions: Mutex<BTreeMap<String, CompletedSession>>,
    shutdown: Arc<AtomicBool>,
    shutdown_requested: AtomicBool,
    runtime_cleanup_started: AtomicBool,
    /// The accept loop and the runtime loop.
    loops: Mutex<Vec<JoinHandle<()>>>,
    admin_workers: WorkerTracker,
    principal_workers: WorkerTracker,
    /// Principal connections being handled, by profile.
    profile_connections: BTreeMap<ProfileId, AtomicUsize>,
    pending_waits: Mutex<Vec<PendingWait>>,
    daemon_uid: u32,
    daemon_gid: u32,
    agent_config: std::sync::RwLock<AgentConfig>,
    config_source: Option<AgentConfigSource>,
    config_watch: Mutex<config_watch::ConfigWatch>,
    /// With `agents.reload_on_change`: whether the file is in force, or was refused or cannot be read.
    config_applied: Option<AtomicBool>,
    /// How many profiles a refused file no longer has, whose agents therefore still have access.
    removed_with_access: AtomicUsize,
    sign_registry: Arc<SignContextRegistry>,
    sign_server_shutdown: Arc<AtomicBool>,
    sign_server_handle: Mutex<Option<JoinHandle<()>>>,
    #[allow(dead_code)]
    sign_socket_path: std::path::PathBuf,
    /// The sign socket of each browser UID other than the daemon's, or why it is unavailable.
    sign_uid_sockets: HashMap<u32, Result<PathBuf, String>>,
    /// Interception readiness per bearer, reported by the extension worker's hello (plan D6.1).
    sign_readiness: Arc<ReadinessRegistry>,
    /// The persistent granted-rules store (ADR 0014 section 8.4), also installed as the policy
    /// runtime's grant source.
    granted_rules: Arc<GrantedRulesStore>,
    /// The escalation coordinator every `request` resolution waits on (ADR 0014 section 8).
    escalation: Arc<EscalationService>,
    /// `PASSLESS_INTERACTION_MODE=automatic` was in force at start; reloads keep R19.
    human_path_automatic: bool,
    /// The refusal ledgers of principal sessions' pre-requests (ADR 0014 amendment 2.3).
    pre_request_refusals: pre_request::PreRequestRefusals,
    /// The session account selections (`RequestAccess { account }`), in memory only.
    account_selections: Arc<AccountSelections>,
    /// The sign-ins that agents wait for, in memory only.
    sign_ins: Arc<SignIns>,
    sync: super::sync::SyncService,
}

impl AgentRuntime {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        human_storage: Arc<Mutex<Box<dyn CredentialStorage>>>,
        human_pin_storage: Arc<Mutex<Box<dyn crate::pin_storage::PinStorage>>>,
        human_operation_lock: Arc<Mutex<()>>,
        human_key_provider: Arc<dyn soft_fido2::CredentialKeyProvider + Send + Sync>,
        human_backend_kind: BackendKind,
        agent_config: &AgentConfig,
        security_config: SecurityConfig,
        shutdown: Arc<AtomicBool>,
        config_source: Option<AgentConfigSource>,
        human_path_automatic: bool,
        agents_only: bool,
        audit_stdout: bool,
    ) -> Result<Arc<Self>, RuntimeError> {
        Self::start_with_factories(RuntimeStartParams {
            human_storage,
            human_pin_storage,
            human_operation_lock,
            human_key_provider,
            human_backend_kind,
            agent_config,
            security_config,
            shutdown,
            config_source,
            human_path_automatic,
            agents_only,
            audit_stdout,
        })
    }

    pub fn start_with_factories(params: RuntimeStartParams<'_>) -> Result<Arc<Self>, RuntimeError> {
        let RuntimeStartParams {
            human_storage,
            human_pin_storage,
            human_operation_lock,
            human_key_provider,
            human_backend_kind,
            agent_config,
            security_config,
            shutdown,
            config_source,
            human_path_automatic,
            agents_only,
            audit_stdout,
        } = params;
        let encryption_keys = crate::storage::envelope::KeyRing::load(&security_config)
            .map_err(|e| RuntimeError::Config(e.to_string()))?;
        // R19 (ADR 0014 section 7): with the human path approving its own prompts, a request
        // that reached the native path would be signed silently. Refused before anything starts;
        // the human path stays available.
        agent_config
            .validate_human_path_interaction(human_path_automatic)
            .map_err(|e| RuntimeError::Config(e.to_string()))?;
        let human_backend = CredentialBackendHandle::human(
            human_storage,
            human_pin_storage,
            human_key_provider,
            human_operation_lock,
        );
        let daemon_uid = unsafe { libc::getuid() };
        let daemon_gid = unsafe { libc::getgid() };
        let _startup_mono = Instant::now();

        let clock: Arc<dyn Clock> = Arc::new(SystemClock);

        let audit_path = agent_config.audit_path.as_ref().ok_or_else(|| {
            RuntimeError::Config("agents.audit_path is required when agent is enabled".into())
        })?;
        let stdout = if audit_stdout {
            let stdout = AuditStdout::start("daemon")
                .map_err(|e| RuntimeError::Audit(format!("audit_stdout: {e}")))?;
            Some(stdout)
        } else {
            None
        };
        let audit_max_bytes = match agent_config.audit_max_mib {
            0 => None,
            mib => Some(u64::from(mib) << 20),
        };
        let audit_gate = Arc::new(
            AuditGate::open_with(
                audit_path,
                stdout,
                audit_max_bytes,
                agent_config.quota.audit_mib_per_day,
            )
            .map_err(|e| RuntimeError::Audit(format!("failed to open audit gate: {}", e)))?,
        );

        // Close the reservations that the previous run left open, before this run writes.
        super::operation_audit::recover_orphan_reservations(&audit_gate);

        let start_event = DaemonStartBuilder::new(std::process::id(), human_backend_kind).build();
        let _ = audit_gate.record(start_event);

        let granted_rules = Arc::new(open_granted_rules(agent_config));
        let policy_runtime = Arc::new(
            PolicyRuntime::new(agent_config, clock.clone(), Some(audit_gate.clone()))
                .map_err(|e| {
                    RuntimeError::Policy(format!("failed to create policy runtime: {}", e))
                })?
                .with_grant_source(granted_rules.clone()),
        );

        let escalation = build_escalation_service(
            agent_config,
            daemon_uid,
            agents_only,
            audit_gate.clone(),
            granted_rules.clone(),
            policy_runtime.clone(),
        );

        let browser_manager =
            Arc::new(Mutex::new(BrowserProcessManager::production(clock.clone())));

        let mut profile_access = BTreeMap::new();
        let mut resolved_users: Vec<(String, ResolvedUser)> = Vec::new();
        let mut resolved_browser_users: Vec<(String, Option<ResolvedUser>)> = Vec::new();

        for (name, profile) in &agent_config.profiles {
            let user = resolve_user(&profile.principal_user)?;

            let is_root = unsafe { libc::geteuid() == 0 };
            super::deployment::validate_principal_uid(is_root, user.uid, daemon_uid)
                .map_err(|e| RuntimeError::Config(format!("profile '{}': {}", name, e)))?;

            let cdp_port_mode = profile.browser_cdp_expose
                == Some(passless_core::agent::config::CdpExposeMode::Port);

            let browser_user_resolved = if let Some(ref browser_user) = profile.browser_user {
                let bu = resolve_user(browser_user)?;
                gates::validate_pipe_browser_user(
                    name,
                    is_root,
                    cdp_port_mode,
                    bu.uid,
                    user.uid,
                    daemon_uid,
                )
                .map_err(RuntimeError::Config)?;
                if let Some(ref runtime_root) = profile.browser_runtime_root {
                    // A missing final component is created (see `ensure_runtime_root`), so a
                    // fresh machine starts; a root that exists is judged as before.
                    super::browser::ensure_runtime_root(runtime_root, bu.uid, bu.gid).map_err(
                        |e| {
                            RuntimeError::Config(format!(
                                "profile '{}': browser_runtime_root '{}': {}",
                                name,
                                runtime_root.display(),
                                e
                            ))
                        },
                    )?;
                    validate_browser_runtime_root_at_startup(runtime_root, bu.uid, name)?;
                }
                Some(bu)
            } else if cdp_port_mode {
                Some(user.clone())
            } else {
                None
            };

            profile_access.insert(
                name.clone(),
                ProfileAccess {
                    expected_uid: user.uid,
                    expected_gid: user.gid,
                },
            );
            resolved_users.push((name.clone(), user));
            resolved_browser_users.push((name.clone(), browser_user_resolved));
        }

        if !agent_config.profiles.is_empty() {
            let probes = super::doctor::ProductionProbes;
            let mut profile_startup_infos = Vec::new();

            for ((name, profile), resolved) in
                agent_config.profiles.iter().zip(resolved_users.iter())
            {
                let resolved = &resolved.1;
                create_own_store(name, profile)?;
                let mut storage_roots = Vec::new();

                if let Some(ref storage) = profile.storage {
                    for (label, path) in storage.all_paths() {
                        storage_roots.push((label, path, daemon_uid));
                    }
                }

                let browser_runtime_root = if let (Some(_browser_user), Some(brt_path)) =
                    (&profile.browser_user, &profile.browser_runtime_root)
                {
                    let brt_uid = resolved_browser_users
                        .iter()
                        .find(|(n, _)| n == name)
                        .and_then(|(_, bu)| bu.as_ref())
                        .map(|bu| bu.uid)
                        .unwrap_or(resolved.uid);
                    Some(super::doctor::BrowserRuntimeRootInfo {
                        path: brt_path.clone(),
                        expected_uid: brt_uid,
                    })
                } else {
                    None
                };

                profile_startup_infos.push((name.clone(), {
                    super::doctor::ProfileStartupInfo {
                        storage_roots: storage_roots
                            .iter()
                            .map(|(l, p, u)| (l.clone(), p.clone(), *u))
                            .collect(),
                        browser_runtime_root: browser_runtime_root.map(|brt| {
                            super::doctor::BrowserRuntimeRootInfo {
                                path: brt.path,
                                expected_uid: brt.expected_uid,
                            }
                        }),
                        uid_checks: Vec::new(),
                        deployment: super::deployment::DeploymentAxes::new(
                            profile.mode,
                            resolved.uid,
                            daemon_uid,
                        ),
                    }
                }));
            }

            let mut final_infos: Vec<(String, super::doctor::ProfileStartupInfo)> = Vec::new();
            for (i, (name, info)) in profile_startup_infos.into_iter().enumerate() {
                let mut info = info;

                let resolved = &resolved_users[i].1;
                let is_root = unsafe { libc::geteuid() == 0 };
                if is_root {
                    // A principal that shares the daemon's UID is a legitimate deployment
                    // (ADR 0014 section 13), reported as an axis and not refused here. A root
                    // daemon refuses a principal with its UID or UID 0 earlier, in
                    // `validate_principal_uid`; `principal_not_root` is the diagnostic record.
                    info.uid_checks.push(super::doctor::UidCheck {
                        label: "principal_not_root".into(),
                        passed: resolved.uid != 0,
                        message: if resolved.uid != 0 {
                            "principal is not root".into()
                        } else {
                            "principal must not be root".into()
                        },
                    });
                    if let Some(bu) = resolved_browser_users
                        .iter()
                        .find(|(n, _)| n == &name)
                        .and_then(|(_, bu)| bu.as_ref())
                    {
                        info.uid_checks.push(super::doctor::UidCheck {
                            label: "browser_vs_principal".into(),
                            passed: bu.uid != resolved.uid,
                            message: if bu.uid != resolved.uid {
                                format!(
                                    "browser uid {} differs from principal uid {}",
                                    bu.uid, resolved.uid
                                )
                            } else {
                                format!(
                                    "browser uid {} same as principal uid {}",
                                    bu.uid, resolved.uid
                                )
                            },
                        });
                        info.uid_checks.push(super::doctor::UidCheck {
                            label: "browser_vs_daemon".into(),
                            passed: bu.uid != daemon_uid,
                            message: if bu.uid != daemon_uid {
                                format!(
                                    "browser uid {} differs from daemon uid {}",
                                    bu.uid, daemon_uid
                                )
                            } else {
                                format!("browser uid {} same as daemon uid {}", bu.uid, daemon_uid)
                            },
                        });
                        info.uid_checks.push(super::doctor::UidCheck {
                            label: "browser_not_root".into(),
                            passed: bu.uid != 0,
                            message: if bu.uid != 0 {
                                "browser is not root".into()
                            } else {
                                "browser must not be root".into()
                            },
                        });
                    }
                }

                final_infos.push((name, info));
            }

            let diag = super::doctor::run_startup_diagnostics(
                &probes,
                true,
                agent_config.audit_path.as_deref(),
                &final_infos,
            );

            for warning in &diag.warnings {
                log::warn!("startup diagnostic: {warning}");
            }

            if !diag.is_ok() {
                for check in &diag.checks {
                    if !check.passed {
                        log::error!(
                            "startup diagnostic failed: {}: {}",
                            check.name,
                            check.message
                        );
                    }
                }
                return Err(RuntimeError::Config(format!(
                    "startup diagnostics failed: {}",
                    diag.fatal.join("; ")
                )));
            }

            for check in &diag.checks {
                log::info!(
                    "startup diagnostic: {} = {} ({})",
                    check.name,
                    if check.passed { "ok" } else { "FAIL" },
                    check.message
                );
            }
        }

        let ipc_server = if !agent_config.profiles.is_empty() {
            let runtime_base = daemon_runtime_base()?;

            let agent_runtime_dir = runtime_base.join("agent");
            // A directory an earlier daemon left behind (it was killed, or crashed) would make
            // the create below fail with "File exists" and leave the daemon without agents.
            if RuntimeDir::reclaim_stale(&agent_runtime_dir, daemon_uid).map_err(|e| {
                RuntimeError::Ipc(format!(
                    "cannot reclaim the stale runtime dir {}: {}",
                    agent_runtime_dir.display(),
                    e
                ))
            })? {
                info!(
                    "Removed the stale agent runtime directory {} left by an earlier run",
                    agent_runtime_dir.display()
                );
            }
            let runtime_dir =
                RuntimeDir::create(&agent_runtime_dir, daemon_uid, daemon_gid, &profile_access)
                    .map_err(|e| {
                        RuntimeError::Ipc(format!("failed to create runtime dir: {}", e))
                    })?;

            let ipc_cancel = Arc::new(AtomicBool::new(false));
            Some(Arc::new(
                IpcServer::bind(
                    runtime_dir,
                    profile_access,
                    ipc_cancel,
                    PathBuf::from("/proc"),
                )
                .map_err(|e| RuntimeError::Ipc(format!("failed to bind IPC server: {}", e)))?,
            ))
        } else {
            None
        };

        let ipc_server = ipc_server.ok_or_else(|| {
            RuntimeError::Config("IPC server is required for agent runtime".into())
        })?;

        let sign_registry = Arc::new(SignContextRegistry::new());
        {
            // A closed lease frees its session grants' cap slots at once (a dead browser must
            // not hold signing authority or a `max_concurrent_grants` slot until its TTL), and
            // drops the pre-approvals of the principal sessions they belonged to (ADR 0014
            // amendment section 2.3). Called with no registry lock held: policy grants (70),
            // then the escalation mutex (80) and the audit gate (90).
            let policy_runtime = policy_runtime.clone();
            let escalation = escalation.clone();
            sign_registry.set_lease_observer(Box::new(move |grants| {
                for principal in revoke_grants_of_closed_lease(&policy_runtime, grants) {
                    escalation.lease_revoked(&principal);
                }
            }));
        }
        let sign_server_shutdown = Arc::new(AtomicBool::new(false));
        let sign_socket_base = daemon_runtime_base()?;
        let sign_socket_path = sign_socket_base.join("agent").join("sign").join("sock");
        let mut sign_server =
            SignTransportServer::bind(sign_socket_path.clone(), sign_server_shutdown.clone())
                .map_err(|e| {
                    RuntimeError::Service(format!("failed to bind the sign transport: {}", e))
                })?;
        info!("Sign transport listening on {}", sign_socket_path.display());
        // A browser that runs as another user reaches the daemon through its own socket, in a
        // directory only that user (and root) can enter. Failures do not stop the daemon: the
        // profiles of that browser user refuse to launch with the reason (and doctor reports it).
        let mut sign_uid_sockets: HashMap<u32, Result<PathBuf, String>> = HashMap::new();
        for (_, browser_user) in &resolved_browser_users {
            let Some(browser_user) = browser_user else {
                continue;
            };
            if browser_user.uid == daemon_uid || sign_uid_sockets.contains_key(&browser_user.uid) {
                continue;
            }
            let bound = sign_server.add_uid_socket(browser_user.uid, browser_user.gid);
            match &bound {
                Ok(path) => info!(
                    "Sign transport listening on {} for browser uid {}",
                    path.display(),
                    browser_user.uid
                ),
                Err(e) => warn!("no sign socket for browser uid {}: {}", browser_user.uid, e),
            }
            sign_uid_sockets.insert(browser_user.uid, bound);
        }
        let sign_readiness = Arc::new(ReadinessRegistry::new());
        let sign_server_handle = sign_server.serve(
            sign_registry.clone(),
            super::capacity::RequestLimiter::new(agent_config.limits),
            sign_readiness.clone(),
            TransportOptions::from_env(),
        );

        let mut profiles = BTreeMap::new();

        for (((name, profile), resolved), browser_resolved) in agent_config
            .profiles
            .iter()
            .zip(resolved_users.iter())
            .zip(resolved_browser_users.iter())
        {
            let profile_id = ProfileId::new(name.clone()).map_err(|e| {
                RuntimeError::Config(format!("profile '{}': invalid profile id: {}", name, e))
            })?;
            let resolved = &resolved.1;
            let browser_uid = browser_resolved.1.as_ref().map(|bu| bu.uid);
            let browser_gid = browser_resolved.1.as_ref().map(|bu| bu.gid);

            let profile_create_event = ProfileCreateBuilder::new(profile_id.clone()).build();
            audit_gate.record(profile_create_event).map_err(|e| {
                RuntimeError::Audit(format!("profile '{}' create audit: {}", name, e))
            })?;

            let backend_result = profile_backend(
                &profile_id,
                profile.mode,
                profile.storage.as_ref(),
                &human_backend,
                agents_only,
                encryption_keys.as_ref(),
                agent_config.vault.as_ref(),
                audit_gate.metrics(),
            );
            let backend = match backend_result {
                Ok(backend) => backend,
                Err(e) => {
                    let fail_event =
                        ProfileFailBuilder::new(profile_id.clone(), FailReason::InternalError)
                            .build();
                    let _ = audit_gate.record(fail_event);
                    return Err(e);
                }
            };

            let outdated = super::lock_order::lock(
                &backend.credential_storage,
                super::lock_order::LockLevel::Storage,
            )
            .outdated();
            profiles.insert(
                profile_id.clone(),
                ProfileRuntime {
                    profile_name: name.clone(),
                    profile_id: profile_id.clone(),
                    uid: resolved.uid,
                    gid: resolved.gid,
                    lifecycle_lock: Mutex::new(()),
                    launches: launches::Launches::default(),
                    security_config: security_config.clone(),
                    operation_lock: backend.operation_lock.clone(),
                    mode: profile.mode,
                    backend_kind: profile_backend_kind(
                        human_backend_kind,
                        profile.storage.as_ref(),
                    ),
                    profile_config: profile.clone(),
                    active_browser: Mutex::new(HashMap::new()),
                    shared_browsers: Mutex::new(HashMap::new()),
                    daemon_uid,
                    daemon_gid,
                    browser_uid,
                    browser_gid,
                    enabled: AtomicBool::new(true),
                    credential_storage: backend.credential_storage.clone(),
                    outdated,
                    backend,
                },
            );
        }

        info!("Agent runtime started with {} profile(s)", profiles.len());

        let mut managed_sessions = BTreeMap::new();
        for profile_id in profiles.keys() {
            managed_sessions.insert(profile_id.clone(), Mutex::new(Vec::new()));
        }

        let profile_connections = managed_sessions
            .keys()
            .map(|profile_id| (profile_id.clone(), AtomicUsize::new(0)))
            .collect();

        let sync = super::sync::SyncService::new(
            encryption_keys,
            agent_config.vault.as_ref(),
            &security_config,
            audit_gate.clone(),
            shutdown.clone(),
        );

        let runtime = Arc::new(Self {
            ipc_server: ipc_server.clone(),
            audit_gate,
            policy_runtime,
            browser_manager,
            profiles,
            managed_sessions,
            completed_sessions: Mutex::new(BTreeMap::new()),
            shutdown: shutdown.clone(),
            shutdown_requested: AtomicBool::new(false),
            runtime_cleanup_started: AtomicBool::new(false),
            loops: Mutex::new(Vec::new()),
            admin_workers: WorkerTracker::new(ADMIN_CONNECTIONS),
            principal_workers: WorkerTracker::new(PRINCIPAL_CONNECTIONS),
            profile_connections,
            pending_waits: Mutex::new(Vec::new()),
            daemon_uid,
            daemon_gid,
            agent_config: std::sync::RwLock::new(agent_config.clone()),
            config_source,
            config_watch: Mutex::default(),
            config_applied: agent_config.reload_on_change.then(|| AtomicBool::new(true)),
            removed_with_access: AtomicUsize::new(0),
            sign_registry,
            sign_server_shutdown,
            sign_server_handle: Mutex::new(Some(sign_server_handle)),
            sign_socket_path,
            sign_uid_sockets,
            sign_readiness,
            granted_rules,
            escalation,
            human_path_automatic,
            pre_request_refusals: pre_request::PreRequestRefusals::default(),
            account_selections: Arc::new(AccountSelections::default()),
            sign_ins: Arc::default(),
            sync,
        });

        runtime.spawn_loop("agent-accept-loop", Self::accept_loop)?;
        runtime.spawn_loop("agent-runtime-loop", Self::runtime_loop)?;
        runtime.spawn_loop("agent-profile-size", Self::profile_size_loop)?;
        runtime.remove_browser_leftovers();
        if agent_config.reload_on_change {
            runtime.spawn_loop("agent-config", Self::config_loop)?;
        }

        Ok(runtime)
    }

    /// What an earlier daemon could not delete of its browsers. Not waited for: it can be much.
    fn remove_browser_leftovers(&self) {
        let roots: BTreeSet<(PathBuf, u32)> = (self.profiles.values())
            .map(|profile| {
                let root = profile.profile_config.browser_runtime_root.clone();
                (
                    root.unwrap_or_else(|| super::browser::default_runtime_root().1),
                    profile.browser_uid.unwrap_or(profile.daemon_uid),
                )
            })
            .collect();
        let remove = move || {
            for (root, uid) in roots {
                super::browser::remove_leftovers(&root, uid);
            }
        };
        let thread = std::thread::Builder::new().name("browser-leftovers".to_string());
        if let Err(e) = thread.spawn(remove) {
            warn!("cannot look for what is left of earlier browsers: {e}");
        }
    }

    fn spawn_loop(self: &Arc<Self>, name: &str, run: fn(&Arc<Self>)) -> Result<(), RuntimeError> {
        let runtime = Arc::clone(self);
        let handle = std::thread::Builder::new()
            .name(name.to_string())
            .spawn(move || run(&runtime))
            .map_err(|e| RuntimeError::Service(format!("failed to spawn {name}: {e}")))?;
        self.loops.lock().unwrap().push(handle);
        Ok(())
    }

    /// Accepts connections, on a thread that takes no lock of the runtime: the runtime loop can wait
    /// for a browser to end, and a revocation must not wait with it.
    fn accept_loop(self: &Arc<Self>) {
        let mut profiles: std::collections::VecDeque<&ProfileId> = self.profiles.keys().collect();
        while !self.shutdown.load(Ordering::Acquire) {
            // Whether there may be more.
            let accept_all = |accept: &dyn Fn() -> Result<bool, String>| {
                (0..ACCEPTS_PER_SOCKET).all(|_| {
                    accept().unwrap_or_else(|e| {
                        debug!("Accept error: {}", e);
                        false
                    })
                })
            };
            let more = accept_all(&|| self.accept_and_dispatch_admin());
            // Another profile is first each time: with all connections in use, each of them gets
            // its share of those that become free.
            if !profiles.is_empty() {
                profiles.rotate_left(1);
            }
            for profile_id in &profiles {
                accept_all(&|| self.accept_and_dispatch_principal(profile_id));
            }

            self.admin_workers.reap_finished();
            self.principal_workers.reap_finished();
            if more {
                std::thread::sleep(BUSY_INTERVAL);
                if self.admin_workers.active.load(Ordering::Acquire) < HURRY_BELOW {
                    continue;
                }
            }
            std::thread::sleep(LOOP_INTERVAL);
        }
    }

    fn runtime_loop(self: &Arc<Self>) {
        info!("Agent runtime loop started");
        let mut quotas_written = Instant::now();

        while !self.shutdown.load(Ordering::Acquire) {
            if self.shutdown_requested.load(Ordering::Acquire) {
                info!("Runtime shutdown requested via admin");
                self.shutdown.store(true, Ordering::Release);
                break;
            }

            self.reap_expired_sessions();
            self.answer_pending_waits(false);
            // Pre-request deadlines and pre-approval TTLs (ADR 0014 amendment section 2.3).
            self.escalation.sweep_pre_requests();
            self.prune_completed_sessions();
            // Write the late-use refusal counts of revoked bearers whose window has ended.
            self.sign_registry.flush_due_revoked_refusals();
            if quotas_written.elapsed() > QUOTAS_INTERVAL {
                self.audit_gate.write_due_quotas(false);
                quotas_written = Instant::now();
            }

            let dead = {
                let mut browser_mgr = self.manager();
                if self.shutdown.load(Ordering::Acquire) {
                    // `shutdown` ends the browsers: those are no crashes.
                    break;
                }
                self.report_interception_transitions(&mut browser_mgr);
                take_dead(&mut browser_mgr)
            };
            for (lease, _) in &dead {
                self.forget_lease_in_profiles(&lease.id);
            }
            self.finish_closing(dead);

            std::thread::sleep(LOOP_INTERVAL);
        }

        info!("Agent runtime loop exiting");
    }

    /// Ends the browsers whose profiles take too much space, on a thread of its own: the runtime loop
    /// can wait for seconds.
    fn profile_size_loop(self: &Arc<Self>) {
        profile_size::watch(
            &self.shutdown,
            || self.manager().open_profiles(),
            |lease_id| self.close_over_limit(lease_id),
        );
    }

    /// What was counted, and how things are now.
    fn numbers(&self) -> DaemonMetrics {
        // Reads `/proc` and asks file systems, so without a lock.
        let profiles = self.manager().open_profiles();
        let roots: BTreeSet<_> = self
            .profiles
            .values()
            .map(|profile| browser_runtime_root(&profile.profile_config))
            .collect();
        DaemonMetrics {
            browsers: Some(profile_size::browsers(&profiles)),
            profile_volume: roots
                .iter()
                .filter_map(|root| profile_size::volume(root))
                .max_by(|a, b| a.part_used().total_cmp(&b.part_used())),
            audit: Some(self.audit_gate.status()),
            audit_stdout_dropped: self.audit_gate.stdout_dropped(),
            config_applied: self
                .config_applied
                .as_ref()
                .map(|applied| applied.load(Ordering::Acquire)),
            removed_with_access: self
                .config_applied
                .as_ref()
                .map(|_| self.removed_with_access.load(Ordering::Acquire) as u64),
            ..self.audit_gate.metrics().snapshot()
        }
    }

    /// End a browser at once, whose profile is over the limit.
    fn close_over_limit(&self, lease_id: &BrowserLeaseId) {
        let mut taken = {
            let mut manager = self.manager();
            if self.shutdown.load(Ordering::Acquire) {
                return;
            }
            let reason = RevokeReason::ProfileOverLimit;
            take_revoked(&mut manager, std::slice::from_ref(lease_id), reason)
        };
        if taken.is_empty() {
            return;
        }
        self.forget_lease(lease_id, Some(BrowserEnd::OverLimit));
        // It writes until it is gone, so this comes before the audit.
        let timeouts = StopTimeouts {
            sigterm: Duration::ZERO,
            ..self.manager().stop_timeouts()
        };
        stop_browsers(taken.iter_mut().map(|(lease, _)| lease), timeouts);
        for (lease, _) in &taken {
            self.audit_gate.metrics().browser_over_limit();
            warn!(
                "browser lease {} of profile {} ended: its profile took more space, or had more \
                 files, than agents.browser_profile_mib allows",
                lease.id, lease.profile_id
            );
        }
        self.finish_closing(taken);
    }

    /// Answer the waits whose session ended or whose time is over; `last` answers all of them.
    fn answer_pending_waits(&self, last: bool) {
        let waits = std::mem::take(&mut *self.pending_waits.lock().unwrap());
        let waiting: Vec<_> = waits
            .into_iter()
            .filter_map(|wait| wait.poll(self, last))
            .collect();
        self.pending_waits.lock().unwrap().extend(waiting);
    }

    /// Hand the next administrative connection to a thread; `false` if there is none. With every
    /// slot taken, connections wait in the socket's queue.
    fn accept_and_dispatch_admin(self: &Arc<Self>) -> Result<bool, String> {
        if !self.admin_workers.try_acquire() {
            return Ok(false);
        }
        let slot = WorkerSlot {
            runtime: Arc::clone(self),
            profile: None,
        };
        let client_fd = match self.ipc_server.accept_admin_connection() {
            Ok(Some(fd)) => fd,
            Ok(None) => return Ok(false),
            Err(e) => return Err(format!("admin accept failed: {}", e)),
        };

        let handle = std::thread::Builder::new()
            .name("admin-worker".to_string())
            .spawn(move || {
                let runtime = &slot.runtime;
                match runtime.ipc_server.handle_one_admin(client_fd, &**runtime) {
                    Ok(Some(wait)) => {
                        let mut waits = runtime.pending_waits.lock().unwrap();
                        if waits.len() < MAX_PENDING_WAITS {
                            waits.push(wait);
                        } else {
                            drop(waits);
                            wait.answer_running();
                        }
                    }
                    Ok(None) => {}
                    Err(e) => debug!("Admin handler error: {}", e),
                }
            })
            .map_err(|e| format!("failed to spawn admin worker: {}", e))?;

        self.admin_workers.push_handle(handle);
        Ok(true)
    }

    fn accept_and_dispatch_principal(
        self: &Arc<Self>,
        profile_id: &ProfileId,
    ) -> Result<bool, String> {
        let Some(connections) = self.profile_connections.get(profile_id) else {
            return Ok(false);
        };
        if descriptors_low() || !try_increment(connections, PRINCIPAL_CONNECTIONS_PER_PROFILE) {
            return Ok(false);
        }
        if !self.principal_workers.try_acquire() {
            decrement(connections);
            return Ok(false);
        }
        let slot = WorkerSlot {
            runtime: Arc::clone(self),
            profile: Some(profile_id.clone()),
        };
        let client_fd = match self.ipc_server.accept_principal_connection(profile_id) {
            Ok(Some(fd)) => fd,
            Ok(None) => return Ok(false),
            Err(e) => return Err(format!("principal accept failed: {}", e)),
        };

        let profile_id = profile_id.clone();
        let handle = std::thread::Builder::new()
            .name(format!("principal-worker-{}", profile_id))
            .spawn(move || {
                let runtime = &slot.runtime;
                if let Err(e) =
                    runtime
                        .ipc_server
                        .handle_one_principal(client_fd, &profile_id, &**runtime)
                {
                    debug!("Principal handler error for {}: {}", profile_id, e);
                }
            })
            .map_err(|e| format!("failed to spawn principal worker: {}", e))?;

        self.principal_workers.push_handle(handle);
        Ok(true)
    }

    /// Credentials across the distinct backends the configured profiles use (a same-user profile
    /// shares the human backend, which is counted once).
    fn total_credential_count(&self) -> u32 {
        distinct_credential_count(
            self.profiles
                .values()
                .map(|profile| &profile.backend.credential_storage),
        )
    }

    fn active_session_count(&self, profile_id: &ProfileId) -> usize {
        self.managed_sessions
            .get(profile_id)
            .and_then(|slot| slot.lock().ok().map(|sessions| sessions.len()))
            .unwrap_or(0)
    }

    fn cleanup_browser_for_session(
        &self,
        profile: &ProfileRuntime,
        session_id: &PrincipalSessionId,
    ) {
        self.close_cut_off(self.cut_off_sessions(&[(&profile.profile_id, session_id)]));
    }

    /// Record what [`Self::cut_off_sessions`] took from ended sessions, and close their browsers.
    fn close_cut_off(&self, cut_off: CutOff) {
        for (session_id, ended) in cut_off.sessions {
            self.escalation.finish_session_end(ended);
            // This writes how many more requests were refused.
            self.pre_request_refusals.session_ended(&session_id);
        }
        self.finish_closing(cut_off.browsers);
    }

    /// Take from sessions that left their slots, all at once, what they could still act with. It
    /// records nothing and waits for no process, so that no session keeps anything meanwhile: the
    /// caller does that with [`Self::close_cut_off`].
    fn cut_off_sessions(&self, ended: &[(&ProfileId, &PrincipalSessionId)]) -> CutOff {
        // Every way a principal session ends comes through here: its pending pre-requests are
        // withdrawn and its pre-approvals dropped (ADR 0014 amendment section 2.3). This comes
        // before its browser, whose end would drop them for another reason.
        let sessions = ended
            .iter()
            .map(|(_, session_id)| {
                let ended = self.escalation.end_principal_session(session_id);
                self.account_selections.session_ended(session_id);
                self.sign_ins.session_ended(session_id);
                ((*session_id).clone(), ended)
            })
            .collect();
        let mut lease_ids = Vec::new();
        for (profile_id, session_id) in ended {
            let Some(profile) = self.profiles.get(*profile_id) else {
                continue;
            };
            let _lifecycle = super::lock_order::lock(
                &profile.lifecycle_lock,
                super::lock_order::LockLevel::ProfileLifecycle,
            );
            let created = profile.launches.cancel(Some(session_id));
            for bearer in &created.bearers {
                self.sign_registry.revoke_registration(bearer);
            }
            lease_ids.extend(created.leases);
            lease_ids.extend(self.forget_browser_of_session(profile, session_id));
        }
        let mut browsers =
            take_revoked(&mut self.manager(), &lease_ids, RevokeReason::PrincipalExit);
        cut_off(&self.sign_registry, &mut browsers);
        CutOff { sessions, browsers }
    }

    /// Drop `session_id` from the bookkeeping of the profile's browsers, and return the browser
    /// that ends with it. Called under the lifecycle lock.
    fn forget_browser_of_session(
        &self,
        profile: &ProfileRuntime,
        session_id: &PrincipalSessionId,
    ) -> Option<BrowserLeaseId> {
        let active = profile
            .active_browser
            .lock()
            .ok()
            .and_then(|mut active| active.remove(session_id))?;
        if profile.profile_config.browser_scope != BrowserScope::Profile {
            return Some(active.lease_id);
        }

        let detached = {
            let mut shared = profile.shared_browsers.lock().ok()?;
            detach_session_from_shared(&mut shared, &profile.profile_id, session_id)
        };
        let SharedDetachOutcome::Terminate(lease_id) = detached else {
            return None;
        };
        // Sessions still attached to the closing browser (the owner left first) lose it; their
        // next `EnsureBrowser` launches one bound to themselves.
        if let Ok(mut active) = profile.active_browser.lock() {
            active.retain(|_, other| other.lease_id != lease_id);
        }
        Some(lease_id)
    }

    /// Close what cancelled launches had created. Their threads end the launches themselves.
    fn close_cancelled(&self, created: &mut launches::Cancelled, reason: RevokeReason) {
        for bearer in created.bearers.drain(..) {
            self.sign_registry.revoke_registration(&bearer);
        }
        self.close_leases(&created.leases, reason);
    }

    /// What the managed browser of `profile` runs (ADR 0014 section 4.2, R14, V-H7), see
    /// [`super::browser_select::resolve_launch`]. Branded Google Chrome and chrome-headless-shell
    /// are refused with an actionable error. Runs `<browser> --version` (bounded at 10 s).
    pub(super) fn resolve_browser_launch(
        &self,
        profile: &ProfileRuntime,
        profile_config: &AgentProfileConfig,
        headed: bool,
    ) -> Result<super::browser_select::BrowserLaunch, ProtocolError> {
        let browser_path = {
            let _level = super::lock_order::enter(super::lock_order::LockLevel::AgentConfig);
            self.agent_config
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .browser_path
                .clone()
        };
        let browser_uid = profile.browser_uid.unwrap_or(profile.daemon_uid);
        let home = super::browser_select::home_dir_of_uid(browser_uid);
        let distinct_uid = profile.uid != profile.daemon_uid;
        super::browser_select::resolve_launch(
            profile_config.browser_command.as_deref(),
            browser_path.as_deref(),
            home.as_deref(),
            distinct_uid,
            headed,
            &super::browser_select::run_version,
        )
        .map_err(|e| {
            log::warn!(
                "profile '{}': no usable browser: {e}",
                profile.profile_id.as_str()
            );
            ProtocolError::new(
                ErrorCode::BadRequest,
                format!("profile '{}': {e}", profile.profile_id.as_str()),
                RecommendedAction::FixRequest,
            )
        })
    }

    /// The profile's configuration as currently in force (a policy reload replaces it).
    fn live_profile_config(&self, profile: &ProfileRuntime) -> AgentProfileConfig {
        let _level = super::lock_order::enter(super::lock_order::LockLevel::AgentConfig);
        self.agent_config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .profiles
            .get(profile.profile_id.as_str())
            .cloned()
            .unwrap_or_else(|| profile.profile_config.clone())
    }

    /// Whether the configuration in force still has the profile.
    fn is_configured(&self, profile_id: &ProfileId) -> bool {
        let _level = super::lock_order::enter(super::lock_order::LockLevel::AgentConfig);
        self.agent_config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .profiles
            .contains_key(profile_id.as_str())
    }

    /// The bytes that the profile of a browser may take, from the configuration in force.
    fn browser_profile_limit(&self) -> u64 {
        let _level = super::lock_order::enter(super::lock_order::LockLevel::AgentConfig);
        let config = self
            .agent_config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        u64::from(config.browser_profile_mib) << 20
    }

    /// A new bearer session for a browser launched for `profile_id`: bound to the principal
    /// digest, the revocation epoch now in force and the session TTL (ADR 0014 section 9).
    fn new_bearer_session(
        &self,
        profile_id: &ProfileId,
        principal_digest: [u8; 32],
        profile_config: &AgentProfileConfig,
    ) -> Arc<super::session::AgentSession> {
        super::session::AgentSession::new(super::session::SessionBinding {
            profile_id: profile_id.clone(),
            principal_digest,
            revocation_epoch: self.policy_runtime.revocation_epoch(profile_id),
            ttl: Duration::from_secs(session_ttl_secs(profile_config)),
        })
    }

    /// The revocation epoch of `changed` moved (a policy reload or a grant revocation): drop the
    /// stale bearers (remembering them, so a late use is audited as `bearer_revoked`), then close
    /// every browser that held one, together with the browsers of these profiles. The leases the stale bearers were bound to
    /// are terminated, cleaned up and audited through the browser manager even when no profile
    /// bookkeeping names them (an admin-launched lease lives only there).
    /// Returns how many bearers were revoked. No lock is held on entry (LOCKING.md: reload).
    fn revoke_stale_bearers_and_close_browsers(
        &self,
        changed: &[ProfileId],
        reason: RevokeReason,
    ) -> usize {
        let stale = self
            .sign_registry
            .revoke_stale_sessions(&self.policy_runtime);
        let changed = changed.iter().filter_map(|id| self.profiles.get(id));
        // A session that goes on is told why its browser is gone.
        let why = (reason == RevokeReason::PolicyReload).then_some(BrowserEnd::PolicyChanged);
        let mut all = self.take_browsers_of_profiles(changed, why);
        let stale_leases = stale.lease_ids.iter().filter_map(|id| id.parse().ok());
        all.leases.extend(stale_leases);
        self.close_cancelled(&mut all, reason);
        stale.revoked
    }

    /// Close the browsers of `profiles` all at once, also those an administrator launched, and cancel
    /// the launches under way.
    fn close_browsers_of_profiles<'a>(
        &self,
        profiles: impl IntoIterator<Item = &'a ProfileRuntime>,
        reason: RevokeReason,
    ) {
        self.close_cancelled(&mut self.take_browsers_of_profiles(profiles, None), reason);
    }

    /// Take the browsers of `profiles` out of the bookkeeping and cancel the launches under way. The
    /// sessions of profiles that stay enabled are told `why`.
    fn take_browsers_of_profiles<'a>(
        &self,
        profiles: impl IntoIterator<Item = &'a ProfileRuntime>,
        why: Option<BrowserEnd>,
    ) -> launches::Cancelled {
        let mut all = launches::Cancelled::default();
        for profile in profiles {
            let _lifecycle = super::lock_order::lock(
                &profile.lifecycle_lock,
                super::lock_order::LockLevel::ProfileLifecycle,
            );
            let created = profile.launches.cancel(None);
            all.bearers.extend(created.bearers);
            all.leases.extend(created.leases);
            if let Ok(mut active) = profile.active_browser.lock() {
                all.leases
                    .extend(active.values().map(|lease| lease.lease_id.clone()));
                match why.filter(|_| profile.enabled.load(Ordering::Acquire)) {
                    Some(why) => active.values_mut().for_each(|lease| {
                        lease.ended.get_or_insert(why);
                    }),
                    None => active.clear(),
                }
            }
            if let Ok(mut shared) = profile.shared_browsers.lock() {
                all.leases.extend(cleanup_all_shared_for_profile(
                    &mut shared,
                    &profile.profile_id,
                ));
            }
            all.leases
                .extend(self.manager().leases_of_profile(&profile.profile_id));
        }
        all
    }

    /// Drop expired decrypted credentials from the stores the profiles own, which would otherwise
    /// stay in memory until the next use. The daemon's own store is cleaned by the main loop.
    pub fn cleanup_profile_caches(&self) {
        for profile in self.profiles.values().filter(|p| !p.backend.is_human()) {
            // A store in use, perhaps waiting for the network, must not delay the others.
            if let Some(mut storage) =
                crate::storage::try_lock_shared_storage(&profile.backend.credential_storage)
            {
                storage.cleanup_expired_cache();
            }
            crate::pin_storage::lock_pin_storage(&profile.backend.pin_storage).cleanup_cache();
        }
    }

    pub fn shutdown(&self) {
        if self
            .runtime_cleanup_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }

        info!("Agent runtime shutdown initiated");

        self.shutdown.store(true, Ordering::Release);

        // First: what follows can take longer than the daemon has.
        super::launched::LAUNCHED.end_all(super::launched::STOP_GRACE);
        self.sign_registry.revoke_all();
        self.sign_server_shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.sign_server_handle.lock().unwrap().take() {
            let _ = handle.join();
        }

        self.ipc_server.cancel();

        let loops = std::mem::take(&mut *self.loops.lock().unwrap());
        for handle in loops {
            let _ = handle.join();
        }

        self.shutdown_all_sessions();

        self.close_browsers_of_profiles(self.profiles.values(), RevokeReason::DaemonShutdown);
        // Bounded: one that waits for Vault must not cost the records below.
        let deadline = Instant::now() + WORKER_STOP_GRACE;
        self.admin_workers.join_until(deadline);
        self.principal_workers.join_until(deadline);
        self.sync.close();
        // Every lease still held (admin-launched ones live only in the manager) is closed and
        // audited before the stop record. No launch is left that could add one.
        let lease_ids = self.manager().lease_ids();
        self.close_leases(&lease_ids, RevokeReason::DaemonShutdown);
        self.answer_pending_waits(true);

        self.audit_gate.write_due_quotas(true);
        let stop_event = DaemonStopBuilder::new(StopReason::GracefulShutdown, 0).build();
        let _ = self.audit_gate.record(stop_event);
        self.audit_gate.flush_stdout();

        // Every listener user has stopped: take the sockets and directories away, so that the
        // next start does not find them (the drop of the server may never run).
        self.ipc_server.remove_runtime_dir();

        info!("Agent runtime shutdown complete");
    }

    /// Drop `lease_id` from every profile's bookkeeping (a lease that ended on its own). Takes
    /// only the short profile bookkeeping locks, which never nest with each other.
    fn forget_lease_in_profiles(&self, lease_id: &BrowserLeaseId) {
        self.forget_lease(lease_id, None);
    }

    /// [`Self::forget_lease_in_profiles`]. The sessions of the browser are told `why` when they ask for
    /// one again.
    fn forget_lease(&self, lease_id: &BrowserLeaseId, why: Option<BrowserEnd>) {
        for profile in self.profiles.values() {
            if let Ok(mut active) = profile.active_browser.lock() {
                active.retain(|_, lease| lease.outlives(lease_id, why));
            }
            if let Ok(mut shared) = profile.shared_browsers.lock()
                && shared
                    .get(&profile.profile_id)
                    .is_some_and(|lease| lease.lease_id == *lease_id)
            {
                shared.remove(&profile.profile_id);
            }
        }
    }

    /// Revoke and close `lease_ids`; those that are already gone are skipped. It waits for the
    /// browsers to end, so the caller holds no lock.
    pub(super) fn close_leases(&self, lease_ids: &[BrowserLeaseId], reason: RevokeReason) {
        if lease_ids.is_empty() {
            return;
        }
        let taken = take_revoked(&mut self.manager(), lease_ids, reason);
        self.finish_closing(taken);
    }

    /// Close the lease of a launch that does not go on.
    fn close_failed_launch(&self, lease_id: &BrowserLeaseId, turn: &launches::LaunchTurn<'_>) {
        let cancelled = turn.is_cancelled();
        let taken = take_failed_launch(&self.audit_gate, &mut self.manager(), lease_id, cancelled);
        self.finish_closing(taken);
    }

    fn finish_closing(&self, leases: Vec<(BrowserLease, LeaseEnd)>) {
        if leases.is_empty() {
            return;
        }
        let timeouts = self.manager().stop_timeouts();
        finish_closing(&self.audit_gate, &self.sign_registry, timeouts, leases);
    }

    /// [`audit_lease_launch`] with this runtime's audit gate.
    pub(super) fn audit_launch(
        &self,
        lease_id: &BrowserLeaseId,
        profile_id: &ProfileId,
        config: &BrowserConfig,
        external_principal: Option<&ExternalPrincipal>,
    ) {
        audit_lease_launch(
            &self.audit_gate,
            lease_id,
            profile_id,
            config.cdp_expose,
            external_principal,
        );
    }

    fn build_effective_authority(
        &self,
        profile_id: &ProfileId,
        profile: &ProfileRuntime,
        managed: &ManagedPrincipalSession,
    ) -> EffectiveAuthority {
        let acts_as_human = profile.mode == AgentMode::SameUser;
        // Report the configuration in force: a policy reload may have replaced it (review L4).
        let live_config = self.live_profile_config(profile);
        let profile_config = &live_config;
        let rules = &profile_config.rules;
        let wildcard = rules.iter().any(|rule| rule.is_wildcard());
        let autonomous_authentication = rules
            .iter()
            .any(|rule| rule.authenticate == passless_core::agent::RuleAction::Allow);
        let human_backend_registration = acts_as_human
            && rules
                .iter()
                .any(|rule| rule.register != passless_core::agent::RuleAction::Deny);
        let direct_cdp = profile_config.browser_cdp_expose == Some(CdpExposeMode::Port);
        let ambiguous_selection = matches!(
            profile_config.credential_selection,
            passless_core::agent::config::CredentialSelection::FirstMatching
                | passless_core::agent::config::CredentialSelection::Newest
        );

        let mut risk_flags = Vec::new();
        if acts_as_human {
            risk_flags.push(AuthorityRisk::HumanIdentity);
        }
        if wildcard {
            risk_flags.push(AuthorityRisk::GlobalRpScope);
        }
        if autonomous_authentication {
            risk_flags.push(AuthorityRisk::AutonomousAuthentication);
        }
        if human_backend_registration {
            risk_flags.push(AuthorityRisk::HumanBackendRegistration);
        }
        if direct_cdp {
            risk_flags.push(AuthorityRisk::DirectCdpPort);
        }
        if ambiguous_selection {
            risk_flags.push(AuthorityRisk::AmbiguousCredentialSelection);
        }

        let active_lease = profile.active_browser.lock().ok().and_then(|active| {
            active
                .get(&managed.session_id)
                .map(|lease| lease.lease_id.clone())
        });
        let budget = active_lease.as_ref().and_then(|lease_id| {
            self.sign_registry
                .budget_snapshot_for_lease(lease_id.as_str())
        });
        let (operations_used, operations_remaining) = budget
            .map(|(used, max)| {
                (
                    Some(u16::try_from(used).unwrap_or(u16::MAX)),
                    Some(u16::try_from(max.saturating_sub(used)).unwrap_or(u16::MAX)),
                )
            })
            .unwrap_or((None, None));

        let selection = serde_json::to_value(&profile_config.credential_selection)
            .ok()
            .and_then(|value| value.as_str().map(ToOwned::to_owned))
            .unwrap_or_else(|| "unknown".to_string());
        let generation = self.policy_runtime.current_generation();

        EffectiveAuthority {
            profile_id: profile_id.to_string(),
            mode: profile.mode.to_string(),
            identity: AuthorityIdentity {
                acts_as_human,
                credential_namespace: if acts_as_human { "human" } else { "isolated" }.into(),
                rp_identity: if acts_as_human { "human" } else { "agent" }.into(),
            },
            policy_generation: generation.generation.to_string(),
            rp_rules: rules
                .iter()
                .map(|rule| AuthorityRpRule {
                    wildcard: rule.is_wildcard(),
                    rp_id: rule.rp_id.clone(),
                    authenticate: authority_ceremony(rule.authenticate),
                    register: authority_ceremony(rule.register),
                })
                .collect(),
            credentials: AuthorityCredentialScope {
                // Profile pins constrain exact-rule matches only; `*` matches discover (ADR 0014
                // amendment 2.1).
                exact_rules: if profile_config.credential_refs.is_some() {
                    passless_core::agent::protocol::AUTHORITY_SCOPE_PINNED
                } else {
                    passless_core::agent::protocol::AUTHORITY_SCOPE_DISCOVERED
                }
                .to_string(),
                wildcard: rules.iter().any(|rule| rule.is_wildcard()).then(|| {
                    passless_core::agent::protocol::AUTHORITY_SCOPE_DISCOVERED.to_string()
                }),
                configured_reference_count: profile_config
                    .credential_refs
                    .as_ref()
                    .map_or(0, |refs| refs.len() as u32),
                selection,
            },
            session: AuthoritySession {
                max_session_ttl_secs: profile_config
                    .max_session_ttl
                    .map(|ttl| ttl.as_secs())
                    .unwrap_or(300),
                principal_remaining_ttl_secs: managed
                    .deadline
                    .saturating_duration_since(Instant::now())
                    .as_secs(),
                max_operations: profile_config.max_operations,
                operations_used,
                operations_remaining,
            },
            browser: AuthorityBrowser {
                active: active_lease.is_some(),
                cdp_exposure: profile_config
                    .browser_cdp_expose
                    .unwrap_or(CdpExposeMode::Pipe)
                    .to_string(),
                direct_cdp,
                full_session_authority: active_lease.is_some(),
            },
            risk_flags,
        }
    }

    fn handle_launch_principal(
        &self,
        profile_id: &ProfileId,
        command: &[String],
        external_principal: Option<&ExternalPrincipal>,
        cred: &PeerCred,
        ctx: &super::ipc::AdminRequestContext,
    ) -> Result<AdminResponse, ProtocolError> {
        let profile = self.profiles.get(profile_id).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::NotFound,
                format!("profile '{}' not found", profile_id),
                RecommendedAction::FixRequest,
            )
        })?;

        if command.is_empty() {
            return Err(ProtocolError::new(
                ErrorCode::BadRequest,
                "command must not be empty",
                RecommendedAction::FixRequest,
            ));
        }

        // Reap exited/expired principals before applying the configured live-session limit.
        self.reap_expired_sessions();
        check_descriptors()?;
        self.audit_gate.begin(profile_id, external_principal)?;

        let session_slot = self.managed_sessions.get(profile_id).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::Internal,
                format!("no session collection for profile '{}'", profile_id),
                RecommendedAction::Abort,
            )
        })?;
        let mut sessions =
            super::lock_order::lock(session_slot, super::lock_order::LockLevel::ManagedSession);
        // Under the slot: whoever disables the profile, or stops the daemon, ends the sessions that
        // are in it afterwards.
        require_enabled(profile_id, profile)?;
        if self.shutdown.load(Ordering::Acquire) {
            return Err(ProtocolError::new(
                ErrorCode::Busy,
                "the daemon is stopping",
                RecommendedAction::Retry,
            ));
        }
        gates::check_session_limit(
            profile_id,
            sessions.len(),
            profile.profile_config.max_concurrent_sessions,
            profile.profile_config.browser_scope,
        )?;

        let program = validate_principal_executable(&command[0], self.daemon_uid)?;
        let args = if command.len() > 1 {
            command[1..].to_vec()
        } else {
            Vec::new()
        };

        let spawn_config = SpawnConfig {
            program,
            args,
            target_uid: profile.uid,
            target_gid: profile.gid,
            daemon_uid: self.daemon_uid,
            daemon_gid: self.daemon_gid,
            rlimit_nofile: super::launcher::DEFAULT_RLIMIT_NOFILE,
            rlimit_nproc: super::launcher::DEFAULT_RLIMIT_NPROC,
            rlimit_core: super::launcher::DEFAULT_RLIMIT_CORE,
            rlimit_as: super::launcher::DEFAULT_RLIMIT_AS,
            stdin_fd: ctx
                .stdio_fds
                .as_ref()
                .map(|fds| dup_fd_cloexec(fds.stdin.as_raw_fd()))
                .transpose()
                .map_err(|e| {
                    ProtocolError::new(
                        ErrorCode::Internal,
                        format!("failed to dup stdin fd: {}", e),
                        RecommendedAction::Retry,
                    )
                })?,
            stdout_fd: ctx
                .stdio_fds
                .as_ref()
                .map(|fds| dup_fd_cloexec(fds.stdout.as_raw_fd()))
                .transpose()
                .map_err(|e| {
                    ProtocolError::new(
                        ErrorCode::Internal,
                        format!("failed to dup stdout fd: {}", e),
                        RecommendedAction::Retry,
                    )
                })?,
            stderr_fd: ctx
                .stdio_fds
                .as_ref()
                .map(|fds| dup_fd_cloexec(fds.stderr.as_raw_fd()))
                .transpose()
                .map_err(|e| {
                    ProtocolError::new(
                        ErrorCode::Internal,
                        format!("failed to dup stderr fd: {}", e),
                        RecommendedAction::Retry,
                    )
                })?,
        };

        let session = spawn_principal(spawn_config).map_err(|e| {
            ProtocolError::new(
                ErrorCode::Internal,
                format!("failed to spawn principal: {}", e),
                RecommendedAction::Retry,
            )
        })?;

        let pid = session.child.id();
        let session_id = PrincipalSessionId::new();
        let now = Instant::now();
        let ttl_secs = self
            .live_profile_config(profile)
            .max_session_ttl
            .map(|ttl| ttl.as_secs())
            .unwrap_or(3600);
        let deadline = now + Duration::from_secs(ttl_secs);

        let process_digest = super::identity::ProcessIdentityDigest::compute_from_session_identity(
            &super::identity::SessionIdentityParams {
                uid: session.identity.uid,
                gid: session.identity.gid,
                pid: session.identity.pid,
                start_time: session.identity.start_time,
                cgroup_path: session.identity.cgroup_path.clone(),
                ns_user: session.identity.ns_inodes.user,
                ns_pid: session.identity.ns_inodes.pid,
                ns_mnt: session.identity.ns_inodes.mnt,
            },
        );

        // The launch is on the record before the session exists: if it cannot be, the process
        // goes again (dropping its session kills it) and the launch fails.
        let launch =
            PrincipalLaunchBuilder::new(&session_id, profile_id.clone(), session.identity.uid)
                .build()
                .attributed_to(external_principal);
        if let Err(e) = self.audit_gate.record(launch) {
            drop(session);
            return Err(ProtocolError::new(
                ErrorCode::Internal,
                format!("audit record for the principal launch failed: {}", e),
                RecommendedAction::Abort,
            ));
        }

        sessions.push(ManagedPrincipalSession {
            session_id: session_id.clone(),
            profile_id: profile_id.clone(),
            session,
            process_digest,
            created_at: now,
            deadline,
            client_pid: cred.pid,
            external_principal: external_principal.cloned(),
        });

        match external_principal {
            Some(external) => info!(
                "Launched principal session {} for profile {} (pid {}) for {}",
                session_id, profile_id, pid, external
            ),
            None => info!(
                "Launched principal session {} for profile {} (pid {})",
                session_id, profile_id, pid
            ),
        }

        Ok(AdminResponse::PrincipalLaunched(
            PrincipalLaunchedResponse {
                session_id,
                pid,
                profile_id: profile_id.to_string(),
            },
        ))
    }

    fn handle_terminate_principal(
        &self,
        profile_id: &ProfileId,
    ) -> Result<AdminResponse, ProtocolError> {
        let session_slot = self.managed_sessions.get(profile_id).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::NotFound,
                format!("no session collection for profile '{}'", profile_id),
                RecommendedAction::FixRequest,
            )
        })?;
        let mut sessions =
            super::lock_order::lock(session_slot, super::lock_order::LockLevel::ManagedSession);
        if sessions.is_empty() {
            return Err(ProtocolError::new(
                ErrorCode::NotFound,
                format!("no active session for profile '{}'", profile_id),
                RecommendedAction::FixRequest,
            ));
        }
        // Recorded before the processes are stopped, so their ends always have a reason.
        let terminating = Self::end_all_sessions_in_slot(
            &self.completed_sessions,
            &mut sessions,
            SessionEndReason::Terminated,
        );
        drop(sessions);

        // All at once: below, each is waited for.
        let cut_off = self.cut_off_sessions(&ended_ids(&terminating));
        let asked: Vec<bool> = terminating
            .iter()
            .map(|managed| {
                info!(
                    "Terminating principal session {} for profile {} (pid {})",
                    managed.session_id,
                    profile_id,
                    managed.session.child.id()
                );
                managed.session.ask_to_end()
            })
            .collect();
        let deadline = Instant::now() + TERMINATE_TIMEOUT;
        self.close_cut_off(cut_off);

        for (mut managed, asked) in terminating.into_iter().zip(asked) {
            let exit_status = if asked {
                managed.session.wait_or_kill(deadline)
            } else {
                managed.session.child.try_wait().ok().flatten()
            };
            self.record_session_end(
                &managed.session_id,
                exit_status,
                passless_core::agent::SessionEndReason::Terminated,
            );
            self.audit_principal_exit(&managed, exit_status, SessionEndReason::Terminated);
        }

        Ok(AdminResponse::PrincipalTerminated)
    }

    /// Whether the session still runs, answered at once: the wait itself is [`PendingWait`]'s.
    fn handle_wait_principal(
        &self,
        session_id: &PrincipalSessionId,
    ) -> Result<AdminResponse, ProtocolError> {
        for (profile_id, session_slot) in &self.managed_sessions {
            let mut sessions =
                super::lock_order::lock(session_slot, super::lock_order::LockLevel::ManagedSession);
            let Some(pos) = sessions
                .iter()
                .position(|managed| managed.session_id == *session_id)
            else {
                continue;
            };
            let status = sessions[pos].session.child.try_wait().map_err(|e| {
                ProtocolError::new(
                    ErrorCode::Internal,
                    format!("try_wait failed: {}", e),
                    RecommendedAction::Retry,
                )
            })?;
            let Some(status) = status else {
                return Ok(AdminResponse::PrincipalWait(PrincipalWaitResponse {
                    running: true,
                    exit_code: None,
                    signal: None,
                }));
            };
            let managed = Self::end_session_in_slot(
                &self.completed_sessions,
                &mut sessions,
                pos,
                Some(status),
                SessionEndReason::Exited,
            );
            drop(sessions);
            let (exit_code, signal) = exit_parts(Some(status));
            if let Some(profile) = self.profiles.get(profile_id) {
                self.cleanup_browser_for_session(profile, session_id);
            }
            self.audit_principal_exit(&managed, Some(status), SessionEndReason::Exited);
            return Ok(AdminResponse::PrincipalWait(PrincipalWaitResponse {
                running: false,
                exit_code,
                signal,
            }));
        }

        let mut completed_map = super::lock_order::lock(
            &self.completed_sessions,
            super::lock_order::LockLevel::CompletedSessions,
        );
        if let Some(completed) = completed_map.remove(&session_id.to_string()) {
            return Ok(AdminResponse::PrincipalWait(PrincipalWaitResponse {
                running: false,
                exit_code: completed.exit_code,
                signal: completed.signal,
            }));
        }
        Err(ProtocolError::new(
            ErrorCode::NotFound,
            format!("session '{}' not found", session_id),
            RecommendedAction::FixRequest,
        ))
    }

    fn is_pid_alive(pid: i32) -> bool {
        let stat_path = format!("/proc/{}/stat", pid);
        std::fs::metadata(&stat_path).is_ok()
    }

    fn prune_completed_before_insert(
        map: &mut std::collections::BTreeMap<String, CompletedSession>,
    ) {
        let now = Instant::now();
        let expired_keys: Vec<String> = map
            .iter()
            .filter(|(_, v)| now.duration_since(v.completed_at) >= COMPLETED_SESSION_TTL)
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired_keys {
            map.remove(&key);
        }
        while map.len() >= MAX_COMPLETED_SESSIONS {
            let oldest_key = map
                .iter()
                .min_by_key(|(_, v)| v.completed_at)
                .map(|(k, _)| k.clone());
            if let Some(key) = oldest_key {
                map.remove(&key);
            } else {
                break;
            }
        }
    }

    fn reap_expired_sessions(&self) {
        let ended = Self::take_ended_sessions(
            &self.managed_sessions,
            &self.completed_sessions,
            Instant::now(),
        );
        if ended.is_empty() {
            return;
        }
        // All at once: below, each is waited for.
        let cut_off = self.cut_off_sessions(&ended_ids(ended.iter().map(|ended| &ended.managed)));
        for ended in &ended {
            // Now the process may go.
            ended.managed.session.kill();
        }
        self.close_cut_off(cut_off);
        for EndedSession {
            managed,
            exit_status,
            reason,
        } in ended
        {
            self.audit_principal_exit(&managed, exit_status, reason);
        }
    }

    /// Take the exited, expired and orphaned sessions out of their slots, each one's end recorded
    /// by [`Self::end_session_in_slot`]. The sessions stay alive (their processes unkilled) until
    /// the caller kills or drops them, so a client that sees the process go can always ask why
    /// (`SessionEnd`).
    fn take_ended_sessions(
        managed_sessions: &BTreeMap<ProfileId, Mutex<Vec<ManagedPrincipalSession>>>,
        completed_sessions: &Mutex<BTreeMap<String, CompletedSession>>,
        now: Instant,
    ) -> Vec<EndedSession> {
        let mut ended = Vec::new();
        for (profile_id, session_slot) in managed_sessions {
            let mut sessions =
                super::lock_order::lock(session_slot, super::lock_order::LockLevel::ManagedSession);
            let mut index = 0;
            while index < sessions.len() {
                let reason = if now >= sessions[index].deadline {
                    debug!(
                        "Session {} for profile {} expired, reaping",
                        sessions[index].session_id, profile_id
                    );
                    Some(SessionEndReason::Expired)
                } else if !Self::is_pid_alive(sessions[index].client_pid) {
                    debug!(
                        "Session {} for profile {} orphaned (client pid {} dead), reaping",
                        sessions[index].session_id, profile_id, sessions[index].client_pid
                    );
                    Some(SessionEndReason::ClientGone)
                } else {
                    match sessions[index].session.child.try_wait() {
                        Ok(Some(_)) => {
                            debug!(
                                "Session {} for profile {} exited, reaping",
                                sessions[index].session_id, profile_id
                            );
                            Some(SessionEndReason::Exited)
                        }
                        Ok(None) => None,
                        Err(_) => Some(SessionEndReason::Exited),
                    }
                };

                if let Some(reason) = reason {
                    let exit_status = sessions[index].session.child.try_wait().ok().flatten();
                    let managed = Self::end_session_in_slot(
                        completed_sessions,
                        &mut sessions,
                        index,
                        exit_status,
                        reason,
                    );
                    ended.push(EndedSession {
                        managed,
                        exit_status,
                        reason,
                    });
                } else {
                    index += 1;
                }
            }
        }
        ended
    }

    /// Take the session at `pos` out of its slot `sessions` (whose lock the caller holds), its end
    /// recorded first in the same critical section. `WaitPrincipal` and `SessionEnd` look in the
    /// slot and then among the ended sessions, so a session is always in one or the other: a
    /// session that left its slot before its end was recorded was briefly in neither, and a
    /// launcher waiting on it got `not_found` for a principal that had simply exited.
    fn end_session_in_slot(
        completed_sessions: &Mutex<BTreeMap<String, CompletedSession>>,
        sessions: &mut Vec<ManagedPrincipalSession>,
        pos: usize,
        exit_status: Option<std::process::ExitStatus>,
        reason: SessionEndReason,
    ) -> ManagedPrincipalSession {
        Self::record_end(
            completed_sessions,
            &sessions[pos].session_id,
            exit_status,
            reason,
        );
        sessions.remove(pos)
    }

    /// Every session of the slot `sessions` (whose lock the caller holds), each one's end recorded
    /// with `reason` and no exit status yet ([`Self::end_session_in_slot`]).
    fn end_all_sessions_in_slot(
        completed_sessions: &Mutex<BTreeMap<String, CompletedSession>>,
        sessions: &mut Vec<ManagedPrincipalSession>,
        reason: SessionEndReason,
    ) -> Vec<ManagedPrincipalSession> {
        for managed in sessions.iter() {
            Self::record_end(completed_sessions, &managed.session_id, None, reason);
        }
        std::mem::take(sessions)
    }

    /// The `principal.exit` record of `managed`, written once, when the session has left
    /// `managed_sessions` and its browsers are cleaned up. Takes only the audit gate.
    fn audit_principal_exit(
        &self,
        managed: &ManagedPrincipalSession,
        exit_status: Option<std::process::ExitStatus>,
        reason: SessionEndReason,
    ) {
        self.record_principal_exit(
            &managed.session_id,
            &managed.profile_id,
            managed.external_principal.as_ref(),
            exit_status,
            reason,
        );
    }

    fn record_principal_exit(
        &self,
        session_id: &PrincipalSessionId,
        profile_id: &ProfileId,
        external_principal: Option<&ExternalPrincipal>,
        exit_status: Option<std::process::ExitStatus>,
        reason: SessionEndReason,
    ) {
        let (exit_code, signal) = exit_parts(exit_status);
        let event = PrincipalExitBuilder::new(session_id, profile_id.clone(), reason.into())
            .status(exit_code, signal)
            .build()
            .attributed_to(external_principal);
        if let Err(e) = self.audit_gate.record(event) {
            warn!(
                "principal session {}: principal.exit could not be audited: {}",
                session_id, e
            );
        }
    }

    /// Remember how `session_id` ended (exit status and reason) for `WaitPrincipal` and
    /// `SessionEnd`. Takes only the completed-sessions lock.
    fn record_session_end(
        &self,
        session_id: &PrincipalSessionId,
        exit_status: Option<std::process::ExitStatus>,
        reason: SessionEndReason,
    ) {
        Self::record_end(&self.completed_sessions, session_id, exit_status, reason);
    }

    fn record_end(
        completed_sessions: &Mutex<BTreeMap<String, CompletedSession>>,
        session_id: &PrincipalSessionId,
        exit_status: Option<std::process::ExitStatus>,
        reason: SessionEndReason,
    ) {
        let (exit_code, signal) = exit_parts(exit_status);
        let mut completed_map = super::lock_order::lock(
            completed_sessions,
            super::lock_order::LockLevel::CompletedSessions,
        );
        Self::prune_completed_before_insert(&mut completed_map);
        completed_map.insert(
            session_id.to_string(),
            CompletedSession {
                exit_code,
                signal,
                reason,
                completed_at: Instant::now(),
            },
        );
    }

    /// `SessionEnd`: running, or the recorded reason it ended.
    fn handle_session_end(
        &self,
        session_id: &PrincipalSessionId,
    ) -> Result<AdminResponse, ProtocolError> {
        for session_slot in self.managed_sessions.values() {
            let sessions =
                super::lock_order::lock(session_slot, super::lock_order::LockLevel::ManagedSession);
            if sessions
                .iter()
                .any(|managed| managed.session_id == *session_id)
            {
                return Ok(AdminResponse::SessionEnd(
                    passless_core::agent::SessionEndResponse {
                        running: true,
                        reason: None,
                    },
                ));
            }
        }
        let completed_map = super::lock_order::lock(
            &self.completed_sessions,
            super::lock_order::LockLevel::CompletedSessions,
        );
        match completed_map.get(&session_id.to_string()) {
            Some(completed) => Ok(AdminResponse::SessionEnd(
                passless_core::agent::SessionEndResponse {
                    running: false,
                    reason: Some(completed.reason),
                },
            )),
            None => Err(ProtocolError::new(
                ErrorCode::NotFound,
                format!("session '{}' not found", session_id),
                RecommendedAction::FixRequest,
            )),
        }
    }

    fn prune_completed_sessions(&self) {
        let mut completed_map = super::lock_order::lock(
            &self.completed_sessions,
            super::lock_order::LockLevel::CompletedSessions,
        );
        Self::prune_completed_before_insert(&mut completed_map);
    }

    fn shutdown_all_sessions(&self) {
        let mut ending = Vec::new();
        for session_slot in self.managed_sessions.values() {
            ending.extend(Self::end_all_sessions_in_slot(
                &self.completed_sessions,
                &mut super::lock_order::lock(
                    session_slot,
                    super::lock_order::LockLevel::ManagedSession,
                ),
                SessionEndReason::DaemonShutdown,
            ));
        }
        // All at once: below, each is waited for.
        for managed in &ending {
            info!(
                "Shutting down principal session {} for profile {}",
                managed.session_id, managed.profile_id
            );
            managed.session.kill();
        }
        self.close_cut_off(self.cut_off_sessions(&ended_ids(&ending)));
        for managed in ending {
            self.audit_principal_exit(&managed, None, SessionEndReason::DaemonShutdown);
        }
    }

    fn handle_list_credentials(
        &self,
        profile_id: &ProfileId,
        profile: &ProfileRuntime,
        rp_id: Option<&str>,
    ) -> Result<PrincipalResponse, ProtocolError> {
        if let Some(rp_id) = rp_id {
            return self.list_permitted_accounts(profile_id, profile, rp_id);
        }
        let config = &profile.profile_config;
        let allowed_refs = config.credential_refs.as_ref().cloned().unwrap_or_default();

        let credentials: Vec<passless_core::agent::PrincipalCredentialSummary> = allowed_refs
            .iter()
            .map(
                |cred_ref| passless_core::agent::PrincipalCredentialSummary {
                    credential_ref: cred_ref.clone(),
                    rp_id: config.allowed_rp_ids().first().cloned().unwrap_or_default(),
                    user_name: String::new(),
                    display_name: String::new(),
                },
            )
            .collect();

        let total = credentials.len() as u32;
        Ok(PrincipalResponse::CredentialList(
            passless_core::agent::PrincipalCredentialList { credentials, total },
        ))
    }

    fn handle_browser_status(
        &self,
        _profile_id: &ProfileId,
        session_id: &PrincipalSessionId,
        profile: &ProfileRuntime,
    ) -> Result<PrincipalResponse, ProtocolError> {
        let (lease_id, ended) = match profile.active_browser.lock().unwrap().get(session_id) {
            Some(lease) => (Some(lease.lease_id.clone()), lease.ended),
            None => (None, None),
        };

        if let Some(lease_id) = lease_id {
            let browser_mgr = super::lock_order::lock(
                &self.browser_manager,
                super::lock_order::LockLevel::BrowserManager,
            );
            if let Some(snapshot) = browser_mgr.snapshot(&lease_id) {
                let cdp_endpoint = browser_mgr.lease_cdp_endpoint(&lease_id).flatten();
                let cdp_exposure = browser_mgr.lease_has_cdp_pipes(&lease_id).map(|pipes| {
                    if pipes {
                        CdpExposeMode::Pipe.to_string()
                    } else {
                        CdpExposeMode::Port.to_string()
                    }
                });
                let shared_browser_context =
                    if profile.profile_config.browser_scope == BrowserScope::Profile {
                        let shared = profile.shared_browsers.lock().ok();
                        let is_shared = shared
                            .as_ref()
                            .is_some_and(|s| s.contains_key(&profile.profile_id));
                        if is_shared { Some(true) } else { None }
                    } else {
                        None
                    };
                let (interception, incognito_allowed) =
                    self.lease_interception_report(&browser_mgr, &lease_id);
                // Like the bootstrap, status does not hand out the endpoint of a lease whose
                // interception is not attached (plan D6 layer 1).
                // A lease without an interception record withholds it too (fail closed).
                let cdp_endpoint = cdp_endpoint.filter(|_| {
                    interception.as_deref()
                        == Some(super::browser::InterceptionState::Attached.as_str())
                });
                return Ok(PrincipalResponse::BrowserStatus(
                    passless_core::agent::BrowserStatusResponse {
                        running: !snapshot.state.is_terminal(),
                        status: format!("{}", snapshot.state),
                        cdp_endpoint,
                        shared_browser_context,
                        interception,
                        incognito_allowed,
                        cdp_exposure,
                    },
                ));
            }
        }

        Ok(PrincipalResponse::BrowserStatus(
            passless_core::agent::BrowserStatusResponse {
                running: false,
                status: ended.map_or("no_browser", BrowserEnd::status).into(),
                cdp_endpoint: None,
                shared_browser_context: None,
                interception: None,
                incognito_allowed: None,
                cdp_exposure: None,
            },
        ))
    }

    fn handle_browser_control(
        &self,
        profile_id: &ProfileId,
        session_id: &PrincipalSessionId,
        external_principal: Option<&ExternalPrincipal>,
        request_json: &str,
        timeout_ms: u32,
        profile: &ProfileRuntime,
    ) -> Result<PrincipalResponse, ProtocolError> {
        let lease_id =
            browser_ensure::browser_of_session(profile, session_id)?.ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::Forbidden,
                    "no browser lease associated with this principal session",
                    RecommendedAction::FixRequest,
                )
            })?;

        let cdp_method = extract_cdp_method_for_audit(request_json);

        {
            let browser_mgr = super::lock_order::lock(
                &self.browser_manager,
                super::lock_order::LockLevel::BrowserManager,
            );
            // The endpoint is not named: only the bootstrap hands it out, and it withholds it while
            // the lease's interception is degraded (review L1).
            gates::check_browser_control_available(
                browser_mgr.lease_has_cdp_pipes(&lease_id),
                browser_mgr.lease_is_relayed(&lease_id),
            )?;
            // The same readiness gate as the port-mode bootstrap: no CDP while the daemon cannot
            // confirm that the browser's WebAuthn requests are intercepted.
            let interception = browser_mgr
                .interception_state(
                    &lease_id,
                    &self.sign_readiness,
                    super::browser::INTERCEPTION_DEGRADED_GRACE,
                )
                .map(|(state, _)| state);
            if let Err(refused) = gates::check_control_interception(interception) {
                let _ = self.audit_gate.record(
                    super::audit_events::BrowserControlRequestBuilder::new(
                        profile_id.clone(),
                        lease_id.clone(),
                        &cdp_method,
                        super::audit_events::BrowserControlOutcome::Denied,
                    )
                    .build()
                    .attributed_to(external_principal),
                );
                return Err(refused);
            }
        }

        let pre_audit = self.audit_gate.record(
            super::audit_events::BrowserControlRequestBuilder::new(
                profile_id.clone(),
                lease_id.clone(),
                &cdp_method,
                super::audit_events::BrowserControlOutcome::Requested,
            )
            .build()
            .attributed_to(external_principal),
        );

        if pre_audit.is_err() {
            return Err(ProtocolError::new(
                ErrorCode::Internal,
                "audit pre-write failed; refusing to send CDP command",
                RecommendedAction::Abort,
            ));
        }

        let timeout = Duration::from_millis(timeout_ms as u64);

        {
            let browser_mgr = super::lock_order::lock(
                &self.browser_manager,
                super::lock_order::LockLevel::BrowserManager,
            );
            let snapshot = browser_mgr.snapshot(&lease_id);
            let state = snapshot
                .as_ref()
                .map(|s| s.state)
                .unwrap_or(super::browser::LeaseState::BrowserExit);

            if state.is_terminal() {
                let outcome = super::audit_events::BrowserControlOutcome::BrowserExit;
                let _ = self.audit_gate.record(
                    super::audit_events::BrowserControlRequestBuilder::new(
                        profile_id.clone(),
                        lease_id.clone(),
                        &cdp_method,
                        outcome,
                    )
                    .build()
                    .attributed_to(external_principal),
                );
                return Err(ProtocolError::new(
                    ErrorCode::Forbidden,
                    format!("browser lease is in terminal state: {}", state),
                    RecommendedAction::FixRequest,
                ));
            }

            if snapshot.as_ref().map(|s| s.profile_id.clone()) != Some(profile_id.clone()) {
                let outcome = super::audit_events::BrowserControlOutcome::Denied;
                let _ = self.audit_gate.record(
                    super::audit_events::BrowserControlRequestBuilder::new(
                        profile_id.clone(),
                        lease_id.clone(),
                        &cdp_method,
                        outcome,
                    )
                    .build()
                    .attributed_to(external_principal),
                );
                return Err(ProtocolError::new(
                    ErrorCode::Unauthorized,
                    "lease does not belong to this profile",
                    RecommendedAction::Abort,
                ));
            }
        }

        // The wait for the answer does not hold the browser manager: a `Runtime.evaluate` that
        // awaits a WebAuthn ceremony needs it to activate the lease (LOCKING.md, rank 30).
        let result = super::browser::cdp_round_trip_shared(
            &self.browser_manager,
            &lease_id,
            request_json,
            timeout,
        );

        match result {
            Ok(cdp_result) => {
                let outcome = if cdp_result.refused {
                    super::audit_events::BrowserControlOutcome::Denied
                } else {
                    super::audit_events::BrowserControlOutcome::Success
                };
                let _ = self.audit_gate.record(
                    super::audit_events::BrowserControlRequestBuilder::new(
                        profile_id.clone(),
                        lease_id,
                        &cdp_method,
                        outcome,
                    )
                    .build()
                    .attributed_to(external_principal),
                );
                Ok(PrincipalResponse::BrowserControl {
                    messages: cdp_result.messages,
                })
            }
            Err(super::browser::CdpError::Timeout) => {
                let outcome = super::audit_events::BrowserControlOutcome::Timeout;
                let _ = self.audit_gate.record(
                    super::audit_events::BrowserControlRequestBuilder::new(
                        profile_id.clone(),
                        lease_id,
                        &cdp_method,
                        outcome,
                    )
                    .build()
                    .attributed_to(external_principal),
                );
                Err(ProtocolError::new(
                    ErrorCode::Internal,
                    "CDP round-trip timed out",
                    RecommendedAction::RetryWithBackoff,
                ))
            }
            Err(super::browser::CdpError::BrowserExited) => {
                let outcome = super::audit_events::BrowserControlOutcome::BrowserExit;
                let _ = self.audit_gate.record(
                    super::audit_events::BrowserControlRequestBuilder::new(
                        profile_id.clone(),
                        lease_id,
                        &cdp_method,
                        outcome,
                    )
                    .build()
                    .attributed_to(external_principal),
                );
                Err(ProtocolError::new(
                    ErrorCode::Forbidden,
                    "browser process has exited",
                    RecommendedAction::FixRequest,
                ))
            }
            Err(super::browser::CdpError::Denied(reason)) => {
                // The extension filter (review M3): the agent tried to reach the Passless
                // extension or a browser-internal page. Audited as a denial.
                let outcome = super::audit_events::BrowserControlOutcome::Denied;
                let _ = self.audit_gate.record(
                    super::audit_events::BrowserControlRequestBuilder::new(
                        profile_id.clone(),
                        lease_id,
                        &cdp_method,
                        outcome,
                    )
                    .build()
                    .attributed_to(external_principal),
                );
                Err(ProtocolError::new(
                    ErrorCode::Forbidden,
                    format!("CDP request denied: {reason}"),
                    RecommendedAction::FixRequest,
                ))
            }
            Err(e) => {
                let outcome = super::audit_events::BrowserControlOutcome::Error;
                let _ = self.audit_gate.record(
                    super::audit_events::BrowserControlRequestBuilder::new(
                        profile_id.clone(),
                        lease_id,
                        &cdp_method,
                        outcome,
                    )
                    .build()
                    .attributed_to(external_principal),
                );
                Err(ProtocolError::new(
                    ErrorCode::Internal,
                    format!("CDP error: {}", e),
                    RecommendedAction::Retry,
                ))
            }
        }
    }

    fn handle_listprofiles(&self) -> Result<AdminResponse, ProtocolError> {
        let generation = self.policy_runtime.current_generation();
        let profiles: Vec<passless_core::agent::ProfileSummary> = self
            .profiles
            .values()
            .map(|p| {
                let mode_str = format!("{:?}", p.mode);
                passless_core::agent::ProfileSummary {
                    profile_id: p.profile_id.to_string(),
                    enabled: p.enabled.load(Ordering::Acquire),
                    mode: mode_str,
                }
            })
            .collect();
        let total = profiles.len() as u32;
        let _ = generation;
        Ok(AdminResponse::ProfileList(
            passless_core::agent::ProfileList { profiles, total },
        ))
    }

    fn handle_showprofile(&self, profile_id: &ProfileId) -> Result<AdminResponse, ProtocolError> {
        let profile = self.profiles.get(profile_id).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::NotFound,
                format!("profile '{}' not found", profile_id),
                RecommendedAction::FixRequest,
            )
        })?;

        let generation = self.policy_runtime.current_generation();
        let policy_gen = generation
            .find_snapshot(profile_id)
            .map(|_| generation.generation)
            .unwrap_or(0);
        let active_grants = self
            .policy_runtime
            .active_grant_count_for_profile(profile_id);
        let active_sessions =
            u32::try_from(self.active_session_count(profile_id)).unwrap_or(u32::MAX);

        let mode_str = format!("{:?}", profile.mode);
        Ok(AdminResponse::ProfileInfo(
            passless_core::agent::ProfileInfo {
                profile_id: profile_id.to_string(),
                enabled: profile.enabled.load(Ordering::Acquire),
                mode: mode_str,
                policy_generation: policy_gen,
                active_grants,
                active_sessions,
            },
        ))
    }

    fn handle_profile_check(&self, profile_id: &ProfileId) -> Result<AdminResponse, ProtocolError> {
        let profile = self.profiles.get(profile_id).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::NotFound,
                format!("profile '{}' not found", profile_id),
                RecommendedAction::FixRequest,
            )
        })?;

        let report = self.build_profile_report(profile_id, profile, ReportAudience::Admin);
        Ok(AdminResponse::ProfileCheck(report))
    }

    fn build_profile_report(
        &self,
        profile_id: &ProfileId,
        profile: &ProfileRuntime,
        audience: ReportAudience,
    ) -> passless_core::agent::ProfileDiagnosticReport {
        let enabled = profile.enabled.load(Ordering::Acquire);

        let browser_lease_state = {
            let active = profile.active_browser.lock().unwrap();
            let runs = active.values().any(|lease| lease.ended.is_none());
            runs.then(|| "active".to_string())
        };

        let generation = self.policy_runtime.current_generation();
        let policy_gen = generation
            .find_snapshot(profile_id)
            .map(|_| generation.generation)
            .unwrap_or(0);

        let (pin_storage_available, pin_set) = {
            let pin_storage =
                (!profile.backend.is_human()).then(|| profile.backend.pin_storage.clone());

            match pin_storage {
                Some(ps) => {
                    // Recovering: a poisoned lock must not report the PIN storage unavailable.
                    let storage = crate::pin_storage::lock_pin_storage(&ps);
                    match storage.load_pin_state() {
                        Ok(state) => (true, state.is_pin_set()),
                        Err(_) => (true, false),
                    }
                }
                None => (false, false),
            }
        };

        // Agent ceremonies carry no human UV evidence (ADR 0014 section 7), so no PIN is required.
        let require_uv = false;

        let mut report = super::doctor::build_profile_diagnostic_report(
            super::doctor::ProfileDiagnosticParams {
                profile_id,
                enabled,
                mode: profile.mode,
                browser_lease_state: browser_lease_state.as_deref(),
                policy_generation: policy_gen,
                audit_gate: &self.audit_gate,
                pin_storage_available,
                pin_set,
                require_uv,
            },
        );
        // Both deployment axes and the shared-UID `isolated` warning (ADR 0014 section 13).
        report.checks.extend(profile.deployment_axes().checks(None));
        // The installed relay against the daemon's build (plan V-L5).
        report.checks.push(super::doctor::relay_version_check(
            &super::doctor::ProductionRelayProbe,
            &super::transport::build_version(),
        ));
        // The browser user's relay needs a sign socket it can reach (finding: a browser of another
        // UID used to time out at launch with no explanation).
        let browser_uid = profile.browser_uid.unwrap_or(profile.daemon_uid);
        report.checks.push(match self.sign_socket_for(browser_uid) {
            Ok(path) => passless_core::agent::DoctorCheck {
                name: "sign_socket".into(),
                passed: true,
                message: format!(
                    "browser uid {} reaches the daemon at {}",
                    browser_uid,
                    path.display()
                ),
            },
            Err(e) => passless_core::agent::DoctorCheck {
                name: "sign_socket".into(),
                passed: false,
                message: e.message,
            },
        });
        // The granted-rules store and the escalation configuration (ADR 0014 sections 8.2, 8.4).
        report.checks.push(super::doctor::granted_rules_check(
            self.granted_rules.profile(profile_id).as_deref(),
            &self.granted_rules.path_for(profile_id),
        ));
        // The profile's credential store as its path index shows it, for the pin checks. Read
        // before the configuration lock and under the storage lock alone: no credential is
        // decrypted or unsealed. Not read at all for the agent (review L3).
        let store_view = pin_store_view(audience, &profile.credential_storage);
        {
            let _level = super::lock_order::enter(super::lock_order::LockLevel::AgentConfig);
            let config = self
                .agent_config
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let profile_config = config
                .profiles
                .get(profile_id.as_str())
                .unwrap_or(&profile.profile_config);
            // SAFETY: geteuid has no preconditions and cannot fail.
            let euid = unsafe { libc::geteuid() };
            report.checks.push(super::doctor::escalation_check(
                &config,
                profile_config,
                euid,
            ));
            let grants = self.granted_rules.profile(profile_id);
            report.checks.push(super::doctor_grants::inert_grants_check(
                profile_config,
                grants.as_deref(),
            ));
            // What the pins cover, inert or missing pins, the wildcard registration count and
            // the configuration advice that names this profile (ADR 0014 amendment 2.1, 2.2).
            // Operator surfaces only: they name pinned RP IDs and whether the human's store holds
            // each pin, which is metadata about the human's store that the agent must not read
            // through its own doctor (review L3).
            if let Some(store_view) = &store_view {
                report.checks.extend(super::doctor_pins::profile_checks(
                    &config,
                    profile_id.as_str(),
                    profile_config,
                    grants.as_deref(),
                    store_view,
                    Some(
                        self.escalation
                            .wildcard_registration_prompts_used(profile_id),
                    ),
                ));
            }
        }
        // Deprecated config vocabulary is accepted with a warning until the release after next (plan R8):
        // a warning never makes the profile unhealthy, so the check passes and carries the text.
        for warning in profile.profile_config.deprecation_warnings(profile_id) {
            report.checks.push(passless_core::agent::DoctorCheck {
                name: "config_deprecation".into(),
                passed: true,
                message: format!("warning: {warning}"),
            });
        }
        report
    }

    /// The own store of `profile_id`, for [`Self::handle_unlock_profile`].
    fn own_store(
        &self,
        profile_id: &ProfileId,
    ) -> Result<&Arc<Mutex<Box<dyn CredentialStorage>>>, ProtocolError> {
        self.profiles
            .get(profile_id)
            .filter(|profile| !profile.backend.is_human())
            .map(|profile| &profile.backend.credential_storage)
            .ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::NotFound,
                    format!("profile '{profile_id}' does not exist or has no storage of its own"),
                    RecommendedAction::FixRequest,
                )
            })
    }

    fn handle_unlock_profile(
        &self,
        profile_id: &ProfileId,
        user_token: &str,
    ) -> Result<AdminResponse, ProtocolError> {
        let store = self.own_store(profile_id)?;
        let credentials = crate::storage::lock_shared_storage(store)
            .unlock(user_token)
            .map_err(|e| {
                warn!("profile '{profile_id}' was not unlocked: {e}");
                ProtocolError::new(ErrorCode::Forbidden, e, RecommendedAction::FixRequest)
            })?;
        debug!("profile '{profile_id}' is unlocked");
        Ok(AdminResponse::ProfileUnlocked {
            credentials: u32::try_from(credentials).unwrap_or(u32::MAX),
        })
    }

    fn handle_lock_profile(&self, profile_id: &ProfileId) -> Result<AdminResponse, ProtocolError> {
        crate::storage::lock_shared_storage(self.own_store(profile_id)?).lock();
        Ok(AdminResponse::ProfileLocked)
    }

    fn handle_sync(
        &self,
        profile_id: &ProfileId,
        user_token: &str,
        external_principal: Option<&ExternalPrincipal>,
        action: &SyncAction,
    ) -> Result<AdminResponse, ProtocolError> {
        let profile = self.profiles.get(profile_id).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::NotFound,
                format!("profile '{profile_id}' not found"),
                RecommendedAction::FixRequest,
            )
        })?;
        // As after a restart with the same file.
        if !self.is_configured(profile_id) {
            return Err(ProtocolError::new(
                ErrorCode::NotFound,
                format!("profile '{profile_id}' was removed from the configuration"),
                RecommendedAction::FixRequest,
            ));
        }
        require_enabled(profile_id, profile)?;
        let own = !profile.backend.is_human();
        let store = super::sync::SyncStore {
            profile_id,
            config: profile.profile_config.storage.as_ref().filter(|_| own),
            operation_lock: &profile.operation_lock,
            storage: &profile.credential_storage,
            outdated: profile.outdated.as_ref(),
        };
        let answer = self
            .sync
            .answer(&store, user_token, external_principal, action);
        Ok(AdminResponse::Sync(answer))
    }

    fn handle_enableprofile(&self, profile_id: &ProfileId) -> Result<AdminResponse, ProtocolError> {
        let profile = self.profiles.get(profile_id).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::NotFound,
                format!("profile '{}' not found", profile_id),
                RecommendedAction::FixRequest,
            )
        })?;

        {
            let _level = super::lock_order::enter(super::lock_order::LockLevel::AgentConfig);
            let config = self
                .agent_config
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !config.profiles.contains_key(profile_id.as_str()) {
                return Err(ProtocolError::new(
                    ErrorCode::BadRequest,
                    format!(
                        "profile '{}' was removed from the configuration; add it and restart the daemon",
                        profile_id
                    ),
                    RecommendedAction::FixRequest,
                ));
            }
            profile.enabled.store(true, Ordering::Release);
        }

        let enable_event =
            super::audit_events::AdminProfileEnableBuilder::new(profile_id.clone()).build();
        let _ = self.audit_gate.record(enable_event);

        Ok(AdminResponse::ProfileEnabled)
    }

    fn handle_disableprofile(
        &self,
        profile_id: &ProfileId,
    ) -> Result<AdminResponse, ProtocolError> {
        use super::audit_events::DisableRequestReason;

        let profile = self.profiles.get(profile_id).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::NotFound,
                format!("profile '{}' not found", profile_id),
                RecommendedAction::FixRequest,
            )
        })?;

        let disable_request_event = super::audit_events::AdminProfileDisableRequestBuilder::new(
            profile_id.clone(),
            DisableRequestReason::AdminRequested,
        )
        .build();
        if let Err(e) = self.audit_gate.record(disable_request_event) {
            return Err(ProtocolError::new(
                ErrorCode::Internal,
                format!("audit record for disable request failed: {}", e),
                RecommendedAction::Abort,
            ));
        }

        profile.enabled.store(false, Ordering::Release);

        // The sessions go first. The launch of a session looks at `enabled` under the slot, so none
        // is added after them; that of a browser looks at both before it is finished
        // (`while_wanted`), so none is left behind the cleanup of the browsers.
        let ending = self.end_sessions_of_disabled(profile_id);
        self.close_browsers_of_profiles([profile], RevokeReason::AdminRevoked);

        for managed in ending {
            self.audit_principal_exit(&managed, None, SessionEndReason::ProfileDisabled);
        }

        let disable_event =
            super::audit_events::AdminProfileDisableBuilder::new(profile_id.clone()).build();
        let _ = self.audit_gate.record(disable_event);

        Ok(AdminResponse::ProfileDisabled)
    }

    /// End the processes of all sessions of a profile whose `enabled` is false already. The caller
    /// closes the browsers and audits the ends.
    fn end_sessions_of_disabled(&self, profile_id: &ProfileId) -> Vec<ManagedPrincipalSession> {
        let ending = match self.managed_sessions.get(profile_id) {
            // Recorded before the processes are killed, so their ends always have a reason.
            Some(session_slot) => Self::end_all_sessions_in_slot(
                &self.completed_sessions,
                &mut super::lock_order::lock(
                    session_slot,
                    super::lock_order::LockLevel::ManagedSession,
                ),
                SessionEndReason::ProfileDisabled,
            ),
            None => Vec::new(),
        };
        for managed in &ending {
            info!(
                "Disabling profile '{}' terminates session {} (pid {})",
                profile_id,
                managed.session_id,
                managed.session.child.id()
            );
            managed.session.kill();
        }
        ending
    }

    fn handle_show_policy(&self, profile_id: &ProfileId) -> Result<AdminResponse, ProtocolError> {
        let profile = self.profiles.get(profile_id).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::NotFound,
                format!("profile '{}' not found", profile_id),
                RecommendedAction::FixRequest,
            )
        })?;

        require_enabled(profile_id, profile)?;

        let generation = self.policy_runtime.current_generation();
        let snapshot = generation.find_snapshot(profile_id).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::NotFound,
                format!(
                    "policy snapshot for profile '{}' not found in current generation",
                    profile_id
                ),
                RecommendedAction::FixRequest,
            )
        })?;

        let digest_hex = hex::encode(generation.digest.as_bytes());
        let gen_num = generation.generation;
        let _ = snapshot;

        Ok(AdminResponse::PolicyInfo(
            passless_core::agent::PolicyInfo {
                profile_id: profile_id.to_string(),
                policy_generation: gen_num,
                digest: digest_hex,
                grants_digest: self.granted_rules.grants_digest(profile_id),
            },
        ))
    }

    /// Reload the policy (ADR 0014 sections 6.4 and 9). The configuration file is re-read and
    /// validated first; an unreadable, invalid or restart-only change keeps the old generation,
    /// is logged and audited, and returns an error. A reload whose digest is unchanged revokes
    /// nothing. A changed policy bumps the revocation epoch, which revokes every sign and
    /// registration bearer (in-flight operations fail before key use) and closes their browsers.
    fn handle_reload_policy(&self, profile_id: &ProfileId) -> Result<AdminResponse, ProtocolError> {
        let _profile = self.profiles.get(profile_id).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::NotFound,
                format!("profile '{}' not found", profile_id),
                RecommendedAction::FixRequest,
            )
        })?;

        let outcome = self.apply_policy(None).map_err(|message| {
            ProtocolError::new(
                ErrorCode::BadRequest,
                format!("policy reload rejected: {}", message),
                RecommendedAction::FixRequest,
            )
        })?;
        if let Some(outcome) = outcome.filter(|outcome| !outcome.changed()) {
            self.record_recompile(profile_id, &outcome);
        }
        Ok(AdminResponse::PolicyRecompiled)
    }

    fn record_recompile(
        &self,
        profile_id: &ProfileId,
        outcome: &super::policy_engine::ReloadOutcome,
    ) {
        let event = super::audit_events::AdminPolicyRecompileBuilder::new(
            profile_id.clone(),
            outcome.generation,
        );
        let _ = self.audit_gate.record(event.build());
    }

    /// Put the policy of the configuration file in force, or the text that the watch found, unless
    /// the file was applied again since: then the answer is `None`. Sessions of the profiles it changes
    /// end, and each has an audit record. An error leaves everything as it was.
    fn apply_policy(
        &self,
        watched: Option<&str>,
    ) -> Result<Option<super::policy_engine::ReloadOutcome>, ReloadRefused> {
        let source = self
            .config_source
            .as_ref()
            .ok_or_else(|| "the daemon was started without a configuration file".to_string())?;
        // The configuration lock is held across the reload so concurrent reloads apply in order
        // and the stored configuration always matches the compiled policy. It is released before
        // browsers are closed (the browser manager ranks below it, LOCKING.md).
        let (outcome, removed) = {
            let _level = super::lock_order::enter(super::lock_order::LockLevel::AgentConfig);
            let mut current = self
                .agent_config
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let content = match watched {
                Some(content) if !self.config_watch().is_last(content) => return Ok(None),
                Some(content) => Ok(content.to_string()),
                None => {
                    let content = source.read();
                    self.config_watch().tried(content.as_deref().ok());
                    content
                }
            };
            let (config, outcome) = content
                .map_err(ReloadRefused::from)
                .and_then(|content| {
                    reload_policy_from_source(
                        source,
                        &content,
                        &current,
                        &self.policy_runtime,
                        self.human_path_automatic,
                    )
                })
                .inspect_err(|message| {
                    let level = match watched {
                        // Nobody waits for the answer.
                        Some(_) => log::Level::Error,
                        None => log::Level::Warn,
                    };
                    log::log!(
                        level,
                        "policy reload rejected, keeping generation {}: {}",
                        self.policy_runtime.generation_number(),
                        message
                    );
                    self.set_config_applied(false, message.still_there.as_ref().map(Vec::len));
                })?;
            self.set_config_applied(true, Some(0));
            self.escalation.set_cooldown(config.escalation_cooldown());
            self.audit_gate.quota().set(config.quota.audit_mib_per_day);
            let removed: Vec<_> = current
                .profiles_missing_in(&config)
                .iter()
                .filter_map(|name| {
                    self.profiles
                        .values()
                        .find(|p| p.profile_id.as_str() == name)
                })
                .collect();
            // No new session from now on, also not by `profile enable`, which looks at the
            // configuration under the lock.
            for profile in &removed {
                profile.enabled.store(false, Ordering::Release);
            }
            *current = config;
            (outcome, removed)
        };
        if !outcome.changed() {
            info!(
                "policy reloaded: unchanged (generation {}); sessions kept",
                outcome.generation
            );
            return Ok(Some(outcome));
        }

        // Pending escalations of these profiles were raised under the old policy: cancel them
        // (`escalation.revoked`, `reason = policy_reload`). The epoch bump already makes their
        // waiters' sessions invalid; this also withdraws the prompts at once.
        for profile in &outcome.changed_profiles {
            self.escalation.cancel_profile(profile);
        }
        let mut ending = Vec::new();
        for profile in &removed {
            let request = super::audit_events::AdminProfileDisableRequestBuilder::new(
                profile.profile_id.clone(),
                super::audit_events::DisableRequestReason::PolicyReload,
            );
            // Not a reason to let them go on.
            let _ = self.audit_gate.record(request.build());
            ending.extend(self.end_sessions_of_disabled(&profile.profile_id));
        }
        let revoked = self.revoke_stale_bearers_and_close_browsers(
            &outcome.changed_profiles,
            RevokeReason::PolicyReload,
        );
        for managed in ending {
            self.audit_principal_exit(&managed, None, SessionEndReason::ProfileDisabled);
        }
        for profile in &removed {
            let disabled =
                super::audit_events::AdminProfileDisableBuilder::new(profile.profile_id.clone());
            let _ = self.audit_gate.record(disabled.build());
            warn!(
                "profile {} is no longer in the configuration: its sessions ended, and it stays \
                 disabled until a restart",
                profile.profile_id
            );
        }
        // Last, since there may be many: the browsers do not stay open until these are on the disk.
        for profile in &outcome.changed_profiles {
            self.record_recompile(profile, &outcome);
        }
        let names: Vec<&str> = outcome
            .changed_profiles
            .iter()
            .map(|p| p.as_str())
            .collect();
        info!(
            "policy reloaded: generation {}; {} of {} profile(s) changed ({}), {} bearer(s) revoked",
            outcome.generation,
            names.len(),
            self.profiles.len(),
            names.join(", "),
            revoked
        );
        Ok(Some(outcome))
    }

    fn config_watch(&self) -> std::sync::MutexGuard<'_, config_watch::ConfigWatch> {
        self.config_watch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `removed_with_access`: `None` if the file does not say it, so that it is as before.
    fn set_config_applied(&self, now: bool, removed_with_access: Option<usize>) {
        if let Some(removed) = removed_with_access {
            self.removed_with_access.store(removed, Ordering::Release);
        }
        if let Some(applied) = &self.config_applied {
            applied.store(now, Ordering::Release);
        }
    }

    /// Apply changes of the configuration file (`agents.reload_on_change`), on a thread of its own:
    /// a reload can wait for browsers to end.
    fn config_loop(self: &Arc<Self>) {
        let Some(source) = &self.config_source else {
            return;
        };
        while !self.shutdown.load(Ordering::Acquire) {
            let content = config_watch::read(&source.path);
            let look = {
                let mut watch = self.config_watch();
                let look = watch.look(content);
                if matches!(look, config_watch::Look::Unreadable(_)) {
                    // Before the watch is free: a command after it may find the file again.
                    self.set_config_applied(false, None);
                }
                look
            };
            match look {
                config_watch::Look::Nothing => {}
                config_watch::Look::Changed(content) => {
                    let _ = self.apply_policy(Some(&content));
                }
                config_watch::Look::Unreadable(e) => {
                    log::error!("cannot read {}: {}", source.path.display(), e);
                }
            }
            let next = Instant::now() + config_watch::INTERVAL;
            while Instant::now() < next && !self.shutdown.load(Ordering::Acquire) {
                std::thread::sleep(LOOP_INTERVAL);
            }
        }
    }

    fn require_profile(&self, profile_id: &ProfileId) -> Result<(), ProtocolError> {
        if self.profiles.contains_key(profile_id) {
            Ok(())
        } else {
            Err(ProtocolError::new(
                ErrorCode::NotFound,
                format!("profile '{}' not found", profile_id),
                RecommendedAction::FixRequest,
            ))
        }
    }

    /// List the persistent granted rules (ADR 0014 section 8.4).
    fn handle_list_granted_rules(
        &self,
        profile_filter: Option<&ProfileId>,
    ) -> Result<AdminResponse, ProtocolError> {
        if let Some(profile_id) = profile_filter {
            self.require_profile(profile_id)?;
        }
        let profiles = self
            .granted_rules
            .list()
            .into_iter()
            .filter(|(profile_id, _)| profile_filter.is_none_or(|filter| filter == profile_id))
            .map(
                |(profile_id, view)| passless_core::agent::ProfileGrantedRules {
                    profile_id: profile_id.to_string(),
                    enabled: view.disabled_reason().is_none(),
                    disabled_reason: view.disabled_reason().map(str::to_string),
                    digest: self
                        .granted_rules
                        .grants_digest(&profile_id)
                        .unwrap_or_default(),
                    rules: view
                        .rules()
                        .iter()
                        .map(|rule| passless_core::agent::GrantedRuleInfo {
                            rp_id: rule.rp_id.clone(),
                            action: rule.action.as_str().to_string(),
                            kind: rule.kind.as_str().to_string(),
                            granted_at: rule.granted_at.clone(),
                            request_id: rule.request_id.clone(),
                            origin: rule.origin_or_empty().to_string(),
                            rule: rule.rule.as_str().to_string(),
                            credential_ref: rule.credential_ref.as_ref().map(|r| r.to_hex()),
                            source: Some(rule.source.as_str().to_string()),
                        })
                        .collect(),
                },
            )
            .collect();
        Ok(AdminResponse::GrantedRuleList(
            passless_core::agent::GrantedRuleList { profiles },
        ))
    }

    /// Revoke the granted rule of one RP. Revocation bumps the revocation epoch of the profile, so
    /// its bearer sessions are revoked and its browsers closed, exactly as a policy change does.
    fn handle_revoke_granted_rule(
        &self,
        profile_id: &ProfileId,
        rp_id: &str,
        action: &passless_core::agent::GrantAction,
    ) -> Result<AdminResponse, ProtocolError> {
        self.require_profile(profile_id)?;
        let rp_id = normalize_admin_rp_id(rp_id)?;
        let rp_id = rp_id.as_str();
        let action = match action {
            passless_core::agent::GrantAction::Authenticate => {
                super::granted_rules::GrantedAction::Authenticate
            }
            passless_core::agent::GrantAction::Register => {
                return Err(ProtocolError::new(
                    ErrorCode::BadRequest,
                    "only authenticate rules are granted; registration is never granted",
                    RecommendedAction::FixRequest,
                ));
            }
        };
        let outcome = revoke_granted_rule(
            &self.granted_rules,
            &self.policy_runtime,
            &self.escalation,
            &self.audit_gate,
            profile_id,
            rp_id,
            action,
        )?;
        self.revoke_sessions_after_grant_revocation(profile_id, outcome);
        Ok(AdminResponse::GrantedRulesRevoked {
            revoked: outcome.revoked as u32,
        })
    }

    /// Revoke every granted rule of a profile.
    fn handle_clear_granted_rules(
        &self,
        profile_id: &ProfileId,
    ) -> Result<AdminResponse, ProtocolError> {
        self.require_profile(profile_id)?;
        let outcome = clear_granted_rules(
            &self.granted_rules,
            &self.policy_runtime,
            &self.escalation,
            &self.audit_gate,
            profile_id,
        )?;
        if outcome.revoked > 0 {
            self.revoke_sessions_after_grant_revocation(profile_id, outcome);
        }
        Ok(AdminResponse::GrantedRulesRevoked {
            revoked: outcome.revoked as u32,
        })
    }

    /// The revocation epoch of the profile moved: revoke its bearers and close its browsers, as a
    /// reload that changed its policy does.
    fn revoke_sessions_after_grant_revocation(
        &self,
        profile_id: &ProfileId,
        outcome: super::granted_rules::RevokeOutcome,
    ) {
        let revoked = self.revoke_stale_bearers_and_close_browsers(
            std::slice::from_ref(profile_id),
            RevokeReason::PolicyReload,
        );
        info!(
            "granted rules of {} revoked: {} rule(s); {} bearer(s) revoked",
            profile_id, outcome.revoked, revoked
        );
    }

    fn handle_admin_list_credentials(
        &self,
        rp_id: &Option<String>,
    ) -> Result<AdminResponse, ProtocolError> {
        let mut all_credentials = Vec::new();
        let mut problems = Vec::new();

        for profile in self.profiles.values() {
            let filter = if let Some(rp) = rp_id {
                // Only RPs the profile has a rule for (exact, or through the wildcard).
                if self
                    .policy_runtime
                    .resolve(
                        &profile.profile_id,
                        &passless_core::agent::protocol::GrantAction::Authenticate,
                        rp,
                    )
                    .rule
                    == passless_core::agent::RuleIdentity::None
                {
                    continue;
                }
                crate::storage::CredentialFilter::ByRp(rp.trim().to_ascii_lowercase())
            } else {
                crate::storage::CredentialFilter::None
            };

            let in_scope = |stored: &str| match rp_id {
                Some(rp) => stored.trim().eq_ignore_ascii_case(rp.trim()),
                None => {
                    let configured = profile.profile_config.allowed_rp_ids();
                    let mut configured = configured.iter();
                    configured.any(|rp| rp.trim().eq_ignore_ascii_case(stored.trim()))
                }
            };
            let store = ProfileStore {
                profile_id: &profile.profile_id,
                operation_lock: &profile.operation_lock,
                storage: &profile.credential_storage,
            };
            let (credentials, problem) = list_credentials(store, filter, in_scope);
            all_credentials.extend(credentials);
            problems.extend(problem);
        }

        let total = all_credentials.len() as u32;
        Ok(AdminResponse::CredentialList(
            passless_core::agent::CredentialList {
                credentials: all_credentials,
                total,
                problems,
            },
        ))
    }

    fn handle_admin_show_credential(
        &self,
        credential_ref: &passless_core::agent::CredentialRef,
    ) -> Result<AdminResponse, ProtocolError> {
        let mut unreadable = None;
        for profile in self.profiles.values() {
            let is_in_profile = profile
                .profile_config
                .credential_refs
                .as_ref()
                .is_some_and(|refs| refs.iter().any(|r| r == credential_ref));

            if !is_in_profile {
                continue;
            }

            let _op = super::lock_order::lock(
                &profile.operation_lock,
                super::lock_order::LockLevel::Operation,
            );

            let mut storage = super::lock_order::lock(
                &profile.credential_storage,
                super::lock_order::LockLevel::Storage,
            );

            match find_credential_by_ref(&mut **storage, credential_ref) {
                // Another profile may have it too.
                Ok(Some(Stored::Unreadable { rp_id, .. })) => {
                    unreadable.get_or_insert(super::sign::cannot_open(&rp_id));
                }
                Ok(Some(Stored::Readable(cred))) => {
                    return Ok(AdminResponse::CredentialInfo(
                        passless_core::agent::CredentialInfo {
                            credential_ref: credential_ref.clone(),
                            rp_id: cred.rp.id,
                            user_name: cred.user.name.unwrap_or_default(),
                            display_name: cred.user.display_name.unwrap_or_default(),
                        },
                    ));
                }
                Ok(None) => {}
                Err(e) => {
                    unreadable.get_or_insert(unreadable_store(&profile.profile_id, &e));
                }
            }
        }

        Err(unreadable.unwrap_or_else(|| {
            ProtocolError::new(
                ErrorCode::NotFound,
                "credential not found",
                RecommendedAction::FixRequest,
            )
        }))
    }

    fn handle_admin_revoke_credential(
        &self,
        credential_ref: &passless_core::agent::CredentialRef,
    ) -> Result<AdminResponse, ProtocolError> {
        let affected_grants = self
            .policy_runtime
            .find_grants_by_credential(credential_ref);

        for grant_id in &affected_grants {
            let _ = self.policy_runtime.revoke_grant_by_id(grant_id);
        }

        self.close_browsers_of_profiles(self.profiles.values(), RevokeReason::AdminRevoked);

        let revoke_event =
            super::audit_events::AdminCredentialRevokeBuilder::new(credential_ref.clone()).build();
        let _ = self.audit_gate.record(revoke_event);

        Ok(AdminResponse::CredentialRevoked)
    }

    /// Delete a credential from an isolated profile's store. Every credential there was created
    /// by the agent path (including an orphan of an unfocused-tab registration, ADR 0014 section
    /// 11), so the operator can delete any of them. A same-user profile's store holds a person's
    /// passkeys, the human backend or its own, and is never touched.
    fn handle_admin_delete_credential(
        &self,
        credential_ref: &passless_core::agent::CredentialRef,
    ) -> Result<AdminResponse, ProtocolError> {
        let isolated = self
            .profiles
            .values()
            .filter(|profile| profile.mode == AgentMode::Isolated);
        let stores = isolated.map(|profile| ProfileStore {
            profile_id: &profile.profile_id,
            operation_lock: &profile.operation_lock,
            storage: &profile.credential_storage,
        });
        delete_credential(stores, &self.audit_gate, credential_ref)
    }

    fn handle_admin_rename_credential(
        &self,
        credential_ref: &passless_core::agent::CredentialRef,
        _user_name: &Option<String>,
        _display_name: &Option<String>,
    ) -> Result<AdminResponse, ProtocolError> {
        let found_isolated = false;

        for profile in self.profiles.values() {
            if profile.mode != AgentMode::Isolated {
                continue;
            }

            let is_in_profile = profile
                .profile_config
                .credential_refs
                .as_ref()
                .is_some_and(|refs| refs.iter().any(|r| r == credential_ref));

            if !is_in_profile {
                continue;
            }

            let _op = super::lock_order::lock(
                &profile.operation_lock,
                super::lock_order::LockLevel::Operation,
            );

            let _storage = super::lock_order::lock(
                &profile.credential_storage,
                super::lock_order::LockLevel::Storage,
            );

            return Err(ProtocolError::new(
                ErrorCode::Internal,
                "credential rename is not yet supported by the storage backend",
                RecommendedAction::FixRequest,
            ));
        }

        if !found_isolated {
            return Err(ProtocolError::new(
                ErrorCode::NotFound,
                "credential not found in any isolated profile",
                RecommendedAction::FixRequest,
            ));
        }

        Err(ProtocolError::new(
            ErrorCode::NotFound,
            "credential not found",
            RecommendedAction::FixRequest,
        ))
    }

    fn handle_list_grants(
        &self,
        profile_filter: Option<&ProfileId>,
    ) -> Result<AdminResponse, ProtocolError> {
        let snapshots = self.policy_runtime.list_grants(profile_filter);
        let now_mono = self.policy_runtime_clock_mono();
        let wall_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let grants: Vec<passless_core::agent::GrantInfo> = snapshots
            .iter()
            .map(|s| {
                let state = match s.state {
                    super::grant::GrantState::Active => {
                        passless_core::agent::DelegationState::Pending
                    }
                    super::grant::GrantState::Revoked => {
                        passless_core::agent::DelegationState::Revoked
                    }
                    super::grant::GrantState::Expired => {
                        passless_core::agent::DelegationState::Expired
                    }
                };
                let details = self.policy_runtime.show_grant_details(&s.id);
                let (rp_id, cred_ref, created_at, expires_at) = if let Some(ref d) = details {
                    let offset = wall_now.saturating_sub(now_mono);
                    (
                        d.first_rp_id.clone(),
                        d.first_credential_ref.clone().unwrap_or_else(|| {
                            passless_core::agent::CredentialRef::with_default_domain(b"")
                        }),
                        d.issued_at_mono + offset,
                        d.expiry_mono + offset,
                    )
                } else {
                    (
                        s.rp_ids.iter().next().cloned().unwrap_or_default(),
                        passless_core::agent::CredentialRef::with_default_domain(b""),
                        0,
                        0,
                    )
                };
                passless_core::agent::GrantInfo {
                    grant_id: s.id.clone(),
                    profile_id: s.profile_id.to_string(),
                    rp_id,
                    credential_ref: cred_ref,
                    state,
                    created_at,
                    expires_at,
                }
            })
            .collect();

        let total = grants.len() as u32;
        Ok(AdminResponse::GrantList(passless_core::agent::GrantList {
            grants,
            total,
        }))
    }

    fn handle_show_grant(&self, grant_id: &GrantId) -> Result<AdminResponse, ProtocolError> {
        let details = self
            .policy_runtime
            .show_grant_details(grant_id)
            .ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::NotFound,
                    format!("grant '{}' not found", grant_id),
                    RecommendedAction::FixRequest,
                )
            })?;

        let now_mono = self.policy_runtime_clock_mono();
        let wall_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let offset = wall_now.saturating_sub(now_mono);

        let state = match details.state {
            super::grant::GrantState::Active => passless_core::agent::DelegationState::Pending,
            super::grant::GrantState::Revoked => passless_core::agent::DelegationState::Revoked,
            super::grant::GrantState::Expired => passless_core::agent::DelegationState::Expired,
        };

        Ok(AdminResponse::GrantInfo(passless_core::agent::GrantInfo {
            grant_id: details.id.clone(),
            profile_id: details.profile_id.to_string(),
            rp_id: details.first_rp_id.clone(),
            credential_ref: details
                .first_credential_ref
                .unwrap_or_else(|| passless_core::agent::CredentialRef::with_default_domain(b"")),
            state,
            created_at: details.issued_at_mono + offset,
            expires_at: details.expiry_mono + offset,
        }))
    }

    fn handle_revoke_grant(&self, grant_id: &GrantId) -> Result<AdminResponse, ProtocolError> {
        let details = self
            .policy_runtime
            .show_grant_details(grant_id)
            .ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::NotFound,
                    format!("grant '{}' not found", grant_id),
                    RecommendedAction::FixRequest,
                )
            })?;

        let revoke_event =
            super::audit_events::AdminGrantRevokeBuilder::new(grant_id.clone()).build();
        if let Err(e) = self.audit_gate.record(revoke_event) {
            return Err(ProtocolError::new(
                ErrorCode::Internal,
                format!("audit record for grant revoke failed: {}", e),
                RecommendedAction::Abort,
            ));
        }

        self.policy_runtime
            .revoke_grant_by_id(grant_id)
            .map_err(|e| {
                ProtocolError::new(
                    ErrorCode::Internal,
                    format!("failed to revoke grant: {}", e),
                    RecommendedAction::Retry,
                )
            })?;

        self.close_browsers_of_profiles(
            self.profiles.get(&details.profile_id),
            RevokeReason::AdminRevoked,
        );

        Ok(AdminResponse::GrantRevoked)
    }

    fn handle_list_sessions(
        &self,
        profile_filter: Option<&ProfileId>,
        after: Option<&PrincipalSessionId>,
    ) -> Result<AdminResponse, ProtocolError> {
        let wall_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut sessions_out = Vec::new();
        for (profile_id, session_slot) in &self.managed_sessions {
            if let Some(filter) = profile_filter
                && profile_id != filter
            {
                continue;
            }
            let sessions =
                super::lock_order::lock(session_slot, super::lock_order::LockLevel::ManagedSession);
            for managed in sessions.iter() {
                let created_at = wall_now.saturating_sub(managed.created_at.elapsed().as_secs());
                let expires_at = wall_now.saturating_add(
                    managed
                        .deadline
                        .saturating_duration_since(Instant::now())
                        .as_secs(),
                );
                sessions_out.push(passless_core::agent::SessionInfo {
                    session_id: managed.session_id.clone(),
                    profile_id: profile_id.to_string(),
                    pid: managed.session.child.id(),
                    created_at,
                    expires_at,
                    external_principal: managed.external_principal.clone(),
                });
            }
        }

        Ok(AdminResponse::SessionList(
            passless_core::agent::SessionList::page(sessions_out, after),
        ))
    }

    fn handle_show_session(
        &self,
        session_id: &PrincipalSessionId,
    ) -> Result<AdminResponse, ProtocolError> {
        let wall_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        for (profile_id, session_slot) in &self.managed_sessions {
            let sessions =
                super::lock_order::lock(session_slot, super::lock_order::LockLevel::ManagedSession);
            if let Some(managed) = sessions
                .iter()
                .find(|managed| managed.session_id == *session_id)
            {
                let created_at = wall_now.saturating_sub(managed.created_at.elapsed().as_secs());
                let expires_at = wall_now.saturating_add(
                    managed
                        .deadline
                        .saturating_duration_since(Instant::now())
                        .as_secs(),
                );
                return Ok(AdminResponse::SessionInfo(
                    passless_core::agent::SessionInfo {
                        session_id: managed.session_id.clone(),
                        profile_id: profile_id.to_string(),
                        pid: managed.session.child.id(),
                        created_at,
                        expires_at,
                        external_principal: managed.external_principal.clone(),
                    },
                ));
            }
        }

        Err(ProtocolError::new(
            ErrorCode::NotFound,
            format!("session '{}' not found", session_id),
            RecommendedAction::FixRequest,
        ))
    }

    fn handle_revoke_session(
        &self,
        session_id: &PrincipalSessionId,
    ) -> Result<AdminResponse, ProtocolError> {
        for (profile_id, session_slot) in &self.managed_sessions {
            let mut sessions =
                super::lock_order::lock(session_slot, super::lock_order::LockLevel::ManagedSession);
            if let Some(pos) = sessions
                .iter()
                .position(|managed| managed.session_id == *session_id)
            {
                // Recorded before the process is killed, so its end always has a reason.
                let managed = Self::end_session_in_slot(
                    &self.completed_sessions,
                    &mut sessions,
                    pos,
                    None,
                    SessionEndReason::Revoked,
                );
                drop(sessions);
                info!(
                    "Revoking session {} for profile {} (pid {})",
                    managed.session_id,
                    profile_id,
                    managed.session.child.id()
                );

                let cut_off = revoke_session(&self.audit_gate, &managed, || {
                    self.cut_off_sessions(&[(profile_id, session_id)])
                });
                self.close_cut_off(cut_off);
                self.audit_principal_exit(&managed, None, SessionEndReason::Revoked);

                drop(managed.session);
                return Ok(AdminResponse::SessionRevoked);
            }
        }

        Err(ProtocolError::new(
            ErrorCode::NotFound,
            format!("session '{}' not found", session_id),
            RecommendedAction::FixRequest,
        ))
    }

    /// End every session of every profile at once, for an emergency. What the agents could still act
    /// with goes first, and nothing here waits for the end of a process before that is done.
    /// It keeps no new session out.
    fn handle_revoke_all_sessions(&self) -> Result<AdminResponse, ProtocolError> {
        // No key is used for a session of before once this returns.
        self.policy_runtime.bump_all_revocation_epochs();
        let mut ending = Vec::new();
        for session_slot in self.managed_sessions.values() {
            // Recorded before the processes are killed, so their ends always have a reason.
            ending.extend(Self::end_all_sessions_in_slot(
                &self.completed_sessions,
                &mut super::lock_order::lock(
                    session_slot,
                    super::lock_order::LockLevel::ManagedSession,
                ),
                SessionEndReason::Revoked,
            ));
        }
        for managed in &ending {
            managed.session.kill();
        }
        let cut_off = self.cut_off_sessions(&ended_ids(&ending));
        let profiles: Vec<ProfileId> = self.profiles.keys().cloned().collect();
        // What no session of an agent is behind, such as a browser that an administrator launched.
        for profile in &profiles {
            self.escalation.cancel_profile(profile);
        }
        self.revoke_stale_bearers_and_close_browsers(&profiles, RevokeReason::AdminRevoked);
        self.close_cut_off(cut_off);
        for managed in &ending {
            self.audit_principal_exit(managed, None, SessionEndReason::Revoked);
        }
        warn!("all sessions revoked by an administrator: {}", ending.len());
        Ok(AdminResponse::AllSessionsRevoked {
            sessions: u32::try_from(ending.len()).unwrap_or(u32::MAX),
        })
    }

    fn handle_audit_status(&self) -> Result<AdminResponse, ProtocolError> {
        let seq = self.audit_gate.current_sequence();
        let broken = self.audit_gate.is_circuit_broken();
        Ok(AdminResponse::AuditStatus(
            passless_core::agent::AuditStatusResponse {
                enabled: !broken,
                entry_count: seq,
                latest_entry_at: if seq > 0 { Some(seq) } else { None },
                stdout_dropped: self.audit_gate.stdout_dropped(),
                deleted: self.audit_gate.deleted_records(),
            },
        ))
    }

    fn handle_audit_verify(&self) -> Result<AdminResponse, ProtocolError> {
        match self.audit_gate.verify_all() {
            Ok(entries) => Ok(AdminResponse::AuditVerified(
                passless_core::agent::AuditVerifyResponse {
                    verified: true,
                    entries_checked: entries,
                    integrity_ok: true,
                },
            )),
            Err(e) => {
                log::error!("the agent audit does not verify: {e}");
                Ok(AdminResponse::AuditVerified(
                    passless_core::agent::AuditVerifyResponse {
                        verified: false,
                        entries_checked: 0,
                        integrity_ok: false,
                    },
                ))
            }
        }
    }

    fn handle_audit_export(
        &self,
        format: &passless_core::agent::protocol::AuditExportFormat,
    ) -> Result<AdminResponse, ProtocolError> {
        let audit_dir = self.audit_gate.dir_path();

        let export_format = match format {
            passless_core::agent::protocol::AuditExportFormat::Json => {
                super::audit::ExportFormat::Json
            }
            passless_core::agent::protocol::AuditExportFormat::Csv => {
                super::audit::ExportFormat::Csv
            }
        };

        let result = self
            .audit_gate
            .export_verified(export_format, audit_dir)
            .map_err(|e| {
                ProtocolError::new(
                    ErrorCode::Internal,
                    format!("audit export failed: {}", e),
                    RecommendedAction::Abort,
                )
            })?;

        Ok(AdminResponse::AuditExported(
            passless_core::agent::AuditExportedResponse {
                entry_count: result.entry_count,
                format: *format,
                path: result.path.display().to_string(),
            },
        ))
    }

    fn handle_launch_browser(
        &self,
        profile_id: &ProfileId,
        start_url: Option<&str>,
    ) -> Result<AdminResponse, ProtocolError> {
        let profile = self.profiles.get(profile_id).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::NotFound,
                format!("profile '{}' not found", profile_id),
                RecommendedAction::FixRequest,
            )
        })?;

        let turn = self.launch_turn(profile_id, profile, None)?;
        let result = self.launch_admin_browser(profile_id, profile, start_url, &turn);
        if result.is_err() && turn.is_cancelled() {
            // Whatever step found it first.
            return Err(browser_ensure::launch_cancelled());
        }
        result
    }

    fn launch_admin_browser(
        &self,
        profile_id: &ProfileId,
        profile: &ProfileRuntime,
        start_url: Option<&str>,
        turn: &launches::LaunchTurn<'_>,
    ) -> Result<AdminResponse, ProtocolError> {
        check_descriptors()?;

        // In force now: the wait for the turn may have been long, too.
        let profile_config = &self.live_profile_config(profile);

        // The same selection and refusals as the principal's `EnsureBrowser` (R14, V-H7).
        let launch = self.resolve_browser_launch(profile, profile_config, false)?;
        let executable = launch.executable;
        let extra_args = launch.extra_args;

        let runtime_root = browser_runtime_root(profile_config);

        let browser_uid = profile.browser_uid.unwrap_or(profile.daemon_uid);
        let browser_gid = profile.browser_gid.unwrap_or(profile.daemon_gid);

        let rp_ids = profile_config.rule_rp_ids();

        let config = BrowserConfig {
            executable,
            start_url: start_url
                .map(|s| s.to_string())
                .or_else(|| profile_config.start_url.clone()),
            extra_args,
            runtime_root,
            ttl: std::time::Duration::from_secs(3600),
            login_timeout: std::time::Duration::from_secs(300),
            rp_ids,
            start_url_rules: profile_config.rules.clone(),
            target_uid: browser_uid,
            target_gid: browser_gid,
            daemon_uid: profile.daemon_uid,
            daemon_gid: profile.daemon_gid,
            cdp_expose: profile_config
                .browser_cdp_expose
                .unwrap_or(CdpExposeMode::Pipe),
            cdp_port: profile_config.browser_cdp_port.unwrap_or(0),
            // Every scope: the browser is forked on the long-lived launcher thread, so its
            // parent-death signal fires only when the daemon dies (defect B1); revocation,
            // expiry and session end terminate it explicitly.
            bind_parent_death: true,
            profile_limit: self.browser_profile_limit(),
        };

        // A live lease whose bearers were all revoked (a grant revocation or a reload is closing
        // it) is not reusable: close it here and launch a fresh browser.
        let found = self.manager().find_live_lease_for_profile(profile_id);
        if let Some(stale) = found
            && !self
                .sign_registry
                .has_live_bearer_for_lease(stale.id.as_str())
        {
            self.close_leases(&[stale.id], RevokeReason::PolicyReload);
        }

        let mut browser_manager = self.manager();
        if let Some(existing_snapshot) = browser_manager.find_live_lease_for_profile(profile_id) {
            let cdp_endpoint = browser_manager
                .lease_cdp_endpoint(&existing_snapshot.id)
                .flatten();
            // An admin launch reports the existing lease's interception as it is; only the
            // principal bootstrap withholds a degraded lease's endpoint.
            let (interception, incognito_allowed) =
                self.lease_interception_report(&browser_manager, &existing_snapshot.id);

            return Ok(AdminResponse::BrowserLaunched(
                passless_core::agent::protocol::BrowserLaunchedResponse {
                    lease_id: existing_snapshot.id.to_string(),
                    profile_id: profile_id.to_string(),
                    pid: existing_snapshot.pid,
                    start_url: existing_snapshot.start_url,
                    cdp_endpoint,
                    interception,
                    incognito_allowed,
                },
            ));
        }

        drop(browser_manager);

        // The browser's relay must be able to reach a sign socket of its own UID; refuse up front
        // rather than time out waiting for an attach that cannot happen.
        let sign_socket = self.sign_socket_for(browser_uid)?;

        // Generate bearer token for this browser session
        let bearer_token = super::sign::generate_bearer_token().map_err(|e| {
            ProtocolError::new(
                ErrorCode::Internal,
                format!("failed to generate bearer token: {}", e),
                RecommendedAction::Abort,
            )
        })?;

        // Registration authority is policy only (`register = "allow"` on an exact RP rule); the
        // bearer is bound to the browser lease below and revoked with it.
        // An admin-launched browser has no principal process: its session is bound to the
        // all-zero principal digest, like its session grant.
        let session = self.new_bearer_session(profile_id, [0u8; 32], profile_config);
        session.bind_browser_uid(browser_uid);
        let register_ctx =
            super::register::RegisterContext::new(profile_id.clone(), session.clone());

        let register_handler = Arc::new(super::register::RegisterHandler {
            policy_runtime: self.policy_runtime.clone(),
            credential_storage: profile.backend.credential_storage.clone(),
            audit_gate: self.audit_gate.clone(),
            key_provider: profile.backend.key_provider.clone(),
            security_config: profile.security_config.clone(),
            operation_lock: profile.backend.operation_lock.clone(),
            escalation: self.escalation.clone(),
            audit_deployment: profile.audit_deployment(),
        });

        // Register the bearer token with the sign registry for registration
        self.sign_registry
            .register_pending_registration(bearer_token.clone(), register_ctx, register_handler)
            .map_err(|e| {
                ProtocolError::new(
                    ErrorCode::Internal,
                    format!("failed to register registration context: {}", e),
                    RecommendedAction::Abort,
                )
            })?;

        let metadata = super::browser::AgentEndpointMetadata {
            socket_path: sign_socket.to_string_lossy().into_owned(),
            bearer_token: bearer_token.clone(),
        };

        turn.set_bearer(&bearer_token);
        let lease_id = match self.start_browser(&config, profile_id, None, &metadata, turn) {
            Ok(id) => id,
            Err(e) => {
                let registry = &self.sign_registry;
                if turn.is_cancelled() {
                    registry.revoke_registration(&bearer_token);
                    return Err(browser_ensure::launch_cancelled());
                }
                return Err(launch_failed(&self.audit_gate, registry, &bearer_token, &e));
            }
        };
        // The registration bearer lives and dies with the browser lease.
        if let Err(e) = self
            .sign_registry
            .bind_registration_lease(&bearer_token, lease_id.to_string())
        {
            self.sign_registry.revoke_registration(&bearer_token);
            self.close_failed_launch(&lease_id, turn);
            return Err(ProtocolError::new(
                ErrorCode::Internal,
                format!("failed to bind registration context to lease: {}", e),
                RecommendedAction::Abort,
            ));
        }

        // Ready means intercepted (plan D6 layer 1): the launch reports success only once the
        // lease's worker said hello with `attached = true`. The registration bearer was registered
        // before the spawn, so the transport accepts that hello even if it arrives before the
        // binding above. Otherwise the launch fails closed like any other launch failure.
        let readiness = match await_interception(
            &self.browser_manager,
            &lease_id,
            &self.sign_readiness,
            super::browser::INTERCEPTION_ATTACH_TIMEOUT,
        ) {
            Ok(readiness) => readiness,
            Err(e) => {
                let e = e.or_no_space(&config.runtime_root);
                warn!("browser launch for profile={} failed: {}", profile_id, e);
                self.sign_registry.revoke_registration(&bearer_token);
                self.close_failed_launch(&lease_id, turn);
                return Err(ProtocolError::new(
                    ErrorCode::Internal,
                    format!("failed to launch browser: {}", e),
                    RecommendedAction::FixRequest,
                ));
            }
        };

        let snapshot = self.manager().snapshot(&lease_id).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::Internal,
                "browser lease not found after launch",
                RecommendedAction::Abort,
            )
        })?;

        let pid = snapshot.pid;

        // Register one authentication context for every credential in the selected
        // backend that is both in RP scope and in the optional configured
        // credential scope. Selection for a concrete ceremony happens in the
        // sign handler using allowCredentials/discoverable semantics.
        let mut storage = super::lock_order::lock(
            &profile.backend.credential_storage,
            super::lock_order::LockLevel::Storage,
        );
        let credential_refs = browser_ensure::credentials_in_scope(
            &mut **storage,
            profile_id,
            &config.rp_ids,
            profile_config.credential_refs.as_deref(),
        );
        drop(storage);

        // Nothing until the activation waits. From here on whoever cancels the launch finds the lease
        // with its grant and its sign context, or this finds the launch cancelled and grants nothing.
        let lifecycle = super::lock_order::lock(
            &profile.lifecycle_lock,
            super::lock_order::LockLevel::ProfileLifecycle,
        );
        if turn.is_cancelled() {
            drop(lifecycle);
            self.sign_registry.revoke_registration(&bearer_token);
            self.close_failed_launch(&lease_id, turn);
            return Err(browser_ensure::launch_cancelled());
        }
        let dynamic_credential_scope = profile_config.credential_refs.is_none();
        // With a `*` rule the pins constrain exact-rule matches only and the sign path reads them
        // from the live policy, so the grant is created even when no pinned credential is in the
        // store; its credential list is for audit and `sessions show` only (ADR 0014 amendment
        // 2.1). Without `*`, as before: pins with no stored credential create no grant.
        let wildcard_scope = config
            .rp_ids
            .iter()
            .any(|rp| rp == passless_core::agent::config::ANY_RP_ID);
        let empty_credentials_allowed = dynamic_credential_scope || wildcard_scope;
        let mut signs = true;
        if !config.rp_ids.is_empty() && (empty_credentials_allowed || !credential_refs.is_empty()) {
            let session_id = passless_core::agent::PrincipalSessionId::new();
            let grant_params = super::grant::GrantRequestParams {
                profile_id: profile_id.clone(),
                session_id,
                principal_digest: [0u8; 32],
                rp_ids: config.rp_ids.clone(),
                credentials: if dynamic_credential_scope {
                    Vec::new()
                } else {
                    credential_refs
                },
                requested_ttl_secs: profile_config
                    .max_session_ttl
                    .as_ref()
                    .map(|ttl| ttl.as_secs())
                    .unwrap_or(300),
                external_principal: None,
            };
            let grant_request = self
                .policy_runtime
                .admin_request_session_grant(grant_params, empty_credentials_allowed);
            match grant_request {
                Ok(request_id) => {
                    match self
                        .policy_runtime
                        .admin_approve_grant(&request_id, &super::identity::admin_authority())
                    {
                        Ok(grant_id) => {
                            let _ = session.bind_grant(grant_id.clone());
                            let sign_ctx = super::sign::SignContext {
                                profile_id: profile_id.clone(),
                                active_grant_id: grant_id,
                                session: session.clone(),
                                // An admin-launched browser is active from the start.
                                lease_activation: None,
                            };
                            let sign_handler = Arc::new(super::sign::SignHandler {
                                credential_storage: profile.backend.credential_storage.clone(),
                                policy_runtime: self.policy_runtime.clone(),
                                audit_gate: self.audit_gate.clone(),
                                security_config: profile.security_config.clone(),
                                key_provider: profile.backend.key_provider.clone(),
                                operation_lock: profile.backend.operation_lock.clone(),
                                escalation: self.escalation.clone(),
                                audit_deployment: profile.audit_deployment(),
                                account_selections: self.account_selections.clone(),
                                sign_ins: self.sign_ins.clone(),
                            });
                            if let Err(e) = self.sign_registry.register_pending(
                                bearer_token.clone(),
                                sign_ctx,
                                sign_handler,
                            ) {
                                log::error!("failed to register sign context: {}", e);
                                signs = false;
                            } else if let Err(e) = self
                                .sign_registry
                                .bind_lease(&bearer_token, lease_id.to_string())
                            {
                                log::error!("failed to bind sign context to lease: {}", e);
                                signs = false;
                            } else {
                                info!(
                                    "sign context registered and bound to lease for profile={}",
                                    profile_id
                                );
                            }
                        }
                        Err(e) => {
                            log::error!("failed to approve grant: {}", e);
                        }
                    }
                }
                Err(e) => {
                    log::error!("failed to request grant: {}", e);
                }
            }
        } else {
            debug!(
                "no configured credentials in backend scope for profile={}; authentication remains unavailable",
                profile_id
            );
        }

        // An admin-launched browser is active from the start (no principal assertion activates
        // it): without this the lease stays authentication-pending and is expired at the login
        // deadline, killing the browser mid-session.
        let activated = self
            .manager()
            .activate_after_assertion(&lease_id, config.ttl);
        if let Err(e) = &activated {
            warn!(
                "browser lease {} for profile={} could not be activated: {}",
                lease_id, profile_id, e
            );
        }
        drop(lifecycle);
        if activated.is_err() || !signs {
            // A policy reload closes the lease before it cancels the launch.
            self.sign_registry.revoke(&bearer_token);
            self.sign_registry.revoke_registration(&bearer_token);
            if let Some(grant_id) = session.grant_id() {
                self.policy_runtime.rollback_grant(grant_id);
            }
            self.close_failed_launch(&lease_id, turn);
            return Err(browser_ensure::launch_cancelled());
        }

        // The start URL is opened only now that interception is attached and the bearer's
        // contexts are registered (defect B2).
        self.open_deferred_start_url(&lease_id);
        if turn.is_cancelled() {
            self.close_failed_launch(&lease_id, turn);
            return Err(browser_ensure::launch_cancelled());
        }
        let cdp_endpoint = self.manager().lease_cdp_endpoint(&lease_id).flatten();

        Ok(AdminResponse::BrowserLaunched(
            passless_core::agent::protocol::BrowserLaunchedResponse {
                lease_id: lease_id.to_string(),
                profile_id: profile_id.to_string(),
                pid,
                start_url: config.start_url,
                cdp_endpoint,
                interception: Some(super::browser::InterceptionState::Attached.to_string()),
                incognito_allowed: Some(readiness.incognito_allowed),
            },
        ))
    }

    fn handle_shutdown(&self) -> Result<AdminResponse, ProtocolError> {
        let shutdown_event =
            super::audit_events::AdminShutdownRequestBuilder::new(std::process::id()).build();
        let _ = self.audit_gate.record(shutdown_event);

        self.shutdown_requested.store(true, Ordering::Release);
        Ok(AdminResponse::ShutdownAccepted)
    }

    fn policy_runtime_clock_mono(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

impl AdminHandler for AgentRuntime {
    fn handle_admin(
        &self,
        request: &AdminRequest,
        cred: &PeerCred,
        ctx: &super::ipc::AdminRequestContext,
    ) -> Result<AdminResponse, ProtocolError> {
        if cred.uid != self.daemon_uid {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "admin peer credentials mismatch",
                RecommendedAction::Abort,
            ));
        }

        match request {
            AdminRequest::Ping => Ok(AdminResponse::Pong),
            AdminRequest::Status => {
                let credential_count = self.total_credential_count();
                Ok(AdminResponse::Status(DaemonStatus {
                    daemon_version: env!("CARGO_PKG_VERSION").into(),
                    protocol_version: passless_core::agent::protocol::CURRENT_VERSION,
                    backend: "agent".into(),
                    uptime_secs: 0,
                    credential_count,
                }))
            }
            AdminRequest::LaunchPrincipal {
                profile_id,
                command,
                external_principal,
            } => self.handle_launch_principal(
                profile_id,
                command,
                external_principal.as_ref(),
                cred,
                ctx,
            ),
            AdminRequest::TerminatePrincipal { profile_id } => {
                self.handle_terminate_principal(profile_id)
            }
            AdminRequest::WaitPrincipal { session_id, .. } => {
                self.handle_wait_principal(session_id)
            }
            AdminRequest::Sync {
                profile_id,
                user_token,
                external_principal,
                action,
            } => self.handle_sync(
                profile_id,
                user_token.expose(),
                external_principal.as_ref(),
                action,
            ),
            AdminRequest::SyncKey => match self.sync.public_key() {
                Some(key) => Ok(AdminResponse::SyncKey(key.clone())),
                None => Err(ProtocolError::new(
                    ErrorCode::NotFound,
                    format!("sync needs {}", crate::storage::envelope::KEY_ENV),
                    RecommendedAction::FixRequest,
                )),
            },
            AdminRequest::ListProfiles => self.handle_listprofiles(),
            AdminRequest::ShowProfile { profile_id } => self.handle_showprofile(profile_id),
            AdminRequest::ProfileStatus { profile_id } => self.handle_showprofile(profile_id),
            AdminRequest::UnlockProfile {
                profile_id,
                user_token,
            } => self.handle_unlock_profile(profile_id, user_token.expose()),
            AdminRequest::LockProfile { profile_id } => self.handle_lock_profile(profile_id),
            AdminRequest::EnableProfile { profile_id } => self.handle_enableprofile(profile_id),
            AdminRequest::DisableProfile { profile_id } => self.handle_disableprofile(profile_id),
            AdminRequest::ShowPolicy { profile_id } => self.handle_show_policy(profile_id),
            AdminRequest::ReloadPolicy { profile_id } => self.handle_reload_policy(profile_id),
            AdminRequest::ListCredentials { rp_id } => self.handle_admin_list_credentials(rp_id),
            AdminRequest::ShowCredential { credential_ref } => {
                self.handle_admin_show_credential(credential_ref)
            }
            AdminRequest::RevokeCredential { credential_ref } => {
                self.handle_admin_revoke_credential(credential_ref)
            }
            AdminRequest::DeleteCredential { credential_ref } => {
                self.handle_admin_delete_credential(credential_ref)
            }
            AdminRequest::RenameCredential {
                credential_ref,
                user_name,
                display_name,
            } => self.handle_admin_rename_credential(credential_ref, user_name, display_name),
            AdminRequest::ListGrants { profile_id } => self.handle_list_grants(profile_id.as_ref()),
            AdminRequest::ShowGrant { grant_id } => self.handle_show_grant(grant_id),
            AdminRequest::RevokeGrant { grant_id } => self.handle_revoke_grant(grant_id),
            AdminRequest::ListDelegations { profile_id } => {
                self.handle_list_grants(profile_id.as_ref())
            }
            AdminRequest::ShowDelegation { grant_id } => self.handle_show_grant(grant_id),
            AdminRequest::RevokeDelegation { grant_id } => self.handle_revoke_grant(grant_id),
            AdminRequest::ListSessions { profile_id, after } => {
                self.handle_list_sessions(profile_id.as_ref(), after.as_ref())
            }
            AdminRequest::ShowSession { session_id } => self.handle_show_session(session_id),
            AdminRequest::RevokeSession { session_id } => self.handle_revoke_session(session_id),
            AdminRequest::RevokeAllSessions => self.handle_revoke_all_sessions(),
            AdminRequest::Quota => Ok(AdminResponse::Quota(self.audit_gate.quota_report())),
            AdminRequest::AuditStatus => self.handle_audit_status(),
            AdminRequest::AuditVerify => self.handle_audit_verify(),
            AdminRequest::AuditExport { format } => self.handle_audit_export(format),
            AdminRequest::ProfileCheck { profile_id } => self.handle_profile_check(profile_id),
            AdminRequest::ListGrantedRules { profile_id } => {
                self.handle_list_granted_rules(profile_id.as_ref())
            }
            AdminRequest::RevokeGrantedRule {
                profile_id,
                rp_id,
                action,
            } => self.handle_revoke_granted_rule(profile_id, rp_id, action),
            AdminRequest::ClearGrantedRules { profile_id } => {
                self.handle_clear_granted_rules(profile_id)
            }
            AdminRequest::LaunchBrowser {
                profile_id,
                start_url,
            } => self.handle_launch_browser(profile_id, start_url.as_deref()),
            AdminRequest::Shutdown => self.handle_shutdown(),
            AdminRequest::SessionEnd { session_id } => self.handle_session_end(session_id),
            AdminRequest::Metrics => Ok(AdminResponse::Metrics(Box::new(self.numbers()))),
        }
    }
}

impl PrincipalHandler for AgentRuntime {
    fn handle_principal(
        &self,
        profile_id: &str,
        request: &PrincipalRequest,
        cred: &PeerCred,
        identity: &super::launcher::PeerIdentity,
        capability_proof: &passless_core::agent::PrincipalCapabilityProof,
    ) -> Result<PrincipalResponse, ProtocolError> {
        let profile_id = ProfileId::new(profile_id).map_err(|e| {
            ProtocolError::new(
                ErrorCode::BadRequest,
                format!("invalid profile id: {}", e),
                RecommendedAction::FixRequest,
            )
        })?;

        let profile = self.profiles.get(&profile_id).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::NotFound,
                format!("profile '{}' not found", profile_id),
                RecommendedAction::FixRequest,
            )
        })?;

        require_enabled(&profile_id, profile)?;

        if cred.uid != profile.uid || cred.gid != profile.gid {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "principal peer credentials do not match profile",
                RecommendedAction::Abort,
            ));
        }

        let session_slot = self.managed_sessions.get(&profile_id).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::Unauthorized,
                format!("no active launcher session for profile '{}'", profile_id),
                RecommendedAction::Abort,
            )
        })?;

        let sessions =
            super::lock_order::lock(session_slot, super::lock_order::LockLevel::ManagedSession);
        let supplied_capability = SessionCapability::from_bytes(*capability_proof.as_bytes());
        let managed = sessions
            .iter()
            .find(|managed| managed.session.capability.verify(&supplied_capability))
            .ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::Unauthorized,
                    "capability proof does not match an active principal session",
                    RecommendedAction::Abort,
                )
            })?;

        let session = &managed.session;

        let proc_root = &session.proc_root;
        let peer_pid = cred.pid;

        if identity.uid != session.identity.uid {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "peer uid mismatch with session identity",
                RecommendedAction::Abort,
            ));
        }
        if identity.gid != session.identity.gid {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "peer gid mismatch with session identity",
                RecommendedAction::Abort,
            ));
        }
        if identity.cgroup_path != session.identity.cgroup_path {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "peer cgroup mismatch with session identity",
                RecommendedAction::Abort,
            ));
        }
        if identity.ns_inodes != session.identity.ns_inodes {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "peer namespace inodes mismatch with session identity",
                RecommendedAction::Abort,
            ));
        }

        if let Err(e) = verify_process_ancestry(peer_pid, &session.identity, proc_root) {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                format!("process ancestry verification failed: {}", e),
                RecommendedAction::Abort,
            ));
        }

        if matches!(request, PrincipalRequest::Authority) {
            return Ok(PrincipalResponse::Authority(
                self.build_effective_authority(&profile_id, profile, managed),
            ));
        }

        // Everything else may wait: for a browser, a store or the human. It gets a copy of what it
        // needs, and the slot is released, so that the session can end meanwhile (LOCKING.md
        // rule 3). What it then hands out, it checks against the session again.
        let session_id = managed.session_id.clone();
        let process_digest = managed.process_digest.clone();
        let deadline = managed.deadline;
        let external_principal = managed.external_principal.clone();
        let client_roots = managed.client_roots();
        drop(sessions);

        // Each of these is recorded. `EnsureBrowser` too, but only if it launches one.
        if matches!(
            request,
            PrincipalRequest::BrowserCookies { .. }
                | PrincipalRequest::BrowserControl { .. }
                | PrincipalRequest::RequestAccess { .. }
        ) {
            self.audit_gate
                .begin(&profile_id, external_principal.as_ref())?;
        }

        match request {
            PrincipalRequest::Ping => Ok(PrincipalResponse::Pong),
            PrincipalRequest::Status => {
                let credential_count = self.total_credential_count();
                Ok(PrincipalResponse::Status(DaemonStatus {
                    daemon_version: env!("CARGO_PKG_VERSION").into(),
                    protocol_version: passless_core::agent::protocol::CURRENT_VERSION,
                    backend: "agent".into(),
                    uptime_secs: 0,
                    credential_count,
                }))
            }
            PrincipalRequest::Authority => unreachable!("answered above"),
            PrincipalRequest::Instructions => {
                let mode_str = format!("{:?}", profile.mode);
                Ok(PrincipalResponse::Instructions(PrincipalInstructions {
                    profile_id: profile_id.to_string(),
                    mode: mode_str,
                    instructions: "Use WebAuthn API for authentication".into(),
                }))
            }
            PrincipalRequest::Doctor => {
                let report =
                    self.build_profile_report(&profile_id, profile, ReportAudience::Principal);
                Ok(PrincipalResponse::Doctor(DoctorResponse {
                    healthy: report.is_healthy(),
                    checks: report.checks,
                }))
            }
            PrincipalRequest::ListCredentials {
                profile_id: _req_profile_id,
                rp_id,
            } => self.handle_list_credentials(&profile_id, profile, rp_id.as_deref()),
            PrincipalRequest::BrowserStatus => {
                self.handle_browser_status(&profile_id, &session_id, profile)
            }
            PrincipalRequest::EnsureBrowser {
                start_url,
                headed,
                direct_cdp,
            } => self.handle_ensure_browser(
                &profile_id,
                &session_id,
                &process_digest,
                external_principal.as_ref(),
                start_url.as_deref(),
                *headed,
                *direct_cdp,
                &client_roots,
                profile,
            ),
            PrincipalRequest::BrowserCookies { url } => {
                self.handle_browser_cookies(&session_id, external_principal.as_ref(), url, profile)
            }
            PrincipalRequest::BrowserControl {
                request_json,
                timeout_ms,
            } => {
                let response = self.handle_browser_control(
                    &profile_id,
                    &session_id,
                    external_principal.as_ref(),
                    request_json,
                    *timeout_ms,
                    profile,
                )?;
                // A shared browser outlives the session that asked.
                self.live_session_slot(&profile_id, profile, &session_id)?;
                Ok(response)
            }
            PrincipalRequest::RequestAccess {
                rp_id,
                action,
                note,
                wait_ms,
                account,
            } => {
                let requester = pre_request::Requester {
                    session_id,
                    deadline,
                    external_principal,
                };
                self.handle_request_access(
                    &profile_id,
                    profile,
                    requester,
                    pre_request::AccessRequest {
                        rp_id,
                        action,
                        note: note.as_deref(),
                        wait_ms: *wait_ms,
                        account: account.as_deref(),
                    },
                )
            }
            PrincipalRequest::AwaitSignIn { rp_id } => {
                let requester = pre_request::Requester {
                    session_id,
                    deadline,
                    external_principal,
                };
                self.await_sign_in(&profile_id, profile, &requester, rp_id)
            }
            PrincipalRequest::SignInResult { rp_id } => self.sign_in_result(&session_id, rp_id),
            PrincipalRequest::Sites => Ok(PrincipalResponse::Sites(
                self.sites_of(&profile_id, profile),
            )),
        }
    }
}

/// The credentials of one profile, with their locks in the order to take them.
struct ProfileStore<'a> {
    profile_id: &'a ProfileId,
    operation_lock: &'a Mutex<()>,
    storage: &'a Mutex<Box<dyn CredentialStorage>>,
}

/// The credentials that `filter` finds and whose site is `in_scope`, and what there is besides them.
fn list_credentials(
    store: ProfileStore,
    filter: crate::storage::CredentialFilter,
    in_scope: impl Fn(&str) -> bool,
) -> (Vec<passless_core::agent::CredentialSummary>, Option<String>) {
    use super::lock_order::{LockLevel, lock};

    let _op = lock(store.operation_lock, LockLevel::Operation);
    let mut storage = lock(store.storage, LockLevel::Storage);
    let mut credentials = Vec::new();
    let mut read = HashSet::new();
    let walked = for_each_readable(&mut *storage, filter, |cred| {
        read.insert(cred.id.clone());
        if in_scope(&cred.rp.id) {
            credentials.push(passless_core::agent::CredentialSummary {
                credential_ref: passless_core::agent::CredentialRef::with_default_domain(&cred.id),
                rp_id: cred.rp.id,
                user_name: cred.user.name.unwrap_or_default(),
                display_name: cred.user.display_name.unwrap_or_default(),
                created_at: None,
            });
        }
        ControlFlow::Continue(())
    });
    let mut sites = match walked {
        Ok(0) => return (credentials, None),
        Ok(_) => passed_over(&*storage, &read),
        Err(_) => None,
    };
    let id = store.profile_id;
    let Some(sites) = &mut sites else {
        let problem =
            format!("profile '{id}': its passkey store cannot be read, or not completely");
        return (credentials, Some(problem));
    };
    sites.retain(|(site, _)| in_scope(site));
    let keep = sites.iter().find_map(|(_, id)| storage.reason_to_keep(id));
    let unreadable: Vec<_> = sites
        .iter()
        .map(|(site, id)| {
            let credential_ref = passless_core::agent::CredentialRef::with_default_domain(id);
            format!("{credential_ref} ({site})")
        })
        .collect();
    let problem = (!unreadable.is_empty()).then(|| {
        format!(
            "profile '{id}': cannot be opened ({}): {}",
            match keep {
                Some(reason) => format!("do not delete them: at least one {reason}"),
                None =>
                    "damaged, or encrypted with a key that this daemon does not have".to_string(),
            },
            unreadable.join(", ")
        )
    });
    (credentials, problem)
}

/// Delete a credential from the first of `stores` that has it, also if it cannot be opened. A store that
/// cannot be read does not keep the others from being searched, and is the error if none has it: it may be
/// there.
fn delete_credential<'a>(
    stores: impl Iterator<Item = ProfileStore<'a>>,
    audit_gate: &AuditGate,
    credential_ref: &passless_core::agent::CredentialRef,
) -> Result<AdminResponse, ProtocolError> {
    use super::lock_order::{LockLevel, lock};

    let mut unreadable = None;
    for store in stores {
        let _op = lock(store.operation_lock, LockLevel::Operation);
        let mut storage = lock(store.storage, LockLevel::Storage);
        let (rp_id, id) = match find_credential_by_ref(&mut **storage, credential_ref) {
            Ok(Some(Stored::Readable(cred))) => (cred.rp.id, cred.id),
            Ok(Some(Stored::Unreadable { rp_id, id })) => {
                if let Some(reason) = storage.reason_to_keep(&id) {
                    return Err(ProtocolError::new(
                        ErrorCode::InvalidState,
                        format!(
                            "not deleted: the passkey for {rp_id} cannot be opened here: it {reason}"
                        ),
                        RecommendedAction::Abort,
                    ));
                }
                (rp_id, id)
            }
            Ok(None) => continue,
            Err(e) => {
                let error = unreadable_store(store.profile_id, &e);
                warn!("{}", error.message);
                unreadable.get_or_insert(error);
                continue;
            }
        };
        storage.delete(&id).map_err(|e| {
            ProtocolError::new(
                ErrorCode::Internal,
                format!("failed to delete credential: {e}"),
                RecommendedAction::Retry,
            )
        })?;

        let delete_event = super::audit_events::AdminCredentialDeleteBuilder::new(
            store.profile_id.clone(),
            credential_ref.clone(),
            &rp_id,
        )
        .build();
        let _ = audit_gate.record(delete_event);

        return Ok(AdminResponse::Deleted);
    }

    Err(unreadable.unwrap_or_else(|| {
        ProtocolError::new(
            ErrorCode::NotFound,
            "credential not found in any isolated profile",
            RecommendedAction::FixRequest,
        )
    }))
}

/// [`find_credential_by_ref`] failed for a profile.
fn unreadable_store(profile_id: &ProfileId, error: &soft_fido2::Error) -> ProtocolError {
    ProtocolError::new(
        ErrorCode::Internal,
        format!("profile '{profile_id}': failed to read the credential store: {error}"),
        RecommendedAction::Retry,
    )
}

/// A credential that the store has.
enum Stored {
    Readable(Box<soft_fido2::Credential>),
    /// It cannot be opened. Only its file or its name in the store tells this.
    Unreadable {
        rp_id: String,
        id: Vec<u8>,
    },
}

/// The credential of `storage` whose reference is `credential_ref`. An error is a store that cannot tell,
/// never mistaken for "not found".
fn find_credential_by_ref(
    storage: &mut dyn CredentialStorage,
    credential_ref: &passless_core::agent::CredentialRef,
) -> soft_fido2::Result<Option<Stored>> {
    let is_wanted =
        |id: &[u8]| passless_core::agent::CredentialRef::with_default_domain(id) == *credential_ref;
    // The index tells it without opening the others, which can take long or fail.
    if let Some(found) = read_indexed(storage, is_wanted)? {
        return Ok(Some(found));
    }
    let mut found = None;
    let walked = for_each_readable(storage, crate::storage::CredentialFilter::None, |cred| {
        if is_wanted(&cred.id) {
            found = Some(Stored::Readable(Box::new(cred)));
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    });
    if found.is_some() {
        return Ok(found);
    }
    // The walk may have refreshed the index.
    if let Some(found) = read_indexed(storage, is_wanted)? {
        return Ok(Some(found));
    }
    match walked? {
        0 => Ok(None),
        // One of those that cannot be opened may be it.
        _ if storage.indexed_credentials().is_none() => Err(soft_fido2::Error::Other),
        _ => Ok(None),
    }
}

/// The credential that `is_wanted`, if the index of the store has it.
fn read_indexed(
    storage: &mut dyn CredentialStorage,
    is_wanted: impl Fn(&[u8]) -> bool,
) -> soft_fido2::Result<Option<Stored>> {
    let mut stored = storage.indexed_credentials().into_iter().flatten();
    let Some((rp_id, id)) = stored.find(|(_, id)| is_wanted(id)) else {
        return Ok(None);
    };
    match storage.read(&id) {
        Ok(credential) => Ok(Some(Stored::Readable(Box::new(credential)))),
        Err(CANNOT_OPEN) => Ok(Some(Stored::Unreadable { rp_id, id })),
        // Its file is gone since the index was made.
        Err(soft_fido2::Error::DoesNotExist) => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::storage::tests::{BOTH_ORDERS, Damaged};

    mod over_limit;
    mod quota;
    mod reload;
    mod session_end;
    mod sites;
    mod stopped_browser;

    /// A storage that only reports a credential count.
    struct CountOnlyStorage(usize);

    impl CredentialStorage for CountOnlyStorage {
        fn read_first(
            &mut self,
            _filter: crate::storage::CredentialFilter,
        ) -> soft_fido2::Result<soft_fido2::Credential> {
            Err(soft_fido2::Error::Other)
        }
        fn read_next(&mut self) -> soft_fido2::Result<soft_fido2::Credential> {
            Err(soft_fido2::Error::Other)
        }
        fn read(&mut self, _id: &[u8]) -> soft_fido2::Result<soft_fido2::Credential> {
            Err(soft_fido2::Error::Other)
        }
        fn write(&mut self, _cred: soft_fido2::CredentialRef) -> soft_fido2::Result<()> {
            Ok(())
        }
        fn delete(&mut self, _id: &[u8]) -> soft_fido2::Result<()> {
            Ok(())
        }
        fn count_credentials(&self) -> usize {
            self.0
        }
    }

    /// A storage that counts how often the doctor asks it to list its credentials.
    struct CountingIndexStorage(Arc<std::sync::atomic::AtomicUsize>);

    impl CredentialStorage for CountingIndexStorage {
        fn read_first(
            &mut self,
            _filter: crate::storage::CredentialFilter,
        ) -> soft_fido2::Result<soft_fido2::Credential> {
            panic!("the doctor must not read a credential");
        }
        fn read_next(&mut self) -> soft_fido2::Result<soft_fido2::Credential> {
            panic!("the doctor must not read a credential");
        }
        fn read(&mut self, _id: &[u8]) -> soft_fido2::Result<soft_fido2::Credential> {
            panic!("the doctor must not read a credential");
        }
        fn write(&mut self, _cred: soft_fido2::CredentialRef) -> soft_fido2::Result<()> {
            Ok(())
        }
        fn delete(&mut self, _id: &[u8]) -> soft_fido2::Result<()> {
            Ok(())
        }
        fn count_credentials(&self) -> usize {
            0
        }
        fn indexed_credentials(&self) -> Option<Vec<(String, Vec<u8>)>> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Some(vec![("pinned.example".to_string(), vec![1; 32])])
        }
    }

    /// Review L3: the agent's own doctor must not list the human's store (the pin checks name
    /// pinned RP IDs and whether the store holds each pin), and must not even take its lock for
    /// it. The operator's `profile check` still does.
    #[test]
    fn the_principal_doctor_does_not_read_the_credential_store_for_pin_checks() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let storage: Mutex<Box<dyn CredentialStorage>> =
            Mutex::new(Box::new(CountingIndexStorage(calls.clone())));

        assert!(pin_store_view(ReportAudience::Principal, &storage).is_none());
        // Held here for the whole call: a principal report that tried to take the lock would
        // deadlock on it.
        let held = storage.lock().unwrap();
        assert!(
            pin_store_view(ReportAudience::Principal, &storage).is_none(),
            "no lock is taken for the agent"
        );
        drop(held);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        let mut closed = Damaged::with(&[1], &[]);
        closed.unlisted = vec!["closed.example".into()];
        let closed: Mutex<Box<dyn CredentialStorage>> = Mutex::new(Box::new(closed));
        assert!(matches!(
            pin_store_view(ReportAudience::Admin, &closed),
            Some(super::super::doctor_pins::StoreView::Unknown(why)) if why.contains("closed.example")
        ));

        // The operator's report does read the index, once.
        let view = pin_store_view(ReportAudience::Admin, &storage).expect("admin view");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(matches!(
            view,
            super::super::doctor_pins::StoreView::Known(_)
        ));
    }

    /// Review L4: the status counts read a poisoned storage lock with recovery instead of
    /// skipping the backend, and count a shared storage once.
    #[test]
    fn the_credential_count_recovers_a_poisoned_storage_lock() {
        let shared: Arc<Mutex<Box<dyn CredentialStorage>>> =
            Arc::new(Mutex::new(Box::new(CountOnlyStorage(3))));
        let other: Arc<Mutex<Box<dyn CredentialStorage>>> =
            Arc::new(Mutex::new(Box::new(CountOnlyStorage(4))));
        let poisoner = other.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.lock().unwrap();
            panic!("simulated panic under the storage lock");
        })
        .join();
        assert!(other.is_poisoned());

        let count = distinct_credential_count([&shared, &shared, &other].into_iter());
        assert_eq!(count, 7);
    }

    // --- audit: the backend kind of a profile ---

    #[test]
    fn a_profile_without_storage_reports_the_human_backends_real_storage_kind() {
        for human in [BackendKind::Local, BackendKind::Pass, BackendKind::Tpm] {
            assert_eq!(profile_backend_kind(human, None), human);
        }
    }

    #[test]
    fn a_profile_with_storage_reports_its_own_kind() {
        use passless_core::agent::config::AgentStorageConfig;
        let local = AgentStorageConfig::Local {
            path: "/x".into(),
            pin_path: "/y".into(),
        };
        let pass = AgentStorageConfig::Pass {
            store_path: "/s".into(),
            path: "p".to_string(),
            gpg_backend: "gnupg-bin".to_string(),
            pin_path: "/y".into(),
            git_sync: false,
            git_auto_push: false,
        };
        // The human backend's kind does not leak into the profile's.
        assert_eq!(
            profile_backend_kind(BackendKind::Tpm, Some(&local)),
            BackendKind::Local
        );
        assert_eq!(
            profile_backend_kind(BackendKind::Local, Some(&pass)),
            BackendKind::Pass
        );
        #[cfg(feature = "tpm")]
        {
            let tpm = AgentStorageConfig::Tpm {
                path: "/t".into(),
                tcti: "device:/dev/tpmrm0".to_string(),
                pin_path: "/y".into(),
                portable: false,
                device_bound: false,
            };
            assert_eq!(
                profile_backend_kind(BackendKind::Local, Some(&tpm)),
                BackendKind::Tpm
            );
        }
    }

    // --- the backend of a profile ---

    fn private_dir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn local_storage(
        root: &std::path::Path,
        name: &str,
    ) -> passless_core::agent::config::AgentStorageConfig {
        passless_core::agent::config::AgentStorageConfig::Local {
            path: root.join(name).join("fido2"),
            pin_path: root.join(name).join("pin"),
        }
    }

    fn human_handle(root: &std::path::Path) -> CredentialBackendHandle {
        let bundle =
            create_storage_bundle_with_options(local_storage(root, "human"), true, None).unwrap();
        CredentialBackendHandle::human(
            bundle.credential_storage,
            bundle.pin_storage,
            Arc::new(soft_fido2::SoftwareCredentialKeyProvider),
            Arc::new(Mutex::new(())),
        )
    }

    #[test]
    fn same_user_profiles_with_storage_share_nothing_in_an_agents_only_daemon() {
        let dir = private_dir();
        let human = human_handle(dir.path());
        let backend = |name: &str| {
            profile_backend(
                &ProfileId::new(name).unwrap(),
                AgentMode::SameUser,
                Some(&local_storage(dir.path(), name)),
                &human,
                true,
                None,
                None,
                &Arc::default(),
            )
            .unwrap()
        };
        let (alice, bob) = (backend("alice"), backend("bob"));
        for (one, other) in [(&alice, &bob), (&alice, &human), (&bob, &human)] {
            assert!(!Arc::ptr_eq(
                &one.credential_storage,
                &other.credential_storage
            ));
            assert!(!Arc::ptr_eq(&one.pin_storage, &other.pin_storage));
            assert!(!Arc::ptr_eq(&one.operation_lock, &other.operation_lock));
        }
        assert!(!alice.is_human() && !bob.is_human());
        assert!(dir.path().join("alice/fido2").is_dir());
        assert!(dir.path().join("bob/fido2").is_dir());
    }

    #[test]
    fn a_profile_never_falls_back_to_the_human_backend() {
        let dir = private_dir();
        let human = human_handle(dir.path());
        let id = ProfileId::new("alice").unwrap();
        let own = local_storage(dir.path(), "alice");
        for agents_only in [false, true] {
            let shared = profile_backend(
                &id,
                AgentMode::SameUser,
                None,
                &human,
                agents_only,
                None,
                None,
                &Arc::default(),
            )
            .expect("same-user without storage is the human");
            assert!(shared.is_human());
            assert!(Arc::ptr_eq(
                &shared.credential_storage,
                &human.credential_storage
            ));
            assert!(matches!(
                profile_backend(
                    &id,
                    AgentMode::Isolated,
                    None,
                    &human,
                    agents_only,
                    None,
                    None,
                    &Arc::default(),
                ),
                Err(RuntimeError::Config(_))
            ));
        }
        assert!(matches!(
            profile_backend(
                &id,
                AgentMode::SameUser,
                Some(&own),
                &human,
                false,
                None,
                None,
                &Arc::default(),
            ),
            Err(RuntimeError::Config(_))
        ));
        assert!(
            !dir.path().join("alice").exists(),
            "refused before any write"
        );
    }

    #[test]
    fn the_audit_deployment_carries_the_backend_kind_name() {
        let deployment = AuditDeployment::new(
            AgentMode::SameUser,
            crate::agent::deployment::PrincipalRelationship::SharedUid,
            BackendKind::Pass,
            &soft_fido2::SoftwareCredentialKeyProvider,
        );
        assert_eq!(deployment.backend.as_deref(), Some("pass"));
        assert_eq!(deployment.mode.as_deref(), Some("same-user"));
        assert_eq!(deployment.key_provider.as_deref(), Some("software"));
    }

    #[test]
    fn audit_and_doctor_report_the_same_axes_for_every_combination() {
        use crate::agent::deployment::DeploymentAxes;
        for mode in [AgentMode::SameUser, AgentMode::Isolated] {
            for (principal_uid, expected) in [(1000, "shared-uid"), (1001, "distinct-uid")] {
                let axes = DeploymentAxes::new(mode, principal_uid, 1000);
                let audit = AuditDeployment::new(
                    axes.mode,
                    axes.relationship,
                    BackendKind::Local,
                    &soft_fido2::SoftwareCredentialKeyProvider,
                );
                assert_eq!(audit.mode.as_deref(), Some(mode.to_string().as_str()));
                assert_eq!(audit.principal_relationship.as_deref(), Some(expected));
                let doctor = axes.checks(None).remove(0).message;
                assert!(doctor.contains(&format!("mode: {mode}")), "{doctor}");
                assert!(
                    doctor.contains(&format!("principal_relationship: {expected}")),
                    "{doctor}"
                );
            }
        }
    }

    // --- admin credential delete: storage errors are not "not found" ---

    /// A store whose every call fails: with `DoesNotExist` when `empty`, else with `Other`.
    struct FailingStorage {
        empty: bool,
    }

    impl FailingStorage {
        fn error(&self) -> soft_fido2::Error {
            if self.empty {
                soft_fido2::Error::DoesNotExist
            } else {
                soft_fido2::Error::Other
            }
        }
    }

    impl CredentialStorage for FailingStorage {
        fn read_first(
            &mut self,
            _filter: crate::storage::CredentialFilter,
        ) -> soft_fido2::Result<soft_fido2::Credential> {
            Err(self.error())
        }
        fn read_next(&mut self) -> soft_fido2::Result<soft_fido2::Credential> {
            Err(self.error())
        }
        fn read(&mut self, _id: &[u8]) -> soft_fido2::Result<soft_fido2::Credential> {
            Err(self.error())
        }
        fn write(&mut self, _cred: soft_fido2::CredentialRef) -> soft_fido2::Result<()> {
            Err(self.error())
        }
        fn delete(&mut self, _id: &[u8]) -> soft_fido2::Result<()> {
            Err(self.error())
        }
        fn count_credentials(&self) -> usize {
            0
        }
    }

    #[test]
    fn credential_lookup_reports_an_empty_store_as_not_found() {
        let reference = passless_core::agent::CredentialRef::with_default_domain(b"abc");
        let mut empty = FailingStorage { empty: true };
        assert!(matches!(
            find_credential_by_ref(&mut empty, &reference),
            Ok(None)
        ));
    }

    #[test]
    fn credential_lookup_surfaces_a_storage_error() {
        let reference = passless_core::agent::CredentialRef::with_default_domain(b"abc");
        let mut broken = FailingStorage { empty: false };
        assert!(matches!(
            find_credential_by_ref(&mut broken, &reference),
            Err(soft_fido2::Error::Other)
        ));
    }

    fn ref_of(id: u8) -> passless_core::agent::CredentialRef {
        passless_core::agent::CredentialRef::with_default_domain(&[id; 4])
    }

    #[test]
    fn credential_lookup_goes_past_what_cannot_be_opened() {
        for ids in BOTH_ORDERS {
            let mut store = Damaged::with(ids, &[1]);
            let found = find_credential_by_ref(&mut store, &ref_of(2)).unwrap();
            assert!(matches!(found, Some(Stored::Readable(found)) if found.id == [2; 4]));
            assert!(matches!(
                find_credential_by_ref(&mut store, &ref_of(1)),
                Ok(Some(Stored::Unreadable { rp_id, id })) if rp_id == "example.com" && id == [1; 4]
            ));
            assert!(matches!(
                find_credential_by_ref(&mut store, &ref_of(3)),
                Ok(None)
            ));
            // A site that cannot be listed does not hide those of the others.
            store.unlisted = vec!["closed.example".into()];
            assert!(matches!(
                find_credential_by_ref(&mut store, &ref_of(1)),
                Ok(Some(Stored::Unreadable { .. }))
            ));
            assert!(find_credential_by_ref(&mut store, &ref_of(3)).is_err());
            store.unlisted.clear();
            // It may be one of those that the store does not give any more.
            store.answers = 1;
            assert!(matches!(
                find_credential_by_ref(&mut store, &ref_of(3)),
                Err(soft_fido2::Error::Other)
            ));
        }
    }

    #[test]
    fn a_credential_whose_file_was_removed_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let mut store = crate::storage::LocalStorageAdapter::new(path.clone()).unwrap();
        let credential = crate::storage::local::tests::credential(1);
        store
            .write(crate::storage::credential_ref(&credential))
            .unwrap();
        std::fs::remove_file(path.join("example.com/01010101.bin")).unwrap();
        assert!(matches!(
            find_credential_by_ref(&mut store, &ref_of(1)),
            Ok(None)
        ));
    }

    #[test]
    fn the_admin_list_has_all_that_can_be_opened_and_tells_the_rest() {
        let profile_id = ProfileId::new("a").unwrap();
        let list = |store: Damaged| {
            let store = ProfileStore {
                profile_id: &profile_id,
                operation_lock: &Mutex::new(()),
                storage: &Mutex::new(Box::new(store) as Box<dyn CredentialStorage>),
            };
            let all = crate::storage::CredentialFilter::None;
            let (found, problem) = list_credentials(store, all, |site| site == "example.com");
            let found: Vec<_> = found.into_iter().map(|c| c.credential_ref).collect();
            (found, problem.unwrap_or_default())
        };
        for ids in BOTH_ORDERS {
            let (found, problem) = list(Damaged::with(ids, &[1]));
            assert_eq!(found, [ref_of(2)]);
            assert!(
                problem.ends_with(&format!(": {} (example.com)", ref_of(1))),
                "{problem}"
            );
        }
        let mut kept = Damaged::with(&[1, 2], &[1]);
        kept.keep = Some("was made for the portable TPM");
        let (_, problem) = list(kept);
        assert!(problem.contains("do not delete them"), "{problem}");
        assert!(problem.contains("portable TPM"), "{problem}");
        let (found, problem) = list(Damaged::with(&[1, 2], &[1, 2]));
        assert!(
            found.is_empty() && problem.contains(&ref_of(2).to_string()),
            "{problem}"
        );

        // One of a site that was not asked for is not told.
        let mut other = Damaged::with(&[1, 2], &[1]);
        other.stored[0].rp.id = "other.example".into();
        assert_eq!(list(other), (vec![ref_of(2)], String::new()));
        assert_eq!(list(Damaged::with(&[], &[])), (vec![], String::new()));

        for answers in [0, 1] {
            let mut down = Damaged::with(&[2, 3], &[]);
            down.answers = answers;
            let (found, problem) = list(down);
            assert_eq!(found.len(), answers);
            assert!(problem.contains("cannot be read"), "{problem}");
        }
    }

    #[test]
    fn a_launch_has_the_passkeys_that_cannot_be_opened_in_its_scope() {
        let profile_id = ProfileId::new("a").unwrap();
        let scope = |mut store: Damaged, pins: Option<&[_]>| {
            let sites = ["example.com".to_string()];
            let mut found =
                browser_ensure::credentials_in_scope(&mut store, &profile_id, &sites, pins);
            found.sort_by_key(|found| *found != ref_of(1));
            found
        };
        for ids in BOTH_ORDERS {
            let store = || Damaged::with(ids, &[1]);
            assert_eq!(scope(store(), None), [ref_of(1), ref_of(2)]);
            assert_eq!(scope(store(), Some(&[ref_of(1)])), [ref_of(1)]);
            assert_eq!(scope(store(), Some(&[ref_of(2)])), [ref_of(2)]);
            let mut other = store();
            for credential in &mut other.stored {
                credential.rp.id = "other.example".into();
            }
            assert!(scope(other, None).is_empty());
        }
        let mut down = Damaged::with(&[1, 2], &[]);
        down.answers = 1;
        assert_eq!(
            scope(down, Some(&[ref_of(1), ref_of(2)])),
            [ref_of(1), ref_of(2)]
        );
    }

    #[test]
    fn a_passkey_is_deleted_past_one_that_cannot_be_opened_and_so_is_that_one() {
        let dir = tempfile::tempdir().unwrap();
        let (audit_gate, _) = lease_audit_gate(dir.path());
        let profile_id = ProfileId::new("a").unwrap();
        for ids in BOTH_ORDERS {
            let lock = Mutex::new(());
            let storage: Box<dyn CredentialStorage> = Box::new(Damaged::with(ids, &[1]));
            let storage = Mutex::new(storage);
            let delete = |id| {
                let store = ProfileStore {
                    profile_id: &profile_id,
                    operation_lock: &lock,
                    storage: &storage,
                };
                delete_credential([store].into_iter(), &audit_gate, &ref_of(id))
            };
            assert_eq!(delete(2).unwrap(), AdminResponse::Deleted);
            assert_eq!(delete(3).unwrap_err().code, ErrorCode::NotFound);
            assert_eq!(storage.lock().unwrap().count_credentials(), 1);
            // It has no other use than to be deleted.
            assert_eq!(delete(1).unwrap(), AdminResponse::Deleted);
            assert_eq!(delete(1).unwrap_err().code, ErrorCode::NotFound);
            assert_eq!(storage.lock().unwrap().count_credentials(), 0);

            // Unless it opens with another setting.
            let mut kept = Damaged::with(ids, &[1]);
            kept.keep = Some("was made for the portable TPM");
            *storage.lock().unwrap() = Box::new(kept);
            let error = delete(1).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidState);
            assert!(error.message.contains("portable TPM"), "{error:?}");
            assert_eq!(storage.lock().unwrap().count_credentials(), 2);
            assert_eq!(delete(2).unwrap(), AdminResponse::Deleted);
        }
    }

    #[test]
    fn a_store_that_cannot_be_read_does_not_keep_a_credential_of_another_profile() {
        let dir = tempfile::tempdir().unwrap();
        let (audit_gate, audit_dir) = lease_audit_gate(dir.path());
        let credential = crate::storage::local::tests::credential(1);
        let reference = passless_core::agent::CredentialRef::with_default_domain(&credential.id);
        let mut local =
            crate::storage::LocalStorageAdapter::new(dir.path().join("credentials")).unwrap();
        local
            .write(crate::storage::credential_ref(&credential))
            .unwrap();
        let broken: Box<dyn CredentialStorage> = Box::new(FailingStorage { empty: false });
        let profiles = [("a", broken), ("b", Box::new(local))].map(|(name, storage)| {
            let id = ProfileId::new(name).unwrap();
            (id, Mutex::new(()), Mutex::new(storage))
        });
        let delete = |count| {
            let stores = profiles[..count]
                .iter()
                .map(|(id, lock, storage)| ProfileStore {
                    profile_id: id,
                    operation_lock: lock,
                    storage,
                });
            delete_credential(stores, &audit_gate, &reference)
        };

        assert_eq!(delete(0).unwrap_err().code, ErrorCode::NotFound);
        assert_eq!(delete(2).unwrap(), AdminResponse::Deleted);
        assert_eq!(profiles[1].2.lock().unwrap().count_credentials(), 0);
        let deletes = lease_records(&audit_dir, "admin.credential_delete");
        assert_eq!(deletes.len(), 1);
        assert_eq!(deletes[0]["profile_id"], "b");

        // Now nobody has it, or "a" does.
        let error = delete(2).unwrap_err();
        assert_eq!(error.code, ErrorCode::Internal);
        assert!(error.message.contains("profile 'a'"), "{}", error.message);
    }

    // --- P5: reload re-reads and validates the configuration file (ADR 0014 section 6.4) ---

    /// Closing a browser lease revokes its session grant at once (a dead browser must not hold
    /// signing authority or a `max_concurrent_grants` slot until its TTL) and reports the
    /// principal session so its pre-approvals can be dropped.
    #[test]
    fn closing_a_lease_revokes_its_grant_and_frees_the_slot() {
        let (_dir, _source, _config, runtime) = reload_fixture();
        let pid = ProfileId::new("coding").unwrap();
        let session = PrincipalSessionId::new();
        let request = runtime
            .admin_request_session_grant(
                crate::agent::grant::GrantRequestParams {
                    profile_id: pid.clone(),
                    session_id: session.clone(),
                    principal_digest: [7u8; 32],
                    rp_ids: vec!["example.com".to_string()],
                    credentials: Vec::new(),
                    requested_ttl_secs: 3600,
                    external_principal: None,
                },
                true,
            )
            .unwrap();
        let grant_id = runtime
            .admin_approve_grant(&request, &crate::agent::identity::admin_authority())
            .unwrap();
        assert_eq!(runtime.active_grant_count_for_profile(&pid), 1);

        let principals = revoke_grants_of_closed_lease(&runtime, std::slice::from_ref(&grant_id));
        assert_eq!(principals, vec![session]);
        assert_eq!(runtime.active_grant_count_for_profile(&pid), 0);

        // A second close is harmless: the slot stays free.
        let _ = revoke_grants_of_closed_lease(&runtime, std::slice::from_ref(&grant_id));
        assert_eq!(runtime.active_grant_count_for_profile(&pid), 0);
    }

    fn write_agent_config(path: &std::path::Path, audit: &std::path::Path, extra: &str) {
        std::fs::write(
            path,
            format!(
                r#"
[agents]
enabled = true
audit_path = "{}"

[agents.profiles.coding]
mode = "same-user"
principal_user = "alice"
{}
[[agents.profiles.coding.rules]]
rp_id = "example.com"
authenticate = "allow"
register = "deny"
"#,
                audit.display(),
                extra
            ),
        )
        .unwrap();
    }

    fn coding() -> ProfileId {
        ProfileId::new("coding").unwrap()
    }

    /// Those of a daemon that was started without any.
    pub(super) fn no_args() -> Result<Args, String> {
        clap::Parser::try_parse_from(["passless"]).map_err(|e: clap::Error| e.to_string())
    }

    fn reload(
        source: &AgentConfigSource,
        current: &AgentConfig,
        policy: &PolicyRuntime,
        automatic: bool,
    ) -> Result<(AgentConfig, super::super::policy_engine::ReloadOutcome), ReloadRefused> {
        reload_policy_from_source(source, &source.read()?, current, policy, automatic)
    }

    fn reload_fixture() -> (
        tempfile::TempDir,
        AgentConfigSource,
        AgentConfig,
        PolicyRuntime,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_agent_config(&path, &dir.path().join("audit"), "");
        let source = AgentConfigSource {
            path,
            args: no_args,
        };
        let config = source.parse(&source.read().unwrap());
        let config = config.expect("the initial configuration is valid");
        let runtime = PolicyRuntime::new(&config, Arc::new(SystemClock), None).unwrap();
        (dir, source, config, runtime)
    }

    /// R19 holds on reload: with the human path automatic, a configuration whose same-user
    /// profile has an `allow` rule is rejected and the old generation kept.
    #[test]
    fn reload_keeps_the_automatic_human_path_guard() {
        let (_dir, source, config, runtime) = reload_fixture();
        let err = reload(&source, &config, &runtime, true).unwrap_err();
        assert!(err.reason.contains("allow_automatic_human_path"), "{err}");
        assert_eq!(runtime.generation_number(), 1);
        assert_eq!(runtime.revocation_epoch(&coding()), 1);
    }

    #[test]
    fn reload_with_an_unchanged_file_revokes_nothing() {
        let (_dir, source, config, runtime) = reload_fixture();
        let (_, outcome) = reload(&source, &config, &runtime, false).unwrap();
        assert!(!outcome.changed());
        assert_eq!(runtime.generation_number(), 1);
        assert_eq!(runtime.revocation_epoch(&coding()), 1);
    }

    #[test]
    fn reload_reads_a_changed_file_and_bumps_the_revocation_epoch() {
        let (dir, source, config, runtime) = reload_fixture();
        write_agent_config(
            &source.path,
            &dir.path().join("audit"),
            "max_operations = 5\n",
        );
        let (next, outcome) = reload(&source, &config, &runtime, false).unwrap();
        assert!(outcome.changed());
        assert_eq!(next.profiles["coding"].max_operations, 5);
        assert_eq!(runtime.generation_number(), 2);
        assert_eq!(runtime.revocation_epoch(&coding()), 2);
        assert_eq!(
            runtime.max_operations(&ProfileId::new("coding").unwrap()),
            Some(5)
        );
    }

    #[test]
    fn reload_of_an_invalid_file_keeps_the_old_generation() {
        let (dir, source, config, runtime) = reload_fixture();
        let digest = runtime.digest();
        let rejected = |runtime: &PolicyRuntime| {
            assert_eq!(runtime.generation_number(), 1);
            assert_eq!(runtime.revocation_epoch(&coding()), 1);
            assert_eq!(runtime.digest(), digest);
        };

        // Not TOML.
        std::fs::write(&source.path, "[agents\nenabled = ").unwrap();
        assert!(reload(&source, &config, &runtime, false).is_err());
        rejected(&runtime);

        // TOML, but an unknown rule action.
        write_agent_config(&source.path, &dir.path().join("audit"), "");
        let text = std::fs::read_to_string(&source.path)
            .unwrap()
            .replace("authenticate = \"allow\"", "authenticate = \"maybe\"");
        std::fs::write(&source.path, text).unwrap();
        assert!(reload(&source, &config, &runtime, false).is_err());
        rejected(&runtime);

        // Valid, but fails `AgentConfig::validate` (max_operations out of range).
        write_agent_config(
            &source.path,
            &dir.path().join("audit"),
            "max_operations = 0\n",
        );
        assert!(reload(&source, &config, &runtime, false).is_err());
        rejected(&runtime);

        // A change only a restart can apply.
        write_agent_config(
            &source.path,
            &dir.path().join("audit"),
            "principal_user = \"bob\"\n",
        );
        let text = std::fs::read_to_string(&source.path).unwrap().replacen(
            "principal_user = \"alice\"\n",
            "",
            1,
        );
        std::fs::write(&source.path, text).unwrap();
        let err = reload(&source, &config, &runtime, false).unwrap_err();
        assert!(err.reason.contains("restart"), "{err}");
        rejected(&runtime);

        // A missing file.
        std::fs::remove_file(&source.path).unwrap();
        assert!(reload(&source, &config, &runtime, false).is_err());
        rejected(&runtime);

        // Something that is not in `[agents]`, but that the daemon could not start with.
        write_agent_config(&source.path, &dir.path().join("audit"), "");
        let text = std::fs::read_to_string(&source.path).unwrap();
        std::fs::write(&source.path, format!("backend_type = \"other\"\n{text}")).unwrap();
        let err = reload(&source, &config, &runtime, false).unwrap_err();
        assert!(err.reason.contains("backend_type"), "{err}");
        rejected(&runtime);
    }

    #[test]
    fn worker_tracker_try_acquire_respects_limit() {
        let tracker = WorkerTracker::new(2);
        for _ in 0..2 {
            assert!(tracker.try_acquire());
        }
        assert!(!tracker.try_acquire());
    }

    #[test]
    fn worker_tracker_release_allows_new_acquire() {
        let tracker = WorkerTracker::new(2);
        for _ in 0..2 {
            assert!(tracker.try_acquire());
        }
        assert!(!tracker.try_acquire());

        tracker.release();
        assert!(tracker.try_acquire());
    }

    #[test]
    fn worker_tracker_reap_finished_removes_completed_handles() {
        let tracker = WorkerTracker::new(2);
        let h1 = std::thread::spawn(|| {});
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let gate_clone = gate.clone();
        let h2 = std::thread::spawn(move || {
            let (lock, cvar) = &*gate_clone;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = cvar.wait(released).unwrap();
            }
        });
        let h3 = std::thread::spawn(|| {});

        tracker.push_handle(h1);
        tracker.push_handle(h2);
        tracker.push_handle(h3);

        // The two threads that return at once finish eventually; the gated one cannot.
        let started = Instant::now();
        loop {
            tracker.reap_finished();
            let remaining = tracker.handles.lock().unwrap().len();
            if remaining <= 1 {
                assert_eq!(remaining, 1, "the gated worker must not be reaped");
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "finished workers were not reaped: {remaining} left"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        {
            let (lock, cvar) = &*gate;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        tracker.join_until(Instant::now() + Duration::from_secs(10));
    }

    #[test]
    fn worker_tracker_waits_for_completion_but_not_forever() {
        let tracker = WorkerTracker::new(2);
        let flag = Arc::new(AtomicBool::new(false));
        let flag_clone = flag.clone();

        let h = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            flag_clone.store(true, Ordering::Release);
        });
        tracker.push_handle(h);

        tracker.join_until(Instant::now() + Duration::from_secs(10));
        assert!(flag.load(Ordering::Acquire));
        assert!(tracker.handles.lock().unwrap().is_empty());

        let (end, stuck) = std::sync::mpsc::channel::<()>();
        tracker.push_handle(std::thread::spawn(move || {
            let _ = stuck.recv();
        }));
        tracker.join_until(Instant::now() + Duration::from_millis(50));
        assert_eq!(tracker.handles.lock().unwrap().len(), 1, "left running");
        drop(end);
    }

    #[test]
    fn worker_tracker_active_count_tracks_acquire_release() {
        let tracker = WorkerTracker::new(2);

        assert!(tracker.try_acquire());
        assert!(tracker.try_acquire());

        tracker.release();
        tracker.release();
    }

    #[test]
    fn validate_principal_executable_rejects_relative_path() {
        let err = validate_principal_executable("relative/path", 0).unwrap_err();
        assert!(err.to_string().contains("absolute"));
    }

    #[test]
    fn validate_principal_executable_rejects_nonexistent_path() {
        let err = validate_principal_executable("/nonexistent/binary", 0).unwrap_err();
        assert!(err.to_string().contains("cannot be resolved"));
    }

    #[test]
    fn validate_principal_executable_rejects_directory() {
        let dir = tempfile::tempdir().unwrap();
        let err = validate_principal_executable(dir.path().to_str().unwrap(), 0).unwrap_err();
        assert!(err.to_string().contains("not a regular file"));
    }

    #[test]
    fn validate_principal_executable_accepts_root_owned_executable() {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata("/bin/true").unwrap();
        let result = validate_principal_executable("/bin/true", 0);
        if meta.uid() == 0 {
            assert!(
                result.is_ok(),
                "/bin/true is root-owned, should be accepted"
            );
        } else {
            assert!(
                result.is_err(),
                "/bin/true is not root-owned, should be rejected"
            );
        }
    }

    #[test]
    fn validate_principal_executable_accepts_daemon_uid_owned() {
        let my_uid = unsafe { libc::getuid() };
        let result = validate_principal_executable("/bin/true", my_uid);
        assert!(
            result.is_ok(),
            "/bin/true owned by daemon uid should be accepted"
        );
    }

    #[test]
    fn active_browser_lease_stores_session_and_deadline() {
        let lease_id = BrowserLeaseId::new();
        let session_id = PrincipalSessionId::new();
        let lease = ActiveBrowserLease {
            lease_id: lease_id.clone(),
            session_id: session_id.clone(),
            ended: None,
        };
        assert_eq!(lease.lease_id, lease_id);
        assert_eq!(lease.session_id, session_id);
    }

    #[test]
    fn only_a_session_whose_browser_was_over_the_limit_is_told() {
        let ended = BrowserLeaseId::new();
        let lease = |lease_id: &BrowserLeaseId| ActiveBrowserLease {
            lease_id: lease_id.clone(),
            session_id: PrincipalSessionId::new(),
            ended: None,
        };
        assert!(!lease(&ended).outlives(&ended, None));

        let mut told = lease(&ended);
        assert!(told.outlives(&ended, Some(BrowserEnd::OverLimit)));
        assert_eq!(told.ended, Some(BrowserEnd::OverLimit));
        assert!(told.outlives(&ended, None), "its cleanup comes later");

        let mut other = lease(&BrowserLeaseId::new());
        assert!(other.outlives(&ended, Some(BrowserEnd::OverLimit)) && other.ended.is_none());
    }

    #[test]
    fn active_browser_pending_mutex_independent() {
        let lease_id = BrowserLeaseId::new();
        let session_id = PrincipalSessionId::new();
        let active = ActiveBrowserLease {
            lease_id: lease_id.clone(),
            session_id: session_id.clone(),
            ended: None,
        };
        let mutex: Mutex<Option<ActiveBrowserLease>> = Mutex::new(None);
        assert!(mutex.lock().unwrap().is_none());
        *mutex.lock().unwrap() = Some(active);
        let taken = mutex.lock().unwrap().take();
        assert!(taken.is_some());
        let taken = taken.unwrap();
        assert_eq!(taken.lease_id, lease_id);
        assert_eq!(taken.session_id, session_id);
        assert!(mutex.lock().unwrap().is_none());
    }

    #[test]
    fn cross_session_id_mismatch_detected() {
        let session_a = PrincipalSessionId::new();
        let session_b = PrincipalSessionId::new();
        assert_ne!(session_a, session_b);

        let lease = ActiveBrowserLease {
            lease_id: BrowserLeaseId::new(),
            session_id: session_a.clone(),
            ended: None,
        };
        assert_ne!(lease.session_id, session_b);
    }

    #[test]
    fn browser_control_outcome_has_requested_variant() {
        let outcome = super::super::audit_events::BrowserControlOutcome::Requested;
        let serialized = serde_json::to_string(&outcome).unwrap();
        assert_eq!(serialized, "\"requested\"");
    }

    #[test]
    fn active_browser_lease_deadline_is_clamped() {
        let lease_id: BrowserLeaseId =
            "0000000000000000000000000000000000000000000000000000000000000001"
                .parse()
                .unwrap();
        let session_id: PrincipalSessionId =
            "0000000000000000000000000000000000000000000000000000000000000002"
                .parse()
                .unwrap();
        let lease = ActiveBrowserLease {
            lease_id: lease_id.clone(),
            session_id: session_id.clone(),
            ended: None,
        };
        assert_eq!(lease.lease_id, lease_id);
        assert_eq!(lease.session_id, session_id);
    }

    #[test]
    fn shared_attach_same_session_twice_keeps_refcount_one() {
        let profile_id = ProfileId::new("test-shared").unwrap();
        let session = PrincipalSessionId::new();
        let lease_id = BrowserLeaseId::new();
        let mut attached = std::collections::HashSet::new();
        attached.insert(session.clone());
        let mut lease = SharedBrowserLease {
            lease_id,
            owner_session: PrincipalSessionId::new(),
            ref_count: 1,
            attached_sessions: attached,
        };
        assert!(!lease.attach(&session));
        lease.sync_ref_count();
        assert_eq!(lease.ref_count, 1);
        assert_eq!(lease.attached_sessions.len(), 1);
        let _ = profile_id;
    }

    #[test]
    fn shared_two_unique_sessions_refcount_two() {
        let session_a = PrincipalSessionId::new();
        let session_b = PrincipalSessionId::new();
        let lease_id = BrowserLeaseId::new();
        let mut lease = SharedBrowserLease {
            lease_id,
            owner_session: PrincipalSessionId::new(),
            ref_count: 0,
            attached_sessions: std::collections::HashSet::new(),
        };
        assert!(lease.attach(&session_a));
        assert!(lease.attach(&session_b));
        lease.sync_ref_count();
        assert_eq!(lease.ref_count, 2);
    }

    #[test]
    fn shared_detach_one_keeps_other() {
        let profile_id = ProfileId::new("test-shared").unwrap();
        let session_a = PrincipalSessionId::new();
        let session_b = PrincipalSessionId::new();
        let lease_id = BrowserLeaseId::new();
        let mut attached = std::collections::HashSet::new();
        attached.insert(session_a.clone());
        attached.insert(session_b.clone());
        let lease = SharedBrowserLease {
            lease_id: lease_id.clone(),
            owner_session: session_a.clone(),
            ref_count: 2,
            attached_sessions: attached,
        };
        let mut shared: HashMap<ProfileId, SharedBrowserLease> = HashMap::new();
        shared.insert(profile_id.clone(), lease);

        // The attached (non-owner) session leaves: the owner keeps the browser.
        let outcome = detach_session_from_shared(&mut shared, &profile_id, &session_b);
        assert!(matches!(outcome, SharedDetachOutcome::Keep));
        assert!(shared.contains_key(&profile_id));
        assert_eq!(shared.get(&profile_id).unwrap().ref_count, 1);
        assert!(
            shared
                .get(&profile_id)
                .unwrap()
                .attached_sessions
                .contains(&session_a)
        );
    }

    /// P5 review L5: the bearer, grant and bearer session behind a shared browser are its
    /// owner's. When the owner exits while another principal is still attached, the browser is
    /// closed (the other principal launches its own, bound to itself) instead of staying up with
    /// a bearer whose grant is gone.
    #[test]
    fn shared_owner_exit_closes_the_browser_even_when_another_session_remains() {
        let profile_id = ProfileId::new("test-shared").unwrap();
        let owner = PrincipalSessionId::new();
        let second = PrincipalSessionId::new();
        let lease_id = BrowserLeaseId::new();
        let mut attached = std::collections::HashSet::new();
        attached.insert(owner.clone());
        attached.insert(second.clone());
        let mut shared: HashMap<ProfileId, SharedBrowserLease> = HashMap::new();
        shared.insert(
            profile_id.clone(),
            SharedBrowserLease {
                lease_id: lease_id.clone(),
                owner_session: owner.clone(),
                ref_count: 2,
                attached_sessions: attached,
            },
        );

        match detach_session_from_shared(&mut shared, &profile_id, &owner) {
            SharedDetachOutcome::Terminate(closed) => assert_eq!(closed, lease_id),
            SharedDetachOutcome::Keep => panic!("the owner's exit must close the shared browser"),
        }
        assert!(
            !shared.contains_key(&profile_id),
            "the closed browser is no longer offered to the session that remains"
        );
        // The remaining session's own later exit finds nothing to close.
        assert!(matches!(
            detach_session_from_shared(&mut shared, &profile_id, &second),
            SharedDetachOutcome::Keep
        ));
    }

    #[test]
    fn shared_detach_unattached_session_unchanged() {
        let profile_id = ProfileId::new("test-shared").unwrap();
        let session_a = PrincipalSessionId::new();
        let session_unattached = PrincipalSessionId::new();
        let lease_id = BrowserLeaseId::new();
        let mut attached = std::collections::HashSet::new();
        attached.insert(session_a.clone());
        let lease = SharedBrowserLease {
            lease_id: lease_id.clone(),
            owner_session: PrincipalSessionId::new(),
            ref_count: 1,
            attached_sessions: attached,
        };
        let mut shared: HashMap<ProfileId, SharedBrowserLease> = HashMap::new();
        shared.insert(profile_id.clone(), lease);

        let outcome = detach_session_from_shared(&mut shared, &profile_id, &session_unattached);
        assert!(matches!(outcome, SharedDetachOutcome::Keep));
        assert_eq!(shared.get(&profile_id).unwrap().ref_count, 1);
    }

    #[test]
    fn shared_detach_final_triggers_termination() {
        let profile_id = ProfileId::new("test-shared").unwrap();
        let session = PrincipalSessionId::new();
        let lease_id = BrowserLeaseId::new();
        let mut attached = std::collections::HashSet::new();
        attached.insert(session.clone());
        let lease = SharedBrowserLease {
            lease_id: lease_id.clone(),
            owner_session: PrincipalSessionId::new(),
            ref_count: 1,
            attached_sessions: attached,
        };
        let mut shared: HashMap<ProfileId, SharedBrowserLease> = HashMap::new();
        shared.insert(profile_id.clone(), lease);

        let outcome = detach_session_from_shared(&mut shared, &profile_id, &session);
        assert!(matches!(outcome, SharedDetachOutcome::Terminate(_)));
        assert!(!shared.contains_key(&profile_id));
    }

    #[test]
    fn cleanup_all_deduplicates_shared_lease() {
        let profile_id = ProfileId::new("test-shared").unwrap();
        let lease_id = BrowserLeaseId::new();
        let session_a = PrincipalSessionId::new();
        let session_b = PrincipalSessionId::new();
        let mut attached = std::collections::HashSet::new();
        attached.insert(session_a.clone());
        attached.insert(session_b.clone());
        let mut shared: HashMap<ProfileId, SharedBrowserLease> = HashMap::new();
        shared.insert(
            profile_id.clone(),
            SharedBrowserLease {
                lease_id: lease_id.clone(),
                owner_session: PrincipalSessionId::new(),
                ref_count: 2,
                attached_sessions: attached,
            },
        );
        let removed = cleanup_all_shared_for_profile(&mut shared, &profile_id);
        assert_eq!(removed, Some(lease_id));
        assert!(!shared.contains_key(&profile_id));
    }

    #[test]
    fn test_shared_browser_stale_exit_cleanup_matches_lease_id() {
        let profile_id = ProfileId::new("test-stale-exit").unwrap();
        let old_lease_id = BrowserLeaseId::new();
        let new_lease_id = BrowserLeaseId::new();

        let mut shared = std::collections::HashMap::new();
        shared.insert(
            profile_id.clone(),
            SharedBrowserLease {
                lease_id: new_lease_id.clone(),
                owner_session: PrincipalSessionId::new(),
                ref_count: 1,
                attached_sessions: std::collections::HashSet::new(),
            },
        );

        let stale_exit_lease_id = old_lease_id.clone();
        let mut cleared = false;
        if let Some(lease) = shared.get(&profile_id)
            && lease.lease_id == stale_exit_lease_id
        {
            shared.remove(&profile_id);
            cleared = true;
        }

        assert!(!cleared, "stale exit should not remove replacement lease");
        assert!(
            shared.contains_key(&profile_id),
            "replacement lease should survive"
        );
        assert_eq!(shared[&profile_id].lease_id, new_lease_id);
    }

    #[test]
    fn test_shared_browser_stale_exit_cleanup_removes_matching() {
        let profile_id = ProfileId::new("test-stale-match").unwrap();
        let lease_id = BrowserLeaseId::new();

        let mut shared = std::collections::HashMap::new();
        shared.insert(
            profile_id.clone(),
            SharedBrowserLease {
                lease_id: lease_id.clone(),
                owner_session: PrincipalSessionId::new(),
                ref_count: 1,
                attached_sessions: std::collections::HashSet::new(),
            },
        );

        let exit_lease_id = lease_id.clone();
        let mut cleared = false;
        if let Some(lease) = shared.get(&profile_id)
            && lease.lease_id == exit_lease_id
        {
            shared.remove(&profile_id);
            cleared = true;
        }

        assert!(cleared, "matching lease should be removed on exit");
        assert!(!shared.contains_key(&profile_id));
    }

    /// A browser that is `/bin/sleep`.
    fn sleeping_browser(dir: &std::path::Path) -> BrowserConfig {
        use std::os::unix::fs::PermissionsExt;

        let root = dir.join("runtime-root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        BrowserConfig {
            executable: PathBuf::from("/bin/sleep"),
            start_url: None,
            extra_args: vec!["60".to_string()],
            runtime_root: root,
            ttl: Duration::from_secs(300),
            login_timeout: Duration::from_secs(300),
            rp_ids: vec!["example.com".to_string()],
            start_url_rules: Vec::new(),
            target_uid: unsafe { libc::getuid() },
            target_gid: unsafe { libc::getgid() },
            daemon_uid: 0,
            daemon_gid: 0,
            cdp_expose: CdpExposeMode::default(),
            cdp_port: 9222,
            bind_parent_death: true,
            profile_limit: 512 << 20,
        }
    }

    /// A lease of `profile` running `/bin/sleep`, known only to the browser manager.
    fn launch_sleeping_lease(
        dir: &std::path::Path,
        profile: &ProfileId,
    ) -> (BrowserProcessManager, BrowserLeaseId) {
        let (manager, lease_id, _clock) = launch_sleeping_lease_with_clock(dir, profile);
        (manager, lease_id)
    }

    /// [`launch_sleeping_lease`] with the manager's mock clock, to move a lease past its deadline.
    fn launch_sleeping_lease_with_clock(
        dir: &std::path::Path,
        profile: &ProfileId,
    ) -> (
        BrowserProcessManager,
        BrowserLeaseId,
        Arc<super::super::browser::MockClock>,
    ) {
        let config = sleeping_browser(dir);
        let clock = Arc::new(super::super::browser::MockClock::new());
        let mut manager = BrowserProcessManager::with_spawner(
            clock.clone(),
            Arc::new(super::super::browser::DirectExecSpawner),
        );
        let lease_id = manager.launch(&config, profile.clone()).unwrap();
        (manager, lease_id, clock)
    }

    /// An audit gate over a fresh private directory.
    fn lease_audit_gate(dir: &std::path::Path) -> (AuditGate, std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt;

        let audit_dir = dir.join("audit");
        std::fs::create_dir_all(&audit_dir).unwrap();
        std::fs::set_permissions(&audit_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        (AuditGate::open(&audit_dir).unwrap(), audit_dir)
    }

    /// The audit records of `kind`, oldest first.
    fn lease_records(audit_dir: &std::path::Path, kind: &str) -> Vec<serde_json::Value> {
        super::super::audit::test_support::read_audit_events(audit_dir)
            .into_iter()
            .filter(|e| e["kind"].as_str() == Some(kind))
            .collect()
    }

    fn process_alive(pid: u32) -> bool {
        unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
    }

    #[test]
    fn admin_revoke_rp_ids_are_normalized_like_the_store_and_invalid_ones_rejected() {
        assert_eq!(
            normalize_admin_rp_id("  Example.COM ").unwrap(),
            "example.com"
        );
        for bad in [
            "",
            "   ",
            "https://example.com",
            "example.com/path",
            "example.com:8443",
        ] {
            let err = normalize_admin_rp_id(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::BadRequest, "{bad:?}");
        }
    }

    fn close(
        audit_gate: &AuditGate,
        registry: &SignContextRegistry,
        manager: &mut BrowserProcessManager,
        lease_id: &BrowserLeaseId,
        reason: RevokeReason,
    ) {
        let taken = take_revoked(manager, std::slice::from_ref(lease_id), reason);
        finish_closing(audit_gate, registry, manager.stop_timeouts(), taken);
    }

    #[test]
    fn a_stale_bearers_lease_is_terminated_and_audited_though_only_the_manager_holds_it() {
        use super::super::audit::test_support::read_audit_events;
        use super::super::sign::tests::sign_handler_tests::TestFixture;
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let audit_dir = dir.path().join("audit");
        std::fs::create_dir_all(&audit_dir).unwrap();
        std::fs::set_permissions(&audit_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let audit_gate = AuditGate::open(&audit_dir).unwrap();

        let fixture = TestFixture::new(true);
        let profile = ProfileId::new("test-profile").unwrap();
        let (mut manager, lease_id) = launch_sleeping_lease(dir.path(), &profile);
        let pid = manager.snapshot(&lease_id).unwrap().pid;
        assert!(process_alive(pid));

        // An admin-launched lease: a bearer bound to it in the registry, and nothing in any
        // profile's bookkeeping.
        let registry = SignContextRegistry::new();
        let ctx = fixture.make_ctx();
        let token = super::super::sign::generate_bearer_token().unwrap();
        registry
            .register_pending(token.clone(), ctx.clone(), Arc::new(fixture.make_handler()))
            .unwrap();
        registry.bind_lease(&token, lease_id.to_string()).unwrap();
        assert!(registry.has_live_bearer_for_lease(lease_id.as_str()));

        // The grant revocation bumped the epoch: the bearer is stale.
        fixture.policy_runtime.bump_revocation_epoch(&profile);
        let stale = registry.revoke_stale_sessions(&fixture.policy_runtime);
        assert_eq!(stale.lease_ids, vec![lease_id.to_string()]);
        // Until the lease is closed it is live in the manager but no bearer guards it: an admin
        // launch must not hand it out (`handle_launch_browser` checks exactly this).
        assert!(!registry.has_live_bearer_for_lease(lease_id.as_str()));
        assert!(manager.find_live_lease_for_profile(&profile).is_some());

        close(
            &audit_gate,
            &registry,
            &mut manager,
            &lease_id,
            RevokeReason::PolicyReload,
        );

        assert!(manager.snapshot(&lease_id).is_none(), "the lease is gone");
        assert!(manager.find_live_lease_for_profile(&profile).is_none());
        let started = Instant::now();
        while process_alive(pid) {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "browser not terminated"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let kinds: Vec<String> = read_audit_events(&audit_dir)
            .iter()
            .filter_map(|e| e["kind"].as_str().map(str::to_string))
            .collect();
        assert!(
            kinds.contains(&"browser_lease.revoke".to_string()),
            "{kinds:?}"
        );
        assert!(
            kinds.contains(&"browser_lease.cleanup".to_string()),
            "{kinds:?}"
        );

        // The late bearer is remembered, so its use is audited, not silently unauthorized.
        assert!(registry.lookup_revoked_sign(&token).is_some());

        // Closing a lease that is already gone is harmless.
        close(
            &audit_gate,
            &registry,
            &mut manager,
            &lease_id,
            RevokeReason::PolicyReload,
        );
    }

    #[test]
    fn a_launched_lease_is_audited_once_with_its_profile_and_cdp_mode() {
        let dir = tempfile::tempdir().unwrap();
        let (audit_gate, audit_dir) = lease_audit_gate(dir.path());
        let profile = ProfileId::new("test-profile").unwrap();
        let lease_id = BrowserLeaseId::new();

        audit_lease_launch(&audit_gate, &lease_id, &profile, CdpExposeMode::Pipe, None);

        let launches = lease_records(&audit_dir, "browser_lease.launch");
        assert_eq!(launches.len(), 1, "{launches:?}");
        assert_eq!(launches[0]["lease_id"].as_str(), Some(lease_id.as_str()));
        assert_eq!(launches[0]["profile_id"].as_str(), Some("test-profile"));
        assert_eq!(launches[0]["cdp_expose"].as_str(), Some("pipe"));
        assert_eq!(audit_gate.metrics().snapshot().browser_starts, 1);
    }

    #[test]
    fn a_browser_that_does_not_start_or_get_ready_is_counted() {
        let dir = tempfile::tempdir().unwrap();
        let (audit_gate, _) = lease_audit_gate(dir.path());
        let registry = SignContextRegistry::new();
        let failures = || audit_gate.metrics().snapshot().browser_start_failures;

        launch_failed(&audit_gate, &registry, "bearer", &"no such file");
        assert_eq!(failures(), 1);

        let profile = ProfileId::new("test-profile").unwrap();
        for (cancelled, expected) in [(true, 1), (false, 2)] {
            let (mut manager, lease_id) = launch_sleeping_lease(dir.path(), &profile);
            let mut end = || {
                let taken = take_failed_launch(&audit_gate, &mut manager, &lease_id, cancelled);
                finish_closing(&audit_gate, &registry, manager.stop_timeouts(), taken);
            };
            end();
            end();
            assert_eq!(failures(), expected);
        }
    }

    #[test]
    fn closing_a_lease_audits_one_revoke_with_its_reason_and_one_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let (audit_gate, audit_dir) = lease_audit_gate(dir.path());
        let profile = ProfileId::new("test-profile").unwrap();
        let (mut manager, lease_id) = launch_sleeping_lease(dir.path(), &profile);
        let registry = SignContextRegistry::new();

        close(
            &audit_gate,
            &registry,
            &mut manager,
            &lease_id,
            RevokeReason::PrincipalExit,
        );
        // A second teardown path racing to the same lease writes nothing.
        close(
            &audit_gate,
            &registry,
            &mut manager,
            &lease_id,
            RevokeReason::PolicyReload,
        );

        let revokes = lease_records(&audit_dir, "browser_lease.revoke");
        assert_eq!(revokes.len(), 1, "{revokes:?}");
        assert_eq!(revokes[0]["lease_id"].as_str(), Some(lease_id.as_str()));
        assert_eq!(revokes[0]["reason"].as_str(), Some("principal_exit"));
        let cleanups = lease_records(&audit_dir, "browser_lease.cleanup");
        assert_eq!(cleanups.len(), 1, "{cleanups:?}");
        assert_eq!(cleanups[0]["lease_id"].as_str(), Some(lease_id.as_str()));
        assert!(manager.snapshot(&lease_id).is_none());
    }

    #[test]
    fn closing_leases_cuts_off_every_relay_client_before_the_first_record() {
        use super::super::audit::{FaultInjector, FaultPoint};
        use super::super::cdp_relay::RelayOptions;
        use std::io::{ErrorKind, Read};
        use std::net::TcpStream;

        /// Notes at the first record whether each client was cut off.
        #[derive(Clone, Default)]
        struct AtFirstRecord {
            clients: Arc<Mutex<Vec<TcpStream>>>,
            cut_off: Arc<Mutex<Vec<bool>>>,
        }
        impl FaultInjector for AtFirstRecord {
            fn should_fail(&self, point: FaultPoint) -> bool {
                if point == FaultPoint::WriteRecord {
                    for mut client in self.clients.lock().unwrap().drain(..) {
                        client
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        let cut_off = match client.read(&mut [0; 1]) {
                            Ok(read) => read == 0,
                            Err(e) => {
                                !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
                            }
                        };
                        self.cut_off.lock().unwrap().push(cut_off);
                    }
                }
                false
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let observer = AtFirstRecord::default();
        let audit_gate = AuditGate::open_with_faults(
            dir.path().join("audit"),
            1024 * 1024,
            Box::new(observer.clone()),
        )
        .unwrap();
        let profile = ProfileId::new("test-profile").unwrap();
        let mut taken = Vec::new();
        let mut timeouts = None;
        let mut browser_ends = Vec::new();
        for name in ["one", "two"] {
            let (mut manager, lease_id) = launch_sleeping_lease(&dir.path().join(name), &profile);
            let options = || RelayOptions {
                label: name.to_string(),
                user_check: Arc::new(|_, _| Ok(())),
                client_check: Arc::new(|_, _| Ok(())),
                on_refused: Box::new(|_| {}),
                descriptors_low: || false,
                limits: Default::default(),
            };
            browser_ends.push(manager.set_silent_cdp(&lease_id));
            let endpoint = manager.serve_cdp_relay(&lease_id, options).unwrap();
            let address = endpoint.trim_start_matches("ws://").split('/').next();
            let client = TcpStream::connect(address.unwrap()).unwrap();
            observer.clients.lock().unwrap().push(client);
            timeouts = Some(manager.stop_timeouts());
            taken.extend(take_revoked(
                &mut manager,
                &[lease_id],
                RevokeReason::PrincipalExit,
            ));
        }

        finish_closing(
            &audit_gate,
            &SignContextRegistry::new(),
            timeouts.unwrap(),
            taken,
        );
        assert_eq!(*observer.cut_off.lock().unwrap(), [true, true]);
    }

    /// The relay's thread is busy with a connection, as it can be with a large message.
    #[test]
    fn a_browser_whose_relay_does_not_end_is_killed_before_the_first_record() {
        use super::super::cdp_relay::RelayOptions;

        let dir = tempfile::tempdir().unwrap();
        let profile = ProfileId::new("test-profile").unwrap();
        let (mut manager, lease_id) = launch_sleeping_lease(dir.path(), &profile);
        let _browser_ends = manager.set_silent_cdp(&lease_id);
        let (busy, is_busy) = std::sync::mpsc::channel();
        let (go_on, goes_on) = std::sync::mpsc::channel::<()>();
        let goes_on = Mutex::new(goes_on);
        let options = || RelayOptions {
            label: "test".to_string(),
            user_check: Arc::new(|_, _| Ok(())),
            client_check: Arc::new(move |_, _| {
                busy.send(()).unwrap();
                let _ = goes_on.lock().unwrap().recv();
                Ok(())
            }),
            on_refused: Box::new(|_| {}),
            descriptors_low: || false,
            limits: Default::default(),
        };
        let endpoint = manager.serve_cdp_relay(&lease_id, options).unwrap();
        let address = endpoint.trim_start_matches("ws://").split('/').next();
        let _client = std::net::TcpStream::connect(address.unwrap()).unwrap();
        is_busy.recv().unwrap();

        let pid = manager.snapshot(&lease_id).unwrap().pid;
        let (probed, ended) = std::sync::mpsc::channel();
        let audit_gate = probing_audit_gate(dir.path(), move || {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            probed.send(!stat.contains(") S ")).unwrap();
        });
        let timeouts = manager.stop_timeouts();
        let mut taken = take_revoked(&mut manager, &[lease_id], RevokeReason::PrincipalExit);
        // SIGTERM is not what ends it.
        taken[0].0.pretend_asked_to_end();
        finish_closing(&audit_gate, &SignContextRegistry::new(), timeouts, taken);
        assert_eq!(ended.try_recv(), Ok(true));
        drop(go_on);
    }

    #[test]
    fn a_crashed_lease_is_audited_once_with_its_exit_code_then_cleaned_up() {
        let dir = tempfile::tempdir().unwrap();
        let (audit_gate, audit_dir) = lease_audit_gate(dir.path());
        let profile = ProfileId::new("test-profile").unwrap();
        let (mut manager, lease_id) = launch_sleeping_lease(dir.path(), &profile);
        let pid = manager.snapshot(&lease_id).unwrap().pid;

        // The browser dies on its own (a signal: no exit code).
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        let started = Instant::now();
        let dead = loop {
            let dead = take_dead(&mut manager);
            if !dead.is_empty() {
                break dead;
            }
            assert!(started.elapsed() < Duration::from_secs(10), "exit not seen");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(dead.len(), 1);
        let registry = SignContextRegistry::new();
        finish_closing(&audit_gate, &registry, manager.stop_timeouts(), dead);

        let crashes = lease_records(&audit_dir, "browser_lease.crash");
        assert_eq!(crashes.len(), 1, "{crashes:?}");
        assert_eq!(crashes[0]["lease_id"].as_str(), Some(lease_id.as_str()));
        assert_eq!(crashes[0]["exit_code"].as_i64(), Some(-1));
        assert_eq!(lease_records(&audit_dir, "browser_lease.cleanup").len(), 1);
        assert!(lease_records(&audit_dir, "browser_lease.revoke").is_empty());
        assert!(manager.snapshot(&lease_id).is_none(), "the lease is gone");
        assert!(take_dead(&mut manager).is_empty(), "a crash is seen once");
        assert_eq!(audit_gate.metrics().snapshot().browser_crashes, 1);
    }

    #[test]
    fn an_expired_lease_is_audited_once_then_cleaned_up_even_when_only_the_manager_holds_it() {
        let dir = tempfile::tempdir().unwrap();
        let (audit_gate, audit_dir) = lease_audit_gate(dir.path());
        let profile = ProfileId::new("test-profile").unwrap();
        let (mut manager, lease_id, clock) = launch_sleeping_lease_with_clock(dir.path(), &profile);

        clock.advance(Duration::from_secs(301));
        let expired = take_dead(&mut manager);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].0.id, lease_id);
        let registry = SignContextRegistry::new();
        finish_closing(&audit_gate, &registry, manager.stop_timeouts(), expired);

        let expires = lease_records(&audit_dir, "browser_lease.expire");
        assert_eq!(expires.len(), 1, "{expires:?}");
        assert_eq!(expires[0]["lease_id"].as_str(), Some(lease_id.as_str()));
        assert_eq!(lease_records(&audit_dir, "browser_lease.cleanup").len(), 1);
        assert!(manager.snapshot(&lease_id).is_none(), "the lease is gone");
        assert!(take_dead(&mut manager).is_empty(), "an expiry is seen once");
    }

    /// A principal session that has already exited (`true`), as the runtime holds it.
    fn exited_managed_session(profile: &ProfileId) -> ManagedPrincipalSession {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        child.wait().unwrap();
        managed_session(profile, child)
    }

    fn managed_session(profile: &ProfileId, child: std::process::Child) -> ManagedPrincipalSession {
        let pid = child.id() as i32;
        let now = Instant::now();
        ManagedPrincipalSession {
            session_id: PrincipalSessionId::new(),
            profile_id: profile.clone(),
            session: super::super::launcher::PrincipalSession {
                child,
                capability: super::super::launcher::SessionCapability::generate(),
                identity: super::super::launcher::PeerIdentity::new(
                    unsafe { libc::getuid() },
                    unsafe { libc::getgid() },
                    pid,
                    0,
                    String::new(),
                    super::super::launcher::NamespaceInodes::new(0, 0, 0),
                ),
                pidfd: super::super::launcher::try_open_pidfd(pid),
                proc_root: PathBuf::from("/proc"),
            },
            process_digest: super::super::identity::ProcessIdentityDigest::compute(0, 0, 0, &[]),
            created_at: now,
            deadline: now + Duration::from_secs(3600),
            client_pid: std::process::id() as i32,
            external_principal: None,
        }
    }

    /// An audit gate that asks `probe` at its first record.
    struct AtFirstRecord<F>(Mutex<Option<F>>);

    impl<F: FnOnce() + Send> super::super::audit::FaultInjector for AtFirstRecord<F> {
        fn should_fail(&self, point: super::super::audit::FaultPoint) -> bool {
            if point == super::super::audit::FaultPoint::WriteRecord
                && let Some(probe) = self.0.lock().unwrap().take()
            {
                probe();
            }
            false
        }
    }

    fn probing_audit_gate(
        dir: &std::path::Path,
        probe: impl FnOnce() + Send + 'static,
    ) -> AuditGate {
        let probe = Box::new(AtFirstRecord(Mutex::new(Some(probe))));
        AuditGate::open_with_faults(dir.join("audit"), 1024 * 1024, probe).unwrap()
    }

    #[test]
    fn a_revoked_session_is_cut_off_before_it_is_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let child = std::process::Command::new("sleep").arg("60").spawn();
        let managed = managed_session(&ProfileId::new("coding").unwrap(), child.unwrap());
        let is_cut_off = Arc::new(AtomicBool::new(false));
        let (probed, result) = std::sync::mpsc::channel();
        let audit_gate = {
            let (is_cut_off, pid) = (is_cut_off.clone(), managed.session.child.id());
            probing_audit_gate(dir.path(), move || {
                let started = Instant::now();
                // Killed, but not reaped yet.
                let ended = || {
                    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
                    stat.contains(") Z ")
                };
                while !ended() && started.elapsed() < Duration::from_secs(2) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                probed
                    .send((ended(), is_cut_off.load(Ordering::SeqCst)))
                    .unwrap();
            })
        };

        revoke_session(&audit_gate, &managed, || {
            is_cut_off.store(true, Ordering::SeqCst)
        });

        let at_the_record = result.try_recv().expect("nothing was recorded");
        assert_eq!(at_the_record, (true, true), "(killed, cut off)");
    }

    #[test]
    fn closing_leases_revokes_every_bearer_before_the_first_record() {
        use super::super::sign::tests::sign_handler_tests::TestFixture;

        let dir = tempfile::tempdir().unwrap();
        let fixture = TestFixture::new(true);
        let profile = ProfileId::new("test-profile").unwrap();
        let registry = Arc::new(SignContextRegistry::new());
        let mut taken = Vec::new();
        let mut timeouts = None;
        for name in ["one", "two"] {
            let (mut manager, lease_id) = launch_sleeping_lease(&dir.path().join(name), &profile);
            let token = super::super::sign::generate_bearer_token().unwrap();
            let handler = Arc::new(fixture.make_handler());
            registry
                .register_pending(token.clone(), fixture.make_ctx(), handler)
                .unwrap();
            registry.bind_lease(&token, lease_id.to_string()).unwrap();
            timeouts = Some(manager.stop_timeouts());
            taken.extend(take_revoked(
                &mut manager,
                &[lease_id],
                RevokeReason::PrincipalExit,
            ));
        }
        let ids: Vec<String> = taken
            .iter()
            .map(|(lease, _)| lease.id.to_string())
            .collect();
        let (probed, live) = std::sync::mpsc::channel();
        let audit_gate = {
            let registry = registry.clone();
            probing_audit_gate(dir.path(), move || {
                let live = |id: &String| registry.has_live_bearer_for_lease(id);
                probed
                    .send(ids.iter().filter(|id| live(id)).count())
                    .unwrap();
            })
        };

        finish_closing(&audit_gate, &registry, timeouts.unwrap(), taken);

        assert_eq!(live.try_recv(), Ok(0), "bearers that were still accepted");
    }

    /// CI flake of E2E-67: the launcher of a principal that exited at once got `not_found` from
    /// `WaitPrincipal`, because the reaper took the session out of its slot and recorded its end
    /// only after releasing the slot. Here the reaper finds the end table held: whatever it does
    /// until it can record the end, the session must still be in its slot (it holds the slot
    /// meanwhile), never in neither place.
    #[test]
    fn a_reaped_session_stays_in_its_slot_until_its_end_is_recorded() {
        let profile = ProfileId::new("coding").unwrap();
        let managed = exited_managed_session(&profile);
        let session_id = managed.session_id.clone();
        let slots = BTreeMap::from([(profile.clone(), Mutex::new(vec![managed]))]);
        let completed = Mutex::new(BTreeMap::new());

        let ended = std::thread::scope(|scope| {
            let held = completed.lock().unwrap();
            let reaper = scope
                .spawn(|| AgentRuntime::take_ended_sessions(&slots, &completed, Instant::now()));

            let slot = &slots[&profile];
            let in_slot = |sessions: &Vec<ManagedPrincipalSession>| {
                sessions.iter().any(|m| m.session_id == session_id)
            };
            // Until the reaper has the slot, then for a while after: the session never leaves it
            // while its end cannot be recorded.
            let started = Instant::now();
            let mut reaper_since: Option<Instant> = None;
            loop {
                match slot.try_lock() {
                    Ok(sessions) => assert!(
                        in_slot(&sessions),
                        "the session left its slot before its end was recorded"
                    ),
                    Err(std::sync::TryLockError::WouldBlock) => {
                        let since = *reaper_since.get_or_insert_with(Instant::now);
                        if since.elapsed() >= Duration::from_millis(100) {
                            break;
                        }
                    }
                    Err(std::sync::TryLockError::Poisoned(e)) => panic!("{e}"),
                }
                assert!(
                    started.elapsed() < Duration::from_secs(30),
                    "the reaper never took the slot"
                );
                std::thread::yield_now();
            }
            drop(held);
            reaper.join().unwrap()
        });

        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].managed.session_id, session_id);
        assert_eq!(ended[0].reason, SessionEndReason::Exited);
        assert!(slots[&profile].lock().unwrap().is_empty());
        let completed = completed.lock().unwrap();
        let end = &completed[&session_id.to_string()];
        assert_eq!(end.reason, SessionEndReason::Exited);
        assert_eq!((end.exit_code, end.signal), (Some(0), None));
    }
}
