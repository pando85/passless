use std::collections::HashSet;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use passless_core::agent::config::{ANY_RP_ID, CdpExposeMode, LOCALHOST_RP_ID};
use passless_core::agent::protocol::{
    BrowserStatusResponse, ErrorCode, MAX_MESSAGE_SIZE, PrincipalResponse, ProtocolError,
    RecommendedAction,
};
use passless_core::agent::{
    BrowserLeaseId, BrowserScope, CredentialRef, ExternalPrincipal, PrincipalSessionId, ProfileId,
};

use super::launches::{LaunchTurn, WaitsFor};
use super::{
    ActiveBrowserLease, AgentRuntime, ProfileRuntime, SharedBrowserLease, check_descriptors, gates,
    launch_failed, require_enabled,
};
use crate::agent::audit::AuditGate;
use crate::agent::audit_events::{
    BrowserControlOutcome, BrowserControlRequestBuilder, BrowserCookiesOutcome,
    BrowserCookiesReadBuilder, RevokeReason,
};
use crate::agent::browser::{
    BrowserConfig, CdpError, INTERCEPTION_ATTACH_TIMEOUT, InterceptionState, LaunchError,
    LeaseState, Place, await_interception,
};
use crate::agent::capacity::descriptors_low;
use crate::agent::cdp_owner::{check_client_process, check_client_user};
use crate::agent::cdp_relay::{ClientCheck, Limits, RelayOptions};
use crate::agent::cookies;
use crate::agent::identity::ProcessIdentityDigest;
use crate::agent::lock_order::{LockLevel, Tracked, lock};
use crate::agent::profile_size::OVER_LIMIT;
use crate::agent::session::AgentSession;
use crate::agent::sign::BrowserLeaseActivation;
use crate::agent::slots::{NO_FREE_SLOT, NO_SLOT_CONNECTED, NoSlot};
use crate::storage::{CredentialFilter, CredentialStorage, for_each_readable, passed_over};

const BROWSER_TTL: Duration = Duration::from_secs(3600);
const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_ACTIVE_TTL_SECS: u64 = 86_400;
/// How long a launch waits for the one before it.
const LAUNCH_TURN_TIMEOUT: Duration = Duration::from_secs(40);
/// How many refused requests of one relay are audited: an MCP server may repeat one forever.
const MAX_AUDITED_REFUSALS: u32 = 64;
/// How long reading the cookies from the browser may take.
const COOKIES_TIMEOUT: Duration = Duration::from_secs(5);
/// The most cookies answered, as JSON: the rest of an answer fits into `MAX_MESSAGE_SIZE` with it.
const MAX_COOKIES_BYTES: usize = MAX_MESSAGE_SIZE - 1024;

fn poisoned(what: &str) -> ProtocolError {
    ProtocolError::new(
        ErrorCode::Internal,
        format!("{what} lock poisoned"),
        RecommendedAction::Abort,
    )
}

/// The credentials of the store that a browser of `profile_id` may sign in with, for its grant: those of
/// `rp_ids` that are among `pins`, if there are any. Which of them a sign-in uses is decided then, from
/// what the store has and what the policy says, so this neither fails nor leaves out what cannot be read
/// now: the sign-in tells the reason.
pub(super) fn credentials_in_scope(
    storage: &mut dyn CredentialStorage,
    profile_id: &ProfileId,
    rp_ids: &[String],
    pins: Option<&[CredentialRef]>,
) -> Vec<CredentialRef> {
    let mut credential_refs = Vec::new();
    let mut add = |rp_id: &str, id: &[u8]| {
        // A `*` scope covers every RP but `localhost` (ADR 0014 section 6.1).
        let rp_allowed = rp_ids.iter().any(|rp| {
            rp.eq_ignore_ascii_case(rp_id)
                || (rp == ANY_RP_ID && !rp_id.eq_ignore_ascii_case(LOCALHOST_RP_ID))
        });
        let credential_ref = CredentialRef::with_default_domain(id);
        if rp_allowed && pins.is_none_or(|pins| pins.contains(&credential_ref)) {
            credential_refs.push(credential_ref);
        }
    };
    let mut read = HashSet::new();
    let walked = for_each_readable(storage, CredentialFilter::None, |credential| {
        add(&credential.rp.id, &credential.id);
        read.insert(credential.id);
        ControlFlow::Continue(())
    });
    if !matches!(walked, Ok(0)) {
        for (rp_id, id) in passed_over(storage, &read).into_iter().flatten() {
            add(&rp_id, &id);
        }
    }
    if walked.is_err() {
        log::warn!("profile '{profile_id}': the passkey store cannot be read at the launch");
        for pin in pins.into_iter().flatten() {
            if !credential_refs.contains(pin) {
                credential_refs.push(pin.clone());
            }
        }
    }
    credential_refs
}

impl AgentRuntime {
    /// Ensure that the verified principal owns a live managed browser, in the profile's CDP mode.
    ///
    /// Port mode returns the browser's loopback CDP endpoint. In pipe mode (the default) the
    /// browser's CDP pipes stay with the daemon (ADR 0014 section 4.3): the principal drives the
    /// browser through `browser-control` and gets no endpoint, unless it asks for one with
    /// `direct_cdp`, for an MCP server. Then the daemon serves the pipes to one client through its
    /// filter (`cdp_relay.rs`) and returns that endpoint. Everything else is the same for both
    /// modes: the principal checks of `handle_principal`, the interception gate (no result before
    /// the worker attached and is allowed in incognito), the grants and bearers bound to the
    /// session, the B1 lifetime and the lease audit records.
    ///
    /// For session-scoped profiles, each session gets its own browser lease.
    /// For profile-scoped profiles, sessions on the same profile share a single browser.
    /// The launch turn makes concurrent Playwright discovery requests single-flight.
    ///
    /// It holds no lock while it waits (LOCKING.md, "Browser launch"): the session can end and
    /// the profile can be disabled meanwhile, which cancels the launch.
    ///
    /// `client_roots` are the processes whose descendants may connect to the relay: the session's
    /// own and the one that launched it, whose child the MCP server may be.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_ensure_browser(
        &self,
        profile_id: &ProfileId,
        session_id: &PrincipalSessionId,
        process_digest: &ProcessIdentityDigest,
        external_principal: Option<&ExternalPrincipal>,
        start_url: Option<&str>,
        headed: bool,
        direct_cdp: bool,
        client_roots: &[u32],
        profile: &ProfileRuntime,
    ) -> Result<PrincipalResponse, ProtocolError> {
        let turn = self.launch_turn(profile_id, profile, Some(session_id))?;

        // Rules, limits, the CDP mode and the session TTL come from the configuration in force,
        // which a policy reload may have replaced since the daemon started, or while this waited for
        // its turn (ADR 0014 section 6.4).
        let live_config = self.live_profile_config(profile);
        let profile_config = &live_config;
        let mode = profile_config.browser_cdp_expose.unwrap_or_default();
        gates::check_ensure_browser_mode(mode, direct_cdp, profile_config.browser_scope)?;
        self.report_browser_over_limit(profile, session_id)?;
        if headed && self.slots.is_some() {
            return Err(ProtocolError::new(
                ErrorCode::Forbidden,
                "browsers run in slots here, which have no display: only headless ones work",
                RecommendedAction::FixRequest,
            ));
        }
        let relayed = direct_cdp && mode == CdpExposeMode::Pipe;
        // The endpoint for this caller, of a lease that is in the bookkeeping.
        let endpoint_for_caller = |lease_id: &BrowserLeaseId, endpoint: Option<String>| {
            self.while_wanted(profile_id, profile, session_id, &turn, || {
                if !relayed {
                    return Ok(endpoint);
                }
                {
                    let relay = self.serve_cdp_relay(
                        lease_id,
                        (profile_id, session_id),
                        external_principal,
                        client_roots,
                    );
                    relay.map(Some)
                }
            })
        };

        if profile.profile_config.browser_scope == BrowserScope::Profile {
            let shared_lease_id = profile
                .shared_browsers
                .lock()
                .map_err(|_| poisoned("shared browser"))?
                .get(profile_id)
                .map(|lease| lease.lease_id.clone());

            if let Some(lease_id) = shared_lease_id {
                if let Some((state, endpoint)) = self.open_lease(&lease_id, mode) {
                    // A degraded lease is withheld until its worker re-attaches.
                    let (interception, incognito_allowed) =
                        self.require_attached_interception(&lease_id)?;
                    self.while_wanted(profile_id, profile, session_id, &turn, || {
                        {
                            let mut shared = profile
                                .shared_browsers
                                .lock()
                                .map_err(|_| poisoned("shared browser"))?;
                            let lease = shared
                                .get_mut(profile_id)
                                .filter(|lease| lease.lease_id == lease_id)
                                .ok_or_else(launch_cancelled)?;
                            if lease.attach(session_id) {
                                lease.sync_ref_count();
                            }
                        }
                        profile
                            .active_browser
                            .lock()
                            .map_err(|_| poisoned("active browser"))?
                            .insert(
                                session_id.clone(),
                                ActiveBrowserLease {
                                    lease_id: lease_id.clone(),
                                    session_id: session_id.clone(),
                                    over_limit: false,
                                },
                            );
                        Ok(())
                    })?;
                    return Ok(browser_ensured(
                        state.to_string(),
                        endpoint,
                        mode,
                        true,
                        interception,
                        incognito_allowed,
                    ));
                }

                self.close_leases(std::slice::from_ref(&lease_id), RevokeReason::Superseded);
                let mut shared = profile
                    .shared_browsers
                    .lock()
                    .map_err(|_| poisoned("shared browser"))?;
                if shared
                    .get(profile_id)
                    .is_some_and(|lease| lease.lease_id == lease_id)
                {
                    shared.remove(profile_id);
                }
            }
        }

        let active_lease_id = profile
            .active_browser
            .lock()
            .map_err(|_| poisoned("active browser"))?
            .get(session_id)
            .map(|active| active.lease_id.clone());

        if let Some(lease_id) = active_lease_id {
            if let Some((state, endpoint)) = self.open_lease(&lease_id, mode) {
                // A degraded lease is withheld until its worker re-attaches.
                let (interception, incognito_allowed) =
                    self.require_attached_interception(&lease_id)?;
                let endpoint = endpoint_for_caller(&lease_id, endpoint)?;
                return Ok(browser_ensured(
                    state.to_string(),
                    endpoint,
                    mode,
                    false,
                    interception,
                    incognito_allowed,
                ));
            }

            // The profile bookkeeping is stale. Revoke any sign token bound to the old lease
            // before allowing a replacement browser to be created.
            self.close_leases(&[lease_id], RevokeReason::Superseded);
            profile
                .active_browser
                .lock()
                .map_err(|_| poisoned("active browser"))?
                .remove(session_id);
        }

        // Other sessions (and admin-launched browsers) may have live leases for the same
        // authority profile. They are intentionally outside this principal's ownership namespace.

        check_descriptors()?;

        // The browser binary: the profile's `browser_command`, else `agents.browser_path`, else
        // auto-detection. Branded Google Chrome and chrome-headless-shell are refused (R14), and a
        // distinct-UID principal only gets a root-owned, principal-unwritable binary (V-H7).
        let launch = self.resolve_browser_launch(profile, profile_config, headed)?;

        let runtime_root = profile_config
            .browser_runtime_root
            .clone()
            .unwrap_or_else(|| crate::agent::browser::default_runtime_root().1);
        let rp_ids = profile_config.rule_rp_ids();
        let config = BrowserConfig {
            executable: launch.executable,
            start_url: start_url
                .map(str::to_owned)
                .or_else(|| profile_config.start_url.clone()),
            extra_args: launch.extra_args,
            runtime_root,
            ttl: BROWSER_TTL,
            login_timeout: LOGIN_TIMEOUT,
            rp_ids,
            start_url_rules: profile_config.rules.clone(),
            target_uid: profile.browser_uid.unwrap_or(profile.daemon_uid),
            target_gid: profile.browser_gid.unwrap_or(profile.daemon_gid),
            daemon_uid: profile.daemon_uid,
            daemon_gid: profile.daemon_gid,
            cdp_expose: mode,
            cdp_port: match mode {
                CdpExposeMode::Port => profile_config.browser_cdp_port.unwrap_or(0),
                CdpExposeMode::Pipe => 0,
            },
            // Every scope: the browser is forked on the long-lived launcher thread, so its
            // parent-death signal fires only when the daemon dies (defect B1); revocation,
            // expiry and session end terminate it explicitly.
            bind_parent_death: true,
            profile_limit: self.browser_profile_limit(),
        };

        // The browser's relay must be able to reach a sign socket of its own UID; refuse up front
        // rather than time out waiting for an attach that cannot happen.
        let sign_socket = self.sign_socket_for(config.target_uid)?;

        let bearer_token = crate::agent::sign::generate_bearer_token().map_err(|e| {
            ProtocolError::new(
                ErrorCode::Internal,
                format!("failed to generate browser bearer token: {e}"),
                RecommendedAction::Abort,
            )
        })?;

        // Registration authority is policy only (`register = "allow"` on an exact RP rule); the
        // bearer is bound to the browser lease in `finish_principal_browser_launch` and revoked
        // with it.
        // One bearer session backs both the sign and the registration context of this bearer: it
        // is bound to the principal digest, the revocation epoch now in force and the session TTL
        // (ADR 0014 section 9).
        let session =
            self.new_bearer_session(profile_id, *process_digest.as_bytes(), profile_config);
        session.bind_external_principal(external_principal);
        let registration_ctx =
            crate::agent::register::RegisterContext::new(profile_id.clone(), session.clone());
        let registration_handler = Arc::new(crate::agent::register::RegisterHandler {
            policy_runtime: self.policy_runtime.clone(),
            credential_storage: profile.backend.credential_storage.clone(),
            audit_gate: self.audit_gate.clone(),
            key_provider: profile.backend.key_provider.clone(),
            security_config: profile.security_config.clone(),
            operation_lock: profile.backend.operation_lock.clone(),
            escalation: self.escalation.clone(),
            audit_deployment: profile.audit_deployment(),
        });
        self.while_wanted(profile_id, profile, session_id, &turn, || {
            turn.set_bearer(&bearer_token);
            self.sign_registry
                .register_pending_registration(
                    bearer_token.clone(),
                    registration_ctx,
                    registration_handler,
                )
                .map_err(|e| {
                    ProtocolError::new(
                        ErrorCode::Internal,
                        format!("failed to register browser registration context: {e}"),
                        RecommendedAction::Abort,
                    )
                })
        })?;

        let metadata = crate::agent::browser::AgentEndpointMetadata {
            socket_path: sign_socket.to_string_lossy().into_owned(),
            bearer_token: bearer_token.clone(),
        };
        let started = self.start_browser(
            &config,
            profile_id,
            &session,
            &metadata,
            &turn,
            Some(session_id),
        );
        let lease_id = match started {
            Ok(id) => id,
            Err(e) => {
                let registry = &self.sign_registry;
                if turn.is_cancelled() {
                    registry.revoke_registration(&bearer_token);
                    return Err(launch_cancelled());
                }
                return Err(launch_failed(&self.audit_gate, registry, &bearer_token, &e));
            }
        };
        let result = self
            .finish_principal_browser_launch(
                profile_id,
                session_id,
                process_digest,
                &session,
                profile,
                &config,
                &bearer_token,
                &lease_id,
                &turn,
            )
            .and_then(|response| {
                // The start URL is opened only now that interception is attached and the bearer's
                // contexts are registered (defect B2).
                self.open_deferred_start_url(&lease_id);
                self.while_wanted(profile_id, profile, session_id, &turn, || Ok(response))
            });

        if result.is_err() {
            self.sign_registry.revoke(&bearer_token);
            self.sign_registry.revoke_registration(&bearer_token);
            self.close_failed_launch(&lease_id, &turn);
            self.forget_lease_in_profiles(&lease_id);
            if turn.is_cancelled() {
                return Err(launch_cancelled());
            }
        }
        let mut ensured = result?;
        // The start URL is open: from here on the relay owns the pipes. If it cannot start, the
        // browser stays, for the next request.
        if relayed && let PrincipalResponse::BrowserEnsured(status) = &mut ensured {
            status.cdp_endpoint = endpoint_for_caller(&lease_id, None)?;
        }
        Ok(ensured)
    }

    /// Tell the session once that its last browser was ended because of the space its profile took;
    /// otherwise the agent would only find its pages gone.
    fn report_browser_over_limit(
        &self,
        profile: &ProfileRuntime,
        session_id: &PrincipalSessionId,
    ) -> Result<(), ProtocolError> {
        let mut active = profile
            .active_browser
            .lock()
            .map_err(|_| poisoned("active browser"))?;
        if !active.get(session_id).is_some_and(|lease| lease.over_limit) {
            return Ok(());
        }
        active.remove(session_id);
        Err(browser_over_limit())
    }

    pub(super) fn manager(
        &self,
    ) -> Tracked<std::sync::MutexGuard<'_, crate::agent::browser::BrowserProcessManager>> {
        lock(&self.browser_manager, LockLevel::BrowserManager)
    }

    /// Wait, holding no lock, until this session (an administrator, without one) may launch a
    /// browser: until the launch before it finished. Refused once the session ended or the profile
    /// was disabled.
    pub(super) fn launch_turn<'a>(
        &self,
        profile_id: &ProfileId,
        profile: &'a ProfileRuntime,
        session_id: Option<&PrincipalSessionId>,
    ) -> Result<LaunchTurn<'a>, ProtocolError> {
        let shared = profile.profile_config.browser_scope == BrowserScope::Profile;
        let waits_for = match session_id {
            Some(_) if !shared => WaitsFor::SameSession,
            // A shared browser is launched once, and an administrator is given the browser that
            // is being launched.
            _ => WaitsFor::Any,
        };
        let deadline = Instant::now() + LAUNCH_TURN_TIMEOUT;
        loop {
            let turn = {
                let _slot = match session_id {
                    Some(session_id) => {
                        Some(self.live_session_slot(profile_id, profile, session_id)?)
                    }
                    None => None,
                };
                let _lifecycle = lock(&profile.lifecycle_lock, LockLevel::ProfileLifecycle);
                if self.shutdown.load(Ordering::Acquire) {
                    return Err(launch_cancelled());
                }
                // Under the lifecycle lock: disabling the profile cancels what begins before it.
                require_enabled(profile_id, profile)?;
                profile.launches.try_begin(session_id, waits_for)
            };
            if let Some(turn) = turn {
                return Ok(turn);
            }
            if Instant::now() >= deadline {
                return Err(ProtocolError::new(
                    ErrorCode::Busy,
                    "another browser launch of this profile is not finished",
                    RecommendedAction::RetryWithBackoff,
                ));
            }
            profile.launches.wait(Duration::from_millis(250));
        }
    }

    /// The profile's session slot, locked, if `session_id` is live in it and the profile enabled.
    pub(super) fn live_session_slot(
        &self,
        profile_id: &ProfileId,
        profile: &ProfileRuntime,
        session_id: &PrincipalSessionId,
    ) -> Result<impl Sized + '_, ProtocolError> {
        self.managed_sessions
            .get(profile_id)
            .map(|slot| lock(slot, LockLevel::ManagedSession))
            .filter(|sessions| {
                profile.enabled.load(Ordering::Acquire)
                    && sessions.iter().any(|s| s.session_id == *session_id)
            })
            .ok_or_else(session_ended)
    }

    /// Run `commit` unless the launch is no longer wanted. The locks it holds make the two
    /// exclusive: whoever ends the session, disables the profile or cancels its launches either
    /// did so before, or finds what `commit` recorded.
    fn while_wanted<T>(
        &self,
        profile_id: &ProfileId,
        profile: &ProfileRuntime,
        session_id: &PrincipalSessionId,
        turn: &LaunchTurn<'_>,
        commit: impl FnOnce() -> Result<T, ProtocolError>,
    ) -> Result<T, ProtocolError> {
        let _slot = self.live_session_slot(profile_id, profile, session_id)?;
        let _lifecycle = lock(&profile.lifecycle_lock, LockLevel::ProfileLifecycle);
        if turn.is_cancelled() {
            return Err(launch_cancelled());
        }
        commit()
    }

    /// Start a browser without any lock, audit it and hand it to the manager. This alone decides where a
    /// browser runs, and binds the bearer's `session` to its user before it starts.
    pub(super) fn start_browser(
        &self,
        config: &BrowserConfig,
        profile_id: &ProfileId,
        session: &AgentSession,
        metadata: &crate::agent::browser::AgentEndpointMetadata,
        turn: &LaunchTurn<'_>,
        session_id: Option<&PrincipalSessionId>,
    ) -> Result<BrowserLeaseId, LaunchError> {
        let launcher = self.manager().launcher();
        let cancelled = || turn.is_cancelled() || self.shutdown.load(Ordering::Acquire);
        let launched = match &self.slots {
            Some(slots) => {
                let server = session_id.and_then(|session_id| self.server_of(session_id));
                let start = || {
                    let place = match &server {
                        Some(server) => Place::beside_server(server.slot()),
                        None => {
                            let taken = slots
                                .pool
                                .wait_for_slot(&cancelled)
                                .map_err(|why| no_slot(why, self.manager().next_expiry()))?;
                            Place::whole(taken)
                        }
                    };
                    session.bind_browser_uid(place.uid());
                    launcher.launch_in_slot(
                        place,
                        &slots.sockets,
                        config,
                        profile_id.clone(),
                        metadata,
                        &cancelled,
                    )
                };
                match start() {
                    // With the slot of its MCP server, the whole session is lost.
                    Err(LaunchError::SlotLost(why)) if server.is_none() => {
                        log::warn!("profile '{profile_id}': {why}; trying another browser slot");
                        start()
                    }
                    launched => launched,
                }
            }
            None => {
                session.bind_browser_uid(config.target_uid);
                launcher
                    .launch(config, profile_id.clone(), Some(metadata), &cancelled)
                    .map_err(|e| e.or_no_space(&config.runtime_root))
            }
        };
        let mut lease = launched?;
        let external_principal = session.external_principal();
        lease.set_external_principal(external_principal);
        self.audit_launch(
            &lease.id,
            profile_id,
            config,
            lease.slot_user(),
            external_principal,
        );
        let lease_id = self.manager().adopt(lease);
        // Cancelled just before: the caller sees it at its next step, and closes the lease.
        turn.set_lease(&lease_id);
        Ok(lease_id)
    }

    /// `error` of a browser that did not get ready, as that of a full volume if it is one. A slot has its own.
    pub(super) fn with_space(&self, error: LaunchError, config: &BrowserConfig) -> LaunchError {
        match &self.slots {
            Some(_) => error,
            None => error.or_no_space(&config.runtime_root),
        }
    }

    /// The state and the CDP channel of a lease that can still be used in `mode`.
    fn open_lease(
        &self,
        lease_id: &BrowserLeaseId,
        mode: CdpExposeMode,
    ) -> Option<(LeaseState, Option<String>)> {
        let manager = self.manager();
        if !manager.lease_is_open(lease_id) {
            return None;
        }
        let state = manager.snapshot(lease_id)?.state;
        Some((state, lease_cdp_access(&manager, lease_id, mode)?))
    }

    /// The endpoint of the lease's CDP relay, which is started on the first call. Refused requests
    /// are audited like those of `browser-control`, up to [`MAX_AUDITED_REFUSALS`] per relay. Called
    /// in [`Self::while_wanted`], so whoever ends the session finds the lease with its relay.
    fn serve_cdp_relay(
        &self,
        lease_id: &BrowserLeaseId,
        (profile_id, session_id): (&ProfileId, &PrincipalSessionId),
        external_principal: Option<&ExternalPrincipal>,
        client_roots: &[u32],
    ) -> Result<String, ProtocolError> {
        let server = self.server_of(session_id);
        let options = || {
            let roots: Arc<[u32]> = client_roots.into();
            let users_of = Arc::clone(&roots);
            let audit_gate = self.audit_gate.clone();
            let profile = profile_id.clone();
            let lease = lease_id.clone();
            let external_principal = external_principal.cloned();
            let audited = std::cell::Cell::new(0u32);
            let (user_check, client_check): (ClientCheck, ClientCheck) = match &server {
                // Only the session's own MCP server reaches the port where its clients come in.
                Some(_) => (Arc::new(|_, _| Ok(())), Arc::new(|_, _| Ok(()))),
                None => (
                    Arc::new(move |client, relay| check_client_user(client, relay, &users_of)),
                    Arc::new(move |client, relay| check_client_process(client, relay, &roots)),
                ),
            };
            RelayOptions {
                label: format!("browser lease {lease_id}"),
                user_check,
                client_check,
                on_refused: Box::new(move |method| {
                    if audited.get() >= MAX_AUDITED_REFUSALS {
                        return;
                    }
                    audited.set(audited.get() + 1);
                    let _ = audit_gate.record(
                        BrowserControlRequestBuilder::new(
                            profile.clone(),
                            lease.clone(),
                            method,
                            BrowserControlOutcome::Denied,
                        )
                        .build()
                        .attributed_to(external_principal.as_ref()),
                    );
                }),
                descriptors_low,
                limits: Limits::default(),
            }
        };
        let mut manager = self.manager();
        if !manager.lease_is_relayed(lease_id) {
            check_descriptors()?;
        }
        let endpoint = manager
            .serve_cdp_relay(lease_id, options)
            .map_err(|e| match e {
                CdpError::Busy => ProtocolError::new(
                    ErrorCode::Conflict,
                    e.to_string(),
                    RecommendedAction::RetryWithBackoff,
                ),
                e => ProtocolError::new(
                    ErrorCode::Internal,
                    format!("the browser cannot be served to an MCP server: {e}"),
                    RecommendedAction::RetryWithBackoff,
                ),
            })?;
        if let Some(server) = &server
            && let Some(door) = manager.relay_door(lease_id)
        {
            server.set_relay(door);
        }
        Ok(endpoint)
    }

    /// The cookies the session's browser would send to `url`, for `passless_scrape` on a relayed
    /// browser: the wrapper cannot open a second connection to it. The configuration in force must
    /// list the site in `[agents.firecrawl]` and let the profile sign in there. Called with no lock
    /// held, and waits for the browser with none. Every request is audited, and cookies are handed
    /// out only to a session that is still live, once that is on the record.
    pub(super) fn handle_browser_cookies(
        &self,
        session_id: &PrincipalSessionId,
        external_principal: Option<&ExternalPrincipal>,
        url: &str,
        profile: &ProfileRuntime,
    ) -> Result<PrincipalResponse, ProtocolError> {
        let answer = self.read_browser_cookies(session_id, url, profile);
        audit_cookies(
            &self.audit_gate,
            session_id,
            external_principal,
            &profile.profile_id,
            url,
            answer,
            || {
                self.live_session_slot(&profile.profile_id, profile, session_id)
                    .map(drop)
            },
        )
    }

    fn read_browser_cookies(
        &self,
        session_id: &PrincipalSessionId,
        url: &str,
        profile: &ProfileRuntime,
    ) -> Result<PrincipalResponse, ProtocolError> {
        let refused = |message: String| {
            ProtocolError::new(ErrorCode::Forbidden, message, RecommendedAction::FixRequest)
        };
        let (url, host) = cookies::page_with_session(url).map_err(refused)?;
        {
            let _level = crate::agent::lock_order::enter(LockLevel::AgentConfig);
            let config = self
                .agent_config
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cookies::authorize(&config, profile.profile_id.as_str(), &host).map_err(refused)?;
        }
        let (lease_id, channel) = browser_of_session(profile, session_id)?
            .and_then(|lease_id| {
                let channel = self.manager().relay_channel(&lease_id)?;
                Some((lease_id, channel))
            })
            .ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::Conflict,
                    "this session has no browser that the daemon serves to an MCP server",
                    RecommendedAction::FixRequest,
                )
            })?;
        self.require_attached_interception(&lease_id)?;
        let deadline = Instant::now() + COOKIES_TIMEOUT;
        let mut call = |method: &'static str, params| {
            channel.call(
                method,
                params,
                deadline.saturating_duration_since(Instant::now()),
            )
        };
        let cookies = cookies::browser_cookies(&mut call, &url, &host).map_err(|message| {
            ProtocolError::new(ErrorCode::Internal, message, RecommendedAction::Retry)
        })?;
        let size = serde_json::to_vec(&cookies).map_or(usize::MAX, |json| json.len());
        if size > MAX_COOKIES_BYTES {
            return Err(refused(format!(
                "{host} keeps too many cookies to pass on; read the page with the browser tools"
            )));
        }
        Ok(PrincipalResponse::BrowserCookies { cookies })
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_principal_browser_launch(
        &self,
        profile_id: &ProfileId,
        session_id: &PrincipalSessionId,
        process_digest: &ProcessIdentityDigest,
        session: &Arc<crate::agent::session::AgentSession>,
        profile: &ProfileRuntime,
        config: &BrowserConfig,
        bearer_token: &str,
        lease_id: &BrowserLeaseId,
        turn: &LaunchTurn<'_>,
    ) -> Result<PrincipalResponse, ProtocolError> {
        let live_config = self.live_profile_config(profile);
        let profile_config = &live_config;
        self.sign_registry
            .bind_registration_lease(bearer_token, lease_id.to_string())
            .map_err(|e| {
                ProtocolError::new(
                    ErrorCode::Internal,
                    format!("failed to bind browser registration context: {e}"),
                    RecommendedAction::Abort,
                )
            })?;
        // Ready means intercepted (plan D6 layer 1): no endpoint is handed out before the lease's
        // worker said hello with `attached = true`. The registration bearer was registered before
        // the spawn, so the transport accepts that hello even before the binding above. On a
        // timeout the caller stops the browser and revokes the bearer.
        let readiness = await_interception(
            &self.browser_manager,
            lease_id,
            &self.sign_readiness,
            INTERCEPTION_ATTACH_TIMEOUT,
        )
        .map_err(|e| {
            let e = self.with_space(e, config);
            log::warn!("browser launch for profile={profile_id} failed: {e}");
            ProtocolError::new(
                ErrorCode::Internal,
                format!("failed to launch browser: {e}"),
                RecommendedAction::FixRequest,
            )
        })?;
        let mut storage = crate::agent::lock_order::lock(
            &profile.backend.credential_storage,
            crate::agent::lock_order::LockLevel::Storage,
        );
        let credential_refs = credentials_in_scope(
            &mut **storage,
            profile_id,
            &config.rp_ids,
            profile_config.credential_refs.as_deref(),
        );
        drop(storage);

        // Nothing below waits. From here on the end of the session finds the lease and its grant in
        // the bookkeeping, or this finds the session gone and grants nothing.
        self.while_wanted(profile_id, profile, session_id, turn, || {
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
            if !config.rp_ids.is_empty()
                && (empty_credentials_allowed || !credential_refs.is_empty())
            {
                let params = crate::agent::grant::GrantRequestParams {
                    profile_id: profile_id.clone(),
                    session_id: session_id.clone(),
                    principal_digest: *process_digest.as_bytes(),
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
                    external_principal: session.external_principal().cloned(),
                };
                // The session grant is bounded by `max_session_ttl`, not `max_grant_ttl` (defect B5).
                let request_id = self
                    .policy_runtime
                    .admin_request_session_grant(params, empty_credentials_allowed)
                    .map_err(|e| {
                        ProtocolError::new(
                            ErrorCode::Internal,
                            format!("failed to prepare browser authentication grant: {e}"),
                            RecommendedAction::Abort,
                        )
                    })?;
                // This is an internal approval, not admin IPC. The request reached this point only
                // after principal capability/peer/process verification. Pipe mode mediates every CDP
                // command (`browser-control`); port mode is the explicitly trusted mode.
                let grant_id = self
                    .policy_runtime
                    .admin_approve_grant(&request_id, &crate::agent::identity::admin_authority())
                    .map_err(|e| {
                        ProtocolError::new(
                            ErrorCode::Internal,
                            format!("failed to activate browser authentication grant: {e}"),
                            RecommendedAction::Abort,
                        )
                    })?;

                let _ = session.bind_grant(grant_id.clone());
                let active_ttl = profile_config
                    .max_session_ttl
                    .as_ref()
                    .map(|ttl| ttl.as_secs())
                    .unwrap_or(300)
                    .clamp(1, MAX_ACTIVE_TTL_SECS);
                // The lease is activated after the first assertion, outside every backend lock
                // (review H1).
                let lease_activation = BrowserLeaseActivation::new(
                    self.browser_manager.clone(),
                    lease_id.clone(),
                    Duration::from_secs(active_ttl),
                );
                let sign_ctx = crate::agent::sign::SignContext {
                    profile_id: profile_id.clone(),
                    active_grant_id: grant_id.clone(),
                    session: session.clone(),
                    lease_activation: Some(lease_activation),
                };
                let sign_handler = Arc::new(crate::agent::sign::SignHandler {
                    credential_storage: profile.backend.credential_storage.clone(),
                    policy_runtime: self.policy_runtime.clone(),
                    audit_gate: self.audit_gate.clone(),
                    security_config: profile.security_config.clone(),
                    key_provider: profile.backend.key_provider.clone(),
                    operation_lock: profile.backend.operation_lock.clone(),
                    escalation: self.escalation.clone(),
                    audit_deployment: profile.audit_deployment(),
                    account_selections: self.account_selections.clone(),
                });
                if let Err(e) = self.sign_registry.register_pending(
                    bearer_token.to_string(),
                    sign_ctx,
                    sign_handler,
                ) {
                    let _ = self
                        .policy_runtime
                        .admin_revoke_grant(&grant_id, &crate::agent::identity::admin_authority());
                    return Err(ProtocolError::new(
                        ErrorCode::Internal,
                        format!("failed to register browser sign context: {e}"),
                        RecommendedAction::Abort,
                    ));
                }
                if let Err(e) = self
                    .sign_registry
                    .bind_lease(bearer_token, lease_id.to_string())
                {
                    self.sign_registry.revoke(bearer_token);
                    let _ = self
                        .policy_runtime
                        .admin_revoke_grant(&grant_id, &crate::agent::identity::admin_authority());
                    return Err(ProtocolError::new(
                        ErrorCode::Internal,
                        format!("failed to bind browser sign context: {e}"),
                        RecommendedAction::Abort,
                    ));
                }
            }

            let mode = config.cdp_expose;
            let endpoint = lease_cdp_access(&self.manager(), lease_id, mode).ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::Internal,
                    match mode {
                        CdpExposeMode::Port => "port-mode browser did not expose a CDP endpoint",
                        CdpExposeMode::Pipe => "pipe-mode browser did not open its CDP pipes",
                    },
                    RecommendedAction::Abort,
                )
            })?;

            profile
                .active_browser
                .lock()
                .map_err(|_| poisoned("active browser"))?
                .insert(
                    session_id.clone(),
                    ActiveBrowserLease {
                        lease_id: lease_id.clone(),
                        session_id: session_id.clone(),
                        over_limit: false,
                    },
                );

            if profile_config.browser_scope == BrowserScope::Profile {
                let mut attached = std::collections::HashSet::new();
                attached.insert(session_id.clone());
                profile
                    .shared_browsers
                    .lock()
                    .map_err(|_| poisoned("shared browser"))?
                    .insert(
                        profile_id.clone(),
                        SharedBrowserLease {
                            lease_id: lease_id.clone(),
                            owner_session: session_id.clone(),
                            ref_count: 1,
                            attached_sessions: attached,
                        },
                    );
            }

            Ok(browser_ensured(
                LeaseState::AuthenticationPending.to_string(),
                endpoint,
                mode,
                profile_config.browser_scope == BrowserScope::Profile,
                InterceptionState::Attached,
                readiness.incognito_allowed,
            ))
        })
    }
}

/// The lease's CDP channel in `mode` (see [`gates::cdp_access`]): `Some(Some(endpoint))` in port
/// mode, `Some(None)` for a pipe-mode lease, `None` when it has none for that mode.
pub(super) fn lease_cdp_access(
    browser_manager: &crate::agent::browser::BrowserProcessManager,
    lease_id: &BrowserLeaseId,
    mode: CdpExposeMode,
) -> Option<Option<String>> {
    gates::cdp_access(
        mode,
        browser_manager.lease_cdp_endpoint(lease_id).flatten(),
        browser_manager.lease_has_cdp_pipes(lease_id),
    )
}

/// Why a session gets no browser, and when it is worth asking again: `next_expiry` is how long the
/// browser runs at most that ends first.
pub(super) fn no_slot(why: NoSlot, next_expiry: Option<Duration>) -> LaunchError {
    LaunchError::NoSlot(match why {
        NoSlot::Cancelled => return LaunchError::Cancelled,
        NoSlot::NotConnected => format!(
            "{NO_SLOT_CONNECTED}: the container of a slot may be starting, or it was refused, and the \
             logs of both sides say why"
        ),
        NoSlot::InUse(count) => {
            let minutes = next_expiry.map_or(1, |left| left.as_secs().div_ceil(60).max(1));
            format!(
                "{NO_FREE_SLOT}: all {count} are in use. One gets free when another session closes its \
                 browser. Try again in {minutes} min"
            )
        }
    })
}

fn session_ended() -> ProtocolError {
    ProtocolError::new(
        ErrorCode::Unauthorized,
        "the principal session ended or its profile was disabled",
        RecommendedAction::Abort,
    )
}

/// The session's browser, if it has one. When the last one was ended because of the space its profile
/// took, that is the answer until the session asks for a new one.
pub(super) fn browser_of_session(
    profile: &ProfileRuntime,
    session_id: &PrincipalSessionId,
) -> Result<Option<BrowserLeaseId>, ProtocolError> {
    let active = profile
        .active_browser
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match active.get(session_id) {
        Some(lease) if lease.over_limit => Err(browser_over_limit()),
        lease => Ok(lease.map(|lease| lease.lease_id.clone())),
    }
}

/// The answer to a session whose browser was ended by [`AgentRuntime::close_over_limit`].
fn browser_over_limit() -> ProtocolError {
    ProtocolError::new(
        ErrorCode::Internal,
        format!(
            "{OVER_LIMIT} (agents.browser_profile_mib). Its pages and sign-ins are gone; the next \
             request for a browser starts a new one"
        ),
        RecommendedAction::Retry,
    )
}

pub(super) fn launch_cancelled() -> ProtocolError {
    ProtocolError::new(
        ErrorCode::Conflict,
        "the browser was closed while it was launched: its session ended, its profile was disabled \
         or the policy changed",
        RecommendedAction::Retry,
    )
}

fn browser_ensured(
    status: String,
    endpoint: Option<String>,
    mode: CdpExposeMode,
    shared: bool,
    interception: InterceptionState,
    incognito_allowed: bool,
) -> PrincipalResponse {
    PrincipalResponse::BrowserEnsured(BrowserStatusResponse {
        running: true,
        status,
        cdp_endpoint: endpoint,
        shared_browser_context: if shared { Some(true) } else { None },
        interception: Some(interception.to_string()),
        incognito_allowed: Some(incognito_allowed),
        cdp_exposure: Some(mode.to_string()),
    })
}

/// Record what became of a request for the cookies of `url`'s site. `answer` is passed on, unless it
/// holds cookies and the session is no longer live (`still_live`: it can end while the browser
/// answers) or the record cannot be written.
#[allow(clippy::too_many_arguments)]
fn audit_cookies(
    audit_gate: &AuditGate,
    session_id: &PrincipalSessionId,
    external_principal: Option<&ExternalPrincipal>,
    profile_id: &ProfileId,
    url: &str,
    answer: Result<PrincipalResponse, ProtocolError>,
    still_live: impl FnOnce() -> Result<(), ProtocolError>,
) -> Result<PrincipalResponse, ProtocolError> {
    let answer = answer.and_then(|answer| still_live().map(|()| answer));
    let outcome = match &answer {
        Ok(_) => BrowserCookiesOutcome::Granted,
        Err(e) if e.code == ErrorCode::Internal => BrowserCookiesOutcome::Error,
        Err(_) => BrowserCookiesOutcome::Refused,
    };
    let record = BrowserCookiesReadBuilder::new(
        session_id,
        profile_id.clone(),
        cookies::host_for_audit(url),
        outcome,
    )
    .build()
    .attributed_to(external_principal);
    match audit_gate.record(record) {
        Err(e) if answer.is_ok() => Err(ProtocolError::new(
            ErrorCode::Internal,
            format!("audit record for the browser's cookies failed: {e}"),
            RecommendedAction::Abort,
        )),
        _ => answer,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::agent::audit::test_support::read_audit_events;
    use crate::agent::audit::{FailAt, FaultPoint};

    use passless_core::agent::BrowserCookie;

    #[test]
    fn every_request_for_cookies_is_audited_without_a_value() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit");
        let gate = AuditGate::open(&path).unwrap();
        let (session, profile) = (PrincipalSessionId::new(), ProfileId::new("p").unwrap());
        let external = ExternalPrincipal::new("token:laptop").unwrap();
        let granted = || {
            Ok(PrincipalResponse::BrowserCookies {
                cookies: vec![BrowserCookie {
                    name: "sid-name".to_string(),
                    value: "sid-value".to_string(),
                }],
            })
        };
        let failed = |code| {
            Err(ProtocolError::new(
                code,
                "why",
                RecommendedAction::FixRequest,
            ))
        };
        let audit = |url: &str, answer| {
            let live = || Ok(());
            audit_cookies(
                &gate,
                &session,
                Some(&external),
                &profile,
                url,
                answer,
                live,
            )
        };
        assert!(audit("https://RP.test/a?code=in-url#x", granted()).is_ok());
        let refused = audit("https://bank.test/", failed(ErrorCode::Forbidden)).unwrap_err();
        assert_eq!(
            refused.code,
            ErrorCode::Forbidden,
            "the answer is unchanged"
        );
        assert!(audit("https://rp.test/", failed(ErrorCode::Internal)).is_err());
        assert!(audit("secret text", failed(ErrorCode::Forbidden)).is_err());
        // The session ended while the browser answered.
        let url = "https://rp.test/";
        let ended = audit_cookies(
            &gate,
            &session,
            Some(&external),
            &profile,
            url,
            granted(),
            || Err(session_ended()),
        );
        assert_eq!(ended.unwrap_err().code, ErrorCode::Unauthorized);

        let mut text = String::new();
        for file in std::fs::read_dir(&path).unwrap() {
            text += &String::from_utf8_lossy(&std::fs::read(file.unwrap().path()).unwrap());
        }
        for never in ["sid-name", "sid-value", "in-url", "secret text"] {
            assert!(!text.contains(never), "{never}");
        }
        let records = read_audit_events(&path);
        let expected = [
            (Some("rp.test"), "granted"),
            (Some("bank.test"), "refused"),
            (Some("rp.test"), "error"),
            (None, "refused"),
            (Some("rp.test"), "refused"),
        ];
        assert_eq!(records.len(), expected.len());
        for (record, (host, outcome)) in records.iter().zip(expected) {
            assert_eq!(record["kind"], "browser_cookies.read");
            assert_eq!(record["profile_id"], "p");
            assert_eq!(record["host"].as_str(), host);
            assert_eq!(record["outcome"], outcome);
            assert_eq!(record["external_principal"], "token:laptop");
        }

        // Without a record there are no cookies.
        let broken = AuditGate::open_with_faults(
            dir.path().join("broken"),
            1024 * 1024,
            Box::new(FailAt(FaultPoint::WriteRecord)),
        )
        .unwrap();
        let error = audit_cookies(&broken, &session, None, &profile, url, granted(), || Ok(()))
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::Internal);
    }
}
