use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use log::{debug, warn};
use sha2::{Digest, Sha256};

use passless_core::agent::config::{ANY_RP_ID, CredentialSelection, LOCALHOST_RP_ID};
use passless_core::agent::protocol::{
    ErrorCode, GrantAction, PrincipalResponse, ProtocolError, RecommendedAction,
    SignAssertionRequest, SignAssertionResponse,
};
use passless_core::agent::{CredentialRef, ProfileId, RuleAction, RuleIdentity};
use passless_core::config::{SecurityConfig, SignatureCounter};
use passless_core::metrics::StorageOperation;

use super::account_selection::AccountSelections;
use super::audit::AuditGate;
use super::audit_events::{AuditAction, CredentialScope, PolicyDenyReason};
use super::escalation::{
    EscalationOutcome, EscalationRefusal, EscalationRequest, EscalationService, NoPark, ParkHook,
    StoreCounter, WaiterSession,
};
use super::granted_rules::{PermittingRule, RequestSource};
use super::lock_order::{self, LockLevel, Tracked};
use super::operation_audit::{AuditDeployment, AuditTarget, CeremonyAudit};
use super::policy_engine::{PolicyRuntime, ProfilePins, epoch_holds};
use super::register::{RegisterContext, RegisterHandler};
use super::session::{
    AgentSession, CeremonyAction, CeremonyOutcome, CeremonyResult, ChallengeDigest, Claim,
    ClaimGuard, ClaimRejection, JoinResult, ReplayKey, SessionInvalid, ceremony_deadline,
};
use super::sign_ins::SignIns;

use crate::storage::{
    CANNOT_OPEN, CredentialFilter, CredentialStorage, for_each_readable, lowest_counter,
    passed_over,
};
use crate::util::constant_time_eq;

use soft_fido2::CredentialKeyProvider;

const B64U_CHARS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn b64u_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 2 < data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | (data[i + 2] as u32);
        out.push(B64U_CHARS[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64U_CHARS[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64U_CHARS[((n >> 6) & 0x3F) as usize] as char);
        out.push(B64U_CHARS[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let remaining = data.len() - i;
    if remaining == 1 {
        let n = (data[i] as u32) << 16;
        out.push(B64U_CHARS[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64U_CHARS[((n >> 12) & 0x3F) as usize] as char);
    } else if remaining == 2 {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8);
        out.push(B64U_CHARS[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64U_CHARS[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64U_CHARS[((n >> 6) & 0x3F) as usize] as char);
    }
    out
}

pub fn b64u_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in s.as_bytes() {
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'-' => 62,
            b'_' => 63,
            b'=' => continue,
            _ => return Err(format!("invalid base64url byte: {}", b)),
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

fn json_escape_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < '\x20' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

pub fn build_client_data_json(
    origin: &str,
    challenge_b64u: &str,
    cross_origin: bool,
    top_origin: Option<&str>,
) -> Vec<u8> {
    let mut cdj = String::with_capacity(160);
    cdj.push_str("{\"type\":\"webauthn.get\",\"challenge\":\"");
    cdj.push_str(challenge_b64u);
    cdj.push_str("\",\"origin\":\"");
    cdj.push_str(&json_escape_string(origin));
    cdj.push('"');
    if cross_origin {
        cdj.push_str(",\"crossOrigin\":true");
        if let Some(top_origin) = top_origin {
            cdj.push_str(",\"topOrigin\":\"");
            cdj.push_str(&json_escape_string(top_origin));
            cdj.push('"');
        }
    }
    cdj.push('}');
    cdj.into_bytes()
}

pub fn build_authenticator_data(
    rp_id: &str,
    up: bool,
    uv: bool,
    backup_flags: u8,
    sign_count: u32,
) -> Vec<u8> {
    let mut auth_data = Vec::with_capacity(37);
    let mut hasher = Sha256::new();
    hasher.update(rp_id.as_bytes());
    auth_data.extend_from_slice(&hasher.finalize());
    let mut flags = 0u8;
    if up {
        flags |= 0x01;
    }
    if uv {
        flags |= 0x04;
    }
    flags |= backup_flags;
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    auth_data
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginScheme {
    Https,
    /// Accepted only for exactly `localhost` (ADR 0014 section 6.1, plan R15).
    Http,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOrigin {
    pub scheme: OriginScheme,
    pub host: String,
    pub port: Option<u16>,
}

/// Parse a web origin. `https://host[:port]` is accepted for any host; `http://` is accepted only
/// for exactly `localhost[:port]`, never for `*.localhost` or any other host.
pub fn parse_origin(origin: &str) -> Option<ParsedOrigin> {
    let (scheme, rest) = if let Some(rest) = origin.strip_prefix("https://") {
        (OriginScheme::Https, rest)
    } else {
        (OriginScheme::Http, origin.strip_prefix("http://")?)
    };
    if rest.is_empty() {
        return None;
    }
    if rest.contains('/') && !rest.ends_with('/') {
        return None;
    }
    let host_part = rest.trim_end_matches('/');
    if host_part.is_empty() {
        return None;
    }
    if host_part.contains('?') || host_part.contains('#') || host_part.contains('@') {
        return None;
    }
    let (host, port) = if let Some((host, port_str)) = host_part.rsplit_once(':') {
        if host.is_empty() {
            return None;
        }
        // ASCII digits only (`u16::from_str` also accepts a leading `+`), and port 0 is not a port.
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port: u16 = port_str.parse().ok().filter(|port| *port != 0)?;
        (host.to_ascii_lowercase(), Some(port))
    } else {
        (host_part.to_ascii_lowercase(), None)
    };
    if scheme == OriginScheme::Http && host != LOCALHOST_RP_ID {
        return None;
    }
    Some(ParsedOrigin { scheme, host, port })
}

pub fn verify_origin_structural(origin: &str, rp_id: &str) -> bool {
    let parsed = match parse_origin(origin) {
        Some(p) => p,
        None => return false,
    };
    let normalized_rp = rp_id.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized_rp.is_empty() {
        return false;
    }
    // `localhost` is an exact-match RP: `foo.localhost` is never a valid origin for it.
    if normalized_rp == LOCALHOST_RP_ID {
        return parsed.host == LOCALHOST_RP_ID;
    }
    parsed.host == normalized_rp || parsed.host.ends_with(&format!(".{normalized_rp}"))
}

pub fn verify_origin_context(
    origin: &str,
    top_origin: Option<&str>,
    cross_origin: bool,
    rp_id: &str,
) -> bool {
    if !verify_origin_structural(origin, rp_id) {
        return false;
    }
    // Cross-origin frames fail closed (ADR 0014 §11, `sameOriginWithAncestors = false`): never allowed.
    if cross_origin {
        return false;
    }
    match top_origin {
        Some(top) => parse_origin(top).is_some_and(|parsed| {
            parse_origin(origin).is_some_and(|frame| {
                parsed.scheme == frame.scheme
                    && parsed.host == frame.host
                    && parsed.port == frame.port
            })
        }),
        None => true,
    }
}

fn normalize_rp_id(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

pub fn generate_bearer_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    let mut rng = std::fs::File::open("/dev/urandom").map_err(|e| format!("urandom: {}", e))?;
    rng.read_exact(&mut bytes)
        .map_err(|e| format!("urandom read: {}", e))?;
    Ok(b64u_encode(&bytes))
}

#[derive(Clone)]
pub struct LeaseEntry {
    pub context: SignContext,
    pub handler: Arc<SignHandler>,
    pub lease_id: Option<String>,
}

pub struct SignContextRegistry {
    entries: Mutex<HashMap<String, LeaseEntry>>,
    registration_entries: Mutex<HashMap<String, RegistrationLeaseEntry>>,
    revoked_registrations: Mutex<RevokedRegistrations>,
    revoked_signs: Mutex<RevokedSigns>,
    /// When the registry was created; the base of [`REFUSAL_SWEEP_INTERVAL`] throttling.
    created: Instant,
    /// Milliseconds after `created` of the last tombstone sweep.
    last_refusal_sweep_ms: AtomicU64,
    /// Told the session grants of the sign bearers a lease revocation removed (ADR 0014
    /// amendment section 2.3: a pre-approval of the grant's principal session is dropped). Called
    /// with no registry lock held.
    lease_observer: std::sync::OnceLock<LeaseObserver>,
}

/// What [`SignContextRegistry::revoke_by_leases`] removed.
pub struct RevokedLeases {
    /// How many bearers.
    pub count: usize,
    /// The session grants of the sign bearers, each with its lease.
    pub grants: Vec<(String, passless_core::agent::GrantId)>,
}

/// See [`SignContextRegistry::set_lease_observer`].
pub type LeaseObserver = Box<dyn Fn(&[passless_core::agent::GrantId]) + Send + Sync>;

/// A registration bearer is bound to the browser lease it was issued for, like a sign bearer, and is
/// revoked with it (ADR 0014 section 9). It shares the sign bearer's session (replay table, budget,
/// revocation).
#[derive(Clone)]
pub struct RegistrationLeaseEntry {
    pub context: RegisterContext,
    pub handler: Arc<RegisterHandler>,
    pub lease_id: Option<String>,
}

/// How often the runtime loop sweeps the revoked bearers' refusal ledgers.
const REFUSAL_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// Most revoked bearers of each kind remembered so a late use can be refused and audited.
const MAX_REVOKED_REGISTRATIONS: usize = 256;

/// What is kept of a revoked registration bearer: enough to audit a late use, never to serve it.
#[derive(Clone)]
pub struct RevokedRegistration {
    context: RegisterContext,
    handler: Arc<RegisterHandler>,
}

impl RevokedRegistration {
    /// Audit a refused registration. The session's refusal ledger coalesces a flood into a
    /// bounded number of records plus a `suppressed` count (review M2), so a browser holding an
    /// old bearer cannot flood the audit log and no refusal is lost. `rp_id` is the untrusted RP
    /// ID of the refused request, if it named one.
    pub fn refuse(&self, rp_id: Option<&str>) {
        self.handler.refuse_revoked_bearer(&self.context, rp_id);
    }
}

/// What is kept of a revoked sign bearer: enough to audit a late use, never to serve it.
#[derive(Clone)]
pub struct RevokedSign {
    context: SignContext,
    handler: Arc<SignHandler>,
}

impl RevokedSign {
    /// Audit a refused authentication. The session's refusal ledger coalesces a flood into a
    /// bounded number of records plus a `suppressed` count (review M2), so a browser holding an
    /// old bearer cannot flood the audit log and no refusal is lost. `rp_id` is the untrusted RP
    /// ID of the refused request, if it named one.
    pub fn refuse(&self, rp_id: Option<&str>) {
        self.handler.refuse_revoked_bearer(&self.context, rp_id);
    }
}

/// The most recently revoked bearers of one kind, oldest evicted first.
struct RevokedRing<T> {
    order: std::collections::VecDeque<String>,
    entries: HashMap<String, T>,
}

impl<T> Default for RevokedRing<T> {
    fn default() -> Self {
        Self {
            order: std::collections::VecDeque::new(),
            entries: HashMap::new(),
        }
    }
}

type RevokedRegistrations = RevokedRing<RevokedRegistration>;
type RevokedSigns = RevokedRing<RevokedSign>;

impl<T> RevokedRing<T> {
    fn remember(&mut self, token: String, entry: T) {
        if self.entries.contains_key(&token) {
            return;
        }
        while self.order.len() >= MAX_REVOKED_REGISTRATIONS {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
        self.order.push_back(token.clone());
        self.entries.insert(token, entry);
    }

    fn find(&self, token: &str) -> Option<&T> {
        let mut found = None;
        for (k, v) in self.entries.iter() {
            if constant_time_eq(token.as_bytes(), k.as_bytes()) {
                found = Some(v);
            }
        }
        found
    }
}

impl RevokedRegistrations {
    fn remember_registration(&mut self, token: String, entry: &RegistrationLeaseEntry) {
        self.remember(
            token,
            RevokedRegistration {
                context: entry.context.clone(),
                handler: entry.handler.clone(),
            },
        );
    }
}

impl RevokedSigns {
    fn remember_sign(&mut self, token: String, entry: &LeaseEntry) {
        self.remember(
            token,
            RevokedSign {
                context: entry.context.clone(),
                handler: entry.handler.clone(),
            },
        );
    }
}

/// The bearers a stale-session revocation removed: how many, and the browser leases they were
/// bound to (each of which the caller must terminate).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StaleRevocation {
    pub revoked: usize,
    pub lease_ids: Vec<String>,
}

/// A bearer looked up for a request: the sign or the registration context behind it.
#[derive(Clone)]
pub enum BearerEntry {
    Sign(LeaseEntry),
    Register(RegistrationLeaseEntry),
}

impl BearerEntry {
    pub fn session(&self) -> &Arc<AgentSession> {
        match self {
            Self::Sign(entry) => &entry.context.session,
            Self::Register(entry) => &entry.context.session,
        }
    }

    pub fn profile_id(&self) -> &ProfileId {
        match self {
            Self::Sign(entry) => &entry.context.profile_id,
            Self::Register(entry) => &entry.context.profile_id,
        }
    }

    pub fn audit_gate(&self) -> &Arc<AuditGate> {
        match self {
            Self::Sign(entry) => &entry.handler.audit_gate,
            Self::Register(entry) => &entry.handler.audit_gate,
        }
    }

    pub fn policy_runtime(&self) -> &Arc<PolicyRuntime> {
        match self {
            Self::Sign(entry) => &entry.handler.policy_runtime,
            Self::Register(entry) => &entry.handler.policy_runtime,
        }
    }
}

impl SignContextRegistry {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            registration_entries: Mutex::new(HashMap::new()),
            revoked_registrations: Mutex::new(RevokedRegistrations::default()),
            revoked_signs: Mutex::new(RevokedSigns::default()),
            created: Instant::now(),
            last_refusal_sweep_ms: AtomicU64::new(0),
            lease_observer: std::sync::OnceLock::new(),
        }
    }

    /// Install the observer of lease revocations (once; a second call is ignored). It is called
    /// by [`Self::tell_lease_observer`] after every registry guard is released, with the session
    /// grants of the sign bearers it removed.
    pub fn set_lease_observer(&self, observer: LeaseObserver) {
        let _ = self.lease_observer.set(observer);
    }

    fn lock_entries(&self) -> Tracked<MutexGuard<'_, HashMap<String, LeaseEntry>>> {
        lock_order::lock(&self.entries, LockLevel::SignRegistry)
    }

    fn lock_registration_entries(
        &self,
    ) -> Tracked<MutexGuard<'_, HashMap<String, RegistrationLeaseEntry>>> {
        lock_order::lock(&self.registration_entries, LockLevel::SignRegistry)
    }

    fn lock_revoked_registrations(&self) -> Tracked<MutexGuard<'_, RevokedRegistrations>> {
        lock_order::lock(&self.revoked_registrations, LockLevel::SignRegistry)
    }

    fn lock_revoked_signs(&self) -> Tracked<MutexGuard<'_, RevokedSigns>> {
        lock_order::lock(&self.revoked_signs, LockLevel::SignRegistry)
    }

    /// The session already registered for `token` by the other context kind, if any.
    fn existing_session(&self, token: &str) -> Option<Arc<AgentSession>> {
        if let Some(entry) = self.lock_entries().get(token) {
            return Some(entry.context.session.clone());
        }
        self.lock_registration_entries()
            .get(token)
            .map(|entry| entry.context.session.clone())
    }

    /// One bearer has one session: a sign and a registration context of the same token must share it.
    fn check_same_session(&self, token: &str, session: &Arc<AgentSession>) -> Result<(), String> {
        match self.existing_session(token) {
            Some(existing) if !Arc::ptr_eq(&existing, session) => {
                Err("bearer session mismatch".into())
            }
            _ => Ok(()),
        }
    }

    pub fn register_pending_registration(
        &self,
        token: String,
        context: RegisterContext,
        handler: Arc<RegisterHandler>,
    ) -> Result<(), String> {
        self.check_same_session(&token, &context.session)?;
        let mut map = self.lock_registration_entries();
        if map.contains_key(&token) {
            return Err("duplicate token".into());
        }
        map.insert(
            token,
            RegistrationLeaseEntry {
                context,
                handler,
                lease_id: None,
            },
        );
        Ok(())
    }

    /// Bind a registration bearer to its browser lease. Until it is bound the bearer is unusable,
    /// exactly like a sign bearer.
    pub fn bind_registration_lease(&self, token: &str, lease_id: String) -> Result<(), String> {
        let mut map = self.lock_registration_entries();
        let entry = map.get_mut(token).ok_or("token not found")?;
        if entry.lease_id.is_some() {
            return Err("already bound".into());
        }
        entry.lease_id = Some(lease_id);
        Ok(())
    }

    /// A live (bound, not revoked) registration bearer.
    pub fn lookup_registration(&self, token: &str) -> Option<RegistrationLeaseEntry> {
        let map = self.lock_registration_entries();
        let mut found = None;
        for (k, v) in map.iter() {
            if constant_time_eq(token.as_bytes(), k.as_bytes()) {
                found = Some(v);
            }
        }
        found.filter(|entry| entry.lease_id.is_some()).cloned()
    }

    /// A bearer the transport may accept at `hello` (ADR 0014 section 11, plan D6.1): a sign or a
    /// registration bearer, bound to its lease or not yet bound (the browser's worker says hello
    /// while the browser is still launching). Requests still require the binding, and re-validate
    /// the bearer from scratch ([`Self::lookup_bound`], [`Self::lookup_registration`]).
    pub fn lookup_for_hello(&self, token: &str) -> Option<BearerEntry> {
        let sign = {
            let map = self.lock_entries();
            let mut found = None;
            for (k, v) in map.iter() {
                if constant_time_eq(token.as_bytes(), k.as_bytes()) {
                    found = Some(v.clone());
                }
            }
            found
        };
        if let Some(entry) = sign {
            return Some(BearerEntry::Sign(entry));
        }
        let map = self.lock_registration_entries();
        let mut found = None;
        for (k, v) in map.iter() {
            if constant_time_eq(token.as_bytes(), k.as_bytes()) {
                found = Some(v.clone());
            }
        }
        found.map(BearerEntry::Register)
    }

    /// A registration bearer that was revoked; used only to refuse and audit a late registration.
    pub fn lookup_revoked_registration(&self, token: &str) -> Option<RevokedRegistration> {
        self.lock_revoked_registrations().find(token).cloned()
    }

    /// A sign bearer that was revoked; used only to refuse and audit a late authentication.
    pub fn lookup_revoked_sign(&self, token: &str) -> Option<RevokedSign> {
        self.lock_revoked_signs().find(token).cloned()
    }

    /// Write the pending refusal counts of revoked bearers whose window has ended (review L5).
    ///
    /// `AgentSession::revoke` flushes a session's ledger once, but the tombstone keeps the
    /// session alive to audit a late use of its bearer, and those late refusals are counted after
    /// the flush. Without this sweep their summary would wait for another refusal of the same key
    /// or for the tombstone's eviction. The runtime loop calls it; it does its work at most once
    /// per [`REFUSAL_SWEEP_INTERVAL`].
    pub fn flush_due_revoked_refusals(&self) {
        let now = Instant::now();
        let elapsed_ms = u64::try_from(now.saturating_duration_since(self.created).as_millis())
            .unwrap_or(u64::MAX);
        let interval_ms = u64::try_from(REFUSAL_SWEEP_INTERVAL.as_millis()).unwrap_or(u64::MAX);
        let last = self.last_refusal_sweep_ms.load(Ordering::Acquire);
        if elapsed_ms < last.saturating_add(interval_ms) {
            return;
        }
        self.last_refusal_sweep_ms
            .store(elapsed_ms, Ordering::Release);
        self.flush_due_revoked_refusals_at(now);
    }

    /// The sweep itself. The ledgers are collected under each tombstone map's lock and written
    /// after it is released: the audit gate is never reached under a registry lock.
    fn flush_due_revoked_refusals_at(&self, now: Instant) {
        let mut ledgers: Vec<Arc<super::refusal_ledger::RefusalLedger>> = Vec::new();
        ledgers.extend(
            self.lock_revoked_signs()
                .entries
                .values()
                .map(|revoked| revoked.context.session.refusals().clone()),
        );
        ledgers.extend(
            self.lock_revoked_registrations()
                .entries
                .values()
                .map(|revoked| revoked.context.session.refusals().clone()),
        );
        for ledger in ledgers {
            ledger.flush_due(now);
        }
    }

    /// Whether a live (bound, not revoked) sign or registration bearer exists for `lease_id`.
    pub fn has_live_bearer_for_lease(&self, lease_id: &str) -> bool {
        let signed = self
            .lock_entries()
            .values()
            .any(|e| e.lease_id.as_deref() == Some(lease_id));
        signed
            || self
                .lock_registration_entries()
                .values()
                .any(|e| e.lease_id.as_deref() == Some(lease_id))
    }

    pub fn revoke_registration(&self, token: &str) -> bool {
        let removed = self.lock_registration_entries().remove(token);
        let Some(entry) = removed else {
            return false;
        };
        // Fail any request of this bearer that is already past authentication.
        entry.context.session.revoke();
        self.lock_revoked_registrations()
            .remember_registration(token.to_string(), &entry);
        true
    }

    pub fn register_pending(
        &self,
        token: String,
        context: SignContext,
        handler: Arc<SignHandler>,
    ) -> Result<(), String> {
        self.check_same_session(&token, &context.session)?;
        let mut map = self.lock_entries();
        if map.contains_key(&token) {
            return Err("duplicate token".into());
        }
        map.insert(
            token,
            LeaseEntry {
                context,
                handler,
                lease_id: None,
            },
        );
        Ok(())
    }

    pub fn bind_lease(&self, token: &str, lease_id: String) -> Result<(), String> {
        let mut map = self.lock_entries();
        let entry = map.get_mut(token).ok_or("token not found")?;
        if entry.lease_id.is_some() {
            return Err("already bound".into());
        }
        entry.lease_id = Some(lease_id);
        Ok(())
    }

    pub fn lookup_bound(&self, token: &str) -> Option<LeaseEntry> {
        let map = self.lock_entries();
        let mut found = None;
        for (k, v) in map.iter() {
            if constant_time_eq(token.as_bytes(), k.as_bytes()) {
                found = Some(v);
            }
        }
        found.filter(|entry| entry.lease_id.is_some()).cloned()
    }

    pub fn revoke(&self, token: &str) -> bool {
        let removed = self.lock_entries().remove(token);
        match removed {
            Some(entry) => {
                entry.context.session.revoke();
                self.lock_revoked_signs()
                    .remember_sign(token.to_string(), &entry);
                true
            }
            None => false,
        }
    }

    /// Revoke the bearers of `lease_id` and tell the lease observer.
    pub fn revoke_by_lease(&self, lease_id: &str) -> usize {
        let revoked = self.revoke_by_leases(&[lease_id]);
        let grants: Vec<_> = revoked.grants.into_iter().map(|(_, grant)| grant).collect();
        self.tell_lease_observer(&grants);
        revoked.count
    }

    /// Revoke the bearers of all of `lease_ids`. The caller gives the grants of each lease to
    /// [`Self::tell_lease_observer`] when it records the end of that lease.
    pub fn revoke_by_leases(&self, lease_ids: &[&str]) -> RevokedLeases {
        let of_lease = |bound: &Option<String>| {
            bound
                .as_deref()
                .is_some_and(|bound| lease_ids.contains(&bound))
        };
        let removed: Vec<(String, LeaseEntry)> = {
            let mut map = self.lock_entries();
            let keys: Vec<String> = map
                .iter()
                .filter(|(_, e)| of_lease(&e.lease_id))
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter()
                .filter_map(|k| map.remove(&k).map(|entry| (k, entry)))
                .collect()
        };
        let mut count = removed.len();
        for (_, entry) in &removed {
            entry.context.session.revoke();
        }
        let grants = removed
            .iter()
            .filter_map(|(_, entry)| {
                Some((
                    entry.lease_id.clone()?,
                    entry.context.active_grant_id.clone(),
                ))
            })
            .collect();
        self.remember_revoked_signs(removed);

        // Registration bearers die with the lease too.
        let registration_keys: Vec<String> = self
            .lock_registration_entries()
            .iter()
            .filter(|(_, e)| of_lease(&e.lease_id))
            .map(|(k, _)| k.clone())
            .collect();
        for key in registration_keys {
            if self.revoke_registration(&key) {
                count += 1;
            }
        }
        RevokedLeases { count, grants }
    }

    /// Tell the lease observer the session grants of a closed lease.
    pub fn tell_lease_observer(&self, grants: &[passless_core::agent::GrantId]) {
        if !grants.is_empty()
            && let Some(observer) = self.lease_observer.get()
        {
            observer(grants);
        }
    }

    /// Remember revoked sign bearers so a late use is refused and audited. Takes the tombstone
    /// map after the entries guard is released (the registry maps never nest).
    fn remember_revoked_signs(&self, removed: Vec<(String, LeaseEntry)>) {
        if removed.is_empty() {
            return;
        }
        let mut revoked = self.lock_revoked_signs();
        for (token, entry) in &removed {
            revoked.remember_sign(token.clone(), entry);
        }
    }

    /// Revoke every bearer whose session was created under another revocation epoch than its
    /// profile's now (a policy reload or a revocation bumped it). In-flight requests of those bearers fail before key use because they
    /// re-check the epoch; this also drops the entries so the bearers are refused up front, and
    /// remembers them so a late use is audited as `bearer_revoked`. The caller must terminate the
    /// returned leases: the bearers no longer guard them.
    pub fn revoke_stale_sessions(&self, policy: &PolicyRuntime) -> StaleRevocation {
        let stale = |session: &AgentSession| {
            !epoch_holds(
                session.revocation_epoch(),
                policy.revocation_epoch(session.profile_id()),
            )
        };
        let stale_sign: Vec<(String, LeaseEntry)> = {
            let mut map = self.lock_entries();
            let keys: Vec<String> = map
                .iter()
                .filter(|(_, e)| stale(&e.context.session))
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter()
                .filter_map(|k| map.remove(&k).map(|entry| (k, entry)))
                .collect()
        };
        let mut lease_ids: Vec<String> = Vec::new();
        for (_, entry) in &stale_sign {
            entry.context.session.revoke();
            lease_ids.extend(entry.lease_id.clone());
        }
        let revoked_signs = stale_sign.len();
        self.remember_revoked_signs(stale_sign);
        let stale_registration: Vec<(String, Option<String>)> = self
            .lock_registration_entries()
            .iter()
            .filter(|(_, e)| stale(&e.context.session))
            .map(|(k, e)| (k.clone(), e.lease_id.clone()))
            .collect();
        let mut revoked = revoked_signs;
        for (key, lease_id) in stale_registration {
            if self.revoke_registration(&key) {
                revoked += 1;
                lease_ids.extend(lease_id);
            }
        }
        lease_ids.sort();
        lease_ids.dedup();
        StaleRevocation { revoked, lease_ids }
    }

    pub fn revoke_all(&self) {
        for entry in self.lock_entries().drain() {
            entry.1.context.session.revoke();
        }
        for entry in self.lock_registration_entries().drain() {
            entry.1.context.session.revoke();
        }
        *self.lock_revoked_registrations() = RevokedRegistrations::default();
        *self.lock_revoked_signs() = RevokedSigns::default();
    }

    pub fn len(&self) -> usize {
        self.lock_entries().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// `(used, max)` operations of the session bound to `lease_id`; `max` is the live budget.
    pub fn budget_snapshot_for_lease(&self, lease_id: &str) -> Option<(usize, usize)> {
        let entry = self
            .lock_entries()
            .values()
            .find(|entry| entry.lease_id.as_deref() == Some(lease_id))
            .cloned()?;
        let max = entry
            .handler
            .policy_runtime
            .max_operations(&entry.context.profile_id)?;
        let used = entry.context.session.operations_used();
        Some((used as usize, usize::from(max)))
    }

    #[cfg(test)]
    pub fn all_entries(&self) -> Vec<LeaseEntry> {
        self.lock_entries().values().cloned().collect()
    }
}

impl Default for SignContextRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// The WebAuthn DOMException name the page receives for a daemon error (ADR 0014 sections
/// 10.2-10.3 and 11). The extension passes it to `complete*Request` and never invents one.
pub fn dom_exception_name(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::NotSupported => "NotSupportedError",
        ErrorCode::InvalidState => "InvalidStateError",
        ErrorCode::OriginInvalid => "SecurityError",
        ErrorCode::Aborted => "AbortError",
        // Policy denials, revocation, replay, budget, `busy`, timeouts and internal failures all
        // look the same to the page (ADR 0014 section 7).
        _ => "NotAllowedError",
    }
}

/// The assertion inside a replayed or joined outcome. The replay key includes the action, so an
/// authentication key never holds an attestation.
fn assertion_outcome(outcome: CeremonyOutcome) -> Result<PrincipalResponse, ProtocolError> {
    match outcome {
        Ok(CeremonyResult::Assertion(response)) => Ok(*response),
        Ok(CeremonyResult::Attestation(_)) => Err(ProtocolError::new(
            ErrorCode::Internal,
            "replay outcome has the wrong ceremony type",
            RecommendedAction::Abort,
        )),
        Err(e) => Err(e),
    }
}

#[derive(Clone)]
pub struct SignContext {
    pub profile_id: ProfileId,
    pub active_grant_id: passless_core::agent::GrantId,
    /// The bearer session: principal binding, revocation epoch at creation, TTL, replay table and
    /// budget usage. The budget limit itself (`max_operations`) is read from the live policy on
    /// every request, never copied here (plan R16).
    pub session: Arc<AgentSession>,
    /// Activates the browser lease after an assertion, outside every backend lock (review H1).
    /// `None` when the lease needs no activation.
    pub lease_activation: Option<Arc<dyn LeaseActivation>>,
}

/// Activation of a browser lease by its first assertion.
pub trait LeaseActivation: Send + Sync {
    /// Activate the lease, or confirm it is active. Called with no backend lock held; the
    /// assertion is released to the page only if this succeeds.
    fn activate(&self) -> Result<(), String>;
}

/// Activates a managed browser's lease (`AuthenticationPending` to `Active`) after its first
/// assertion. Once it has succeeded it never touches the browser manager again, so later
/// ceremonies never wait on another profile's launch or termination.
pub struct BrowserLeaseActivation {
    browser_manager: Arc<Mutex<super::browser::BrowserProcessManager>>,
    lease_id: passless_core::agent::BrowserLeaseId,
    active_ttl: Duration,
    activated: AtomicBool,
}

impl BrowserLeaseActivation {
    pub fn new(
        browser_manager: Arc<Mutex<super::browser::BrowserProcessManager>>,
        lease_id: passless_core::agent::BrowserLeaseId,
        active_ttl: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            browser_manager,
            lease_id,
            active_ttl,
            activated: AtomicBool::new(false),
        })
    }
}

impl LeaseActivation for BrowserLeaseActivation {
    fn activate(&self) -> Result<(), String> {
        if self.activated.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut browser_manager =
            lock_order::lock(&self.browser_manager, LockLevel::BrowserManager);
        let state = browser_manager
            .snapshot(&self.lease_id)
            .ok_or_else(|| "browser lease not found".to_string())?
            .state;
        match state {
            super::browser::LeaseState::AuthenticationPending => {
                browser_manager
                    .activate_after_assertion(&self.lease_id, self.active_ttl)
                    .map_err(|e| {
                        format!("failed to activate browser lease after assertion: {e}")
                    })?;
            }
            super::browser::LeaseState::Active => {}
            current => {
                return Err(format!(
                    "browser lease cannot activate after assertion from state {current}"
                ));
            }
        }
        self.activated.store(true, Ordering::Release);
        Ok(())
    }
}

#[derive(Clone)]
pub struct SignHandler {
    pub credential_storage: Arc<Mutex<Box<dyn CredentialStorage>>>,
    pub policy_runtime: Arc<PolicyRuntime>,
    pub audit_gate: Arc<AuditGate>,
    pub security_config: SecurityConfig,
    pub key_provider: Arc<dyn CredentialKeyProvider + Send + Sync>,
    pub operation_lock: Arc<Mutex<()>>,
    /// The escalation coordinator a `request` resolution waits on (ADR 0014 section 8).
    pub escalation: Arc<EscalationService>,
    /// The deployment axes and backend that every operation record of this handler reports
    /// (ADR 0014 section 12).
    pub audit_deployment: AuditDeployment,
    /// The daemon's session account selections (`RequestAccess { account }`).
    pub account_selections: Arc<AccountSelections>,
    /// The sign-ins that agents wait for.
    pub sign_ins: Arc<SignIns>,
}

/// The audit's `selection_rule` when the session's account choice picked the credential.
pub(crate) const SESSION_ACCOUNT_SELECTION: &str = "session-account";

/// Client extensions an authentication request may name. `appid` is honored by never matching a
/// U2F AppID credential (its output is `false`). `remoteDesktopClientOverride` is browser metadata,
/// not an RP extension (ADR 0014 section 10.2): the transport strips it while it parses the
/// request, so it never reaches this list.
const SUPPORTED_GET_EXTENSIONS: &[&str] = &["appid"];
/// Most extension identifiers a request may name, and their longest accepted length.
pub(crate) const MAX_EXTENSIONS: usize = 32;
pub(crate) const MAX_EXTENSION_ID_LEN: usize = 64;

/// Check the extension identifiers of a request against `supported`. `Ok(false)` means an
/// unsupported extension was requested (`NotSupportedError`); `Err` means the list is malformed.
pub(crate) fn extensions_supported(
    requested: &[String],
    supported: &[&str],
) -> Result<bool, ProtocolError> {
    if requested.len() > MAX_EXTENSIONS
        || requested
            .iter()
            .any(|id| id.is_empty() || id.len() > MAX_EXTENSION_ID_LEN)
    {
        return Err(ProtocolError::new(
            ErrorCode::BadRequest,
            "malformed extension list",
            RecommendedAction::FixRequest,
        ));
    }
    Ok(requested.iter().all(|id| supported.contains(&id.as_str())))
}

/// Map a session that can no longer be used to its audit reason and error.
pub(crate) fn session_invalid_error(invalid: SessionInvalid) -> (PolicyDenyReason, ProtocolError) {
    match invalid {
        SessionInvalid::Revoked => (
            PolicyDenyReason::BearerRevoked,
            ProtocolError::new(
                ErrorCode::Unauthorized,
                "bearer session was revoked",
                RecommendedAction::Abort,
            ),
        ),
        SessionInvalid::EpochChanged => (
            PolicyDenyReason::PolicyRevoked,
            ProtocolError::new(
                ErrorCode::Unauthorized,
                "bearer session was revoked by a policy change",
                RecommendedAction::Abort,
            ),
        ),
        SessionInvalid::Expired => (
            PolicyDenyReason::SessionExpired,
            ProtocolError::new(
                ErrorCode::Unauthorized,
                "bearer session expired",
                RecommendedAction::Abort,
            ),
        ),
    }
}

/// Map a refused claim to its audit reason and error. None of these consumed budget.
pub(crate) fn claim_rejection_error(
    rejection: ClaimRejection,
) -> (PolicyDenyReason, ProtocolError) {
    match rejection {
        ClaimRejection::Replayed => (
            PolicyDenyReason::Replayed,
            ProtocolError::new(
                ErrorCode::Replayed,
                "this request was already processed in this session",
                RecommendedAction::Abort,
            ),
        ),
        ClaimRejection::ChallengeReused => (
            PolicyDenyReason::ChallengeReused,
            ProtocolError::new(
                ErrorCode::Replayed,
                "this challenge was already used by a different request",
                RecommendedAction::Abort,
            ),
        ),
        ClaimRejection::BudgetExhausted => (
            PolicyDenyReason::BudgetExhausted,
            ProtocolError::new(
                ErrorCode::BudgetExhausted,
                "session operation budget exhausted",
                RecommendedAction::Abort,
            ),
        ),
        ClaimRejection::TableFull => (
            PolicyDenyReason::ReplayTableFull,
            ProtocolError::new(
                ErrorCode::Busy,
                "too many recent requests in this session; retry later",
                RecommendedAction::RetryWithBackoff,
            ),
        ),
    }
}

/// A duplicate whose own ceremony deadline passed while it waited for the identical in-flight
/// request: audited as a refusal with the `join_timeout` failure class (ADR 0014 section 12).
pub(crate) fn join_timeout_error() -> (PolicyDenyReason, ProtocolError) {
    (
        PolicyDenyReason::JoinTimeout,
        ProtocolError::new(
            ErrorCode::Timeout,
            "ceremony deadline passed while waiting for an identical request",
            RecommendedAction::Abort,
        ),
    )
}

/// The browser cancelled the request before key use (ADR 0014 section 11: `onRequestCanceled`).
pub(crate) fn aborted_error() -> (PolicyDenyReason, ProtocolError) {
    (
        PolicyDenyReason::Aborted,
        ProtocolError::new(
            ErrorCode::Aborted,
            "the request was cancelled before key use",
            RecommendedAction::Abort,
        ),
    )
}

/// The audit reason and error of a refused escalation (nothing was prompted).
pub(crate) fn escalation_refusal_error(
    refusal: EscalationRefusal,
) -> (PolicyDenyReason, ProtocolError) {
    let reason = refusal.deny_reason();
    let error = match refusal {
        EscalationRefusal::AuditFailure => ProtocolError::new(
            ErrorCode::Internal,
            "the escalation request could not be audited",
            RecommendedAction::Retry,
        ),
        EscalationRefusal::Unavailable => ProtocolError::new(
            ErrorCode::Forbidden,
            "escalation is unavailable: policy requires approval and no prompt can be shown",
            RecommendedAction::FixRequest,
        ),
        EscalationRefusal::Headless => ProtocolError::new(
            ErrorCode::Forbidden,
            "escalation is unavailable: the daemon runs agents-only, so a `request` rule fails \
             closed; the operator must configure an `allow` rule",
            RecommendedAction::FixRequest,
        ),
        _ => ProtocolError::new(
            ErrorCode::Forbidden,
            format!(
                "escalation refused: {}",
                serde_json::to_value(reason)
                    .ok()
                    .and_then(|value| value.as_str().map(str::to_string))
                    .unwrap_or_default()
            ),
            RecommendedAction::Abort,
        ),
    };
    (reason, error)
}

/// One ceremony's escalation (ADR 0014 section 8.1): what it is for and where it waits.
pub(crate) struct Escalation<'a> {
    pub service: &'a Arc<EscalationService>,
    pub policy_runtime: &'a PolicyRuntime,
    pub session: &'a Arc<AgentSession>,
    pub profile_id: &'a ProfileId,
    pub action: CeremonyAction,
    /// The normalized RP ID.
    pub rp_id: &'a str,
    pub origin: &'a str,
    /// The configured rule that resolved to `request`.
    pub rule: &'a RuleIdentity,
    /// The ceremony's audit: told which escalation the ceremony waits on.
    pub audit: &'a CeremonyAudit,
    /// Registration only: counts the target store's passkeys for the RP when the prompt is shown
    /// (prompt text only).
    pub store_counter: Option<Arc<dyn StoreCounter>>,
}

/// An escalation request that passed the pre-checks (cooldown, grant cap and store, bus, queue,
/// waiter caps, a pending registration), before the replay key is taken.
pub(crate) struct PreparedEscalation {
    request: EscalationRequest,
    /// `agents.escalation_timeout`, when set.
    timeout: Option<Duration>,
}

impl Escalation<'_> {
    /// Build the request from the live policy and run the coordinator's pre-checks. A refusal
    /// is returned before the replay key is consumed and before anything is prompted (plan P7
    /// section 2).
    pub fn prepare(&self) -> Result<PreparedEscalation, (PolicyDenyReason, ProtocolError)> {
        let profile = self
            .policy_runtime
            .escalation_profile(self.profile_id)
            .ok_or_else(|| {
                (
                    PolicyDenyReason::PolicyRevoked,
                    ProtocolError::new(
                        ErrorCode::Forbidden,
                        "the profile no longer exists",
                        RecommendedAction::Abort,
                    ),
                )
            })?;
        let rule = match self.rule {
            RuleIdentity::Exact(_) => PermittingRule::Exact,
            RuleIdentity::Wildcard => PermittingRule::Wildcard,
            RuleIdentity::None => {
                return Err((
                    PolicyDenyReason::ActionNotAllowed,
                    ProtocolError::new(
                        ErrorCode::Forbidden,
                        "no rule permits an escalation",
                        RecommendedAction::FixRequest,
                    ),
                ));
            }
        };
        // Registration through `*` (ADR 0014 amendment 2.2): validation admits it only for an
        // acknowledged same-user profile; check again against the live policy (fail closed).
        if self.action == CeremonyAction::Register
            && rule == PermittingRule::Wildcard
            && (profile.mode != passless_core::agent::AgentMode::SameUser
                || !profile.wildcard_registration_acknowledged)
        {
            return Err((
                PolicyDenyReason::ActionNotAllowed,
                ProtocolError::new(
                    ErrorCode::Forbidden,
                    "registration through the `*` rule is not acknowledged for this profile",
                    RecommendedAction::FixRequest,
                ),
            ));
        }
        let request = EscalationRequest {
            profile: self.profile_id.clone(),
            rp_id: self.rp_id.to_string(),
            action: self.action,
            origin: Some(self.origin.to_string()),
            rule,
            session: WaiterSession::of(self.session),
            source: RequestSource::Ceremony,
            // The owner of the bearer session through its session grant: the audit names it, and
            // a `register` pre-request of that principal session is adoptable by this ceremony.
            principal: self.session.owning_principal_session(self.policy_runtime),
            agent_note: None,
            mode: profile.mode,
            principal_user: profile.principal_user.clone(),
            max_granted_rules: profile.max_granted_rules,
            max_wildcard_registrations: profile.max_wildcard_registrations,
            wildcard_registration_prompts_per_day: profile.wildcard_registration_prompts_per_day,
            store_counter: self.store_counter.clone(),
            external_principal: self.session.external_principal().cloned(),
            // A ceremony never names an account: the page chose the request.
            account: None,
            confirms_account_only: false,
        };
        self.service
            .precheck(&request)
            .map_err(escalation_refusal_error)?;
        Ok(PreparedEscalation {
            request,
            timeout: profile.escalation_timeout,
        })
    }

    /// Create or join the escalation and park until it ends (a fresh replay key only; a
    /// duplicate joins the in-flight slot instead, so it never adds a second waiter). Returns
    /// the approval ([`EscalationOutcome::Approved`] or
    /// [`EscalationOutcome::RegistrationApproved`]), or the audit reason and error that end the
    /// ceremony. No lock is held while parked (LOCKING.md rule 3); `park` suspends the
    /// ceremony's capacity permit for the wait.
    ///
    /// The wait ends at the earliest of `deadline` (the transport's Chromium-clamped ceremony
    /// deadline) and `agents.escalation_timeout`. The session's expiry is not a deadline: the
    /// waiter notices it through `still_valid` and reports `SessionInvalid` (`session_expired`,
    /// no cooldown), not a timeout. An abort within
    /// [`super::escalation::DEADLINE_ABORT_GRACE`] of that point counts as a timeout (plan P7
    /// gap 8).
    pub fn wait(
        &self,
        prepared: PreparedEscalation,
        deadline: Instant,
        cancelled: &dyn Fn() -> bool,
        park: &mut dyn ParkHook,
    ) -> Result<EscalationOutcome, (PolicyDenyReason, ProtocolError)> {
        let PreparedEscalation { request, timeout } = prepared;
        let waiter = self
            .service
            .join_or_create(request)
            .map_err(escalation_refusal_error)?;
        self.audit.escalation(waiter.escalation_id().as_str());

        let now = Instant::now();
        let mut wait_deadline = deadline;
        if let Some(timeout) = timeout {
            wait_deadline = wait_deadline.min(now + timeout);
        }
        let still_valid = || self.session.check(self.policy_runtime).is_ok();
        let escalation_id = waiter.escalation_id().clone();
        let outcome = waiter.wait(wait_deadline, cancelled, &still_valid, park);
        debug!("escalation {}: wait ended: {:?}", escalation_id, outcome);
        match outcome {
            EscalationOutcome::Approved { source, .. } => {
                self.audit.approval_source(source);
                Ok(outcome)
            }
            EscalationOutcome::RegistrationApproved(ref approval) => {
                self.audit.approval_source(approval.source());
                Ok(outcome)
            }
            EscalationOutcome::Denied { reason, .. } => Err((
                reason.unwrap_or(PolicyDenyReason::EscalationDenied),
                ProtocolError::new(
                    ErrorCode::Forbidden,
                    "the escalation was denied",
                    RecommendedAction::Abort,
                ),
            )),
            EscalationOutcome::ServerLost { .. } => Err((
                PolicyDenyReason::EscalationExpired,
                ProtocolError::new(
                    ErrorCode::Forbidden,
                    "the notification server went away before a decision",
                    RecommendedAction::Retry,
                ),
            )),
            EscalationOutcome::TimedOut => Err((
                PolicyDenyReason::EscalationExpired,
                ProtocolError::new(
                    ErrorCode::Timeout,
                    "no escalation decision before the ceremony deadline",
                    RecommendedAction::Abort,
                ),
            )),
            EscalationOutcome::Revoked { .. } => Err((
                PolicyDenyReason::PolicyRevoked,
                ProtocolError::new(
                    ErrorCode::Forbidden,
                    "a policy reload cancelled the escalation",
                    RecommendedAction::Abort,
                ),
            )),
            EscalationOutcome::Aborted => Err(aborted_error()),
            EscalationOutcome::SessionInvalid => Err(session_invalid_error(
                self.session
                    .check(self.policy_runtime)
                    .err()
                    .unwrap_or(SessionInvalid::Revoked),
            )),
        }
    }
}

/// Decode the request challenge; a malformed one is rejected before the replay key (no budget).
pub(crate) fn decode_challenge(challenge_b64u: &str) -> Result<Vec<u8>, ProtocolError> {
    match b64u_decode(challenge_b64u) {
        Ok(challenge) if !challenge.is_empty() => Ok(challenge),
        _ => Err(ProtocolError::new(
            ErrorCode::BadRequest,
            "invalid challenge_b64u encoding",
            RecommendedAction::FixRequest,
        )),
    }
}

/// Where the candidate credentials of one authentication come from (ADR 0014 section 10.1,
/// first step, as amended by section 2.1 of the amendment):
///
/// | matched rule | grant upgrade | profile `credential_refs` | candidates |
/// |---|---|---|---|
/// | exact | registration grants only | either | only the credentials those grants recorded |
/// | exact | none, or an escalation grant | set | the pins plus the registration-granted credentials of this RP |
/// | exact | none, or an escalation grant | unset | discovery within this RP |
/// | `*` | any | either | discovery within this RP, unless the RP has registration-granted credentials: then only those |
///
/// Grants count only when they were approved through the rule that matches now (resolution
/// guarantees it for the upgrade; the credential lookups filter on the same identity). The profile
/// pins never apply to a `*` match, and an RP with an exact rule never resolves through `*`
/// (resolution order), so a pinned RP never falls through to discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CandidateSource {
    /// An exact rule with pins configured.
    Pinned(Vec<CredentialRef>),
    /// Every credential of the RP.
    Discovered,
    /// The agent registered a credential here and the sign-in is permitted by that registration
    /// (a `*` match, or an exact `request` upgraded by registration grants only): it signs in
    /// only with credentials it created, never with the human's (amendment section 2.2 item 3).
    /// Empty when the grant no longer lists a credential: nothing may be used.
    RegistrationPinned(Vec<CredentialRef>),
}

/// What the granted-rules store says about the rule that matched, read live next to the match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GrantEvidence {
    /// The effective action is `allow` because a grant upgraded a configured `request`.
    pub(crate) upgraded: bool,
    /// The credentials registration grants through this rule recorded for the RP.
    pub(crate) registration_refs: Vec<CredentialRef>,
    /// An approved `authenticate` escalation exists through this rule ("Allow always").
    pub(crate) escalation: bool,
}

impl CandidateSource {
    /// The source for a match on `rule`, given the live profile pins (`None`: the profile is
    /// gone) and the grant evidence for that rule. `None` when no rule matched or the profile is
    /// unknown: nothing may be used (fail closed).
    pub(crate) fn choose(
        rule: &RuleIdentity,
        pins: Option<&ProfilePins>,
        evidence: GrantEvidence,
    ) -> Option<Self> {
        let pins = pins?;
        let GrantEvidence {
            upgraded,
            registration_refs,
            escalation,
        } = evidence;
        match rule {
            RuleIdentity::None => None,
            // The human approved one registration, and the prompt promised that the agent signs
            // in there only with the new passkey: an upgrade that rests on registration grants
            // alone never reaches discovery or the profile pins. If the refs are gone the set is
            // empty and the sign-in fails closed (a revoke between resolution and here).
            RuleIdentity::Exact(_) if upgraded && !escalation => {
                Some(Self::RegistrationPinned(registration_refs))
            }
            RuleIdentity::Exact(_) => Some(match pins {
                ProfilePins::Configured(pinned) => {
                    let mut refs = pinned.clone();
                    for granted in registration_refs {
                        if !refs.contains(&granted) {
                            refs.push(granted);
                        }
                    }
                    Self::Pinned(refs)
                }
                ProfilePins::Unset => Self::Discovered,
            }),
            RuleIdentity::Wildcard => Some(if registration_refs.is_empty() {
                Self::Discovered
            } else {
                Self::RegistrationPinned(registration_refs)
            }),
        }
    }

    /// The source for a sign-in at `rp_id` that resolved to `matched`, with the pins and the
    /// grant evidence read from the live policy and store, as the sign path reads them.
    pub(crate) fn for_match(
        policy: &PolicyRuntime,
        profile_id: &ProfileId,
        rp_id: &str,
        matched: &passless_core::agent::MatchedRule,
    ) -> Option<Self> {
        Self::choose(
            &matched.rule,
            policy.profile_pins(profile_id).as_ref(),
            GrantEvidence {
                upgraded: matched.granted,
                registration_refs: policy.granted_credential_refs(profile_id, rp_id, &matched.rule),
                escalation: policy.has_escalation_grant(profile_id, rp_id, &matched.rule),
            },
        )
    }

    /// The audit's `credential_scope`.
    pub(crate) fn scope(&self) -> CredentialScope {
        match self {
            Self::Pinned(_) => CredentialScope::Pinned,
            Self::Discovered => CredentialScope::Discovered,
            Self::RegistrationPinned(_) => CredentialScope::RegistrationPinned,
        }
    }
}

/// One credential a sign-in at a site may choose from, with the user it names (as stored; the
/// RP wrote it at registration).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PermittedAccount {
    pub(crate) credential_ref: CredentialRef,
    pub(crate) user_name: String,
    pub(crate) display_name: String,
}

/// What the store holds for one site, with what the caller keeps of each credential.
struct SiteCredentials<T> {
    found: Vec<(CredentialRef, T)>,
    /// The credentials that are there but cannot be opened, with their IDs.
    unreadable: Vec<(CredentialRef, Vec<u8>)>,
    /// Whether the store told all that it holds.
    read: soft_fido2::Result<()>,
}

impl<T> SiteCredentials<T> {
    /// Only the credentials of `rp_id` are read: a whole-store walk would decrypt every credential under
    /// the human locks (a GPG operation or a TPM unseal each). The storage indexes are keyed by the RP ID
    /// as stored, which is what the browser sent (a lowercase hostname), and `rp_id` is trimmed and
    /// lowercased.
    fn read(
        storage: &mut Box<dyn CredentialStorage>,
        rp_id: &str,
        mut keep: impl FnMut(soft_fido2::Credential) -> T,
    ) -> Self {
        let mut found = Vec::new();
        let mut read = HashSet::new();
        let filter = CredentialFilter::ByRp(rp_id.to_string());
        let walked = for_each_readable(storage, filter, |credential| {
            read.insert(credential.id.clone());
            if credential.rp.id.eq_ignore_ascii_case(rp_id) {
                let credential_ref = CredentialRef::with_default_domain(&credential.id);
                found.push((credential_ref, keep(credential)));
            }
            ControlFlow::Continue(())
        });
        let unreadable = walked.and_then(|unreadable| match unreadable {
            0 => Ok(Vec::new()),
            _ => passed_over(storage, &read).ok_or(soft_fido2::Error::Other),
        });
        let (unreadable, read) = match unreadable {
            Ok(unreadable) => (unreadable, Ok(())),
            Err(e) => (Vec::new(), Err(e)),
        };
        Self {
            found,
            unreadable: unreadable
                .into_iter()
                .filter(|(site, _)| site.eq_ignore_ascii_case(rp_id))
                .map(|(_, id)| (CredentialRef::with_default_domain(&id), id))
                .collect(),
            read,
        }
    }
}

impl CandidateSource {
    /// Those of `stored` that a sign-in may use. A pinned set never falls back to discovery: a pin whose
    /// credential is gone (or belongs to another RP) leaves fewer, possibly none (fail closed).
    fn among<T>(&self, mut stored: Vec<(CredentialRef, T)>) -> Vec<(CredentialRef, T)> {
        match self {
            Self::Discovered => stored,
            Self::Pinned(refs) | Self::RegistrationPinned(refs) => refs
                .iter()
                .filter_map(|pinned| {
                    let at = stored.iter().position(|(found, _)| found == pinned)?;
                    Some(stored.swap_remove(at))
                })
                .collect(),
        }
    }
}

/// The store could not tell which passkeys it holds.
pub(crate) fn store_unavailable(rp_id: &str) -> ProtocolError {
    ProtocolError::new(
        ErrorCode::Internal,
        format!("the passkey store cannot be read, so the passkeys for {rp_id} are not known"),
        RecommendedAction::Retry,
    )
}

/// The passkeys that are asked for are stored, but cannot be opened.
pub(crate) fn cannot_open(rp_id: &str) -> ProtocolError {
    ProtocolError::new(
        ErrorCode::Internal,
        format!(
            "there is a passkey for {rp_id}, but it cannot be opened: it is damaged, encrypted with a \
             key that this daemon does not have, or made for another setup of its TPM store"
        ),
        RecommendedAction::Abort,
    )
}

/// What [`permitted_accounts`] found.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PermittedAccounts {
    pub(crate) accounts: Vec<PermittedAccount>,
    /// Those that a sign-in could choose from if they could be opened.
    pub(crate) unreadable: Vec<CredentialRef>,
}

/// The credentials a sign-in at `rp_id` may choose from: those of `source` that the store holds
/// for the RP, narrowed by a `credential:<ref>` selection, as the sign path's candidate set before
/// `allowCredentials`. Only this RP's credentials are read. The caller holds the backend
/// operation lock and the storage lock. An error is a store that cannot tell what it holds.
pub(crate) fn permitted_accounts(
    storage: &mut Box<dyn CredentialStorage>,
    source: &CandidateSource,
    rp_id: &str,
    selection: &CredentialSelection,
) -> soft_fido2::Result<PermittedAccounts> {
    let stored = SiteCredentials::read(storage, rp_id, |credential| PermittedAccount {
        credential_ref: CredentialRef::with_default_domain(&credential.id),
        user_name: credential.user.name.unwrap_or_default(),
        display_name: credential.user.display_name.unwrap_or_default(),
    });
    stored.read?;
    let selected = |credential_ref: &CredentialRef| match selection {
        CredentialSelection::Credential(pinned) => credential_ref == pinned,
        _ => true,
    };
    let accounts = source.among(stored.found).into_iter();
    let unreadable = source.among(stored.unreadable).into_iter();
    Ok(PermittedAccounts {
        accounts: accounts
            .map(|(_, account)| account)
            .filter(|account| selected(&account.credential_ref))
            .collect(),
        unreadable: unreadable
            .map(|(credential_ref, _)| credential_ref)
            .filter(selected)
            .collect(),
    })
}

impl SignHandler {
    /// A new audit for one ceremony of `ctx` (ADR 0014 section 12).
    fn ceremony_audit(&self, ctx: &SignContext) -> CeremonyAudit {
        CeremonyAudit::new(
            &self.audit_gate,
            &self.policy_runtime,
            &self.audit_deployment,
            &ctx.session,
            &ctx.profile_id,
            AuditAction::Authenticate,
        )
    }

    /// A refusal: a `policy.deny` record before the reservation, a noted failure after it.
    fn record_policy_deny(&self, target: &AuditTarget, reason: PolicyDenyReason) {
        target.audit.deny(target, reason);
    }

    fn deny(
        &self,
        target: &AuditTarget,
        (reason, error): (PolicyDenyReason, ProtocolError),
    ) -> ProtocolError {
        self.record_policy_deny(target, reason);
        error
    }

    /// Refuse and audit an authentication made with a bearer that was revoked (browser exit,
    /// lease revocation or a policy change). The request never reaches policy or key use.
    /// `rp_id` is the RP ID the refused request named, if any.
    pub fn refuse_revoked_bearer(&self, ctx: &SignContext, rp_id: Option<&str>) {
        // The request is untrusted: only a syntactically valid RP ID is recorded.
        let rp_id = rp_id
            .map(normalize_rp_id)
            .filter(|rp| passless_core::agent::config::validate_rp_id(rp).is_ok())
            .unwrap_or_else(|| "unknown".to_string());
        let audit = self.ceremony_audit(ctx);
        self.record_policy_deny(
            &AuditTarget::rp_only(&audit, &rp_id),
            PolicyDenyReason::BearerRevoked,
        );
    }

    /// Authenticate with the default ceremony deadline and no cancellation (tests and direct use).
    pub fn sign(
        &self,
        ctx: &SignContext,
        req: &SignAssertionRequest,
    ) -> Result<PrincipalResponse, ProtocolError> {
        let deadline = ceremony_deadline(req.timeout_ms, Instant::now());
        self.sign_with(ctx, req, deadline, &|| false)
    }

    /// The bearer session is usable and bound to this context's profile.
    fn check_session(&self, ctx: &SignContext, target: &AuditTarget) -> Result<(), ProtocolError> {
        if ctx.session.profile_id() != &ctx.profile_id {
            return Err(self.deny(
                target,
                (
                    PolicyDenyReason::SessionMismatch,
                    ProtocolError::new(
                        ErrorCode::Forbidden,
                        "bearer session belongs to another profile",
                        RecommendedAction::Abort,
                    ),
                ),
            ));
        }
        ctx.session
            .check(&self.policy_runtime)
            .map_err(|invalid| self.deny(target, session_invalid_error(invalid)))
    }

    /// The session grant is active, was issued to this session's principal, and covers `rp_id`.
    fn check_grant(
        &self,
        ctx: &SignContext,
        target: &AuditTarget,
    ) -> Result<super::policy_engine::GrantSignSnapshot, ProtocolError> {
        let rp_id = target.rp_id;
        let grant = self
            .policy_runtime
            .resolve_grant_for_sign(&ctx.profile_id, &ctx.active_grant_id)
            .ok_or_else(|| {
                self.deny(
                    target,
                    (
                        PolicyDenyReason::GrantNotFound,
                        ProtocolError::new(
                            ErrorCode::Forbidden,
                            "active grant not valid",
                            RecommendedAction::FixRequest,
                        ),
                    ),
                )
            })?;
        if grant.is_revoked {
            return Err(self.deny(
                target,
                (
                    PolicyDenyReason::GrantRevoked,
                    ProtocolError::new(
                        ErrorCode::Forbidden,
                        "grant revoked",
                        RecommendedAction::FixRequest,
                    ),
                ),
            ));
        }
        if grant.state != super::grant::GrantState::Active {
            return Err(self.deny(
                target,
                (
                    PolicyDenyReason::GrantExpired,
                    ProtocolError::new(
                        ErrorCode::Forbidden,
                        "grant expired",
                        RecommendedAction::FixRequest,
                    ),
                ),
            ));
        }
        // The session is bound to the principal it was created for (ADR 0014 sections 7 and 9).
        if grant.profile_id != ctx.profile_id
            || !constant_time_eq(&grant.principal_digest, ctx.session.principal_digest())
        {
            return Err(self.deny(
                target,
                (
                    PolicyDenyReason::PrincipalMismatch,
                    ProtocolError::new(
                        ErrorCode::Forbidden,
                        "bearer session is not bound to the grant's principal",
                        RecommendedAction::Abort,
                    ),
                ),
            ));
        }
        if !grant.rp_ids.iter().any(|id| {
            let scope_rp = normalize_rp_id(id);
            scope_rp == rp_id || (scope_rp == ANY_RP_ID && rp_id != LOCALHOST_RP_ID)
        }) {
            return Err(self.deny(
                target,
                (
                    PolicyDenyReason::RpIdNotMatch,
                    ProtocolError::new(
                        ErrorCode::Forbidden,
                        "RP ID not in active grant",
                        RecommendedAction::FixRequest,
                    ),
                ),
            ));
        }
        Ok(grant)
    }

    /// Authenticate. The checks run in the order of ADR 0014 section 9 and plan R4; each step
    /// that rejects returns before any later step, so a rejected request never reaches the replay
    /// table, the budget, the audit reservation or the key:
    ///
    /// 1. bearer session: not revoked, revocation epoch unchanged, TTL not passed, same profile;
    /// 2. origin and RP validation;
    /// 3. session grant: active, bound to the session's principal digest, RP in scope;
    /// 4. resolve the rule against the live policy and granted rules (`deny`, `request`, `allow`);
    /// 5. options the authenticator cannot honor (`NotSupportedError`) and a malformed challenge;
    /// 6. replay key, then budget ([`AgentSession::claim`]); for `request`, the escalation
    ///    pre-checks (cooldown, grant cap, bus, queue, waiter caps), then the replay key only
    ///    ([`AgentSession::claim_key`]), then the escalation wait with no lock held, and after
    ///    approval a re-resolve to a granted `allow` and the budget ([`Self::sign_escalated`]);
    /// 7. backend operation lock and credential selection ([`Self::sign_fresh`]);
    /// 8. durable audit reservation;
    /// 9. immediately before key use: revocation epoch, live re-resolve, session and grant validity;
    /// 10. key use: counter update, then the signature.
    pub fn sign_with(
        &self,
        ctx: &SignContext,
        req: &SignAssertionRequest,
        deadline: Instant,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<PrincipalResponse, ProtocolError> {
        self.sign_parked(ctx, req, deadline, cancelled, &mut NoPark)
    }

    /// [`Self::sign_with`] for a transport-carried ceremony: `park` suspends the request's
    /// capacity permit while the ceremony waits on an escalation.
    pub fn sign_parked(
        &self,
        ctx: &SignContext,
        req: &SignAssertionRequest,
        deadline: Instant,
        cancelled: &dyn Fn() -> bool,
        park: &mut dyn ParkHook,
    ) -> Result<PrincipalResponse, ProtocolError> {
        // The audit is the ceremony's single exit point: whatever way `sign_audited` ends, the
        // reservation it may have made is closed by exactly one terminal record (a panic is
        // covered by the audit's drop guard).
        let audit = self.ceremony_audit(ctx);
        let outcome = self.sign_audited(ctx, req, deadline, cancelled, park, &audit);
        audit.conclude(&outcome);
        outcome
    }

    fn sign_audited(
        &self,
        ctx: &SignContext,
        req: &SignAssertionRequest,
        deadline: Instant,
        cancelled: &dyn Fn() -> bool,
        park: &mut dyn ParkHook,
        audit: &CeremonyAudit,
    ) -> Result<PrincipalResponse, ProtocolError> {
        let normalized_rp = normalize_rp_id(&req.rp_id);
        let target = AuditTarget::of_request(
            audit,
            &normalized_rp,
            &req.origin,
            req.top_origin.as_deref(),
            req.cross_origin,
        );
        let target = &target;

        // 1. Bearer session.
        self.check_session(ctx, target)?;

        // 2. Origin and RP validation.
        if !verify_origin_context(
            &req.origin,
            req.top_origin.as_deref(),
            req.cross_origin,
            &normalized_rp,
        ) {
            let (reason, code, message) = if req.cross_origin {
                (
                    PolicyDenyReason::CrossOriginDenied,
                    ErrorCode::Forbidden,
                    "cross-origin frames are not permitted",
                )
            } else {
                (
                    PolicyDenyReason::OriginInvalid,
                    ErrorCode::OriginInvalid,
                    "origin not valid for RP",
                )
            };
            return Err(self.deny(
                target,
                (
                    reason,
                    ProtocolError::new(code, message, RecommendedAction::FixRequest),
                ),
            ));
        }

        // The request is the site's own: an agent that waits for a sign-in there learns the result.
        let owner = ctx.session.owning_principal_session(&self.policy_runtime);
        audit.awaited(owner.and_then(|owner| self.sign_ins.begin(&owner, &normalized_rp)));

        // 3. Session grant and principal binding. The grant's frozen credential list is for
        //    audit only: the candidate set comes from the matched rule and the live policy
        //    (`CandidateSource`).
        self.check_grant(ctx, target)?;

        // 4. Resolve against the live policy and granted rules on every request, never against a
        //    copy of the profile configuration frozen into the session (plan R16).
        let matched = self.policy_runtime.resolve(
            &ctx.profile_id,
            &GrantAction::Authenticate,
            &normalized_rp,
        );
        audit.matched(&matched);
        match matched.action {
            RuleAction::Deny => {
                return Err(self.deny(
                    target,
                    (
                        PolicyDenyReason::ActionNotAllowed,
                        ProtocolError::new(
                            ErrorCode::Forbidden,
                            if matched.rule == RuleIdentity::None {
                                "RP policy does not allow signing"
                            } else {
                                "RP policy denies signing"
                            },
                            RecommendedAction::FixRequest,
                        ),
                    ),
                ));
            }
            // `request` (ADR 0014 section 8.1): steps 5 and 6 run unchanged; the replay key is
            // taken without budget, then the ceremony escalates (`Self::sign_escalated`).
            RuleAction::Request => {}
            RuleAction::Allow => {}
        }

        // 5. Unsupported options fail with `NotSupportedError` before any budget is claimed.
        if !extensions_supported(&req.extensions, SUPPORTED_GET_EXTENSIONS)? {
            return Err(self.deny(
                target,
                (
                    PolicyDenyReason::UnsupportedOption,
                    ProtocolError::new(
                        ErrorCode::NotSupported,
                        "a requested extension is not supported",
                        RecommendedAction::FixRequest,
                    ),
                ),
            ));
        }
        let challenge = decode_challenge(&req.challenge_b64u)?;

        // The browser already cancelled the request: stop before the replay key is consumed.
        if cancelled() {
            return Err(self.deny(target, aborted_error()));
        }

        // 6. Replay key, then budget (R1, R4). The budget limit is the live `max_operations`. A
        //    `request` resolution runs the escalation pre-checks first (a refusal consumes
        //    nothing), then takes the replay key only: its budget is claimed after approval
        //    (V-H2), and a duplicate joins the in-flight slot instead of prompting again.
        let key = ReplayKey::derive(
            CeremonyAction::Authenticate,
            &normalized_rp,
            &req.origin,
            req.top_origin.as_deref(),
            &challenge,
        );
        let escalation = Escalation {
            service: &self.escalation,
            policy_runtime: &self.policy_runtime,
            session: &ctx.session,
            profile_id: &ctx.profile_id,
            action: CeremonyAction::Authenticate,
            rp_id: target.rp_id,
            origin: &req.origin,
            rule: &matched.rule,
            audit,
            store_counter: None,
        };
        let prepared = if matched.action == RuleAction::Request {
            Some(
                escalation
                    .prepare()
                    .map_err(|refused| self.deny(target, refused))?,
            )
        } else {
            None
        };
        let claim = if prepared.is_some() {
            ctx.session
                .claim_key(key, ChallengeDigest::of(&challenge), Instant::now())
        } else {
            let max_operations = self
                .policy_runtime
                .max_operations(&ctx.profile_id)
                .unwrap_or(0);
            ctx.session.claim(
                key,
                ChallengeDigest::of(&challenge),
                u32::from(max_operations),
                Instant::now(),
            )
        };
        match claim {
            Claim::Fresh(mut guard) => {
                audit.running();
                let mut key_used = false;
                let outcome = if let Some(prepared) = prepared {
                    self.sign_escalated(
                        ctx,
                        req,
                        target,
                        (&escalation, prepared),
                        &mut guard,
                        deadline,
                        cancelled,
                        park,
                        &mut key_used,
                    )
                } else {
                    self.sign_fresh(ctx, req, target, &matched, cancelled, &mut key_used)
                };
                // The operation lock is released: activate the browser lease now (review H1).
                // The assertion is released only if activation succeeds.
                let outcome = outcome
                    .and_then(|response| self.activate_lease(ctx, target).map(|()| response));
                let ceremony = outcome
                    .clone()
                    .map(|response| CeremonyResult::Assertion(Box::new(response)));
                if key_used {
                    guard.complete(&ceremony);
                } else {
                    // Ended before key use: the key stays consumed, a claimed budget is given
                    // back (none was claimed for an escalation that did not end in approval).
                    guard.complete_without_key_use(&ceremony);
                }
                outcome
            }
            Claim::Join(in_flight, audited) => {
                audit.duplicate();
                match in_flight.join(deadline, cancelled, park) {
                    JoinResult::Completed(outcome) => {
                        self.serve_duplicate(ctx, target, audited)?;
                        assertion_outcome(outcome)
                    }
                    // The browser cancelled the duplicate while it waited: audited like any abort.
                    JoinResult::Detached => Err(self.deny(target, aborted_error())),
                    JoinResult::DeadlineExceeded => Err(self.deny(target, join_timeout_error())),
                }
            }
            Claim::Completed(outcome, audited) => {
                audit.duplicate();
                self.serve_duplicate(ctx, target, audited)?;
                assertion_outcome(outcome)
            }
            Claim::Rejected(rejection) => Err(self.deny(target, claim_rejection_error(rejection))),
        }
    }

    /// The escalated path of a fresh replay key (ADR 0014 section 8.1): create or join the
    /// escalation and wait for it holding no lock; on approval re-resolve (the result must be a
    /// granted `allow`), claim the budget, and continue as [`Self::sign_fresh`], whose pre-key-use
    /// re-check is unchanged. A deny, expiry or abort ends the ceremony with no budget claimed.
    #[allow(clippy::too_many_arguments)]
    fn sign_escalated(
        &self,
        ctx: &SignContext,
        req: &SignAssertionRequest,
        target: &AuditTarget,
        (escalation, prepared): (&Escalation<'_>, PreparedEscalation),
        guard: &mut ClaimGuard,
        deadline: Instant,
        cancelled: &dyn Fn() -> bool,
        park: &mut dyn ParkHook,
        key_used: &mut bool,
    ) -> Result<PrincipalResponse, ProtocolError> {
        match escalation.wait(prepared, deadline, cancelled, park) {
            Ok(EscalationOutcome::Approved { .. }) => {}
            Ok(_) => {
                return Err(ProtocolError::new(
                    ErrorCode::Internal,
                    "an authentication escalation ended with a registration approval",
                    RecommendedAction::Abort,
                ));
            }
            Err(denied) => return Err(self.deny(target, denied)),
        }

        // The approval persisted a grant: the live resolution must now be a granted `allow`.
        let approved =
            self.policy_runtime
                .resolve(&ctx.profile_id, &GrantAction::Authenticate, target.rp_id);
        if approved.action != RuleAction::Allow || !approved.granted {
            return Err(self.deny(
                target,
                (
                    PolicyDenyReason::PolicyRevoked,
                    ProtocolError::new(
                        ErrorCode::Forbidden,
                        "policy no longer permits this operation after approval",
                        RecommendedAction::Abort,
                    ),
                ),
            ));
        }
        let max_operations = self
            .policy_runtime
            .max_operations(&ctx.profile_id)
            .unwrap_or(0);
        guard
            .claim_budget(u32::from(max_operations))
            .map_err(|rejection| self.deny(target, claim_rejection_error(rejection)))?;
        self.sign_fresh(ctx, req, target, &approved, cancelled, key_used)
    }

    /// Before a duplicate gets the stored outcome, its session must still be valid (review L3):
    /// a revoked or re-epoched session is not served. Served duplicates are audited, at most
    /// `MAX_AUDITED_SERVES_PER_KEY` per key.
    fn serve_duplicate(
        &self,
        ctx: &SignContext,
        target: &AuditTarget,
        audit: bool,
    ) -> Result<(), ProtocolError> {
        ctx.session
            .check(&self.policy_runtime)
            .map_err(|invalid| self.deny(target, session_invalid_error(invalid)))?;
        if audit {
            self.record_policy_deny(target, PolicyDenyReason::ReplayServed);
        }
        Ok(())
    }

    /// Activate the browser lease after key use, with no backend lock held (review H1).
    fn activate_lease(&self, ctx: &SignContext, target: &AuditTarget) -> Result<(), ProtocolError> {
        let Some(activation) = &ctx.lease_activation else {
            return Ok(());
        };
        activation.activate().map_err(|e| {
            warn!("agent sign: {}", e);
            self.deny(
                target,
                (
                    PolicyDenyReason::LeaseActivationFailed,
                    ProtocolError::new(
                        ErrorCode::Internal,
                        "browser lease activation failed",
                        RecommendedAction::Retry,
                    ),
                ),
            )
        })
    }

    /// Steps 7-10 for a fresh replay key. The backend operation lock is held only here: never
    /// across a join, an escalation wait, the browser manager or a policy guard (LOCKING.md).
    /// `key_used` is set right before the key provider signs.
    #[allow(clippy::too_many_arguments)]
    fn sign_fresh(
        &self,
        ctx: &SignContext,
        req: &SignAssertionRequest,
        target: &AuditTarget,
        matched: &passless_core::agent::MatchedRule,
        cancelled: &dyn Fn() -> bool,
        key_used: &mut bool,
    ) -> Result<PrincipalResponse, ProtocolError> {
        let normalized_rp = target.rp_id;
        // The rule that permits this key use (after an escalation: the granted rule).
        target.audit.matched(matched);

        // The candidate source follows the matched rule, with the pins read from the live policy
        // and the registration-granted credentials from the live store, before any backend lock
        // is taken (ADR 0014 amendment sections 2.1 and 2.2 item 3).
        let source = CandidateSource::for_match(
            &self.policy_runtime,
            &ctx.profile_id,
            normalized_rp,
            matched,
        )
        .ok_or_else(|| {
            self.deny(
                target,
                (
                    PolicyDenyReason::PolicyRevoked,
                    ProtocolError::new(
                        ErrorCode::Forbidden,
                        "no rule determines the credentials this operation may use",
                        RecommendedAction::Abort,
                    ),
                ),
            )
        })?;
        target.audit.credential_scope(source.scope());
        // The account this session's browser chose for the RP (`RequestAccess { account }`), read
        // before any backend lock. Under the `*` rule only a choice the human approved through a
        // prompt naming the account counts; otherwise `*` stays `single`.
        let session_account = self.session_account(ctx, normalized_rp, &matched.rule);
        // `allow` is the only agent evidence: UP and UV come from the validated agent session,
        // never from a rule field or the RP's `userVerification` request (ADR 0014 section 7).
        let up = true;
        let uv = true;

        // 7. Backend operation lock, then storage, for selection, reservation and key use.
        let _op_lock = lock_order::lock(&self.operation_lock, LockLevel::Operation);
        let mut storage = lock_order::lock(&self.credential_storage, LockLevel::Storage);

        let lookup_started = Instant::now();
        let stored = SiteCredentials::read(&mut storage, normalized_rp, |credential| {
            (credential.id, credential.created, credential.sign_count)
        });
        let metrics = self.audit_gate.metrics();
        metrics.storage_took(
            StorageOperation::Find,
            &stored.read,
            lookup_started.elapsed(),
        );

        // The counter of every candidate as this selection read it (the operation lock is held, so
        // it cannot change before key use): the reservation's `counter_before` needs no second read.
        let mut counters_before = HashMap::new();
        let candidates = source.among(stored.found).into_iter();
        let candidates = candidates
            .map(|(credential_ref, (id, created, counter))| {
                counters_before.insert(id.clone(), counter);
                (id, credential_ref, created)
            })
            .collect();
        // They are narrowed like the candidates, to tell a request that asks for one of them.
        let unreadable = source.among(stored.unreadable).into_iter();
        let unreadable = unreadable
            .map(|(credential_ref, id)| (id, credential_ref, 0))
            .collect();
        // Why there is no candidate left. The one that is missing may be one that the storage did not
        // give, or that cannot be opened: neither is "there is no passkey".
        let none_left = |unreadable: &[_], reason, error| {
            let unavailable = PolicyDenyReason::CredentialUnavailable;
            let answer = match stored.read {
                Err(_) => (unavailable, store_unavailable(normalized_rp)),
                Ok(()) if !unreadable.is_empty() => (unavailable, cannot_open(normalized_rp)),
                Ok(()) => (reason, error),
            };
            self.deny(target, answer)
        };

        // ADR 0014 section 10.1: pinning (`credential_refs`, then `credential:<ref>`) narrows the
        // candidate set first, and a non-empty `allowCredentials` chooses within that pinned set.
        let narrow = |all| Self::narrow_candidates(all, &req.allow_credentials, &matched.selection);
        let candidates: Vec<_> = narrow(candidates);
        let unreadable = narrow(unreadable);
        if candidates.is_empty() && !req.allow_credentials.is_empty() {
            return Err(none_left(
                &unreadable,
                PolicyDenyReason::AllowCredentialsMismatch,
                ProtocolError::new(
                    ErrorCode::Forbidden,
                    "allowCredentials does not contain a permitted credential",
                    RecommendedAction::FixRequest,
                ),
            ));
        }

        // The session's account choice narrows last, after the pins and `allowCredentials`: it
        // never adds a credential. None left is a deny like an `allowCredentials` mismatch.
        let (candidates, unreadable) = match &session_account {
            Some(chosen) => {
                let narrowed = Self::narrow_to_account(candidates, chosen);
                let unreadable = Self::narrow_to_account(unreadable, chosen);
                if narrowed.is_empty() {
                    return Err(none_left(
                        &unreadable,
                        PolicyDenyReason::CredentialNotMatch,
                        ProtocolError::new(
                            ErrorCode::Forbidden,
                            "the account selected for this session is not a permitted credential \
                             for this request",
                            RecommendedAction::FixRequest,
                        ),
                    ));
                }
                (narrowed, unreadable)
            }
            None => (candidates, unreadable),
        };

        // Which one to use may depend on those that the storage did not give, unless the request, the
        // rule or the session names the one it wants.
        let named = !req.allow_credentials.is_empty()
            || session_account.is_some()
            || matches!(matched.selection, CredentialSelection::Credential(_));
        let empty = candidates.is_empty() || (stored.read.is_err() && !named);
        let selected = match empty {
            true => Self::select_credential(Vec::new(), &matched.selection),
            false => Self::select_credential(candidates, &matched.selection),
        };
        let cred_id = selected.map_err(|error| match empty {
            true => none_left(&unreadable, PolicyDenyReason::CredentialNotMatch, error),
            false => self.deny(target, (PolicyDenyReason::CredentialNotMatch, error)),
        })?;

        // 8. Durable audit reservation before key use (invariant 16). From here every exit path
        //    ends in the ceremony's terminal record (`CeremonyAudit::conclude`), carrying the
        //    credential, how it was selected and the counter before. The credential is read for
        //    key use only after the reservation, as before P8.
        if session_account.is_some() {
            target.audit.selected_as(
                Some(CredentialRef::with_default_domain(&cred_id)),
                SESSION_ACCOUNT_SELECTION,
                counters_before.get(&cred_id).copied(),
            );
        } else {
            target.audit.selected(
                Some(CredentialRef::with_default_domain(&cred_id)),
                Some(&matched.selection),
                counters_before.get(&cred_id).copied(),
            );
        }
        target.audit.reserve(target)?;

        let read = metrics.storage(StorageOperation::Read, || storage.read(&cred_id));
        let cred = read.map_err(|e| {
            target.audit.fail(PolicyDenyReason::CredentialUnavailable);
            match e {
                soft_fido2::Error::DoesNotExist => ProtocolError::new(
                    ErrorCode::NotFound,
                    "credential not found in storage",
                    RecommendedAction::FixRequest,
                ),
                CANNOT_OPEN => cannot_open(normalized_rp),
                _ => store_unavailable(normalized_rp),
            }
        })?;

        // credProtect against the agent evidence (ADR 0014 sections 7 and 10.2, invariant 15).
        if !super::cred_protect::satisfied(
            cred.extensions.cred_protect,
            uv,
            !req.allow_credentials.is_empty(),
        ) {
            self.record_policy_deny(target, PolicyDenyReason::UvRequired);
            return Err(ProtocolError::new(
                ErrorCode::Forbidden,
                "credential protection policy requires user verification",
                RecommendedAction::FixRequest,
            ));
        }

        // 9. Immediately before key use (invariant 13): the revocation epoch, the rule re-resolved
        //    against the live policy and grants, and the session and its grant. A failure here
        //    is the terminal record of the reservation above. The key-use gates are held from
        //    here to the end of key use, so a revocation (session revoke or epoch bump) either
        //    happens before this check or waits for the signature (review M1).
        #[cfg(test)]
        super::session::test_hooks::before_key_use();
        let _session_gate = ctx.session.key_use_guard();
        let _epoch_gate = self.policy_runtime.key_use_guard();
        self.recheck_before_key_use(ctx, target, cancelled)?;

        // 10. Key use: persist the counter, release storage, then sign. The browser lease is
        //     activated by the caller after the operation lock is released (review H1).
        //     The store chooses the counter: another writer may have counted since `cred` was read.
        let mode = self.security_config.signature_counter_mode();
        let new_sign_count = if mode == SignatureCounter::Constant || !cred.discoverable {
            0
        } else {
            let counted = metrics.storage(StorageOperation::Count, || {
                storage.next_counter(&cred, lowest_counter(mode))
            });
            counted.map_err(|_| {
                self.record_policy_deny(target, PolicyDenyReason::CounterPersistenceFailure);
                ProtocolError::new(
                    ErrorCode::Internal,
                    "failed to write updated credential",
                    RecommendedAction::Retry,
                )
            })?
        };
        target.audit.counter_after(new_sign_count);
        drop(storage);
        // Storing the counter can take seconds (Vault), in which the request can be cancelled or the
        // session can end. Its counter is then used up without a signature.
        self.recheck_before_key_use(ctx, target, cancelled)?;

        let backup_flags = cred.backup_state.flags();

        let authenticator_data =
            build_authenticator_data(normalized_rp, up, uv, backup_flags, new_sign_count);

        let client_data_json = build_client_data_json(
            &req.origin,
            &req.challenge_b64u,
            req.cross_origin,
            req.top_origin.as_deref(),
        );
        let client_data_hash = Sha256::digest(&client_data_json);

        let sig_input = [&authenticator_data[..], &client_data_hash[..]].concat();
        *key_used = true;
        let signature = self
            .key_provider
            .sign(&cred.key, cred.alg, &sig_input)
            .map_err(|_| {
                target.audit.fail(PolicyDenyReason::SigningFailed);
                ProtocolError::new(
                    ErrorCode::Internal,
                    "signing failed",
                    RecommendedAction::Retry,
                )
            })?;

        Ok(PrincipalResponse::SignAssertionResult(
            SignAssertionResponse {
                credential_id_b64u: b64u_encode(&cred.id),
                authenticator_data_b64u: b64u_encode(&authenticator_data),
                signature_b64u: b64u_encode(&signature),
                user_handle_b64u: b64u_encode(&cred.user.id),
                client_data_json_b64u: b64u_encode(&client_data_json),
            },
        ))
    }

    /// Invariant 13: re-check the revocation epoch and the session, re-resolve the rule against
    /// the live policy and grants, and re-check the grant, immediately before key use. A request
    /// the browser cancelled meanwhile stops here too; this is the terminal record of its
    /// reservation.
    fn recheck_before_key_use(
        &self,
        ctx: &SignContext,
        target: &AuditTarget,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(), ProtocolError> {
        let rp_id = target.rp_id;
        if cancelled() {
            return Err(self.deny(target, aborted_error()));
        }
        ctx.session
            .check(&self.policy_runtime)
            .map_err(|invalid| self.deny(target, session_invalid_error(invalid)))?;
        let matched =
            self.policy_runtime
                .resolve(&ctx.profile_id, &GrantAction::Authenticate, rp_id);
        if matched.action != RuleAction::Allow {
            return Err(self.deny(
                target,
                (
                    PolicyDenyReason::PolicyRevoked,
                    ProtocolError::new(
                        ErrorCode::Forbidden,
                        "policy no longer allows this operation",
                        RecommendedAction::Abort,
                    ),
                ),
            ));
        }
        let grant_active = self
            .policy_runtime
            .resolve_grant_for_sign(&ctx.profile_id, &ctx.active_grant_id)
            .is_some_and(|grant| grant.state == super::grant::GrantState::Active);
        if !grant_active {
            return Err(self.deny(
                target,
                (
                    PolicyDenyReason::GrantRevoked,
                    ProtocolError::new(
                        ErrorCode::Forbidden,
                        "grant is no longer active",
                        RecommendedAction::Abort,
                    ),
                ),
            ));
        }
        Ok(())
    }

    /// Narrow the candidate set (ADR 0014 section 10.1): a `credential:<ref>` selection pins
    /// first, then a non-empty `allowCredentials` keeps only the listed credentials. The pin is
    /// applied before `allowCredentials`, so an `allowCredentials` entry never overrides it.
    fn narrow_candidates(
        mut candidates: Vec<(Vec<u8>, CredentialRef, i64)>,
        allow_credentials: &[String],
        selection: &CredentialSelection,
    ) -> Vec<(Vec<u8>, CredentialRef, i64)> {
        if let CredentialSelection::Credential(pinned) = selection {
            candidates.retain(|(_, candidate_ref, _)| candidate_ref == pinned);
        }
        if !allow_credentials.is_empty() {
            candidates.retain(|(id, _, _)| allow_credentials.contains(&b64u_encode(id)));
        }
        candidates
    }

    /// Keep only the session's chosen account (it never adds one).
    fn narrow_to_account(
        mut candidates: Vec<(Vec<u8>, CredentialRef, i64)>,
        chosen: &CredentialRef,
    ) -> Vec<(Vec<u8>, CredentialRef, i64)> {
        candidates.retain(|(_, candidate_ref, _)| candidate_ref == chosen);
        candidates
    }

    /// The credential this sign-in's browser chose for `rp_id` (see
    /// [`super::account_selection`]): the owning principal session's choice under the session
    /// browser scope, the profile's under the profile scope. A choice through the `*` rule counts
    /// only if the human approved a prompt that named the account.
    fn session_account(
        &self,
        ctx: &SignContext,
        rp_id: &str,
        rule: &RuleIdentity,
    ) -> Option<CredentialRef> {
        let owner = ctx.session.owning_principal_session(&self.policy_runtime);
        let selection = self.account_selections.lookup(
            &ctx.profile_id,
            owner.as_ref(),
            rp_id,
            Instant::now(),
            self.policy_runtime.revocation_epoch(&ctx.profile_id),
        )?;
        match rule {
            RuleIdentity::Exact(_) => Some(selection.credential_ref),
            RuleIdentity::Wildcard if selection.approved_by_prompt => {
                Some(selection.credential_ref)
            }
            _ => None,
        }
    }

    fn select_credential(
        mut candidates: Vec<(Vec<u8>, CredentialRef, i64)>,
        selection: &CredentialSelection,
    ) -> Result<Vec<u8>, ProtocolError> {
        if candidates.is_empty() {
            return Err(ProtocolError::new(
                ErrorCode::NotFound,
                "no permitted credential matches this WebAuthn request",
                RecommendedAction::FixRequest,
            ));
        }

        // Exactly one permitted credential remains: use it.
        if candidates.len() == 1 {
            return Ok(candidates.remove(0).0);
        }

        match selection {
            CredentialSelection::Credential(_) | CredentialSelection::Single => {
                Err(ProtocolError::new(
                    ErrorCode::Conflict,
                    "multiple discoverable credentials match; configure credential_selection",
                    RecommendedAction::FixRequest,
                ))
            }
            CredentialSelection::FirstMatching => {
                candidates.sort_by(|a, b| a.0.cmp(&b.0));
                Ok(candidates.remove(0).0)
            }
            CredentialSelection::Newest => {
                candidates.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
                Ok(candidates.remove(0).0)
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::thread;

    use passless_core::agent::protocol::RegisterCredentialRequest;

    /// A bearer session for `profile_id`, bound like a session issued with an all-zero principal
    /// digest at revocation epoch 1 (a fresh `PolicyRuntime`).
    fn test_session(profile_id: &ProfileId) -> Arc<AgentSession> {
        test_session_at(profile_id, 1)
    }

    /// A bearer session created at revocation epoch `epoch`.
    fn test_session_at(profile_id: &ProfileId, epoch: u64) -> Arc<AgentSession> {
        AgentSession::new(super::super::session::SessionBinding {
            profile_id: profile_id.clone(),
            principal_digest: [0u8; 32],
            revocation_epoch: epoch,
            ttl: Duration::from_secs(600),
        })
    }

    #[test]
    fn test_client_data_json_no_cross_origin() {
        let cdj = build_client_data_json("https://example.com", "dGVzdA", false, None);
        let expected =
            br#"{"type":"webauthn.get","challenge":"dGVzdA","origin":"https://example.com"}"#;
        assert_eq!(cdj, expected);
    }

    #[test]
    fn test_client_data_json_with_cross_origin() {
        let cdj = build_client_data_json(
            "https://example.com",
            "dGVzdA",
            true,
            Some("https://top.example"),
        );
        let expected = br#"{"type":"webauthn.get","challenge":"dGVzdA","origin":"https://example.com","crossOrigin":true,"topOrigin":"https://top.example"}"#;
        assert_eq!(cdj, expected);
    }

    #[test]
    fn test_client_data_json_cross_origin_false_omitted() {
        let cdj = build_client_data_json("https://example.com", "dGVzdA", false, None);
        let s = std::str::from_utf8(&cdj).unwrap();
        assert!(!s.contains("crossOrigin"));
    }

    #[test]
    fn test_client_data_json_escaping() {
        let cdj = build_client_data_json("https://ex\"ample.com", "dGVzdA", false, None);
        let s = std::str::from_utf8(&cdj).unwrap();
        assert!(s.contains("ex\\\"ample.com"));
    }

    #[test]
    fn test_authenticator_data_bytes() {
        let auth_data = build_authenticator_data("example.com", true, true, 0x08, 42);
        assert_eq!(auth_data.len(), 37);
        let mut hasher = Sha256::new();
        hasher.update(b"example.com");
        let expected_rp_hash = hasher.finalize();
        assert_eq!(&auth_data[0..32], expected_rp_hash.as_slice());
        assert_eq!(auth_data[32], 0x01 | 0x04 | 0x08);
        assert_eq!(&auth_data[33..37], &42u32.to_be_bytes());
    }

    #[test]
    fn test_authenticator_data_no_flags() {
        let auth_data = build_authenticator_data("example.com", false, false, 0, 0);
        assert_eq!(auth_data[32], 0x00);
        assert_eq!(&auth_data[33..37], &0u32.to_be_bytes());
    }

    #[test]
    fn test_authenticator_data_backup_flags() {
        let auth_data = build_authenticator_data("example.com", true, false, 0x08, 0);
        assert_eq!(auth_data[32], 0x01 | 0x08);
    }

    #[test]
    fn test_origin_verification_exact_match() {
        assert!(verify_origin_structural(
            "https://example.com",
            "example.com"
        ));
    }

    #[test]
    fn test_origin_verification_denied() {
        assert!(!verify_origin_structural("https://evil.com", "example.com"));
    }

    #[test]
    fn test_origin_verification_rejects_http() {
        // Plain `http://` is rejected for every host except exactly `localhost`.
        assert!(!verify_origin_structural(
            "http://example.com",
            "example.com"
        ));
        assert!(!verify_origin_structural(
            "http://login.example.com",
            "example.com"
        ));
    }

    #[test]
    fn test_origin_verification_accepts_port() {
        assert!(verify_origin_structural(
            "https://example.com:8443",
            "example.com"
        ));
    }

    #[test]
    fn test_origin_verification_accepts_rp_subdomain_origin() {
        assert!(verify_origin_structural(
            "https://login.example.com",
            "example.com"
        ));
    }

    #[test]
    fn test_cross_origin_always_fails_closed() {
        assert!(!verify_origin_context(
            "https://login.example.com",
            None,
            true,
            "example.com"
        ));
        assert!(!verify_origin_context(
            "https://login.example.com",
            Some("https://portal.example.net"),
            true,
            "example.com"
        ));
        assert!(verify_origin_context(
            "https://login.example.com",
            Some("https://login.example.com"),
            false,
            "example.com"
        ));
    }

    #[test]
    fn test_origin_verification_rejects_path() {
        assert!(!verify_origin_structural(
            "https://example.com/path",
            "example.com"
        ));
    }

    #[test]
    fn test_origin_verification_rejects_query() {
        assert!(!verify_origin_structural(
            "https://example.com?foo=bar",
            "example.com"
        ));
    }

    #[test]
    fn test_origin_verification_rejects_fragment() {
        assert!(!verify_origin_structural(
            "https://example.com#frag",
            "example.com"
        ));
    }

    #[test]
    fn test_origin_verification_rejects_credentials() {
        assert!(!verify_origin_structural(
            "https://user:pass@example.com",
            "example.com"
        ));
    }

    #[test]
    fn test_origin_verification_case_insensitive_host() {
        assert!(verify_origin_structural(
            "https://Example.COM",
            "example.com"
        ));
    }

    #[test]
    fn test_parse_origin_valid() {
        let parsed = parse_origin("https://example.com").unwrap();
        assert_eq!(parsed.host, "example.com");
        assert_eq!(parsed.port, None);
    }

    #[test]
    fn test_parse_origin_with_port() {
        let parsed = parse_origin("https://example.com:8443").unwrap();
        assert_eq!(parsed.host, "example.com");
        assert_eq!(parsed.port, Some(8443));
    }

    #[test]
    fn test_parse_origin_rejects_bad_ports_and_confusable_origins() {
        for origin in [
            "http://localhost:0",
            "https://example.com:0",
            "http://localhost:+80",
            "https://example.com:+443",
            "http://localhost:",
            "http://localhost:-1",
            "http://localhost:65536",
            "http://localhost:80a",
            "ws://localhost",
            "wss://localhost",
            "http://a@localhost",
            "http://localhost@evil.com",
            "http://localhost.",
            "http://localhost.evil.com",
            "http://foo.localhost",
            "http://LOCALHOST.",
        ] {
            assert!(parse_origin(origin).is_none(), "{origin} must be rejected");
        }
        assert_eq!(
            parse_origin("http://localhost:65535").unwrap().port,
            Some(65535)
        );
        assert_eq!(
            parse_origin("http://LOCALHOST:8080").unwrap().host,
            "localhost"
        );
        // A trailing-dot localhost never satisfies the exact `localhost` RP.
        assert!(!verify_origin_structural("https://localhost.", "localhost"));
        assert!(!verify_origin_structural("http://localhost:0", "localhost"));
    }

    #[test]
    fn test_parse_origin_invalid_scheme() {
        assert!(parse_origin("http://example.com").is_none());
        assert!(parse_origin("ftp://example.com").is_none());
        assert!(parse_origin("example.com").is_none());
    }

    #[test]
    fn test_parse_origin_accepts_http_localhost_only() {
        let plain = parse_origin("http://localhost").unwrap();
        assert_eq!(plain.scheme, OriginScheme::Http);
        assert_eq!(plain.host, "localhost");
        assert_eq!(plain.port, None);

        let with_port = parse_origin("http://localhost:8080").unwrap();
        assert_eq!(with_port.scheme, OriginScheme::Http);
        assert_eq!(with_port.port, Some(8080));

        let https = parse_origin("https://localhost").unwrap();
        assert_eq!(https.scheme, OriginScheme::Https);
        assert_eq!(parse_origin("http://LOCALHOST").unwrap().host, "localhost");

        // `http://` is never accepted for another host, including subdomains of localhost.
        for rejected in [
            "http://example.com",
            "http://foo.localhost",
            "http://localhost.evil.com",
            "http://127.0.0.1",
            "http://[::1]",
            "http://localhost@evil.com",
            "http://localhost/path",
            "http://localhost?x=1",
        ] {
            assert!(parse_origin(rejected).is_none(), "{rejected}");
        }
    }

    #[test]
    fn test_origin_verification_localhost_is_exact() {
        for accepted in [
            "http://localhost",
            "http://localhost:8080",
            "https://localhost",
            "https://localhost:8443",
        ] {
            assert!(
                verify_origin_structural(accepted, "localhost"),
                "{accepted}"
            );
        }
        for rejected in [
            "http://example.com",
            "http://foo.localhost",
            "http://localhost.evil.com",
            "https://foo.localhost",
            "https://localhost.evil.com",
            "http://127.0.0.1",
            "https://127.0.0.1",
        ] {
            assert!(
                !verify_origin_structural(rejected, "localhost"),
                "{rejected}"
            );
        }
    }

    #[test]
    fn test_http_localhost_origin_is_not_valid_for_other_rps() {
        assert!(!verify_origin_structural("http://localhost", "example.com"));
        assert!(!verify_origin_structural(
            "http://localhost:8080",
            "example.com"
        ));
        assert!(!verify_origin_structural(
            "https://example.com",
            "localhost"
        ));
    }

    #[test]
    fn test_verify_origin_context_rejects_scheme_mismatch_with_top_origin() {
        assert!(!verify_origin_context(
            "http://localhost",
            Some("https://localhost"),
            false,
            "localhost"
        ));
        assert!(!verify_origin_context(
            "https://localhost",
            Some("http://localhost"),
            false,
            "localhost"
        ));
        assert!(verify_origin_context(
            "http://localhost:8080",
            Some("http://localhost:8080"),
            false,
            "localhost"
        ));
        assert!(!verify_origin_context(
            "http://localhost:8080",
            Some("http://localhost:9090"),
            false,
            "localhost"
        ));
    }

    #[test]
    fn test_parse_origin_empty_host() {
        assert!(parse_origin("https://").is_none());
    }

    #[test]
    fn test_b64u_roundtrip() {
        let data = b"hello world";
        let encoded = b64u_encode(data);
        let decoded = b64u_decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_b64u_no_padding() {
        assert!(!b64u_encode(b"a").contains('='));
        assert!(!b64u_encode(b"ab").contains('='));
        assert!(!b64u_encode(b"abc").contains('='));
    }

    #[test]
    fn test_b64u_empty() {
        assert_eq!(b64u_encode(b""), "");
        assert_eq!(b64u_decode("").unwrap(), b"");
    }

    #[test]
    fn test_generate_bearer_token_entropy() {
        let token = generate_bearer_token().unwrap();
        let decoded = b64u_decode(&token).unwrap();
        assert_eq!(decoded.len(), 32);
        assert!(!token.contains('='));
        assert!(!token.contains('+'));
        assert!(!token.contains('/'));
    }

    #[test]
    fn test_generate_bearer_token_unique() {
        let t1 = generate_bearer_token().unwrap();
        let t2 = generate_bearer_token().unwrap();
        assert_ne!(t1, t2);
    }

    #[test]
    fn test_generate_bearer_token_format() {
        let token = generate_bearer_token().unwrap();
        assert_eq!(token.len(), 43);
        for ch in token.chars() {
            assert!(
                ch.is_ascii_alphanumeric() || ch == '-' || ch == '_',
                "invalid char in token: {}",
                ch
            );
        }
    }

    #[test]
    fn test_registry_register_and_lookup_denies_unbound() {
        let registry = SignContextRegistry::new();
        let token = generate_bearer_token().unwrap();
        let f = sign_handler_tests::TestFixture::new(true);
        let handler = Arc::new(f.make_handler());
        let ctx = f.make_ctx();
        registry
            .register_pending(token.clone(), ctx, handler)
            .unwrap();
        assert!(registry.lookup_bound(&token).is_none());
    }

    #[test]
    fn test_registry_bind_and_lookup() {
        let registry = SignContextRegistry::new();
        let token = generate_bearer_token().unwrap();
        let f = sign_handler_tests::TestFixture::new(true);
        let handler = Arc::new(f.make_handler());
        let ctx = f.make_ctx();
        registry
            .register_pending(token.clone(), ctx, handler)
            .unwrap();
        registry.bind_lease(&token, "lease-1".to_string()).unwrap();
        assert!(registry.lookup_bound(&token).is_some());
    }

    #[test]
    fn test_registry_duplicate_token() {
        let registry = SignContextRegistry::new();
        let token = generate_bearer_token().unwrap();
        let f = sign_handler_tests::TestFixture::new(true);
        let handler = Arc::new(f.make_handler());
        let ctx = f.make_ctx();
        registry
            .register_pending(token.clone(), ctx.clone(), handler.clone())
            .unwrap();
        assert!(registry.register_pending(token, ctx, handler).is_err());
    }

    #[test]
    fn test_registry_duplicate_lease_binding() {
        let registry = SignContextRegistry::new();
        let token = generate_bearer_token().unwrap();
        let f = sign_handler_tests::TestFixture::new(true);
        let handler = Arc::new(f.make_handler());
        let ctx = f.make_ctx();
        registry
            .register_pending(token.clone(), ctx, handler)
            .unwrap();
        registry.bind_lease(&token, "lease-1".to_string()).unwrap();
        assert!(registry.bind_lease(&token, "lease-2".to_string()).is_err());
    }

    #[test]
    fn test_registry_two_token_isolation() {
        let registry = SignContextRegistry::new();
        let t1 = generate_bearer_token().unwrap();
        let t2 = generate_bearer_token().unwrap();
        let f = sign_handler_tests::TestFixture::new(true);
        let handler = Arc::new(f.make_handler());
        let ctx = f.make_ctx();
        registry
            .register_pending(t1.clone(), ctx.clone(), handler.clone())
            .unwrap();
        registry.register_pending(t2.clone(), ctx, handler).unwrap();
        registry.bind_lease(&t1, "lease-a".to_string()).unwrap();
        registry.bind_lease(&t2, "lease-b".to_string()).unwrap();
        let e1 = registry.lookup_bound(&t1).unwrap();
        let e2 = registry.lookup_bound(&t2).unwrap();
        assert_eq!(e1.lease_id.as_deref(), Some("lease-a"));
        assert_eq!(e2.lease_id.as_deref(), Some("lease-b"));
    }

    #[test]
    fn test_registry_unknown_token() {
        let registry = SignContextRegistry::new();
        assert!(registry.lookup_bound("nonexistent").is_none());
    }

    #[test]
    fn test_registry_revoke() {
        let registry = SignContextRegistry::new();
        let token = generate_bearer_token().unwrap();
        let f = sign_handler_tests::TestFixture::new(true);
        let handler = Arc::new(f.make_handler());
        let ctx = f.make_ctx();
        registry
            .register_pending(token.clone(), ctx, handler)
            .unwrap();
        registry.bind_lease(&token, "lease-1".to_string()).unwrap();
        assert!(registry.revoke(&token));
        assert!(registry.lookup_bound(&token).is_none());
        assert!(!registry.revoke(&token));
    }

    #[test]
    fn test_registry_revoke_by_lease() {
        let registry = SignContextRegistry::new();
        let t1 = generate_bearer_token().unwrap();
        let t2 = generate_bearer_token().unwrap();
        let t3 = generate_bearer_token().unwrap();
        let f = sign_handler_tests::TestFixture::new(true);
        let handler = Arc::new(f.make_handler());
        let ctx = f.make_ctx();
        registry
            .register_pending(t1.clone(), ctx.clone(), handler.clone())
            .unwrap();
        registry
            .register_pending(t2.clone(), ctx.clone(), handler.clone())
            .unwrap();
        registry.register_pending(t3.clone(), ctx, handler).unwrap();
        registry.bind_lease(&t1, "lease-x".to_string()).unwrap();
        registry.bind_lease(&t2, "lease-x".to_string()).unwrap();
        registry.bind_lease(&t3, "lease-y".to_string()).unwrap();
        assert_eq!(registry.revoke_by_lease("lease-x"), 2);
        assert_eq!(registry.len(), 1);
        assert!(registry.lookup_bound(&t3).is_some());
    }

    #[test]
    fn test_registry_tells_the_lease_observer_the_revoked_grants() {
        let registry = SignContextRegistry::new();
        let seen: Arc<Mutex<Vec<passless_core::agent::GrantId>>> = Arc::default();
        {
            let seen = Arc::clone(&seen);
            registry.set_lease_observer(Box::new(move |grants| {
                assert!(
                    lock_order::held_levels().is_empty(),
                    "the observer runs with no registry lock held"
                );
                seen.lock().unwrap().extend_from_slice(grants);
            }));
        }
        let f = sign_handler_tests::TestFixture::new(true);
        let handler = Arc::new(f.make_handler());
        let ctx = f.make_ctx();
        let grant = ctx.active_grant_id.clone();
        let t1 = generate_bearer_token().unwrap();
        let t2 = generate_bearer_token().unwrap();
        registry
            .register_pending(t1.clone(), ctx.clone(), handler.clone())
            .unwrap();
        registry.register_pending(t2.clone(), ctx, handler).unwrap();
        registry.bind_lease(&t1, "lease-x".to_string()).unwrap();
        registry.bind_lease(&t2, "lease-y".to_string()).unwrap();
        // A lease with no bearer tells it nothing.
        registry.revoke_by_lease("lease-none");
        assert!(seen.lock().unwrap().is_empty());
        registry.revoke_by_lease("lease-x");
        assert_eq!(*seen.lock().unwrap(), vec![grant]);
    }

    #[test]
    fn test_registry_revoke_all() {
        let registry = SignContextRegistry::new();
        let f = sign_handler_tests::TestFixture::new(true);
        let handler = Arc::new(f.make_handler());
        let ctx = f.make_ctx();
        for i in 0..3 {
            let token = generate_bearer_token().unwrap();
            registry
                .register_pending(token.clone(), ctx.clone(), handler.clone())
                .unwrap();
            registry.bind_lease(&token, format!("lease-{}", i)).unwrap();
        }
        assert_eq!(registry.len(), 3);
        registry.revoke_all();
        assert_eq!(registry.len(), 0);
    }

    #[test]
    fn test_registry_revoke_stale_sessions_keeps_current_ones() {
        let registry = SignContextRegistry::new();
        let f = sign_handler_tests::TestFixture::new(true);
        let handler = Arc::new(f.make_handler());
        let profile = ProfileId::new("test-profile").unwrap();
        let epoch = || f.policy_runtime.revocation_epoch(&profile);
        let mut stale_ctx = f.make_ctx();
        stale_ctx.session = test_session_at(&profile, epoch());
        f.policy_runtime.bump_revocation_epoch(&profile);
        let mut current_ctx = f.make_ctx();
        current_ctx.session = test_session_at(&profile, epoch());
        let stale = generate_bearer_token().unwrap();
        let current = generate_bearer_token().unwrap();
        for (token, ctx) in [(&stale, &stale_ctx), (&current, &current_ctx)] {
            registry
                .register_pending(token.clone(), ctx.clone(), handler.clone())
                .unwrap();
            registry
                .bind_lease(token, format!("lease-{token}"))
                .unwrap();
        }
        let revoked = registry.revoke_stale_sessions(&f.policy_runtime);
        assert_eq!(revoked.revoked, 1);
        assert_eq!(revoked.lease_ids, vec![format!("lease-{stale}")]);
        assert!(registry.has_live_bearer_for_lease(&format!("lease-{current}")));
        assert!(!registry.has_live_bearer_for_lease(&format!("lease-{stale}")));
        assert!(
            registry.lookup_revoked_sign(&stale).is_some(),
            "a stale bearer is remembered so a late use is audited"
        );
        assert!(registry.lookup_revoked_sign(&current).is_none());
        assert!(registry.lookup_bound(&stale).is_none());
        assert!(stale_ctx.session.is_revoked());
        assert!(registry.lookup_bound(&current).is_some());
        assert!(!current_ctx.session.is_revoked());
    }

    #[test]
    fn test_registry_concurrent_lookup_revoke() {
        let registry = Arc::new(SignContextRegistry::new());
        let f = sign_handler_tests::TestFixture::new(true);
        let handler = Arc::new(f.make_handler());
        let ctx = f.make_ctx();
        let mut tokens = Vec::new();
        for i in 0..20 {
            let token = generate_bearer_token().unwrap();
            registry
                .register_pending(token.clone(), ctx.clone(), handler.clone())
                .unwrap();
            registry.bind_lease(&token, format!("lease-{}", i)).unwrap();
            tokens.push(token);
        }
        let mut handles = Vec::new();
        for token in tokens.clone() {
            let reg = registry.clone();
            handles.push(thread::spawn(move || {
                let _ = reg.lookup_bound(&token);
                let _ = reg.revoke(&token);
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn test_agent_endpoint_metadata_contains_sign_socket_path_and_bearer() {
        use crate::agent::browser::AgentEndpointMetadata;
        let token = generate_bearer_token().unwrap();
        let metadata = AgentEndpointMetadata {
            socket_path: "/tmp/test/sock".to_string(),
            bearer_token: token.clone(),
        };
        assert_eq!(metadata.socket_path, "/tmp/test/sock");
        assert_eq!(metadata.bearer_token, token);
    }

    #[test]
    fn test_register_then_revoke_cleans_up_before_bind() {
        let registry = SignContextRegistry::new();
        let f = sign_handler_tests::TestFixture::new(true);
        let handler = Arc::new(f.make_handler());
        let ctx = f.make_ctx();
        let token = generate_bearer_token().unwrap();
        registry
            .register_pending(token.clone(), ctx, handler)
            .unwrap();
        assert!(registry.lookup_bound(&token).is_none());
        assert_eq!(registry.len(), 1);
        assert!(registry.revoke(&token));
        assert_eq!(registry.len(), 0);
        assert!(registry.lookup_bound(&token).is_none());
    }

    #[test]
    fn test_register_bind_then_revoke_cleans_up() {
        let registry = SignContextRegistry::new();
        let f = sign_handler_tests::TestFixture::new(true);
        let handler = Arc::new(f.make_handler());
        let ctx = f.make_ctx();
        let token = generate_bearer_token().unwrap();
        registry
            .register_pending(token.clone(), ctx, handler)
            .unwrap();
        registry
            .bind_lease(&token, "lease-rollback".to_string())
            .unwrap();
        assert!(registry.lookup_bound(&token).is_some());
        assert!(registry.revoke(&token));
        assert_eq!(registry.len(), 0);
        assert!(registry.lookup_bound(&token).is_none());
    }

    #[test]
    fn test_p256_sign_verify_through_provider() {
        let provider = soft_fido2::SoftwareCredentialKeyProvider;
        let generated = provider.generate(-7).unwrap();
        let message = b"test message for signing";
        let signature = provider.sign(&generated.key, -7, message).unwrap();
        assert!(!signature.is_empty());
    }

    pub(crate) mod sign_handler_tests {
        use super::*;
        use crate::agent::audit::AuditGate;
        use crate::agent::browser;
        use crate::agent::grant::GrantRequestParams;
        use crate::agent::identity;
        use crate::agent::policy_engine::PolicyRuntime;
        use crate::storage::{CredentialFilter, CredentialStorage};
        use passless_core::agent::{
            AgentConfig, AgentMode, AgentProfileConfig, AgentRpRule, BrowserScope,
            CredentialSelection, GrantSource,
        };
        use passless_core::config::{SecurityConfig, SignatureCounter};
        use soft_fido2::{
            CredentialBackupState, CredentialKey, CredentialKeyError, CredentialKeyProviderId,
            GeneratedCredentialKey, RelyingParty, SoftwareCredentialKeyProvider, User,
        };
        use std::collections::BTreeMap;
        use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize};
        use std::time::Instant;

        pub struct MockClock {
            inner: Mutex<MockClockInner>,
        }
        struct MockClockInner {
            base: Instant,
            offset: Duration,
        }
        impl MockClock {
            pub fn new() -> Self {
                Self {
                    inner: Mutex::new(MockClockInner {
                        base: Instant::now(),
                        offset: Duration::ZERO,
                    }),
                }
            }
            pub fn advance(&self, d: Duration) {
                self.inner.lock().unwrap().offset += d;
            }
        }
        impl browser::Clock for MockClock {
            fn now(&self) -> Instant {
                let inner = self.inner.lock().unwrap();
                inner.base + inner.offset
            }
            fn monotonic_secs(&self) -> u64 {
                self.inner.lock().unwrap().offset.as_secs()
            }
        }

        pub struct RecordingKeyProvider {
            inner: SoftwareCredentialKeyProvider,
            sign_count: AtomicUsize,
            /// Runs inside `sign`, before the signature, on whatever thread signs.
            on_sign: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
            /// Makes `sign` fail after it ran the hook.
            fail_sign: std::sync::atomic::AtomicBool,
        }
        impl RecordingKeyProvider {
            pub fn new() -> Self {
                Self {
                    inner: SoftwareCredentialKeyProvider,
                    sign_count: AtomicUsize::new(0),
                    on_sign: Mutex::new(None),
                    fail_sign: std::sync::atomic::AtomicBool::new(false),
                }
            }
            pub fn set_fail_sign(&self, fail: bool) {
                self.fail_sign.store(fail, Ordering::Release);
            }
            pub fn sign_calls(&self) -> usize {
                self.sign_count.load(Ordering::Acquire)
            }
            pub fn set_on_sign(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
                *self.on_sign.lock().unwrap() = hook;
            }
        }
        impl soft_fido2::CredentialKeyProvider for RecordingKeyProvider {
            fn provider_id(&self) -> CredentialKeyProviderId {
                self.inner.provider_id()
            }
            fn supports_algorithm(&self, algorithm: i32) -> bool {
                self.inner.supports_algorithm(algorithm)
            }
            fn generate(
                &self,
                algorithm: i32,
            ) -> core::result::Result<GeneratedCredentialKey, CredentialKeyError> {
                self.inner.generate(algorithm)
            }
            fn sign(
                &self,
                key: &CredentialKey,
                algorithm: i32,
                data: &[u8],
            ) -> core::result::Result<Vec<u8>, CredentialKeyError> {
                let hook = self.on_sign.lock().unwrap().clone();
                if let Some(hook) = hook {
                    hook();
                }
                self.sign_count.fetch_add(1, Ordering::AcqRel);
                if self.fail_sign.load(Ordering::Acquire) {
                    return Err(CredentialKeyError::PermanentFailure(
                        "test failure".to_string(),
                    ));
                }
                self.inner.sign(key, algorithm, data)
            }
        }

        pub struct WriteCountingStorage {
            creds: Mutex<Vec<soft_fido2::Credential>>,
            write_count: AtomicU64,
            /// Remaining matches of the iteration started by the last `read_first`.
            queue: std::collections::VecDeque<soft_fido2::Credential>,
            /// The RP ID of every credential `read_first` and `read_next` handed out (a backend
            /// reads, and for `pass` decrypts, each of them).
            iterated_rps: Mutex<Vec<String>>,
            /// Counters that another daemon uses between the read of a credential and its write.
            pub taken: AtomicU32,
            /// The store is down.
            pub down: std::sync::atomic::AtomicBool,
        }
        impl WriteCountingStorage {
            pub fn new() -> Self {
                Self {
                    taken: AtomicU32::new(0),
                    down: Default::default(),
                    creds: Mutex::new(Vec::new()),
                    write_count: AtomicU64::new(0),
                    queue: std::collections::VecDeque::new(),
                    iterated_rps: Mutex::new(Vec::new()),
                }
            }
            pub fn iterated_rps(&self) -> Vec<String> {
                self.iterated_rps.lock().unwrap().clone()
            }
            pub fn clear_iterated(&self) {
                self.iterated_rps.lock().unwrap().clear();
            }
            fn note_iterated(&self, cred: &soft_fido2::Credential) {
                self.iterated_rps.lock().unwrap().push(cred.rp.id.clone());
            }
            pub fn writes(&self) -> u64 {
                self.write_count.load(Ordering::Acquire)
            }
            pub fn add_cred(&self, cred: soft_fido2::Credential) {
                self.creds.lock().unwrap().push(cred);
            }
        }
        impl CredentialStorage for WriteCountingStorage {
            fn read_first(
                &mut self,
                filter: CredentialFilter,
            ) -> soft_fido2::Result<soft_fido2::Credential> {
                if self.down.load(Ordering::Acquire) {
                    return Err(soft_fido2::Error::Other);
                }
                let matches: Vec<soft_fido2::Credential> = {
                    let creds = self.creds.lock().unwrap();
                    match filter {
                        CredentialFilter::ByRp(rp_id) => {
                            creds.iter().filter(|c| c.rp.id == rp_id).cloned().collect()
                        }
                        CredentialFilter::None => creds.clone(),
                        CredentialFilter::ById(id) => {
                            creds.iter().filter(|c| c.id == id).cloned().collect()
                        }
                        CredentialFilter::ByHash(_) => Vec::new(),
                    }
                };
                self.queue = matches.into();
                let first = self
                    .queue
                    .pop_front()
                    .ok_or(soft_fido2::Error::DoesNotExist)?;
                self.note_iterated(&first);
                Ok(first)
            }
            fn read_next(&mut self) -> soft_fido2::Result<soft_fido2::Credential> {
                let next = self
                    .queue
                    .pop_front()
                    .ok_or(soft_fido2::Error::DoesNotExist)?;
                self.note_iterated(&next);
                Ok(next)
            }
            fn read(&mut self, id: &[u8]) -> soft_fido2::Result<soft_fido2::Credential> {
                self.creds
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|c| c.id == id)
                    .cloned()
                    .ok_or(soft_fido2::Error::DoesNotExist)
            }
            fn write(&mut self, cred: soft_fido2::CredentialRef) -> soft_fido2::Result<()> {
                self.write_count.fetch_add(1, Ordering::AcqRel);
                let owned = cred.to_owned();
                let mut creds = self.creds.lock().unwrap();
                if let Some(existing) = creds.iter_mut().find(|c| c.id == owned.id) {
                    *existing = owned;
                } else {
                    creds.push(owned);
                }
                Ok(())
            }
            fn next_counter(
                &mut self,
                credential: &soft_fido2::Credential,
                at_least: u32,
            ) -> soft_fido2::Result<u32> {
                let mut updated = credential.clone();
                updated.sign_count += self.taken.load(Ordering::Acquire) + 1;
                updated.sign_count = updated.sign_count.max(at_least);
                self.write(crate::storage::credential_ref(&updated))?;
                Ok(updated.sign_count)
            }
            fn delete(&mut self, id: &[u8]) -> soft_fido2::Result<()> {
                self.creds.lock().unwrap().retain(|c| c.id != id);
                Ok(())
            }
            fn count_credentials(&self) -> usize {
                self.creds.lock().unwrap().len()
            }
        }

        /// A granted-rules store whose answer a test flips at runtime (plan R16: ceremonies resolve
        /// live, never against state copied at session creation).
        #[derive(Default)]
        pub struct ToggleGrants(pub std::sync::atomic::AtomicBool);
        impl ToggleGrants {
            pub fn set(&self, granted: bool) {
                self.0.store(granted, Ordering::Release);
            }
        }
        impl GrantSource for ToggleGrants {
            fn is_granted(
                &self,
                _profile_id: &ProfileId,
                _rp_id: &str,
                _rule: &RuleIdentity,
            ) -> bool {
                self.0.load(Ordering::Acquire)
            }
        }

        pub fn rule(rp_id: &str, authenticate: RuleAction, register: RuleAction) -> AgentRpRule {
            AgentRpRule {
                rp_id: rp_id.to_string(),
                register,
                authenticate,
                credential_selection: None,
            }
        }

        pub fn allow_rule(rp_id: &str) -> AgentRpRule {
            rule(rp_id, RuleAction::Allow, RuleAction::Deny)
        }

        pub fn request_rule(rp_id: &str) -> AgentRpRule {
            rule(rp_id, RuleAction::Request, RuleAction::Deny)
        }

        pub fn deny_rule(rp_id: &str) -> AgentRpRule {
            rule(rp_id, RuleAction::Deny, RuleAction::Deny)
        }

        pub fn test_profile_config(
            rules: Vec<AgentRpRule>,
            credential_refs: Option<Vec<passless_core::agent::CredentialRef>>,
            selection: CredentialSelection,
        ) -> AgentProfileConfig {
            AgentProfileConfig {
                max_wildcard_registrations: None,
                wildcard_registration_prompts_per_day: None,
                pre_request_actions: Vec::new(),
                max_granted_rules: 64,
                max_operations: 64,
                max_concurrent_sessions: 1,
                max_concurrent_grants: 5,
                browser_scope: BrowserScope::Session,
                credential_selection: selection,
                mode: AgentMode::SameUser,
                principal_user: String::new(),
                credential_refs,
                max_grant_ttl: None,
                max_session_ttl: None,
                storage: None,
                rules,
                legacy: Default::default(),
                device: None,
                start_url: None,
                browser_command: None,
                browser_user: None,
                browser_runtime_root: None,
                browser_cdp_expose: None,
                browser_cdp_port: None,
            }
        }

        pub fn test_agent_config(profile_config: AgentProfileConfig) -> AgentConfig {
            let mut profiles = BTreeMap::new();
            profiles.insert("test-profile".to_string(), profile_config);
            AgentConfig {
                acknowledge_global_registration: vec![],
                notify_user: None,
                state_dir: None,
                escalation_timeout: None,
                escalation_cooldown: 600,
                browser_profile_mib: 512,
                quota: Default::default(),
                audit_max_mib: 0,
                reload_on_change: false,
                restart_id: None,
                allow_automatic_human_path: false,
                browser_path: None,
                firecrawl: None,
                vault: None,
                limits: Default::default(),
                enabled: true,
                profiles,
                audit_path: Some(std::path::PathBuf::from("/tmp/test-audit")),
                acknowledge_global_same_user: vec!["test-profile".to_string()],
                acknowledge_same_user_registration: vec!["test-profile".to_string()],
            }
        }

        pub struct TestFixture {
            profile_id: ProfileId,
            grant_id: passless_core::agent::GrantId,
            pub clock: Arc<MockClock>,
            pub policy_runtime: Arc<PolicyRuntime>,
            storage: Arc<Mutex<Box<dyn CredentialStorage>>>,
            key_provider: Arc<RecordingKeyProvider>,
            audit_gate: Arc<AuditGate>,
            operation_lock: Arc<Mutex<()>>,
            security_config: SecurityConfig,
        }

        impl TestFixture {
            pub fn new(constant_counter: bool) -> Self {
                let tmp = tempfile::tempdir().unwrap();
                let audit_path = tmp.path().to_path_buf();
                drop(tmp);
                std::fs::create_dir_all(&audit_path).unwrap();
                std::fs::set_permissions(
                    &audit_path,
                    std::os::unix::fs::PermissionsExt::from_mode(0o700),
                )
                .unwrap();
                let audit_gate = Arc::new(AuditGate::open(&audit_path).unwrap());

                let profile_id = ProfileId::new("test-profile").unwrap();
                let cred_id = vec![1u8; 32];
                let cred_ref = passless_core::agent::CredentialRef::with_default_domain(&cred_id);

                let provider = SoftwareCredentialKeyProvider;
                let generated = provider.generate(-7).unwrap();
                let key = generated.key;

                let cred = soft_fido2::Credential {
                    id: cred_id.clone(),
                    rp: RelyingParty::new("example.com".into()),
                    user: User::new(vec![1, 2, 3]),
                    sign_count: 0,
                    alg: -7,
                    key: key.clone(),
                    created: 0,
                    discoverable: true,
                    backup_state: CredentialBackupState::NotEligible,
                    extensions: soft_fido2::Extensions::default(),
                };

                let storage = Arc::new(Mutex::new(Box::new({
                    let s = WriteCountingStorage::new();
                    s.add_cred(cred);
                    s
                })
                    as Box<dyn CredentialStorage>));

                let profile_config = test_profile_config(
                    vec![allow_rule("example.com")],
                    Some(vec![cred_ref.clone()]),
                    CredentialSelection::Single,
                );
                let agent_config = test_agent_config(profile_config);

                let clock = Arc::new(MockClock::new());

                let policy_runtime =
                    Arc::new(PolicyRuntime::new(&agent_config, clock.clone(), None).unwrap());

                let session_id = passless_core::agent::PrincipalSessionId::new();

                let grant_req_id = policy_runtime
                    .admin_request_grant(GrantRequestParams {
                        profile_id: profile_id.clone(),
                        session_id: session_id.clone(),
                        principal_digest: [0u8; 32],
                        rp_ids: vec!["example.com".to_string()],
                        credentials: vec![cred_ref.clone()],
                        requested_ttl_secs: 300,
                        external_principal: None,
                    })
                    .unwrap();

                let authority = identity::admin_authority();
                let grant_id = policy_runtime
                    .admin_approve_grant(&grant_req_id, &authority)
                    .unwrap();

                let key_provider = Arc::new(RecordingKeyProvider::new());
                let operation_lock = Arc::new(Mutex::new(()));
                let security_config = SecurityConfig {
                    encryption_key_file: String::new(),
                    encryption_previous_key_file: String::new(),
                    check_mlock: false,
                    disable_core_dumps: false,
                    signature_counter: Some(SignatureCounter::Increment),
                    constant_signature_counter: constant_counter,
                    enable_p384: false,
                    enable_ml_dsa: false,
                    enable_credential_backup: false,
                    always_uv: false,
                    user_verification_registration: false,
                    user_verification_authentication: false,
                    notification_timeout: 0,
                };

                Self {
                    profile_id,
                    grant_id,
                    clock,
                    policy_runtime,
                    storage,
                    key_provider,
                    audit_gate,
                    operation_lock,
                    security_config,
                }
            }

            pub fn make_handler(&self) -> SignHandler {
                SignHandler {
                    credential_storage: self.storage.clone(),
                    policy_runtime: self.policy_runtime.clone(),
                    audit_gate: self.audit_gate.clone(),
                    security_config: self.security_config.clone(),
                    key_provider: self.key_provider.clone(),
                    operation_lock: self.operation_lock.clone(),
                    escalation: crate::agent::escalation::test_support::idle_service(
                        self.audit_gate.clone(),
                    ),
                    audit_deployment: Default::default(),
                    account_selections: Default::default(),
                    sign_ins: Default::default(),
                }
            }

            pub fn make_ctx(&self) -> SignContext {
                SignContext {
                    lease_activation: None,
                    profile_id: self.profile_id.clone(),
                    active_grant_id: self.grant_id.clone(),
                    session: test_session_at(
                        &self.profile_id,
                        self.policy_runtime.revocation_epoch(&self.profile_id),
                    ),
                }
            }

            fn make_req(&self) -> SignAssertionRequest {
                SignAssertionRequest {
                    extensions: Vec::new(),
                    timeout_ms: None,
                    origin: "https://example.com".to_string(),
                    top_origin: None,
                    rp_id: "example.com".to_string(),
                    challenge_b64u: "dGVzdA".to_string(),
                    allow_credentials: vec![],
                    user_verification: false,
                    cross_origin: false,
                }
            }
        }

        fn assert_denied(
            result: &Result<PrincipalResponse, ProtocolError>,
            provider: &RecordingKeyProvider,
            storage_writes_before: u64,
            storage: &WriteCountingStorage,
        ) {
            assert!(result.is_err());
            assert_eq!(provider.sign_calls(), 0);
            assert_eq!(storage.writes(), storage_writes_before);
        }

        pub fn get_write_counting_storage(
            storage: &Arc<Mutex<Box<dyn CredentialStorage>>>,
        ) -> &WriteCountingStorage {
            let boxed = storage.lock().unwrap();
            unsafe {
                &*(boxed.as_ref() as *const dyn CredentialStorage as *const WriteCountingStorage)
            }
        }

        #[test]
        fn sign_allow_and_verify() {
            let f = TestFixture::new(true);
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let req = f.make_req();
            let result = handler.sign(&ctx, &req);
            assert!(result.is_ok());
            assert_eq!(f.key_provider.sign_calls(), 1);
        }

        #[test]
        fn candidates_follow_the_live_pins_not_the_session_grant() {
            // ADR 0014 amendment 2.1: the source is chosen by the matched rule and the LIVE
            // pins, not by whether the session grant's credential list is empty.
            let f = TestFixture::new(true);
            f.storage.lock().unwrap().delete(&[1u8; 32]).unwrap();

            let dynamic_grant = || {
                let grant_request = f
                    .policy_runtime
                    .admin_request_dynamic_grant(GrantRequestParams {
                        profile_id: f.profile_id.clone(),
                        session_id: passless_core::agent::PrincipalSessionId::new(),
                        principal_digest: [0u8; 32],
                        rp_ids: vec!["example.com".to_string()],
                        credentials: vec![],
                        requested_ttl_secs: 300,
                        external_principal: None,
                    })
                    .unwrap();
                f.policy_runtime
                    .admin_approve_grant(&grant_request, &identity::admin_authority())
                    .unwrap()
            };

            let new_credential_id = vec![2u8; 32];
            let generated = SoftwareCredentialKeyProvider.generate(-7).unwrap();
            get_write_counting_storage(&f.storage).add_cred(soft_fido2::Credential {
                id: new_credential_id.clone(),
                rp: RelyingParty::new("example.com".into()),
                user: User::new(vec![4, 5, 6]),
                sign_count: 0,
                alg: -7,
                key: generated.key,
                created: 1,
                discoverable: true,
                backup_state: CredentialBackupState::NotEligible,
                extensions: soft_fido2::Extensions::default(),
            });
            let mut req = f.make_req();
            req.allow_credentials = vec![b64u_encode(&new_credential_id)];

            // Pins are configured (the fixture pins credential 1): an unpinned credential of the
            // RP is never discovered, whatever the session grant holds.
            let ctx = SignContext {
                lease_activation: None,
                profile_id: f.profile_id.clone(),
                active_grant_id: dynamic_grant(),
                session: test_session(&f.profile_id),
            };
            assert!(f.make_handler().sign(&ctx, &req).is_err());
            assert_eq!(f.key_provider.sign_calls(), 0);

            // Without pins, the exact rule discovers the credential created after the session.
            f.policy_runtime
                .reload(&test_agent_config(test_profile_config(
                    vec![allow_rule("example.com")],
                    None,
                    CredentialSelection::Single,
                )))
                .unwrap();
            let ctx = SignContext {
                lease_activation: None,
                profile_id: f.profile_id.clone(),
                active_grant_id: dynamic_grant(),
                session: test_session_at(
                    &f.profile_id,
                    f.policy_runtime.revocation_epoch(&f.profile_id),
                ),
            };
            let result = f.make_handler().sign(&ctx, &req);
            assert!(result.is_ok(), "{result:?}");
            assert_eq!(f.key_provider.sign_calls(), 1);
        }

        #[test]
        fn sign_wrong_origin_denied() {
            let f = TestFixture::new(true);
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let mut req = f.make_req();
            req.origin = "https://evil.com".to_string();
            let writes_before = get_write_counting_storage(&f.storage).writes();
            let result = handler.sign(&ctx, &req);
            assert_denied(
                &result,
                &f.key_provider,
                writes_before,
                get_write_counting_storage(&f.storage),
            );
        }

        #[test]
        fn sign_wrong_rp_denied() {
            let f = TestFixture::new(true);
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let mut req = f.make_req();
            req.rp_id = "other.com".to_string();
            req.origin = "https://other.com".to_string();
            let writes_before = get_write_counting_storage(&f.storage).writes();
            let result = handler.sign(&ctx, &req);
            assert_denied(
                &result,
                &f.key_provider,
                writes_before,
                get_write_counting_storage(&f.storage),
            );
        }

        #[test]
        fn sign_wrong_allow_credentials_denied() {
            let f = TestFixture::new(true);
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let mut req = f.make_req();
            req.allow_credentials = vec!["d3Jvbmc".to_string()];
            let writes_before = get_write_counting_storage(&f.storage).writes();
            let result = handler.sign(&ctx, &req);
            assert_denied(
                &result,
                &f.key_provider,
                writes_before,
                get_write_counting_storage(&f.storage),
            );
        }

        #[test]
        fn sign_wrong_grant_denied() {
            let f = TestFixture::new(true);
            let handler = f.make_handler();
            let fake_grant_id = passless_core::agent::GrantId::new();
            let ctx = SignContext {
                lease_activation: None,
                profile_id: f.profile_id.clone(),
                active_grant_id: fake_grant_id,
                session: test_session(&f.profile_id),
            };
            let req = f.make_req();
            let writes_before = get_write_counting_storage(&f.storage).writes();
            let result = handler.sign(&ctx, &req);
            assert_denied(
                &result,
                &f.key_provider,
                writes_before,
                get_write_counting_storage(&f.storage),
            );
        }

        #[test]
        fn sign_wrong_profile_denied() {
            let f = TestFixture::new(true);
            let handler = f.make_handler();
            let wrong_profile = ProfileId::new("wrong-profile").unwrap();
            let ctx = SignContext {
                lease_activation: None,
                session: test_session(&wrong_profile),
                profile_id: wrong_profile,
                active_grant_id: f.grant_id.clone(),
            };
            let req = f.make_req();
            let writes_before = get_write_counting_storage(&f.storage).writes();
            let result = handler.sign(&ctx, &req);
            assert_denied(
                &result,
                &f.key_provider,
                writes_before,
                get_write_counting_storage(&f.storage),
            );
        }

        #[test]
        fn sign_expired_grant_denied() {
            let f = TestFixture::new(true);
            f.clock.advance(Duration::from_secs(301));
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let req = f.make_req();
            let writes_before = get_write_counting_storage(&f.storage).writes();
            let result = handler.sign(&ctx, &req);
            assert_denied(
                &result,
                &f.key_provider,
                writes_before,
                get_write_counting_storage(&f.storage),
            );
        }

        #[test]
        fn sign_revoked_grant_denied() {
            let f = TestFixture::new(true);
            f.policy_runtime.revoke_grant_by_id(&f.grant_id).unwrap();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let req = f.make_req();
            let writes_before = get_write_counting_storage(&f.storage).writes();
            let result = handler.sign(&ctx, &req);
            assert_denied(
                &result,
                &f.key_provider,
                writes_before,
                get_write_counting_storage(&f.storage),
            );
        }

        #[test]
        fn constant_counter_no_write() {
            let f = TestFixture::new(true);
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let req = f.make_req();
            let writes_before = get_write_counting_storage(&f.storage).writes();
            let result = handler.sign(&ctx, &req);
            assert!(result.is_ok());
            assert_eq!(
                get_write_counting_storage(&f.storage).writes(),
                writes_before
            );
        }

        #[test]
        fn monotonic_sequential_counter() {
            let f = TestFixture::new(false);
            for i in 0..3u32 {
                let handler = f.make_handler();
                let ctx = f.make_ctx();
                let req = f.make_req();
                let result = handler.sign(&ctx, &req);
                assert!(result.is_ok());
                assert_eq!(
                    get_write_counting_storage(&f.storage).writes(),
                    (i + 1) as u64
                );
            }
        }

        #[test]
        fn concurrent_counter_serialization() {
            let f = TestFixture::new(false);
            let handler = Arc::new(f.make_handler());
            let ctx = Arc::new(f.make_ctx());
            let mut handles = Vec::new();
            for i in 0..4u8 {
                let h = handler.clone();
                let c = ctx.clone();
                handles.push(std::thread::spawn(move || {
                    // Distinct challenges: four distinct operations, serialized on the counter.
                    let req = SignAssertionRequest {
                        extensions: Vec::new(),
                        timeout_ms: None,
                        origin: "https://example.com".to_string(),
                        top_origin: None,
                        rp_id: "example.com".to_string(),
                        challenge_b64u: b64u_encode(&[b't', i]),
                        allow_credentials: vec![],
                        user_verification: false,
                        cross_origin: false,
                    };
                    h.sign(&c, &req)
                }));
            }
            let mut success_count = 0;
            for h in handles {
                if h.join().unwrap().is_ok() {
                    success_count += 1;
                }
            }
            assert_eq!(success_count, 4);
            assert_eq!(get_write_counting_storage(&f.storage).writes(), 4);
        }

        #[test]
        fn persisted_counter_visible_after_reconstruct() {
            let f = TestFixture::new(false);
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let req = f.make_req();
            let result = handler.sign(&ctx, &req);
            assert!(result.is_ok());
            assert_eq!(get_write_counting_storage(&f.storage).writes(), 1);

            let handler2 = f.make_handler();
            let ctx2 = f.make_ctx();
            let req2 = f.make_req();
            let result2 = handler2.sign(&ctx2, &req2);
            assert!(result2.is_ok());
            assert_eq!(get_write_counting_storage(&f.storage).writes(), 2);
        }

        #[test]
        fn ipc_dispatch_uses_same_sign_core_as_delegation() {
            let f = TestFixture::new(true);
            let delegation_handler = f.make_handler();
            let delegation_ctx = f.make_ctx();
            let delegation_req = f.make_req();
            let delegation_result = delegation_handler.sign(&delegation_ctx, &delegation_req);
            assert!(delegation_result.is_ok());

            let ipc_handler = f.make_handler();
            let ipc_ctx = f.make_ctx();
            let ipc_req = f.make_req();
            let ipc_result = ipc_handler.sign(&ipc_ctx, &ipc_req);
            assert!(ipc_result.is_ok());

            match (&delegation_result, &ipc_result) {
                (
                    Ok(PrincipalResponse::SignAssertionResult(dr)),
                    Ok(PrincipalResponse::SignAssertionResult(ir)),
                ) => {
                    assert_eq!(dr.credential_id_b64u, ir.credential_id_b64u);
                    assert_eq!(dr.signature_b64u, ir.signature_b64u);
                    assert_eq!(dr.authenticator_data_b64u, ir.authenticator_data_b64u);
                }
                _ => panic!("expected SignAssertionResult from both"),
            }
        }
    }

    mod audit_and_policy_tests {
        use super::sign_handler_tests::*;
        use super::*;

        use crate::agent::audit::AuditGate;
        use crate::agent::audit_events::{AuditEventClass, EscalationDenyCause};
        use crate::agent::escalation::test_support::{self, ScriptedPrompter};
        use crate::agent::escalation::{EscalationService, PromptEvent};
        use crate::agent::grant::GrantRequestParams;
        use crate::agent::granted_rules::GrantedRulesStore;
        use crate::agent::identity;
        use crate::agent::policy_engine::PolicyRuntime;
        use crate::agent::quota::Owner;
        use crate::agent::register::tests::register_with_backup;
        use crate::agent::sign_ins::Progress;
        use crate::storage::CredentialStorage;
        use crate::storage::tests::{BOTH_ORDERS, Damaged};

        use passless_core::agent::{
            AgentProfileConfig, AgentRpRule, CredentialSelection, GrantSource, PrincipalSessionId,
        };
        use passless_core::config::{SecurityConfig, SignatureCounter};
        use passless_core::metrics::{CeremonyAction, OperationResult, StorageResult};

        use soft_fido2::{
            CredentialBackupState, CredentialKeyProvider, RelyingParty,
            SoftwareCredentialKeyProvider, User,
        };

        use std::sync::{Arc, Mutex};
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        const FRAME_MAGIC: u32 = 0x41554449;
        const HEADER_SIZE: usize = 88;

        fn read_audit_events(audit_dir: &std::path::Path) -> Vec<serde_json::Value> {
            let mut events = Vec::new();
            let mut entries: Vec<_> = std::fs::read_dir(audit_dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| {
                    let name = e.file_name();
                    let name = name.to_string_lossy();
                    name.starts_with("audit-") && name.ends_with(".log")
                })
                .collect();
            entries.sort_by_key(|e| e.file_name());

            for entry in entries {
                let data = std::fs::read(entry.path()).unwrap();
                if data.len() <= HEADER_SIZE {
                    continue;
                }
                let mut offset = HEADER_SIZE;
                while offset + 12 <= data.len() {
                    let magic = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
                    if magic != FRAME_MAGIC {
                        break;
                    }
                    let frame_len =
                        u64::from_le_bytes(data[offset + 4..offset + 12].try_into().unwrap())
                            as usize;
                    if offset + 12 + frame_len > data.len() {
                        break;
                    }
                    let body = &data[offset + 12..offset + 12 + frame_len];
                    if body.len() < 28 {
                        break;
                    }
                    let payload_len = u32::from_le_bytes(body[24..28].try_into().unwrap()) as usize;
                    if body.len() < 28 + payload_len + 64 {
                        break;
                    }
                    let payload = &body[28..28 + payload_len];
                    let event: serde_json::Value = serde_json::from_slice(payload).unwrap();
                    events.push(event);
                    offset += 12 + frame_len;
                }
            }
            events
        }

        fn find_policy_events(events: &[serde_json::Value]) -> Vec<&serde_json::Value> {
            events
                .iter()
                .filter(|e| {
                    e.get("kind").and_then(|k| k.as_str()).is_some_and(|k| {
                        k == "policy.allow"
                            || k == "policy.deny"
                            || k == "policy.replay_served"
                            // The terminal record of a reservation that failed: its failure
                            // class is what a `policy.deny` reason was before the terminal
                            // records existed.
                            || (k == "operation.terminal" && e["failure_class"].is_string())
                    })
                })
                .collect()
        }

        /// One credential held by the fixture's storage.
        #[derive(Clone)]
        struct StoredCred {
            id: Vec<u8>,
            rp_id: &'static str,
            created: i64,
        }

        fn stored(id: u8, rp_id: &'static str, created: i64) -> StoredCred {
            StoredCred {
                id: vec![id; 32],
                rp_id,
                created,
            }
        }

        fn cred_ref_of(id: &[u8]) -> passless_core::agent::CredentialRef {
            passless_core::agent::CredentialRef::with_default_domain(id)
        }

        /// How a fixture is built. The default is one credential for `example.com`, an explicit
        /// grant naming that credential, and profile selection `single`.
        #[derive(Clone)]
        struct FixtureSpec {
            rules: Vec<AgentRpRule>,
            grant_rp_ids: Vec<&'static str>,
            selection: CredentialSelection,
            credentials: Vec<StoredCred>,
            /// A dynamic grant (empty credential list: discover per request) instead of an
            /// explicit grant naming every stored credential.
            dynamic_grant: bool,
            /// Escalate through a real coordinator, granted-rules store and scripted prompter
            /// (the store is then the policy's grant source); otherwise no prompt can be shown
            /// and `ToggleGrants` is the grant source.
            escalation: bool,
            /// The profile pins as credential id bytes (`credential:[id; 32]`), overriding the
            /// default (every stored credential, or none for a dynamic grant).
            pins: Option<Vec<u8>>,
        }

        impl FixtureSpec {
            fn new(rules: Vec<AgentRpRule>, grant_rp_ids: Vec<&'static str>) -> Self {
                Self {
                    rules,
                    grant_rp_ids,
                    selection: CredentialSelection::Single,
                    credentials: vec![stored(1, "example.com", 0)],
                    dynamic_grant: false,
                    escalation: false,
                    pins: None,
                }
            }
        }

        struct AuditTestFixture {
            spec: FixtureSpec,
            profile_id: ProfileId,
            grant_id: passless_core::agent::GrantId,
            clock: Arc<MockClock>,
            policy_runtime: Arc<PolicyRuntime>,
            granted_rules: Arc<ToggleGrants>,
            storage: Arc<Mutex<Box<dyn CredentialStorage>>>,
            key_provider: Arc<RecordingKeyProvider>,
            audit_gate: Arc<AuditGate>,
            operation_lock: Arc<Mutex<()>>,
            security_config: SecurityConfig,
            audit_dir: std::path::PathBuf,
            escalation: Arc<EscalationService>,
            prompter: Arc<ScriptedPrompter>,
            store: Arc<GrantedRulesStore>,
            account_selections: Arc<AccountSelections>,
            sign_ins: Arc<SignIns>,
            _state_dir: tempfile::TempDir,
        }

        impl AuditTestFixture {
            fn new(rules: Vec<AgentRpRule>, grant_rp_ids: Vec<&'static str>) -> Self {
                Self::from_spec(FixtureSpec::new(rules, grant_rp_ids))
            }

            fn profile_config(spec: &FixtureSpec) -> AgentProfileConfig {
                let credential_refs = if let Some(pins) = &spec.pins {
                    Some(pins.iter().map(|id| cred_ref_of(&[*id; 32])).collect())
                } else if spec.dynamic_grant {
                    None
                } else {
                    Some(
                        spec.credentials
                            .iter()
                            .map(|c| cred_ref_of(&c.id))
                            .collect(),
                    )
                };
                test_profile_config(spec.rules.clone(), credential_refs, spec.selection.clone())
            }

            fn from_spec(spec: FixtureSpec) -> Self {
                let tmp = tempfile::tempdir().unwrap();
                let audit_path = tmp.path().to_path_buf();
                drop(tmp);
                std::fs::create_dir_all(&audit_path).unwrap();
                std::fs::set_permissions(
                    &audit_path,
                    std::os::unix::fs::PermissionsExt::from_mode(0o700),
                )
                .unwrap();
                let audit_gate = Arc::new(AuditGate::open(&audit_path).unwrap());

                let profile_id = ProfileId::new("test-profile").unwrap();
                let provider = SoftwareCredentialKeyProvider;

                let storage_impl = WriteCountingStorage::new();
                for stored in &spec.credentials {
                    storage_impl.add_cred(soft_fido2::Credential {
                        id: stored.id.clone(),
                        rp: RelyingParty::new(stored.rp_id.into()),
                        user: User::new(vec![1, 2, 3, stored.id[0]]),
                        sign_count: 0,
                        alg: -7,
                        key: provider.generate(-7).unwrap().key,
                        created: stored.created,
                        discoverable: true,
                        backup_state: CredentialBackupState::NotEligible,
                        extensions: soft_fido2::Extensions::default(),
                    });
                }
                let storage = Arc::new(Mutex::new(
                    Box::new(storage_impl) as Box<dyn CredentialStorage>
                ));

                let agent_config = test_agent_config(Self::profile_config(&spec));

                let clock = Arc::new(MockClock::new());
                let granted_rules = Arc::new(ToggleGrants::default());
                let state_dir = tempfile::tempdir().unwrap();
                let store = Arc::new(GrantedRulesStore::open(
                    state_dir.path(),
                    [profile_id.clone()],
                ));
                let grant_source: Arc<dyn GrantSource> = if spec.escalation {
                    store.clone()
                } else {
                    granted_rules.clone()
                };

                let policy_runtime = Arc::new(
                    PolicyRuntime::new(&agent_config, clock.clone(), None)
                        .unwrap()
                        .with_grant_source(grant_source),
                );
                let prompter = Arc::new(ScriptedPrompter::default());
                let escalation = if spec.escalation {
                    test_support::service(
                        audit_gate.clone(),
                        store.clone(),
                        policy_runtime.clone(),
                        prompter.clone(),
                        Duration::from_secs(600),
                    )
                } else {
                    test_support::idle_service(audit_gate.clone())
                };

                let grant_id = Self::approve_grant(&policy_runtime, &profile_id, &spec);

                let key_provider = Arc::new(RecordingKeyProvider::new());
                let operation_lock = Arc::new(Mutex::new(()));
                let security_config = SecurityConfig {
                    encryption_key_file: String::new(),
                    encryption_previous_key_file: String::new(),
                    check_mlock: false,
                    disable_core_dumps: false,
                    signature_counter: Some(SignatureCounter::Increment),
                    constant_signature_counter: true,
                    enable_p384: false,
                    enable_ml_dsa: false,
                    enable_credential_backup: false,
                    // The RP-facing UV knobs must not matter under `allow`.
                    always_uv: false,
                    user_verification_registration: false,
                    user_verification_authentication: false,
                    notification_timeout: 0,
                };

                Self {
                    spec,
                    profile_id,
                    grant_id,
                    clock,
                    policy_runtime,
                    granted_rules,
                    storage,
                    key_provider,
                    audit_gate,
                    operation_lock,
                    security_config,
                    audit_dir: audit_path,
                    escalation,
                    prompter,
                    store,
                    account_selections: Default::default(),
                    sign_ins: Default::default(),
                    _state_dir: state_dir,
                }
            }

            fn approve_grant(
                policy_runtime: &PolicyRuntime,
                profile_id: &ProfileId,
                spec: &FixtureSpec,
            ) -> passless_core::agent::GrantId {
                let params = GrantRequestParams {
                    profile_id: profile_id.clone(),
                    session_id: passless_core::agent::PrincipalSessionId::new(),
                    principal_digest: [0u8; 32],
                    rp_ids: spec.grant_rp_ids.iter().map(|s| s.to_string()).collect(),
                    credentials: if spec.dynamic_grant {
                        vec![]
                    } else {
                        spec.credentials
                            .iter()
                            .map(|c| cred_ref_of(&c.id))
                            .collect()
                    },
                    requested_ttl_secs: 300,
                    external_principal: None,
                };
                let request_id = if spec.dynamic_grant {
                    policy_runtime.admin_request_dynamic_grant(params).unwrap()
                } else {
                    policy_runtime.admin_request_grant(params).unwrap()
                };
                policy_runtime
                    .admin_approve_grant(&request_id, &identity::admin_authority())
                    .unwrap()
            }

            /// Replace the live policy with `rules`. A reload revokes every grant (ADR 0014
            /// section 6.4: the revocation epoch), so a fresh grant is approved on the new
            /// generation; the handler is untouched and the context carries nothing but the new
            /// grant id, so only the live policy can explain the next result.
            fn reload_rules(&mut self, rules: Vec<AgentRpRule>) {
                self.spec.rules = rules;
                let config = test_agent_config(Self::profile_config(&self.spec));
                self.policy_runtime.reload(&config).unwrap();
                self.grant_id =
                    Self::approve_grant(&self.policy_runtime, &self.profile_id, &self.spec);
            }

            fn default_allow() -> Self {
                Self::new(vec![allow_rule("example.com")], vec!["example.com"])
            }

            fn make_handler(&self) -> SignHandler {
                SignHandler {
                    credential_storage: self.storage.clone(),
                    policy_runtime: self.policy_runtime.clone(),
                    audit_gate: self.audit_gate.clone(),
                    security_config: self.security_config.clone(),
                    key_provider: self.key_provider.clone(),
                    operation_lock: self.operation_lock.clone(),
                    escalation: self.escalation.clone(),
                    audit_deployment: Default::default(),
                    account_selections: self.account_selections.clone(),
                    sign_ins: self.sign_ins.clone(),
                }
            }

            fn make_ctx(&self) -> SignContext {
                SignContext {
                    lease_activation: None,
                    profile_id: self.profile_id.clone(),
                    active_grant_id: self.grant_id.clone(),
                    session: test_session_at(
                        &self.profile_id,
                        self.policy_runtime.revocation_epoch(&self.profile_id),
                    ),
                }
            }

            fn make_req(&self) -> SignAssertionRequest {
                SignAssertionRequest {
                    extensions: Vec::new(),
                    timeout_ms: None,
                    origin: "https://example.com".to_string(),
                    top_origin: None,
                    rp_id: "example.com".to_string(),
                    challenge_b64u: "dGVzdA".to_string(),
                    allow_credentials: vec![],
                    user_verification: false,
                    cross_origin: false,
                }
            }

            /// A request for `localhost` (an `http://` origin, as a local dev server would send).
            fn make_localhost_req(&self) -> SignAssertionRequest {
                SignAssertionRequest {
                    origin: "http://localhost:8080".to_string(),
                    rp_id: "localhost".to_string(),
                    ..self.make_req()
                }
            }

            /// The `(kind, reason)` of every policy record, oldest first.
            fn policy_records(&self) -> Vec<(String, Option<String>)> {
                find_policy_events(&read_audit_events(&self.audit_dir))
                    .iter()
                    .map(|e| {
                        (
                            e["kind"].as_str().unwrap().to_string(),
                            e["reason"]
                                .as_str()
                                .or_else(|| e["failure_class"].as_str())
                                .map(str::to_string),
                        )
                    })
                    .collect()
            }
        }

        fn signed_credential(result: Result<PrincipalResponse, ProtocolError>) -> Vec<u8> {
            match result.expect("sign should succeed") {
                PrincipalResponse::SignAssertionResult(resp) => {
                    super::b64u_decode(&resp.credential_id_b64u).unwrap()
                }
                _ => panic!("expected SignAssertionResult"),
            }
        }

        /// The fixture with the credentials `ids` of `example.com`, of which `unreadable` cannot be opened.
        fn damaged(ids: &[u8], unreadable: &[u8], pinned: bool) -> AuditTestFixture {
            let f = AuditTestFixture::from_spec(FixtureSpec {
                credentials: ids
                    .iter()
                    .map(|id| StoredCred {
                        id: vec![*id; 4],
                        rp_id: "example.com",
                        created: 0,
                    })
                    .collect(),
                dynamic_grant: !pinned,
                ..FixtureSpec::new(vec![allow_rule("example.com")], vec!["example.com"])
            });
            *f.storage.lock().unwrap() = Box::new(Damaged::with(ids, unreadable));
            f
        }

        fn signs(f: &AuditTestFixture, allowed: &[u8]) -> Result<PrincipalResponse, ProtocolError> {
            let mut request = f.make_req();
            request.allow_credentials = allowed.iter().map(|id| b64u_encode(&[*id; 4])).collect();
            f.make_handler().sign(&f.make_ctx(), &request)
        }

        fn assert_unavailable(
            f: &AuditTestFixture,
            result: Result<PrincipalResponse, ProtocolError>,
            message: &str,
        ) {
            let error = result.unwrap_err();
            assert_eq!(error.code, ErrorCode::Internal);
            assert!(error.message.contains(message), "{}", error.message);
            let (kind, reason) = f.policy_records().pop().unwrap();
            assert_eq!(kind, "policy.deny");
            assert_eq!(reason.as_deref(), Some("credential_unavailable"));
            assert_eq!(f.key_provider.sign_calls(), 0);
        }

        #[test]
        fn a_passkey_that_cannot_be_opened_does_not_hide_the_others() {
            for pinned in [false, true] {
                for ids in BOTH_ORDERS {
                    let f = damaged(ids, &[1], pinned);
                    assert_eq!(
                        signed_credential(signs(&f, &[])),
                        [2; 4],
                        "{pinned} {ids:?}"
                    );
                    assert_eq!(signed_credential(signs(&f, &[2])), [2; 4]);
                    assert_eq!(signed_credential(signs(&f, &[1, 2])), [2; 4]);
                }
            }
        }

        #[test]
        fn a_sign_in_tells_that_its_passkey_cannot_be_opened() {
            for pinned in [false, true] {
                for ids in BOTH_ORDERS {
                    // Named by its ID: no other one is used.
                    let f = damaged(ids, &[1], pinned);
                    assert_unavailable(&f, signs(&f, &[1]), "cannot be opened");
                    // All of them.
                    let f = damaged(ids, &[1, 2], pinned);
                    assert_unavailable(&f, signs(&f, &[]), "cannot be opened");
                    // One that is not there at all stays that.
                    let error = signs(&f, &[3]).unwrap_err();
                    assert_eq!(error.code, ErrorCode::Forbidden);
                }
            }
        }

        #[test]
        fn a_store_that_does_not_answer_is_not_one_without_passkeys() {
            for answers in [0, 1, 2] {
                let f = damaged(&[1, 2, 3, 4], &[1], false);
                let mut store = Damaged::with(&[1, 2, 3, 4], &[1]);
                store.answers = answers;
                let reads = store.reads.clone();
                *f.storage.lock().unwrap() = Box::new(store);
                assert_unavailable(&f, signs(&f, &[]), "cannot be read");
                assert_eq!(reads.load(Ordering::Acquire), answers + 1);
            }
        }

        #[test]
        fn the_accounts_of_a_site_are_told_without_those_that_cannot_be_opened() {
            let accounts =
                |store: Damaged, source: &CandidateSource, selection: &CredentialSelection| {
                    let mut store: Box<dyn CredentialStorage> = Box::new(store);
                    permitted_accounts(&mut store, source, "example.com", selection)
                };
            let single = &CredentialSelection::Single;
            let (one, two) = (cred_ref_of(&[1; 4]), cred_ref_of(&[2; 4]));
            for ids in BOTH_ORDERS {
                for source in [
                    CandidateSource::Discovered,
                    CandidateSource::Pinned(vec![one.clone(), two.clone()]),
                ] {
                    let found = accounts(Damaged::with(ids, &[1]), &source, single).unwrap();
                    assert_eq!(found.accounts.len(), 1);
                    assert_eq!(found.accounts[0].credential_ref, two);
                    assert_eq!(found.unreadable, std::slice::from_ref(&one));
                }
                // One that the profile may not use, or did not select, is not told.
                let other = CandidateSource::Pinned(vec![two.clone()]);
                let found = accounts(Damaged::with(ids, &[1]), &other, single).unwrap();
                assert!(found.unreadable.is_empty());
                let selected = CredentialSelection::Credential(two.clone());
                let source = CandidateSource::Discovered;
                let found = accounts(Damaged::with(ids, &[1]), &source, &selected).unwrap();
                assert!(found.unreadable.is_empty());
                assert_eq!(found.accounts.len(), 1);
            }
            for answers in [0, 1, 2] {
                let mut store = Damaged::with(&[1, 2, 3], &[1]);
                store.answers = answers;
                assert!(accounts(store, &CandidateSource::Discovered, single).is_err());
            }
        }

        #[test]
        fn audit_allow_event_on_successful_sign() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let req = f.make_req();
            let result = handler.sign(&ctx, &req);
            assert!(result.is_ok());

            let events = read_audit_events(&f.audit_dir);
            let policy_events = find_policy_events(&events);
            assert!(!policy_events.is_empty());
            let last = policy_events.last().unwrap();
            assert_eq!(last["kind"], "policy.allow");
            assert_eq!(last["profile_id"], "test-profile");
            assert_eq!(last["action"], "authenticate");
            assert_eq!(last["rp_id"], "example.com");
        }

        #[test]
        fn audit_deny_event_on_origin_mismatch() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let mut req = f.make_req();
            req.origin = "https://evil.com".to_string();
            let result = handler.sign(&ctx, &req);
            assert!(result.is_err());

            let events = read_audit_events(&f.audit_dir);
            let policy_events = find_policy_events(&events);
            assert!(!policy_events.is_empty());
            let last = policy_events.last().unwrap();
            assert_eq!(last["kind"], "policy.deny");
            assert_eq!(last["reason"], "origin_invalid");
        }

        #[test]
        fn audit_deny_event_on_expired_grant() {
            let f = AuditTestFixture::default_allow();
            f.clock.advance(Duration::from_secs(301));
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let req = f.make_req();
            let result = handler.sign(&ctx, &req);
            assert!(result.is_err());

            let events = read_audit_events(&f.audit_dir);
            let policy_events = find_policy_events(&events);
            assert!(!policy_events.is_empty());
            let last = policy_events.last().unwrap();
            assert_eq!(last["kind"], "policy.deny");
            assert_eq!(last["reason"], "grant_expired");
        }

        #[test]
        fn audit_deny_event_on_revoked_grant() {
            let f = AuditTestFixture::default_allow();
            f.policy_runtime.revoke_grant_by_id(&f.grant_id).unwrap();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let req = f.make_req();
            let result = handler.sign(&ctx, &req);
            assert!(result.is_err());

            let events = read_audit_events(&f.audit_dir);
            let policy_events = find_policy_events(&events);
            assert!(!policy_events.is_empty());
            let last = policy_events.last().unwrap();
            assert_eq!(last["kind"], "policy.deny");
            assert_eq!(last["reason"], "grant_revoked");
        }

        #[test]
        fn audit_deny_event_on_rp_mismatch() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let mut req = f.make_req();
            req.rp_id = "other.com".to_string();
            req.origin = "https://other.com".to_string();
            let result = handler.sign(&ctx, &req);
            assert!(result.is_err());

            let events = read_audit_events(&f.audit_dir);
            let policy_events = find_policy_events(&events);
            assert!(!policy_events.is_empty());
            let last = policy_events.last().unwrap();
            assert_eq!(last["kind"], "policy.deny");
            assert_eq!(last["reason"], "rp_id_not_match");
        }

        /// The policy.deny records of the fixture's audit log, oldest first.
        fn deny_records(f: &AuditTestFixture) -> Vec<serde_json::Value> {
            read_audit_events(&f.audit_dir)
                .into_iter()
                .filter(|e| e["kind"] == "policy.deny")
                .collect()
        }

        /// Review M2: a page that loops a refused request writes a bounded number of records, and
        /// every refusal stays accounted for.
        #[test]
        fn a_flood_of_refusals_is_coalesced_and_still_accounted_for() {
            use crate::agent::refusal_ledger::FULL_RECORDS_PER_WINDOW;

            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let flood = 200usize;
            for n in 0..flood {
                let mut req = f.make_req();
                req.rp_id = "unlisted.example".to_string();
                req.origin = "https://unlisted.example".to_string();
                req.challenge_b64u = b64u_encode(format!("challenge-{n}").as_bytes());
                assert!(handler.sign(&ctx, &req).is_err());
            }
            let written = deny_records(&f);
            assert_eq!(
                written.len(),
                FULL_RECORDS_PER_WINDOW as usize,
                "{written:#?}"
            );
            assert!(written.iter().all(|r| r["suppressed"].is_null()));
            assert_eq!(f.key_provider.sign_calls(), 0);

            // Another RP is a key of its own: it still gets its full records.
            let mut other = f.make_req();
            other.rp_id = "other.example".to_string();
            other.origin = "https://other.example".to_string();
            assert!(handler.sign(&ctx, &other).is_err());
            assert_eq!(deny_records(&f).len(), FULL_RECORDS_PER_WINDOW as usize + 1);

            // Revoking the session writes the pending count: nothing is lost.
            ctx.session.revoke();
            let written = deny_records(&f);
            let accounted: u64 = written
                .iter()
                .map(|r| r["suppressed"].as_u64().unwrap_or(1))
                .sum();
            assert_eq!(accounted, flood as u64 + 1, "{written:#?}");
            let summary = written
                .iter()
                .find(|r| !r["suppressed"].is_null())
                .expect("a summary record");
            assert_eq!(
                summary["suppressed"],
                flood as u64 - u64::from(FULL_RECORDS_PER_WINDOW)
            );
            assert_eq!(summary["rp_id"], "unlisted.example");
            assert_eq!(summary["profile_id"], "test-profile");
            assert_eq!(summary["action"], "authenticate");
            assert!(summary["session_id_hash"].is_string());
        }

        /// Review M2: refusals of a session are coalesced per session, so another session of the
        /// same profile is not silenced by a flooding one.
        #[test]
        fn refusal_coalescing_is_per_session() {
            use crate::agent::refusal_ledger::FULL_RECORDS_PER_WINDOW;

            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let (flooder, quiet) = (f.make_ctx(), f.make_ctx());
            for n in 0..(FULL_RECORDS_PER_WINDOW as usize + 10) {
                let mut req = f.make_req();
                req.rp_id = "unlisted.example".to_string();
                req.origin = "https://unlisted.example".to_string();
                req.challenge_b64u = b64u_encode(format!("flood-{n}").as_bytes());
                assert!(handler.sign(&flooder, &req).is_err());
            }
            let before = deny_records(&f).len();
            assert_eq!(before, FULL_RECORDS_PER_WINDOW as usize);
            let mut req = f.make_req();
            req.rp_id = "unlisted.example".to_string();
            req.origin = "https://unlisted.example".to_string();
            assert!(handler.sign(&quiet, &req).is_err());
            assert_eq!(deny_records(&f).len(), before + 1);
        }

        /// Review M2: for an RP that is allowed but has no matching credential, each fresh
        /// challenge used to leave a replay entry for the session's lifetime. The table is
        /// bounded, and a request that finds it full of entries it may not evict is refused as
        /// busy, with an audit record and without key use.
        #[test]
        fn the_replay_table_is_bounded_and_refuses_when_full() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            ctx.session.set_replay_capacity(8);
            for n in 0..8 {
                let mut req = f.make_req();
                req.allow_credentials = vec!["d3Jvbmc".to_string()];
                req.challenge_b64u = b64u_encode(format!("c-{n}").as_bytes());
                let err = handler.sign(&ctx, &req).unwrap_err();
                assert_eq!(err.code, ErrorCode::Forbidden, "request {n}");
            }
            assert_eq!(ctx.session.replay_entries(), 8);
            assert_eq!(ctx.session.challenge_entries(), 8);

            // All eight completed within the 120 s outcome window: nothing may be evicted.
            let mut req = f.make_req();
            req.allow_credentials = vec!["d3Jvbmc".to_string()];
            req.challenge_b64u = b64u_encode(b"one-too-many");
            let err = handler.sign(&ctx, &req).unwrap_err();
            assert_eq!(err.code, ErrorCode::Busy);
            assert_eq!(ctx.session.replay_entries(), 8);
            assert_eq!(ctx.session.challenge_entries(), 8);
            assert_eq!(f.key_provider.sign_calls(), 0);
            let last = deny_records(&f).pop().unwrap();
            assert_eq!(last["reason"], "replay_table_full");
            assert_eq!(last["result"], "busy");

            // A duplicate of a completed request still gets its original outcome.
            let mut dup = f.make_req();
            dup.allow_credentials = vec!["d3Jvbmc".to_string()];
            dup.challenge_b64u = b64u_encode(b"c-0");
            let err = handler.sign(&ctx, &dup).unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
        }

        #[test]
        fn audit_deny_event_on_credential_mismatch() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let mut req = f.make_req();
            req.allow_credentials = vec!["d3Jvbmc".to_string()];
            let result = handler.sign(&ctx, &req);
            assert!(result.is_err());

            let events = read_audit_events(&f.audit_dir);
            let policy_events = find_policy_events(&events);
            assert!(!policy_events.is_empty());
            let last = policy_events.last().unwrap();
            assert_eq!(last["kind"], "policy.deny");
            assert_eq!(last["reason"], "allow_credentials_mismatch");
        }

        #[test]
        fn audit_pre_write_blocks_sign() {
            let tmp = tempfile::tempdir().unwrap();
            let bad_path = tmp.path().join("not_a_dir");
            std::fs::write(&bad_path, b"block").unwrap();

            let result = AuditGate::open(&bad_path);
            assert!(result.is_err());
        }

        #[test]
        fn counter_zero_in_constant_mode_response() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let req = f.make_req();
            let result = handler.sign(&ctx, &req);
            assert!(result.is_ok());

            match result.unwrap() {
                PrincipalResponse::SignAssertionResult(resp) => {
                    let auth_data = super::b64u_decode(&resp.authenticator_data_b64u).unwrap();
                    assert!(auth_data.len() >= 37);
                    let counter = u32::from_be_bytes(auth_data[33..37].try_into().unwrap());
                    assert_eq!(counter, 0);
                }
                _ => panic!("expected SignAssertionResult"),
            }
        }

        #[test]
        fn counter_increments_in_monotonic_mode_response() {
            let mut f = AuditTestFixture::new(vec![allow_rule("example.com")], vec!["example.com"]);
            f.security_config.constant_signature_counter = false;

            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let req = f.make_req();
            let result1 = handler.sign(&ctx, &req);
            assert!(result1.is_ok());

            let handler2 = f.make_handler();
            let ctx2 = f.make_ctx();
            let req2 = f.make_req();
            let result2 = handler2.sign(&ctx2, &req2);
            assert!(result2.is_ok());

            match result1.unwrap() {
                PrincipalResponse::SignAssertionResult(resp) => {
                    let auth_data = super::b64u_decode(&resp.authenticator_data_b64u).unwrap();
                    let counter = u32::from_be_bytes(auth_data[33..37].try_into().unwrap());
                    assert_eq!(counter, 1);
                }
                _ => panic!("expected SignAssertionResult"),
            }

            match result2.unwrap() {
                PrincipalResponse::SignAssertionResult(resp) => {
                    let auth_data = super::b64u_decode(&resp.authenticator_data_b64u).unwrap();
                    let counter = u32::from_be_bytes(auth_data[33..37].try_into().unwrap());
                    assert_eq!(counter, 2);
                }
                _ => panic!("expected SignAssertionResult"),
            }
        }

        #[test]
        fn request_rule_without_a_prompt_denies_with_escalation_unavailable_and_signs_nothing() {
            let f = AuditTestFixture::new(vec![request_rule("example.com")], vec!["example.com"]);
            let writes_before = get_write_counting_storage(&f.storage).writes();
            let err = f
                .make_handler()
                .sign(&f.make_ctx(), &f.make_req())
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert!(err.message.contains("escalation is unavailable"));
            assert_eq!(f.key_provider.sign_calls(), 0, "no signature");
            assert_eq!(
                get_write_counting_storage(&f.storage).writes(),
                writes_before
            );
            assert_eq!(
                f.policy_records(),
                vec![(
                    "policy.deny".to_string(),
                    Some("escalation_unavailable".into())
                )]
            );
        }

        // Agents-only (ADR 0015): `request` fails closed as `headless`, audited, nothing signed.
        #[test]
        fn request_rule_in_agents_only_mode_denies_as_headless_and_signs_nothing() {
            let mut f =
                AuditTestFixture::new(vec![request_rule("example.com")], vec!["example.com"]);
            f.escalation = test_support::headless_service(f.audit_gate.clone());
            let err = f
                .make_handler()
                .sign(&f.make_ctx(), &f.make_req())
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert!(err.message.contains("agents-only"), "{}", err.message);
            assert_eq!(f.key_provider.sign_calls(), 0, "no signature");
            assert_eq!(
                f.policy_records(),
                vec![("policy.deny".to_string(), Some("headless".into()))]
            );
            let events = read_audit_events(&f.audit_dir);
            assert!(
                !events
                    .iter()
                    .any(|e| e["kind"].as_str().unwrap_or("").starts_with("escalation.")),
                "no escalation record: {events:?}"
            );
        }

        #[test]
        fn deny_rule_denies_with_action_not_allowed_and_signs_nothing() {
            let f = AuditTestFixture::new(vec![deny_rule("example.com")], vec!["example.com"]);
            let err = f
                .make_handler()
                .sign(&f.make_ctx(), &f.make_req())
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert_eq!(f.key_provider.sign_calls(), 0, "no signature");
            assert_eq!(
                f.policy_records(),
                vec![("policy.deny".to_string(), Some("action_not_allowed".into()))]
            );
        }

        #[test]
        fn unmatched_rp_denies_with_action_not_allowed() {
            // The grant covers the RP, but no rule does: default deny.
            let f = AuditTestFixture::new(vec![allow_rule("other.com")], vec!["example.com"]);
            let err = f
                .make_handler()
                .sign(&f.make_ctx(), &f.make_req())
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert_eq!(f.key_provider.sign_calls(), 0);
            assert_eq!(
                f.policy_records(),
                vec![("policy.deny".to_string(), Some("action_not_allowed".into()))]
            );
        }

        // Without a notification bus `request` is denied: `forbidden`, an audited deny, no allow
        // record, no prompt and no human or native path.
        #[test]
        fn request_rule_is_denied_as_forbidden_and_audited_without_human_path() {
            let f = AuditTestFixture::new(vec![request_rule("example.com")], vec!["example.com"]);
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let err = handler.sign(&ctx, &f.make_req()).unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert_eq!(
                crate::agent::transport::wire_error_code(err.code),
                "forbidden"
            );
            assert_eq!(dom_exception_name(err.code), "NotAllowedError");

            let events = read_audit_events(&f.audit_dir);
            let policy_events = find_policy_events(&events);
            assert_eq!(
                policy_events.len(),
                1,
                "exactly one policy record: {policy_events:?}"
            );
            assert_eq!(policy_events[0]["kind"], "policy.deny");
            assert_eq!(policy_events[0]["action"], "authenticate");
            assert_eq!(policy_events[0]["reason"], "escalation_unavailable");
        }

        #[test]
        fn allow_signs_with_agent_evidence_and_up_uv_flags_even_without_rp_uv_request() {
            let f = AuditTestFixture::default_allow();
            let mut req = f.make_req();
            // The RP does not ask for UV, and `always_uv` is off: UP and UV are still set because
            // `allow` is agent-session evidence (ADR 0014 section 7).
            req.user_verification = false;
            assert!(!f.security_config.always_uv);

            let result = f.make_handler().sign(&f.make_ctx(), &req);
            let resp = match result.unwrap() {
                PrincipalResponse::SignAssertionResult(resp) => resp,
                _ => panic!("expected SignAssertionResult"),
            };
            let auth_data = super::b64u_decode(&resp.authenticator_data_b64u).unwrap();
            assert_eq!(auth_data[32] & 0x05, 0x05, "UP and UV flags");
            assert_eq!(f.key_provider.sign_calls(), 1);

            let events = read_audit_events(&f.audit_dir);
            let allow = find_policy_events(&events)
                .into_iter()
                .find(|e| e["kind"] == "policy.allow")
                .expect("allow event");
            assert_eq!(
                (
                    allow["authorization"].as_str(),
                    allow["user_presence"].as_str(),
                    allow["user_verification"].as_str(),
                ),
                (Some("allow"), Some("agent"), Some("agent")),
                "{allow}"
            );
        }

        #[test]
        fn allow_sets_up_and_uv_when_the_rp_requests_uv_too() {
            let f = AuditTestFixture::default_allow();
            let mut req = f.make_req();
            req.user_verification = true;
            let resp = match f.make_handler().sign(&f.make_ctx(), &req).unwrap() {
                PrincipalResponse::SignAssertionResult(resp) => resp,
                _ => panic!("expected SignAssertionResult"),
            };
            let auth_data = super::b64u_decode(&resp.authenticator_data_b64u).unwrap();
            assert_eq!(auth_data[32] & 0x05, 0x05);
        }

        // --- live resolution (plan R16) ---

        #[test]
        fn granted_rule_upgrades_request_live_through_the_same_context() {
            // The granted-rules store changes while the handler and context stay as they were:
            // `request` is denied, then allowed once the store grants it, then denied again when
            // the grant is withdrawn.
            let f = AuditTestFixture::new(vec![request_rule("example.com")], vec!["example.com"]);
            let handler = f.make_handler();
            let ctx = f.make_ctx();

            let err = handler.sign(&ctx, &f.make_req()).unwrap_err();
            assert!(err.message.contains("escalation is unavailable"));
            assert_eq!(f.key_provider.sign_calls(), 0);

            f.granted_rules.set(true);
            handler
                .sign(&ctx, &f.make_req())
                .expect("a granted request rule is an allow");
            assert_eq!(f.key_provider.sign_calls(), 1);

            f.granted_rules.set(false);
            assert!(handler.sign(&ctx, &f.make_req()).is_err());
            assert_eq!(f.key_provider.sign_calls(), 1, "no further signature");
        }

        #[test]
        fn orphaned_grant_is_inert_when_the_rule_is_deny() {
            let f = AuditTestFixture::new(vec![deny_rule("example.com")], vec!["example.com"]);
            f.granted_rules.set(true);
            let err = f
                .make_handler()
                .sign(&f.make_ctx(), &f.make_req())
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert_eq!(f.key_provider.sign_calls(), 0);
            assert_eq!(
                f.policy_records(),
                vec![("policy.deny".to_string(), Some("action_not_allowed".into()))]
            );
        }

        #[test]
        fn reload_to_deny_is_enforced_by_the_unchanged_handler() {
            let mut f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            handler
                .sign(&f.make_ctx(), &f.make_req())
                .expect("allowed before the reload");
            assert_eq!(f.key_provider.sign_calls(), 1);

            f.reload_rules(vec![deny_rule("example.com")]);
            let err = handler.sign(&f.make_ctx(), &f.make_req()).unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert_eq!(
                f.key_provider.sign_calls(),
                1,
                "no signature after the reload"
            );
            assert_eq!(
                f.policy_records().last().unwrap(),
                &("policy.deny".to_string(), Some("action_not_allowed".into()))
            );

            // Removing the rule entirely is the same default deny.
            f.reload_rules(vec![]);
            assert!(handler.sign(&f.make_ctx(), &f.make_req()).is_err());
            assert_eq!(f.key_provider.sign_calls(), 1);
        }

        #[test]
        fn reload_from_deny_to_allow_is_enforced_by_the_unchanged_handler() {
            let mut f = AuditTestFixture::new(vec![deny_rule("example.com")], vec!["example.com"]);
            let handler = f.make_handler();
            assert!(handler.sign(&f.make_ctx(), &f.make_req()).is_err());
            assert_eq!(f.key_provider.sign_calls(), 0);

            f.reload_rules(vec![allow_rule("example.com")]);
            handler
                .sign(&f.make_ctx(), &f.make_req())
                .expect("allowed after the reload");
            assert_eq!(f.key_provider.sign_calls(), 1);

            f.reload_rules(vec![request_rule("example.com")]);
            let err = handler.sign(&f.make_ctx(), &f.make_req()).unwrap_err();
            assert!(err.message.contains("escalation is unavailable"));
            assert_eq!(f.key_provider.sign_calls(), 1);
        }

        #[test]
        fn session_from_before_a_changed_reload_is_revoked() {
            // A reload that changes the policy bumps the revocation epoch: a session created before
            // it is revoked, whatever the new rules say (ADR 0014 sections 6.4 and 9).
            let mut f = AuditTestFixture::default_allow();
            let stale_ctx = f.make_ctx();
            f.reload_rules(vec![allow_rule("example.com"), allow_rule("other.example")]);
            let err = f
                .make_handler()
                .sign(&stale_ctx, &f.make_req())
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Unauthorized);
            assert_eq!(f.key_provider.sign_calls(), 0);
            assert_eq!(
                f.policy_records().last().unwrap().1.as_deref(),
                Some("policy_revoked")
            );
            assert_eq!(stale_ctx.session.operations_used(), 0, "no budget consumed");
        }

        // --- selection (ADR 0014 section 10.1) ---

        fn two_credentials_spec(
            rules: Vec<AgentRpRule>,
            selection: CredentialSelection,
        ) -> FixtureSpec {
            FixtureSpec {
                selection,
                // A is older than B.
                credentials: vec![
                    stored(0xA1, "example.com", 10),
                    stored(0xB2, "example.com", 20),
                ],
                dynamic_grant: true,
                ..FixtureSpec::new(rules, vec!["example.com"])
            }
        }

        fn id_a() -> Vec<u8> {
            vec![0xA1; 32]
        }

        fn id_b() -> Vec<u8> {
            vec![0xB2; 32]
        }

        #[test]
        fn pinned_credential_wins_over_allow_credentials() {
            let mut rule = allow_rule("example.com");
            rule.credential_selection = Some(CredentialSelection::Credential(cred_ref_of(&id_a())));
            let f = AuditTestFixture::from_spec(two_credentials_spec(
                vec![rule],
                CredentialSelection::Single,
            ));

            // allowCredentials names only B, but the rule pins A: denied, and B never signs.
            let mut only_b = f.make_req();
            only_b.allow_credentials = vec![b64u_encode(&id_b())];
            let err = f.make_handler().sign(&f.make_ctx(), &only_b).unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert_eq!(f.key_provider.sign_calls(), 0, "B must never sign");
            assert_eq!(
                f.policy_records(),
                vec![(
                    "policy.deny".to_string(),
                    Some("allow_credentials_mismatch".into())
                )]
            );

            // allowCredentials [A, B]: the pinned set is [A], so A signs.
            let mut both = f.make_req();
            both.allow_credentials = vec![b64u_encode(&id_b()), b64u_encode(&id_a())];
            let signed = signed_credential(f.make_handler().sign(&f.make_ctx(), &both));
            assert_eq!(signed, id_a());

            // No allowCredentials at all: still A.
            let signed = signed_credential(f.make_handler().sign(&f.make_ctx(), &f.make_req()));
            assert_eq!(signed, id_a());
        }

        #[test]
        fn allow_credentials_chooses_within_the_set_and_beats_single() {
            // Two candidates, selection `single`: an allowCredentials entry that leaves exactly one
            // permitted credential is used (step 3), and none at all is a conflict (step 4).
            let f = AuditTestFixture::from_spec(two_credentials_spec(
                vec![allow_rule("example.com")],
                CredentialSelection::Single,
            ));
            let mut only_b = f.make_req();
            only_b.allow_credentials = vec![b64u_encode(&id_b())];
            let signed = signed_credential(f.make_handler().sign(&f.make_ctx(), &only_b));
            assert_eq!(signed, id_b());

            let err = f
                .make_handler()
                .sign(&f.make_ctx(), &f.make_req())
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Conflict);
            assert_eq!(f.key_provider.sign_calls(), 1, "the conflict signs nothing");
        }

        #[test]
        fn first_allow_credentials_entry_no_longer_wins_with_several_candidates() {
            // Both credentials are listed and the selection is `single`: the old "first
            // allowCredentials entry wins" behaviour is gone, so this is a conflict.
            let f = AuditTestFixture::from_spec(two_credentials_spec(
                vec![allow_rule("example.com")],
                CredentialSelection::Single,
            ));
            let mut both = f.make_req();
            both.allow_credentials = vec![b64u_encode(&id_b()), b64u_encode(&id_a())];
            let err = f.make_handler().sign(&f.make_ctx(), &both).unwrap_err();
            assert_eq!(err.code, ErrorCode::Conflict);
            assert_eq!(f.key_provider.sign_calls(), 0);
            assert_eq!(
                f.policy_records().last().unwrap().1.as_deref(),
                Some("credential_not_match")
            );
        }

        #[test]
        fn exact_rule_applies_profile_selection_newest_and_first_matching() {
            let f = AuditTestFixture::from_spec(two_credentials_spec(
                vec![allow_rule("example.com")],
                CredentialSelection::Newest,
            ));
            let signed = signed_credential(f.make_handler().sign(&f.make_ctx(), &f.make_req()));
            assert_eq!(signed, id_b(), "newest picks the credential created last");

            let f = AuditTestFixture::from_spec(two_credentials_spec(
                vec![allow_rule("example.com")],
                CredentialSelection::FirstMatching,
            ));
            let signed = signed_credential(f.make_handler().sign(&f.make_ctx(), &f.make_req()));
            assert_eq!(signed, id_a(), "first-matching is stable by credential id");
        }

        #[test]
        fn rule_selection_overrides_profile_selection() {
            let mut rule = allow_rule("example.com");
            rule.credential_selection = Some(CredentialSelection::FirstMatching);
            let f = AuditTestFixture::from_spec(two_credentials_spec(
                vec![rule],
                CredentialSelection::Newest,
            ));
            let signed = signed_credential(f.make_handler().sign(&f.make_ctx(), &f.make_req()));
            assert_eq!(signed, id_a());
        }

        #[test]
        fn wildcard_forces_single_even_when_the_profile_default_is_newest() {
            let f = AuditTestFixture::from_spec(two_credentials_spec(
                vec![allow_rule(ANY_RP_ID)],
                CredentialSelection::Newest,
            ));
            let err = f
                .make_handler()
                .sign(&f.make_ctx(), &f.make_req())
                .unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::Conflict,
                "a wildcard never picks an account"
            );
            assert_eq!(f.key_provider.sign_calls(), 0);

            // Control: the same profile with an exact rule does pick the newest credential.
            let f = AuditTestFixture::from_spec(two_credentials_spec(
                vec![allow_rule("example.com")],
                CredentialSelection::Newest,
            ));
            let signed = signed_credential(f.make_handler().sign(&f.make_ctx(), &f.make_req()));
            assert_eq!(signed, id_b());
        }

        // --- session account selection ---

        /// Record `id` as the account chosen for example.com. Test sessions own no principal
        /// session, so the sign path looks the choice up in the profile's scope.
        fn choose_account(f: &AuditTestFixture, id: &[u8], approved_by_prompt: bool) {
            choose_account_until(f, id, approved_by_prompt, Duration::from_secs(600));
        }

        fn choose_account_until(
            f: &AuditTestFixture,
            id: &[u8],
            approved_by_prompt: bool,
            lifetime: Duration,
        ) {
            use crate::agent::account_selection::{AccountSelection, SelectionScope};
            let now = Instant::now();
            f.account_selections
                .record(
                    &f.profile_id,
                    SelectionScope::Profile,
                    "example.com",
                    AccountSelection {
                        credential_ref: cred_ref_of(id),
                        approved_by_prompt,
                        selected_by: passless_core::agent::PrincipalSessionId::new(),
                        expires_at: now + lifetime,
                        revocation_epoch: f.policy_runtime.revocation_epoch(&f.profile_id),
                        chosen_at: now,
                    },
                    now,
                )
                .unwrap();
        }

        #[test]
        fn session_account_narrows_two_candidates_to_one_and_signs_it() {
            let f = AuditTestFixture::from_spec(two_credentials_spec(
                vec![allow_rule("example.com")],
                CredentialSelection::Single,
            ));
            choose_account(&f, &id_b(), false);
            let signed = signed_credential(f.make_handler().sign(&f.make_ctx(), &f.make_req()));
            assert_eq!(signed, id_b());
            let events = read_audit_events(&f.audit_dir);
            let allow = records_of_kind(&events, "policy.allow")[0];
            assert_eq!(allow["selection_rule"], SESSION_ACCOUNT_SELECTION);
            assert_eq!(
                allow["credential_ref"],
                serde_json::to_value(cred_ref_of(&id_b())).unwrap()
            );

            // The last choice wins: A now.
            choose_account(&f, &id_a(), false);
            let signed = signed_credential(f.make_handler().sign(&f.make_ctx(), &f.make_req()));
            assert_eq!(signed, id_a());
        }

        #[test]
        fn without_a_session_account_two_candidates_stay_a_conflict() {
            let f = AuditTestFixture::from_spec(two_credentials_spec(
                vec![allow_rule("example.com")],
                CredentialSelection::Single,
            ));
            let err = f
                .make_handler()
                .sign(&f.make_ctx(), &f.make_req())
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Conflict);
            assert_eq!(f.key_provider.sign_calls(), 0);
        }

        #[test]
        fn an_expired_session_account_no_longer_applies() {
            let f = AuditTestFixture::from_spec(two_credentials_spec(
                vec![allow_rule("example.com")],
                CredentialSelection::Single,
            ));
            choose_account_until(&f, &id_b(), false, Duration::from_millis(1));
            std::thread::sleep(Duration::from_millis(5));
            let err = f
                .make_handler()
                .sign(&f.make_ctx(), &f.make_req())
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Conflict);
            assert_eq!(f.key_provider.sign_calls(), 0);
        }

        #[test]
        fn session_account_never_widens_beyond_the_pins_or_allow_credentials() {
            // The rule pins A; the session chose B: B never signs.
            let mut rule = allow_rule("example.com");
            rule.credential_selection = Some(CredentialSelection::Credential(cred_ref_of(&id_a())));
            let f = AuditTestFixture::from_spec(two_credentials_spec(
                vec![rule],
                CredentialSelection::Single,
            ));
            choose_account(&f, &id_b(), false);
            let err = f
                .make_handler()
                .sign(&f.make_ctx(), &f.make_req())
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert_eq!(f.key_provider.sign_calls(), 0, "B must never sign");
            assert_eq!(
                f.policy_records().last().unwrap().1.as_deref(),
                Some("credential_not_match")
            );

            // The page asks for A only; the session chose B: denied, not widened to B.
            let f = AuditTestFixture::from_spec(two_credentials_spec(
                vec![allow_rule("example.com")],
                CredentialSelection::Single,
            ));
            choose_account(&f, &id_b(), false);
            let mut only_a = f.make_req();
            only_a.allow_credentials = vec![b64u_encode(&id_a())];
            let err = f.make_handler().sign(&f.make_ctx(), &only_a).unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert_eq!(f.key_provider.sign_calls(), 0);

            // A choice of a credential the store does not hold denies too.
            let f = AuditTestFixture::from_spec(two_credentials_spec(
                vec![allow_rule("example.com")],
                CredentialSelection::Newest,
            ));
            choose_account(&f, &[0xC3; 32], false);
            let err = f
                .make_handler()
                .sign(&f.make_ctx(), &f.make_req())
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert_eq!(f.key_provider.sign_calls(), 0);
        }

        #[test]
        fn wildcard_takes_a_session_account_only_when_a_human_approved_it() {
            // Chosen without a prompt naming the account: the wildcard still never picks one.
            let f = AuditTestFixture::from_spec(two_credentials_spec(
                vec![allow_rule(ANY_RP_ID)],
                CredentialSelection::Single,
            ));
            choose_account(&f, &id_b(), false);
            let err = f
                .make_handler()
                .sign(&f.make_ctx(), &f.make_req())
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Conflict);
            assert_eq!(f.key_provider.sign_calls(), 0);

            // Approved through the prompt that named it: B signs.
            choose_account(&f, &id_b(), true);
            let signed = signed_credential(f.make_handler().sign(&f.make_ctx(), &f.make_req()));
            assert_eq!(signed, id_b());
        }

        #[test]
        fn wildcard_with_a_single_credential_signs_it() {
            let f = AuditTestFixture::from_spec(FixtureSpec {
                dynamic_grant: true,
                ..FixtureSpec::new(vec![allow_rule(ANY_RP_ID)], vec!["*"])
            });
            let signed = signed_credential(f.make_handler().sign(&f.make_ctx(), &f.make_req()));
            assert_eq!(signed, vec![1u8; 32]);
            let events = read_audit_events(&f.audit_dir);
            let allow = find_policy_events(&events)
                .into_iter()
                .find(|e| e["kind"] == "policy.allow")
                .unwrap();
            assert_eq!(allow["rp_id"], "example.com");
        }

        // --- pure selection functions ---

        fn cand(id: u8, created: i64) -> (Vec<u8>, passless_core::agent::CredentialRef, i64) {
            let id = vec![id; 32];
            let reference = cred_ref_of(&id);
            (id, reference, created)
        }

        #[test]
        fn narrow_candidates_pins_before_allow_credentials() {
            let candidates = vec![cand(1, 0), cand(2, 0), cand(3, 0)];
            let pin = CredentialSelection::Credential(cred_ref_of(&[1u8; 32]));

            let ids = |v: Vec<(Vec<u8>, _, i64)>| v.into_iter().map(|c| c.0[0]).collect::<Vec<_>>();

            assert_eq!(
                ids(SignHandler::narrow_candidates(
                    candidates.clone(),
                    &[],
                    &pin
                )),
                vec![1]
            );
            assert_eq!(
                ids(SignHandler::narrow_candidates(
                    candidates.clone(),
                    &[b64u_encode(&[2u8; 32])],
                    &pin
                )),
                Vec::<u8>::new(),
                "allowCredentials cannot widen a pin"
            );
            assert_eq!(
                ids(SignHandler::narrow_candidates(
                    candidates.clone(),
                    &[b64u_encode(&[2u8; 32]), b64u_encode(&[1u8; 32])],
                    &pin
                )),
                vec![1]
            );
            // Without a pin, allowCredentials narrows.
            assert_eq!(
                ids(SignHandler::narrow_candidates(
                    candidates.clone(),
                    &[b64u_encode(&[3u8; 32])],
                    &CredentialSelection::Single
                )),
                vec![3]
            );
            assert_eq!(
                ids(SignHandler::narrow_candidates(
                    candidates,
                    &[],
                    &CredentialSelection::Newest
                )),
                vec![1, 2, 3]
            );
        }

        #[test]
        fn select_credential_follows_the_selection_rules() {
            let one = vec![cand(9, 5)];
            // Exactly one candidate is used whatever the selection says.
            for selection in [
                CredentialSelection::Single,
                CredentialSelection::FirstMatching,
                CredentialSelection::Newest,
            ] {
                assert_eq!(
                    SignHandler::select_credential(one.clone(), &selection).unwrap(),
                    vec![9; 32]
                );
            }

            let several = vec![cand(3, 1), cand(1, 7), cand(2, 7)];
            assert_eq!(
                SignHandler::select_credential(several.clone(), &CredentialSelection::Single)
                    .unwrap_err()
                    .code,
                ErrorCode::Conflict
            );
            assert_eq!(
                SignHandler::select_credential(
                    several.clone(),
                    &CredentialSelection::FirstMatching
                )
                .unwrap(),
                vec![1; 32]
            );
            // Newest, ties broken by credential id.
            assert_eq!(
                SignHandler::select_credential(several, &CredentialSelection::Newest).unwrap(),
                vec![1; 32]
            );
            assert_eq!(
                SignHandler::select_credential(vec![], &CredentialSelection::Newest)
                    .unwrap_err()
                    .code,
                ErrorCode::NotFound
            );
        }

        // --- localhost (ADR 0014 section 6.1) ---

        fn localhost_spec(rules: Vec<AgentRpRule>, grant: Vec<&'static str>) -> FixtureSpec {
            FixtureSpec {
                credentials: vec![stored(7, "localhost", 0)],
                dynamic_grant: true,
                ..FixtureSpec::new(rules, grant)
            }
        }

        #[test]
        fn localhost_signs_through_an_exact_allow_rule() {
            let f = AuditTestFixture::from_spec(localhost_spec(
                vec![allow_rule("localhost")],
                vec!["localhost"],
            ));
            let signed = signed_credential(
                f.make_handler()
                    .sign(&f.make_ctx(), &f.make_localhost_req()),
            );
            assert_eq!(signed, vec![7; 32]);
            let events = read_audit_events(&f.audit_dir);
            let last = find_policy_events(&events).last().cloned().unwrap().clone();
            assert_eq!(last["kind"], "policy.allow");
            assert_eq!(last["rp_id"], "localhost");
        }

        #[test]
        fn localhost_also_accepts_an_https_origin() {
            let f = AuditTestFixture::from_spec(localhost_spec(
                vec![allow_rule("localhost")],
                vec!["localhost"],
            ));
            let mut req = f.make_localhost_req();
            req.origin = "https://localhost:8443".to_string();
            signed_credential(f.make_handler().sign(&f.make_ctx(), &req));
        }

        #[test]
        fn localhost_is_denied_through_a_wildcard_only_rule() {
            // Resolution: the grant names `localhost`, but only the wildcard rule exists, and the
            // wildcard never matches `localhost`.
            let f = AuditTestFixture::from_spec(localhost_spec(
                vec![allow_rule(ANY_RP_ID)],
                vec!["localhost"],
            ));
            let err = f
                .make_handler()
                .sign(&f.make_ctx(), &f.make_localhost_req())
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert_eq!(f.key_provider.sign_calls(), 0);
            assert_eq!(
                f.policy_records(),
                vec![("policy.deny".to_string(), Some("action_not_allowed".into()))]
            );
        }

        #[test]
        fn localhost_is_excluded_from_a_wildcard_grant_scope() {
            // The grant scope `*` does not cover `localhost` either (checked before resolution).
            let f = AuditTestFixture::from_spec(localhost_spec(
                vec![allow_rule(ANY_RP_ID), allow_rule("localhost")],
                vec!["*"],
            ));
            let err = f
                .make_handler()
                .sign(&f.make_ctx(), &f.make_localhost_req())
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert_eq!(f.key_provider.sign_calls(), 0);
            assert_eq!(
                f.policy_records(),
                vec![("policy.deny".to_string(), Some("rp_id_not_match".into()))]
            );
        }

        #[test]
        fn localhost_http_origin_is_rejected_for_another_rp() {
            let f = AuditTestFixture::default_allow();
            let mut req = f.make_req();
            req.origin = "http://localhost:8080".to_string();
            let err = f.make_handler().sign(&f.make_ctx(), &req).unwrap_err();
            assert_eq!(err.code, ErrorCode::OriginInvalid);
            assert_eq!(
                f.policy_records(),
                vec![("policy.deny".to_string(), Some("origin_invalid".into()))]
            );
        }

        #[test]
        fn cross_origin_request_is_denied_and_audited() {
            let f = AuditTestFixture::default_allow();
            let mut req = f.make_req();
            req.origin = "https://example.com".to_string();
            req.top_origin = Some("https://top.example".to_string());
            req.cross_origin = true;
            let err = f.make_handler().sign(&f.make_ctx(), &req).unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert_eq!(dom_exception_name(err.code), "NotAllowedError");

            let events = read_audit_events(&f.audit_dir);
            let policy_events = find_policy_events(&events);
            assert_eq!(policy_events.len(), 1, "{policy_events:?}");
            assert_eq!(policy_events[0]["kind"], "policy.deny");
            assert_eq!(policy_events[0]["reason"], "cross_origin_denied");
        }

        #[test]
        fn cross_origin_is_denied_even_without_a_top_origin() {
            let f = AuditTestFixture::default_allow();
            let mut req = f.make_req();
            req.cross_origin = true;
            let err = f.make_handler().sign(&f.make_ctx(), &req).unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
        }

        #[test]
        fn allow_policy_permits_sign() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let req = f.make_req();
            let result = handler.sign(&ctx, &req);
            assert!(result.is_ok());

            let events = read_audit_events(&f.audit_dir);
            let policy_events = find_policy_events(&events);
            assert!(!policy_events.is_empty());
            let last = policy_events.last().unwrap();
            assert_eq!(last["kind"], "policy.allow");
            assert_eq!(last["profile_id"], "test-profile");
            assert_eq!(last["action"], "authenticate");
            assert_eq!(last["rp_id"], "example.com");
        }

        #[test]
        fn deny_authorization_blocks_sign() {
            let f = AuditTestFixture::new(vec![deny_rule("example.com")], vec!["example.com"]);
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let req = f.make_req();
            let result = handler.sign(&ctx, &req);
            assert!(result.is_err());
        }

        #[test]
        fn mixed_policies_per_rp() {
            let f = AuditTestFixture::new(
                vec![allow_rule("example.com"), deny_rule("other.com")],
                vec!["example.com", "other.com"],
            );

            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let mut req_allowed = f.make_req();
            req_allowed.rp_id = "example.com".to_string();
            req_allowed.origin = "https://example.com".to_string();
            let result_allowed = handler.sign(&ctx, &req_allowed);
            assert!(result_allowed.is_ok());

            let handler2 = f.make_handler();
            let ctx2 = f.make_ctx();
            let mut req_denied = f.make_req();
            req_denied.rp_id = "other.com".to_string();
            req_denied.origin = "https://other.com".to_string();
            let result_denied = handler2.sign(&ctx2, &req_denied);
            assert!(result_denied.is_err());
        }

        // --- P5: check order, replay, budget, binding and revocation (ADR 0014 section 9) ---

        impl AuditTestFixture {
            /// Set the live budget. The reload changes the policy, so it revokes every session; the
            /// fixture approves a fresh grant and `make_ctx` binds new sessions at the new epoch.
            fn set_budget(&mut self, max_operations: u16) {
                let mut profile_config = Self::profile_config(&self.spec);
                profile_config.max_operations = max_operations;
                self.policy_runtime
                    .reload(&test_agent_config(profile_config))
                    .unwrap();
                self.grant_id =
                    Self::approve_grant(&self.policy_runtime, &self.profile_id, &self.spec);
            }

            fn req_with_challenge(&self, challenge: &[u8]) -> SignAssertionRequest {
                SignAssertionRequest {
                    challenge_b64u: b64u_encode(challenge),
                    ..self.make_req()
                }
            }

            fn register_handler(&self) -> RegisterHandler {
                RegisterHandler {
                    policy_runtime: self.policy_runtime.clone(),
                    credential_storage: self.storage.clone(),
                    audit_gate: self.audit_gate.clone(),
                    key_provider: self.key_provider.clone(),
                    security_config: self.security_config.clone(),
                    operation_lock: self.operation_lock.clone(),
                    escalation: crate::agent::escalation::test_support::idle_service(
                        self.audit_gate.clone(),
                    ),
                    audit_deployment: Default::default(),
                }
            }

            fn reasons(&self) -> Vec<String> {
                self.policy_records()
                    .into_iter()
                    .filter_map(|(_, reason)| reason)
                    .collect()
            }
        }

        fn signature_of(result: &Result<PrincipalResponse, ProtocolError>) -> String {
            match result.as_ref().expect("sign should succeed") {
                PrincipalResponse::SignAssertionResult(resp) => resp.signature_b64u.clone(),
                _ => panic!("expected SignAssertionResult"),
            }
        }

        fn two_rp_fixture() -> AuditTestFixture {
            let mut spec = FixtureSpec::new(
                vec![
                    rule("example.com", RuleAction::Allow, RuleAction::Allow),
                    allow_rule("other.example"),
                    deny_rule("denied.example"),
                ],
                vec!["example.com", "other.example", "denied.example"],
            );
            spec.dynamic_grant = true;
            AuditTestFixture::from_spec(spec)
        }

        #[test]
        fn rejected_requests_never_consume_budget() {
            let mut f = two_rp_fixture();
            f.set_budget(1);
            let handler = f.make_handler();
            let ctx = f.make_ctx();

            for i in 0..5u8 {
                // Origin mismatch.
                let mut req = f.req_with_challenge(&[1, i]);
                req.origin = "https://evil.test".to_string();
                assert_eq!(
                    handler.sign(&ctx, &req).unwrap_err().code,
                    ErrorCode::OriginInvalid
                );
                // A `deny` rule.
                let mut req = f.req_with_challenge(&[2, i]);
                req.rp_id = "denied.example".to_string();
                req.origin = "https://denied.example".to_string();
                assert_eq!(
                    handler.sign(&ctx, &req).unwrap_err().code,
                    ErrorCode::Forbidden
                );
                // An RP outside the session grant.
                let mut req = f.req_with_challenge(&[3, i]);
                req.rp_id = "evil.test".to_string();
                req.origin = "https://evil.test".to_string();
                assert!(handler.sign(&ctx, &req).is_err());
                // A malformed challenge.
                let mut req = f.make_req();
                req.challenge_b64u = "!!".to_string();
                assert_eq!(
                    handler.sign(&ctx, &req).unwrap_err().code,
                    ErrorCode::BadRequest
                );
            }
            assert_eq!(
                ctx.session.operations_used(),
                0,
                "no rejection claimed budget"
            );
            assert_eq!(f.key_provider.sign_calls(), 0);

            // The whole budget is still available to a legitimate request ...
            handler
                .sign(&ctx, &f.req_with_challenge(b"good"))
                .expect("budget intact");
            assert_eq!(ctx.session.operations_used(), 1);
            // ... and then it is used up.
            let err = handler
                .sign(&ctx, &f.req_with_challenge(b"next"))
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::BudgetExhausted);
            assert_eq!(f.reasons().last().unwrap(), "budget_exhausted");
            assert_eq!(f.key_provider.sign_calls(), 1);
        }

        #[test]
        fn budget_limit_is_read_from_the_live_policy() {
            let mut f = AuditTestFixture::default_allow();
            f.set_budget(1);
            let ctx = f.make_ctx();
            let handler = f.make_handler();
            handler.sign(&ctx, &f.req_with_challenge(b"a")).unwrap();
            assert_eq!(
                handler
                    .sign(&ctx, &f.req_with_challenge(b"b"))
                    .unwrap_err()
                    .code,
                ErrorCode::BudgetExhausted
            );
            assert_eq!(
                f.policy_runtime.max_operations(&f.profile_id),
                Some(1),
                "the context carries no copy of the budget"
            );
        }

        #[test]
        fn completed_duplicate_gets_the_original_result_and_is_never_signed_twice() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let first = handler.sign(&ctx, &f.make_req());
            let second = handler.sign(&ctx, &f.make_req());
            assert_eq!(signature_of(&first), signature_of(&second));
            assert_eq!(
                f.key_provider.sign_calls(),
                1,
                "one signature for one replay key"
            );
            assert_eq!(
                ctx.session.operations_used(),
                1,
                "a duplicate claims no budget"
            );
            let allows = f
                .policy_records()
                .iter()
                .filter(|(kind, _)| kind == "policy.allow")
                .count();
            assert_eq!(allows, 1, "one reservation for one replay key");
        }

        #[test]
        fn in_flight_duplicate_joins_and_is_never_signed_twice() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let req = f.make_req();
            let (reached_tx, reached_rx) = std::sync::mpsc::channel::<()>();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let release_rx = Mutex::new(release_rx);

            std::thread::scope(|scope| {
                let original = scope.spawn(|| {
                    // Park the original between its audit reservation and key use.
                    let _hook =
                        super::super::super::session::test_hooks::set_before_key_use(move || {
                            reached_tx.send(()).unwrap();
                            release_rx.lock().unwrap().recv().unwrap();
                        });
                    handler.sign(&ctx, &req)
                });
                reached_rx.recv().unwrap();
                let (joined_tx, joined_rx) = std::sync::mpsc::channel::<()>();
                let duplicate = scope.spawn(|| {
                    // Proves the duplicate took the join path (not the completed cache).
                    let _join = super::super::super::session::test_hooks::set_on_join(move || {
                        joined_tx.send(()).unwrap();
                    });
                    handler.sign(&ctx, &req)
                });
                joined_rx
                    .recv_timeout(Duration::from_secs(10))
                    .expect("the duplicate joined the in-flight original");
                assert!(
                    !duplicate.is_finished(),
                    "the duplicate waits for the original"
                );
                release_tx.send(()).unwrap();
                let original = original.join().unwrap();
                let duplicate = duplicate.join().unwrap();
                assert_eq!(signature_of(&original), signature_of(&duplicate));
            });
            assert_eq!(f.key_provider.sign_calls(), 1);
            assert_eq!(ctx.session.operations_used(), 1);
            assert!(
                f.policy_records().contains(&(
                    "policy.replay_served".to_string(),
                    Some("replay_served".into())
                )),
                "a served duplicate is audited"
            );
        }

        /// A context whose principal session waits for sign-ins at `example.com`.
        fn awaiting_ctx(f: &AuditTestFixture) -> (SignContext, PrincipalSessionId) {
            let ctx = f.make_ctx();
            ctx.session.bind_grant(f.grant_id.clone()).unwrap();
            let owner = ctx.session.owning_principal_session(&f.policy_runtime);
            let owner = owner.unwrap();
            f.sign_ins.await_from_now(&owner, "example.com");
            (ctx, owner)
        }

        fn with_challenge(f: &AuditTestFixture, challenge: &[u8]) -> SignAssertionRequest {
            SignAssertionRequest {
                challenge_b64u: b64u_encode(challenge),
                ..f.make_req()
            }
        }

        #[test]
        fn a_page_of_another_origin_cannot_give_an_awaited_sign_in_a_result() {
            let rules = vec![allow_rule("example.com"), allow_rule("other.test")];
            let f = AuditTestFixture::new(rules, vec!["example.com", "other.test"]);
            let (ctx, owner) = awaiting_ctx(&f);
            let handler = f.make_handler();
            let result = || f.sign_ins.take(&owner, "example.com");
            let foreign = [
                // It asks for the site's RP ID.
                ("https://other.test", "example.com", None),
                ("https://example.com.other.test", "example.com", None),
                // The site in a frame of another page, and the other way round.
                (
                    "https://example.com",
                    "example.com",
                    Some("https://other.test"),
                ),
                (
                    "https://other.test",
                    "example.com",
                    Some("https://example.com"),
                ),
                // Its own passkey.
                ("https://other.test", "other.test", None),
            ];
            for (i, (origin, rp_id, top_origin)) in foreign.into_iter().enumerate() {
                let request = SignAssertionRequest {
                    origin: origin.to_string(),
                    rp_id: rp_id.to_string(),
                    top_origin: top_origin.map(ToOwned::to_owned),
                    cross_origin: top_origin.is_some(),
                    ..with_challenge(&f, &[i as u8; 16])
                };
                assert!(handler.sign(&ctx, &request).is_err(), "{origin} {rp_id}");
                assert_eq!(result(), Some(None), "{origin} {rp_id} {top_origin:?}");
                // Only its own passkey is a request for another site.
                let other = f.sign_ins.other_site(&owner, "example.com");
                assert_eq!(other, (rp_id == "other.test").then_some(None));
            }
            let subdomain = SignAssertionRequest {
                origin: "https://login.example.com".to_string(),
                ..with_challenge(&f, b"the site itself")
            };
            handler.sign(&ctx, &subdomain).unwrap();
            assert_eq!(result(), Some(Some(Progress::PasskeyUsed)));
            assert_eq!(result(), Some(None));
        }

        #[test]
        fn an_awaited_sign_in_ignores_repeated_requests() {
            let f = AuditTestFixture::default_allow();
            let (ctx, owner) = awaiting_ctx(&f);
            let handler = f.make_handler();
            let result = || f.sign_ins.take(&owner, "example.com");
            handler.sign(&ctx, &f.make_req()).unwrap();
            // The page repeats the request after the agent asked again: it gets the first signature.
            f.sign_ins.await_from_now(&owner, "example.com");
            for _ in 0..=crate::agent::session::MAX_AUDITED_SERVES_PER_KEY {
                handler.sign(&ctx, &f.make_req()).unwrap();
                assert_eq!(result(), Some(None));
            }
            assert_eq!(f.key_provider.sign_calls(), 1);

            // Nor does a repetition hide the result of the request itself.
            handler.sign(&ctx, &with_challenge(&f, b"new")).unwrap();
            handler.sign(&ctx, &with_challenge(&f, b"new")).unwrap();
            assert_eq!(result(), Some(Some(Progress::PasskeyUsed)));
        }

        #[test]
        fn an_awaited_sign_in_that_is_refused_has_the_audited_reason() {
            let f = AuditTestFixture::new(vec![], vec!["example.com"]);
            let (ctx, owner) = awaiting_ctx(&f);
            f.make_handler().sign(&ctx, &f.make_req()).unwrap_err();
            let refused = Progress::Refused(PolicyDenyReason::ActionNotAllowed);
            let result = f.sign_ins.take(&owner, "example.com");
            assert_eq!(result, Some(Some(refused)));
            assert_eq!(f.reasons(), vec!["action_not_allowed"]);
        }

        #[test]
        fn an_awaited_sign_in_over_the_quota_says_so() {
            let f = AuditTestFixture::default_allow();
            let (ctx, owner) = awaiting_ctx(&f);
            let quota = f.audit_gate.quota();
            quota.set(1);
            let user = Owner::new(&f.profile_id, ctx.session.external_principal());
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            quota.charge(
                user,
                None,
                AuditEventClass::User,
                2 << 20,
                now.as_millis() as u64,
            );
            f.make_handler().sign(&ctx, &f.make_req()).unwrap_err();
            let refused = Progress::Refused(PolicyDenyReason::QuotaReached);
            let result = f.sign_ins.take(&owner, "example.com");
            assert_eq!(result, Some(Some(refused)));
            assert_eq!(f.key_provider.sign_calls(), 0);
        }

        #[test]
        fn an_awaited_sign_in_that_needs_a_person_says_so_until_they_decide() {
            for (event, end) in [
                (PromptEvent::Approved, Progress::PasskeyUsed),
                (
                    PromptEvent::Denied(EscalationDenyCause::User),
                    Progress::Refused(PolicyDenyReason::EscalationDenied),
                ),
            ] {
                let f = escalation_fixture();
                let (ctx, owner) = awaiting_ctx(&f);
                let result = || f.sign_ins.take(&owner, "example.com");
                let ceremony = sign_on_thread(&f, &ctx, f.make_req());
                f.prompter.wait_shown(1);
                // The prompt is there a moment before the ceremony knows it.
                let deadline = Instant::now() + Duration::from_secs(10);
                while result() == Some(Some(Progress::Running)) {
                    assert!(Instant::now() < deadline, "it never waits for a person");
                    std::thread::sleep(Duration::from_millis(1));
                }
                for _ in 0..2 {
                    assert_eq!(result(), Some(Some(Progress::Asking)));
                }
                f.prompter.decide(event);
                let _ = ceremony.join().unwrap();
                assert_eq!(result(), Some(Some(end)));
            }
        }

        #[test]
        fn a_detached_duplicate_does_not_affect_the_original() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let req = f.make_req();
            let (reached_tx, reached_rx) = std::sync::mpsc::channel::<()>();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let release_rx = Mutex::new(release_rx);
            std::thread::scope(|scope| {
                let original = scope.spawn(|| {
                    let _hook =
                        super::super::super::session::test_hooks::set_before_key_use(move || {
                            reached_tx.send(()).unwrap();
                            release_rx.lock().unwrap().recv().unwrap();
                        });
                    handler.sign(&ctx, &req)
                });
                reached_rx.recv().unwrap();
                // The duplicate's client goes away while it waits: it detaches at once. (The
                // first poll is the check before the replay key, which it passes.)
                let polls = std::sync::atomic::AtomicUsize::new(0);
                let detached = handler.sign_with(
                    &ctx,
                    &req,
                    Instant::now() + Duration::from_secs(30),
                    &|| polls.fetch_add(1, Ordering::AcqRel) > 0,
                );
                assert_eq!(detached.unwrap_err().code, ErrorCode::Aborted);
                // A duplicate already cancelled when it arrives stops before the replay key.
                let cancelled = handler.sign_with(
                    &ctx,
                    &req,
                    Instant::now() + Duration::from_secs(30),
                    &|| true,
                );
                assert_eq!(cancelled.unwrap_err().code, ErrorCode::Aborted);
                // A duplicate whose deadline passes detaches too.
                let late = handler.sign_with(&ctx, &req, Instant::now(), &|| false);
                assert_eq!(late.unwrap_err().code, ErrorCode::Timeout);
                release_tx.send(()).unwrap();
                original.join().unwrap().expect("the original completes");
            });
            assert_eq!(f.key_provider.sign_calls(), 1);
        }

        #[test]
        fn a_failure_consumes_the_key_and_is_returned_to_the_duplicate() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let mut req = f.make_req();
            req.allow_credentials = vec![b64u_encode(&[9u8; 32])];
            let first = handler.sign(&ctx, &req).unwrap_err();
            let records_after_first = f.policy_records().len();
            let second = handler.sign(&ctx, &req).unwrap_err();
            assert_eq!(first, second, "the duplicate receives the same failure");
            // The duplicate is not re-evaluated: its only record is the served duplicate.
            let records = f.policy_records();
            assert_eq!(records.len(), records_after_first + 1);
            assert_eq!(records.last().unwrap().0, "policy.replay_served");
            // `allowCredentials` is not part of the replay key: the same action, RP, origin and
            // challenge without it is the same key, and gets the same failure without key use.
            let third = handler.sign(&ctx, &f.make_req()).unwrap_err();
            assert_eq!(third, first);
            assert_eq!(f.key_provider.sign_calls(), 0);
            // The failure ended before key use: the budget was given back (review M2).
            assert_eq!(ctx.session.operations_used(), 0);
        }

        #[test]
        fn same_challenge_with_another_rp_or_action_is_rejected_not_joined() {
            let f = two_rp_fixture();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            handler.sign(&ctx, &f.make_req()).expect("first use");

            let mut other_rp = f.make_req();
            other_rp.rp_id = "other.example".to_string();
            other_rp.origin = "https://other.example".to_string();
            assert_eq!(
                handler.sign(&ctx, &other_rp).unwrap_err().code,
                ErrorCode::Replayed
            );
            assert_eq!(f.reasons().last().unwrap(), "challenge_reused");

            // A registration on the same bearer session with the same challenge.
            let register_ctx = RegisterContext::new(f.profile_id.clone(), ctx.session.clone());
            let register_req = RegisterCredentialRequest {
                origin: "https://example.com".to_string(),
                top_origin: None,
                rp_id: "example.com".to_string(),
                challenge_b64u: f.make_req().challenge_b64u,
                user_id_b64u: b64u_encode(b"user"),
                user_name: "user".to_string(),
                user_display_name: None,
                rp_name: None,
                exclude_credentials: vec![],
                pub_key_cred_params: vec![-7],
                user_verification: true,
                cross_origin: false,
                extensions: vec![],
                attestation: None,
                timeout_ms: None,
                authenticator_attachment: None,
            };
            assert_eq!(
                f.register_handler()
                    .register(&register_ctx, &register_req)
                    .unwrap_err()
                    .code,
                ErrorCode::Replayed
            );
            assert_eq!(f.key_provider.sign_calls(), 1);
            assert_eq!(ctx.session.operations_used(), 1);
        }

        #[test]
        fn principal_digest_mismatch_is_denied_and_audited() {
            let f = AuditTestFixture::default_allow();
            let mut ctx = f.make_ctx();
            ctx.session = AgentSession::new(super::super::super::session::SessionBinding {
                profile_id: f.profile_id.clone(),
                principal_digest: [9u8; 32],
                revocation_epoch: f.policy_runtime.revocation_epoch(&f.profile_id),
                ttl: Duration::from_secs(600),
            });
            let err = f.make_handler().sign(&ctx, &f.make_req()).unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert_eq!(f.reasons(), vec!["principal_mismatch".to_string()]);
            assert_eq!(f.key_provider.sign_calls(), 0);
            assert_eq!(ctx.session.operations_used(), 0);
        }

        #[test]
        fn changed_reload_revokes_an_in_flight_operation_before_key_use() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let runtime = f.policy_runtime.clone();
            let changed = test_agent_config(AuditTestFixture::profile_config(&FixtureSpec::new(
                vec![allow_rule("example.com"), allow_rule("other.example")],
                vec!["example.com"],
            )));
            let _hook = super::super::super::session::test_hooks::set_before_key_use(move || {
                assert!(runtime.reload(&changed).unwrap().changed());
            });
            let err = handler.sign(&ctx, &f.make_req()).unwrap_err();
            assert_eq!(err.code, ErrorCode::Unauthorized);
            assert_eq!(
                f.key_provider.sign_calls(),
                0,
                "no key use after the reload"
            );
            // The reservation is followed by an audited terminal record.
            assert_eq!(
                f.policy_records(),
                vec![
                    ("policy.allow".to_string(), None),
                    (
                        "operation.terminal".to_string(),
                        Some("policy_revoked".into())
                    ),
                ]
            );
            // The bearer stays revoked.
            drop(_hook);
            let err = handler
                .sign(&ctx, &f.req_with_challenge(b"again"))
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Unauthorized);
        }

        #[test]
        fn unchanged_reload_keeps_sessions_and_in_flight_operations() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let runtime = f.policy_runtime.clone();
            let same = test_agent_config(AuditTestFixture::profile_config(&f.spec));
            let hook = super::super::super::session::test_hooks::set_before_key_use(move || {
                assert!(!runtime.reload(&same).unwrap().changed());
            });
            handler
                .sign(&ctx, &f.make_req())
                .expect("an unchanged reload revokes nothing");
            drop(hook);
            handler
                .sign(&ctx, &f.req_with_challenge(b"later"))
                .expect("the session survives an unchanged reload");
            assert_eq!(f.key_provider.sign_calls(), 2);
        }

        #[test]
        fn unsupported_extension_is_not_supported_and_claims_no_budget() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let mut req = f.make_req();
            req.extensions = vec!["prf".to_string()];
            assert_eq!(
                handler.sign(&ctx, &req).unwrap_err().code,
                ErrorCode::NotSupported
            );
            assert_eq!(f.reasons(), vec!["unsupported_option".to_string()]);
            assert_eq!(ctx.session.operations_used(), 0);
            // The browser's `remoteDesktopClientOverride` is stripped by the transport's parse; named
            // as an RP extension it is not supported.
            req.extensions = vec!["remoteDesktopClientOverride".to_string()];
            assert_eq!(
                handler.sign(&ctx, &req).unwrap_err().code,
                ErrorCode::NotSupported
            );
            // `appid` is supported.
            req.extensions = vec!["appid".to_string()];
            handler.sign(&ctx, &req).expect("supported extensions");
            assert_eq!(
                dom_exception_name(ErrorCode::NotSupported),
                "NotSupportedError"
            );
        }

        #[test]
        fn expired_session_is_denied_before_anything_else() {
            let f = AuditTestFixture::default_allow();
            let mut ctx = f.make_ctx();
            ctx.session = AgentSession::new(super::super::super::session::SessionBinding {
                profile_id: f.profile_id.clone(),
                principal_digest: [0u8; 32],
                revocation_epoch: f.policy_runtime.revocation_epoch(&f.profile_id),
                ttl: Duration::ZERO,
            });
            let err = f.make_handler().sign(&ctx, &f.make_req()).unwrap_err();
            assert_eq!(err.code, ErrorCode::Unauthorized);
            assert_eq!(f.reasons(), vec!["session_expired".to_string()]);
        }

        #[test]
        fn sign_path_follows_the_lock_order() {
            // Debug builds panic on any out-of-order acquisition (lock_order.rs). A successful
            // ceremony, a reload before key use and a revocation exercise every tracked lock of
            // the sign path; none may be left held.
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            handler.sign(&ctx, &f.make_req()).unwrap();
            assert!(super::super::super::lock_order::held_levels().is_empty());
            let runtime = f.policy_runtime.clone();
            let changed = test_agent_config(AuditTestFixture::profile_config(&FixtureSpec::new(
                vec![deny_rule("example.com")],
                vec!["example.com"],
            )));
            let hook = super::super::super::session::test_hooks::set_before_key_use(move || {
                runtime.reload(&changed).unwrap();
            });
            assert!(handler.sign(&ctx, &f.req_with_challenge(b"x")).is_err());
            drop(hook);
            assert!(super::super::super::lock_order::held_levels().is_empty());
        }

        /// Review M-f: with no pins the sign path reads only the target RP's credentials. A
        /// whole-store walk would decrypt every unrelated credential (`pass`) or unseal it (TPM)
        /// under the human operation and storage locks.
        #[test]
        fn sign_path_reads_only_the_target_rps_credentials() {
            let f = AuditTestFixture::default_allow();
            let storage = get_write_counting_storage(&f.storage);
            for (index, rp) in ["other.example", "third.example", "fourth.example"]
                .iter()
                .enumerate()
            {
                for extra in 0..2u8 {
                    storage.add_cred(soft_fido2::Credential {
                        id: vec![0xC0 + index as u8, extra, 7],
                        rp: RelyingParty::new((*rp).into()),
                        user: User::new(vec![extra]),
                        sign_count: 0,
                        alg: -7,
                        key: SoftwareCredentialKeyProvider.generate(-7).unwrap().key,
                        created: 1,
                        discoverable: true,
                        backup_state: CredentialBackupState::NotEligible,
                        extensions: soft_fido2::Extensions::default(),
                    });
                }
            }
            assert!(storage.count_credentials() >= 7);
            storage.clear_iterated();

            f.make_handler().sign(&f.make_ctx(), &f.make_req()).unwrap();

            let read = storage.iterated_rps();
            assert!(!read.is_empty(), "the target RP's credentials are read");
            assert!(
                read.iter().all(|rp| rp == "example.com"),
                "only the target RP's credentials may be iterated, got {read:?}"
            );
            assert_eq!(f.key_provider.sign_calls(), 1);
        }

        // --- P5 review: H1, M1, M2, L3 and negatives ---

        /// Signals that activation was reached, then waits for the release.
        type ActivationGate = (
            Mutex<std::sync::mpsc::Sender<()>>,
            Mutex<std::sync::mpsc::Receiver<()>>,
        );

        /// A lease activation that records calls and can be made to block or fail.
        struct TestActivation {
            calls: std::sync::atomic::AtomicUsize,
            fail: bool,
            gate: Option<ActivationGate>,
        }

        impl LeaseActivation for TestActivation {
            fn activate(&self) -> Result<(), String> {
                self.calls.fetch_add(1, Ordering::AcqRel);
                if let Some((reached, release)) = &self.gate {
                    reached.lock().unwrap().send(()).unwrap();
                    release.lock().unwrap().recv().unwrap();
                }
                if self.fail {
                    Err("lease gone".to_string())
                } else {
                    Ok(())
                }
            }
        }

        #[test]
        fn lease_activation_runs_after_the_operation_lock_is_released() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let (reached_tx, reached_rx) = std::sync::mpsc::channel::<()>();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let activation = Arc::new(TestActivation {
                calls: std::sync::atomic::AtomicUsize::new(0),
                fail: false,
                gate: Some((Mutex::new(reached_tx), Mutex::new(release_rx))),
            });
            let mut ctx = f.make_ctx();
            ctx.lease_activation = Some(activation.clone());
            std::thread::scope(|scope| {
                let signer = scope.spawn(|| handler.sign(&ctx, &f.make_req()));
                // The slow browser-manager holder (the activation) is now blocking the ceremony.
                reached_rx.recv().unwrap();
                // A human CTAP operation gets the operation lock at once.
                let started = Instant::now();
                let human = crate::lock_operation(&f.operation_lock);
                assert!(started.elapsed() < Duration::from_secs(1));
                drop(human);
                assert!(!signer.is_finished(), "no assertion before activation");
                release_tx.send(()).unwrap();
                signer.join().unwrap().expect("signed after activation");
            });
            assert_eq!(activation.calls.load(Ordering::Acquire), 1);
        }

        #[test]
        fn failed_lease_activation_withholds_the_assertion() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let mut ctx = f.make_ctx();
            ctx.lease_activation = Some(Arc::new(TestActivation {
                calls: std::sync::atomic::AtomicUsize::new(0),
                fail: true,
                gate: None,
            }));
            let err = handler.sign(&ctx, &f.make_req()).unwrap_err();
            assert_eq!(err.code, ErrorCode::Internal);
            assert_eq!(f.reasons().last().unwrap(), "lease_activation_failed");
            // The key was used, so the operation counts; a duplicate gets the same failure.
            assert_eq!(ctx.session.operations_used(), 1);
            assert_eq!(handler.sign(&ctx, &f.make_req()).unwrap_err(), err);
        }

        #[test]
        fn sign_path_with_the_real_lease_activation_follows_the_lock_order() {
            // `BrowserLeaseActivation` takes the real (tracked) browser manager after the
            // operation lock is released. Here the lease does not exist, so activation fails
            // and the assertion is withheld; the lock-order checker must not fire.
            let f = AuditTestFixture::default_allow();
            let manager = Arc::new(Mutex::new(
                super::super::super::browser::BrowserProcessManager::new(f.clock.clone()),
            ));
            let mut ctx = f.make_ctx();
            ctx.lease_activation = Some(BrowserLeaseActivation::new(
                manager,
                passless_core::agent::BrowserLeaseId::new(),
                Duration::from_secs(60),
            ));
            let err = f.make_handler().sign(&ctx, &f.make_req()).unwrap_err();
            assert_eq!(err.code, ErrorCode::Internal);
            assert!(super::super::super::lock_order::held_levels().is_empty());
        }

        /// The configuration of the fixture, and another profile with the rules `other`.
        fn with_another_profile(other: AgentRpRule) -> passless_core::agent::AgentConfig {
            let profile = |rule| {
                let spec = FixtureSpec::new(vec![rule], vec!["example.com"]);
                AuditTestFixture::profile_config(&spec)
            };
            let mut config = test_agent_config(profile(allow_rule("example.com")));
            config.profiles.insert("other".to_string(), profile(other));
            config
        }

        /// A change of another profile, between the first checks and the use of the key, does not
        /// matter; one of this profile does.
        #[test]
        fn a_reload_right_before_key_use_counts_for_its_own_profile_only() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let runtime = f.policy_runtime.clone();
            let next = with_another_profile(allow_rule("example.com"));
            let hook = super::super::super::session::test_hooks::set_before_key_use(move || {
                let changed = runtime.reload(&next).unwrap().changed_profiles;
                assert_eq!(changed, [ProfileId::new("other").unwrap()]);
            });
            handler.sign(&ctx, &f.make_req()).unwrap();
            drop(hook);

            let runtime = f.policy_runtime.clone();
            let mut next = with_another_profile(allow_rule("example.com"));
            let own = next.profiles.get_mut(f.profile_id.as_str()).unwrap();
            own.max_operations += 1;
            let hook = super::super::super::session::test_hooks::set_before_key_use(move || {
                runtime.reload(&next).unwrap();
            });
            let err = handler
                .sign(&ctx, &f.req_with_challenge(b"second"))
                .unwrap_err();
            drop(hook);
            assert_eq!(err.code, ErrorCode::Unauthorized);
            assert_eq!(f.key_provider.sign_calls(), 1);
        }

        #[test]
        fn a_revocation_after_the_recheck_waits_for_key_use_and_then_holds() {
            let f = AuditTestFixture::default_allow();
            let denied = test_agent_config(AuditTestFixture::profile_config(&FixtureSpec::new(
                vec![deny_rule("example.com")],
                vec!["example.com"],
            )));
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let (reached_tx, reached_rx) = std::sync::mpsc::channel::<()>();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let reached_tx = Mutex::new(reached_tx);
            let release_rx = Mutex::new(release_rx);
            let hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                reached_tx.lock().unwrap().send(()).unwrap();
                release_rx.lock().unwrap().recv().unwrap();
            });
            f.key_provider.set_on_sign(Some(hook));
            std::thread::scope(|scope| {
                let signer = scope.spawn(|| handler.sign(&ctx, &f.make_req()));
                // The signer is inside key use, past its re-check.
                reached_rx.recv().unwrap();
                let session_revoke = scope.spawn(|| ctx.session.revoke());
                let epoch_bump =
                    scope.spawn(|| f.policy_runtime.bump_revocation_epoch(&f.profile_id));
                let reload = scope.spawn(|| f.policy_runtime.reload(&denied).unwrap());
                std::thread::sleep(Duration::from_millis(200));
                assert!(!session_revoke.is_finished(), "revoke waits for key use");
                assert!(!epoch_bump.is_finished(), "an epoch bump waits for key use");
                assert!(!reload.is_finished(), "a reload waits for key use");
                release_tx.send(()).unwrap();
                signer
                    .join()
                    .unwrap()
                    .expect("the signature that was past its re-check");
                session_revoke.join().unwrap();
                epoch_bump.join().unwrap();
                assert!(reload.join().unwrap().changed());
            });
            f.key_provider.set_on_sign(None);
            // Once revoke has returned, no later key use by this session.
            let err = handler
                .sign(&ctx, &f.req_with_challenge(b"after"))
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Unauthorized);
            assert_eq!(f.key_provider.sign_calls(), 1);
        }

        #[test]
        fn failures_before_key_use_never_exhaust_the_budget() {
            let mut f = AuditTestFixture::default_allow();
            f.set_budget(2);
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            for i in 0..6u8 {
                let mut req = f.req_with_challenge(&[b'g', i]);
                req.allow_credentials = vec![b64u_encode(&[0xEE; 32])];
                assert_eq!(
                    handler.sign(&ctx, &req).unwrap_err().code,
                    ErrorCode::Forbidden
                );
            }
            assert_eq!(ctx.session.operations_used(), 0);
            handler
                .sign(&ctx, &f.req_with_challenge(b"ok1"))
                .expect("budget intact");
            handler
                .sign(&ctx, &f.req_with_challenge(b"ok2"))
                .expect("budget intact");
            assert_eq!(f.key_provider.sign_calls(), 2);
        }

        #[test]
        fn a_completed_duplicate_is_not_served_to_a_revoked_session() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            handler.sign(&ctx, &f.make_req()).unwrap();
            ctx.session.revoke();
            let err = handler.sign(&ctx, &f.make_req()).unwrap_err();
            assert_eq!(err.code, ErrorCode::Unauthorized);
        }

        #[test]
        fn a_joined_duplicate_of_a_revoked_session_gets_no_signature() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let req = f.make_req();
            let (reached_tx, reached_rx) = std::sync::mpsc::channel::<()>();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let release_rx = Mutex::new(release_rx);
            std::thread::scope(|scope| {
                let original = scope.spawn(|| {
                    let _hook =
                        super::super::super::session::test_hooks::set_before_key_use(move || {
                            reached_tx.send(()).unwrap();
                            release_rx.lock().unwrap().recv().unwrap();
                        });
                    handler.sign(&ctx, &req)
                });
                reached_rx.recv().unwrap();
                let (joined_tx, joined_rx) = std::sync::mpsc::channel::<()>();
                let duplicate = scope.spawn(|| {
                    let _join = super::super::super::session::test_hooks::set_on_join(move || {
                        joined_tx.send(()).unwrap();
                    });
                    handler.sign(&ctx, &req)
                });
                joined_rx.recv().unwrap();
                ctx.session.revoke();
                release_tx.send(()).unwrap();
                assert_eq!(
                    original.join().unwrap().unwrap_err().code,
                    ErrorCode::Unauthorized
                );
                assert_eq!(
                    duplicate.join().unwrap().unwrap_err().code,
                    ErrorCode::Unauthorized
                );
            });
            assert_eq!(f.key_provider.sign_calls(), 0);
        }

        #[test]
        fn an_origin_spelled_differently_with_the_same_challenge_is_rejected() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            handler.sign(&ctx, &f.make_req()).unwrap();
            let mut variant = f.make_req();
            variant.origin = "https://EXAMPLE.com".to_string();
            assert_eq!(
                handler.sign(&ctx, &variant).unwrap_err().code,
                ErrorCode::Replayed
            );
            assert_eq!(f.reasons().last().unwrap(), "challenge_reused");
            assert_eq!(f.key_provider.sign_calls(), 1);
        }

        // --- P7: escalation (ADR 0014 section 8) ---

        fn escalation_fixture() -> AuditTestFixture {
            let mut spec = FixtureSpec::new(vec![request_rule("example.com")], vec!["example.com"]);
            spec.escalation = true;
            AuditTestFixture::from_spec(spec)
        }

        type SignResult = Result<PrincipalResponse, ProtocolError>;

        /// Sign on a thread (the ceremony parks until the test decides the prompt).
        fn sign_on_thread(
            f: &AuditTestFixture,
            ctx: &SignContext,
            req: SignAssertionRequest,
        ) -> std::thread::JoinHandle<SignResult> {
            let handler = f.make_handler();
            let ctx = ctx.clone();
            std::thread::spawn(move || handler.sign(&ctx, &req))
        }

        fn kinds(f: &AuditTestFixture) -> Vec<String> {
            read_audit_events(&f.audit_dir)
                .iter()
                .filter_map(|e| e["kind"].as_str().map(str::to_string))
                .filter(|k| k.starts_with("escalation.") || k.starts_with("granted_rule."))
                .collect()
        }

        fn granted(f: &AuditTestFixture) -> usize {
            f.store
                .profile(&f.profile_id)
                .map_or(0, |grants| grants.rules().len())
        }

        #[test]
        fn approved_escalation_persists_the_grant_and_signs_once() {
            let f = escalation_fixture();
            let ctx = f.make_ctx();
            let ceremony = sign_on_thread(&f, &ctx, f.make_req());
            f.prompter.wait_shown(1);
            // The prompt carries only daemon-derived fields.
            let fields = f.prompter.last_fields();
            assert_eq!(fields.rp_id, "example.com");
            assert_eq!(fields.origin.as_deref(), Some("https://example.com"));
            assert_eq!(fields.profile, "test-profile");
            f.prompter.decide(PromptEvent::Approved);
            ceremony.join().unwrap().expect("approved ceremony signs");
            assert_eq!(f.key_provider.sign_calls(), 1);
            assert_eq!(ctx.session.operations_used(), 1, "one budget claim");
            assert_eq!(granted(&f), 1);
            assert_eq!(
                kinds(&f),
                vec![
                    "escalation.requested",
                    "escalation.approved",
                    "granted_rule.add"
                ]
            );
            assert_eq!(f.policy_records(), vec![("policy.allow".to_string(), None)]);

            // The grant now upgrades `request` to `allow`: no further prompt.
            f.make_handler()
                .sign(&ctx, &f.req_with_challenge(b"second"))
                .expect("granted allow");
            assert_eq!(f.prompter.shown(), 1);
            assert_eq!(f.key_provider.sign_calls(), 2);
        }

        #[test]
        fn no_budget_is_claimed_unless_the_escalation_is_approved() {
            // Denied.
            let f = escalation_fixture();
            let ctx = f.make_ctx();
            let ceremony = sign_on_thread(&f, &ctx, f.make_req());
            f.prompter.wait_shown(1);
            f.prompter.decide(PromptEvent::Denied(
                crate::agent::audit_events::EscalationDenyCause::User,
            ));
            let err = ceremony.join().unwrap().unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert_eq!(ctx.session.operations_used(), 0);
            assert_eq!(f.key_provider.sign_calls(), 0);
            assert_eq!(granted(&f), 0);
            assert_eq!(f.reasons(), vec!["escalation_denied"]);

            // Timed out: the ceremony deadline passes while parked.
            let f = escalation_fixture();
            let ctx = f.make_ctx();
            let handler = f.make_handler();
            let err = handler
                .sign_with(
                    &ctx,
                    &f.make_req(),
                    Instant::now() + Duration::from_millis(300),
                    &|| false,
                )
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Timeout);
            assert_eq!(ctx.session.operations_used(), 0);
            assert_eq!(f.reasons(), vec!["escalation_expired"]);
            assert!(kinds(&f).contains(&"escalation.expired".to_string()));

            // Aborted by the browser well before the deadline.
            let f = escalation_fixture();
            let ctx = f.make_ctx();
            let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let ceremony = {
                let handler = f.make_handler();
                let ctx = ctx.clone();
                let req = f.make_req();
                let cancel = cancel.clone();
                std::thread::spawn(move || {
                    handler.sign_with(
                        &ctx,
                        &req,
                        Instant::now() + Duration::from_secs(60),
                        &|| cancel.load(Ordering::Acquire),
                    )
                })
            };
            f.prompter.wait_shown(1);
            cancel.store(true, Ordering::Release);
            assert_eq!(
                ceremony.join().unwrap().unwrap_err().code,
                ErrorCode::Aborted
            );
            assert_eq!(ctx.session.operations_used(), 0);
            assert_eq!(f.prompter.withdrawn(), 1, "the prompt is withdrawn");
            // The replay key stays consumed with the abort's outcome.
            assert_eq!(
                f.make_handler().sign(&ctx, &f.make_req()).unwrap_err().code,
                ErrorCode::Aborted
            );
            assert_eq!(f.prompter.shown(), 1);
        }

        #[test]
        fn a_replay_duplicate_joins_the_pending_escalation() {
            let f = escalation_fixture();
            let ctx = f.make_ctx();
            let joined = Arc::new(std::sync::Barrier::new(2));
            let original = sign_on_thread(&f, &ctx, f.make_req());
            f.prompter.wait_shown(1);
            let duplicate = {
                let handler = f.make_handler();
                let ctx = ctx.clone();
                let req = f.make_req();
                let joined = joined.clone();
                std::thread::spawn(move || {
                    let _hook = super::super::super::session::test_hooks::set_on_join(move || {
                        joined.wait();
                    });
                    handler.sign(&ctx, &req)
                })
            };
            joined.wait();
            f.prompter.decide(PromptEvent::Approved);
            let first = original.join().unwrap().expect("original signs");
            let second = duplicate
                .join()
                .unwrap()
                .expect("duplicate gets the outcome");
            assert_eq!(signature_of(&Ok(first)), signature_of(&Ok(second)));
            assert_eq!(f.prompter.shown(), 1, "one prompt");
            assert_eq!(f.key_provider.sign_calls(), 1, "signed once");
            assert_eq!(ctx.session.operations_used(), 1);
            assert_eq!(
                kinds(&f)
                    .iter()
                    .filter(|k| *k == "escalation.requested")
                    .count(),
                1
            );
        }

        #[test]
        fn a_reload_cancels_the_waiter() {
            let f = escalation_fixture();
            let ctx = f.make_ctx();
            let ceremony = sign_on_thread(&f, &ctx, f.make_req());
            f.prompter.wait_shown(1);
            // What `handle_reload_policy` does for a changed reload.
            f.escalation.cancel_profile(&f.profile_id);
            let err = ceremony.join().unwrap().unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert_eq!(f.reasons(), vec!["policy_revoked"]);
            assert_eq!(f.prompter.withdrawn(), 1);
            assert_eq!(ctx.session.operations_used(), 0);
            assert_eq!(f.key_provider.sign_calls(), 0);
            assert!(kinds(&f).contains(&"escalation.revoked".to_string()));
            assert_eq!(granted(&f), 0);

            // A changed reload also invalidates the waiting session on its own.
            let mut f = escalation_fixture();
            let ctx = f.make_ctx();
            let ceremony = sign_on_thread(&f, &ctx, f.make_req());
            f.prompter.wait_shown(1);
            f.reload_rules(vec![
                request_rule("example.com"),
                allow_rule("other.example"),
            ]);
            let err = ceremony.join().unwrap().unwrap_err();
            assert_eq!(err.code, ErrorCode::Unauthorized);
            assert_eq!(f.reasons(), vec!["policy_revoked"]);
            assert_eq!(f.key_provider.sign_calls(), 0);
        }

        #[test]
        fn session_expiry_while_parked_is_session_expired_and_sets_no_cooldown() {
            let f = escalation_fixture();
            let mut ctx = f.make_ctx();
            ctx.session = AgentSession::new(super::super::super::session::SessionBinding {
                profile_id: f.profile_id.clone(),
                principal_digest: [0u8; 32],
                revocation_epoch: f.policy_runtime.revocation_epoch(&f.profile_id),
                ttl: Duration::from_secs(600),
            });
            let ceremony = sign_on_thread(&f, &ctx, f.make_req());
            // The session expires only once the ceremony is parked on its shown prompt.
            f.prompter.wait_shown(1);
            ctx.session.expire_now();
            let err = ceremony.join().unwrap().unwrap_err();
            // The session expired: not a timeout (`escalation_expired`, which starts a cooldown).
            assert_eq!(err.code, ErrorCode::Unauthorized);
            assert_eq!(f.reasons(), vec!["session_expired".to_string()]);
            assert_eq!(ctx.session.operations_used(), 0);
            // No cooldown: a new session asks the same question and is prompted again.
            let fresh = f.make_ctx();
            let second = sign_on_thread(&f, &fresh, f.req_with_challenge(b"after-expiry"));
            f.prompter.wait_shown(2);
            f.prompter.decide(PromptEvent::Approved);
            second
                .join()
                .unwrap()
                .expect("the new session is prompted and signs");
        }

        #[test]
        fn a_revoked_sign_bearer_is_remembered_and_its_late_use_is_audited_boundedly() {
            let f = AuditTestFixture::default_allow();
            let registry = SignContextRegistry::new();
            let ctx = f.make_ctx();
            let token = generate_bearer_token().unwrap();
            registry
                .register_pending(token.clone(), ctx.clone(), Arc::new(f.make_handler()))
                .unwrap();
            registry
                .bind_lease(&token, "lease-sign".to_string())
                .unwrap();
            assert_eq!(registry.revoke_stale_sessions(&f.policy_runtime).revoked, 0);
            assert!(registry.lookup_revoked_sign(&token).is_none());

            f.policy_runtime.bump_revocation_epoch(&f.profile_id);
            let stale = registry.revoke_stale_sessions(&f.policy_runtime);
            assert_eq!(stale.revoked, 1);
            assert_eq!(stale.lease_ids, vec!["lease-sign".to_string()]);
            assert!(registry.lookup_bound(&token).is_none());

            let revoked = registry.lookup_revoked_sign(&token).expect("remembered");
            let full = crate::agent::refusal_ledger::FULL_RECORDS_PER_WINDOW as usize;
            for _ in 0..full + 4 {
                revoked.refuse(Some(" Example.COM "));
            }
            let reasons = f.reasons();
            assert_eq!(reasons.len(), full, "{reasons:?}");
            assert!(reasons.iter().all(|r| r == "bearer_revoked"));
            let metrics = f.audit_gate.metrics().snapshot();
            let sign_ins = &metrics.ceremonies[&CeremonyAction::Authenticate];
            assert_eq!(
                sign_ins[&OperationResult::Revoked],
                full as u64 + 4,
                "all count"
            );
            // The four refusals past the bound are counted, not lost: the count is written when
            // the session's ledger is flushed (at the latest when the session is dropped).
            ctx.session.refusals().flush();
            let summaries: Vec<_> = read_audit_events(&f.audit_dir)
                .into_iter()
                .filter(|e| e["kind"] == "policy.deny" && !e["suppressed"].is_null())
                .collect();
            assert_eq!(summaries.len(), 1, "{summaries:?}");
            assert_eq!(summaries[0]["suppressed"], 4);
            assert_eq!(summaries[0]["reason"], "bearer_revoked");
            assert_eq!(summaries[0]["rp_id"], "example.com");
            let events = read_audit_events(&f.audit_dir);
            let deny = find_policy_events(&events);
            assert_eq!(deny[0]["action"], "authenticate");
            assert_eq!(deny[0]["rp_id"], "example.com");
        }

        /// Review L5: late refusals counted after the revocation's flush are written by the
        /// registry's sweep once their window ends, without another refusal.
        #[test]
        fn the_sweep_writes_the_pending_count_of_a_revoked_bearer_without_a_further_refusal() {
            let f = AuditTestFixture::default_allow();
            let registry = SignContextRegistry::new();
            let ctx = f.make_ctx();
            let token = generate_bearer_token().unwrap();
            registry
                .register_pending(token.clone(), ctx.clone(), Arc::new(f.make_handler()))
                .unwrap();
            registry
                .bind_lease(&token, "lease-sign".to_string())
                .unwrap();
            f.policy_runtime.bump_revocation_epoch(&f.profile_id);
            registry.revoke_stale_sessions(&f.policy_runtime);
            let revoked = registry.lookup_revoked_sign(&token).expect("remembered");

            let full = crate::agent::refusal_ledger::FULL_RECORDS_PER_WINDOW as usize;
            for _ in 0..full + 4 {
                revoked.refuse(Some("example.com"));
            }
            let suppressed = |f: &AuditTestFixture| -> Vec<serde_json::Value> {
                read_audit_events(&f.audit_dir)
                    .into_iter()
                    .filter(|e| e["kind"] == "policy.deny" && !e["suppressed"].is_null())
                    .collect()
            };
            assert!(suppressed(&f).is_empty(), "counted, not yet written");

            // Inside the window the sweep writes nothing.
            registry.flush_due_revoked_refusals_at(Instant::now());
            assert!(suppressed(&f).is_empty());

            // Once the window has ended the summary is written, and only once.
            let after = Instant::now() + crate::agent::refusal_ledger::REFUSAL_WINDOW;
            registry.flush_due_revoked_refusals_at(after);
            registry.flush_due_revoked_refusals_at(after + Duration::from_secs(60));
            let written = suppressed(&f);
            assert_eq!(written.len(), 1, "{written:?}");
            assert_eq!(written[0]["suppressed"], 4);
            assert_eq!(written[0]["reason"], "bearer_revoked");
        }

        #[test]
        fn a_grants_clear_cancels_the_waiting_escalation() {
            // What `handle_clear_granted_rules` does: clear the store, then cancel the profile's
            // escalations, so an approval in flight cannot persist a grant after the clear.
            let f = escalation_fixture();
            let ctx = f.make_ctx();
            let ceremony = sign_on_thread(&f, &ctx, f.make_req());
            f.prompter.wait_shown(1);
            let outcome = crate::agent::runtime::clear_granted_rules(
                &f.store,
                &f.policy_runtime,
                &f.escalation,
                &f.audit_gate,
                &f.profile_id,
            )
            .expect("clear succeeds on an empty store");
            assert_eq!(outcome.revoked, 0);
            let err = ceremony.join().unwrap().unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert_eq!(f.reasons(), vec!["policy_revoked"]);
            assert_eq!(f.prompter.withdrawn(), 1);
            assert!(kinds(&f).contains(&"escalation.revoked".to_string()));
            assert_eq!(granted(&f), 0);
            assert_eq!(f.key_provider.sign_calls(), 0);
        }

        #[test]
        fn a_grants_revoke_cancels_the_waiting_escalation_for_that_rp() {
            // Review L2. What `handle_revoke_granted_rule` does: revoke the RP's grant, then cancel
            // the RP's escalations, so an approval in flight cannot persist the grant again. The
            // store holds no grant yet (the approval has not written it): the revoke reports
            // nothing to revoke, and the escalation is cancelled all the same.
            let f = escalation_fixture();
            let ctx = f.make_ctx();
            let ceremony = sign_on_thread(&f, &ctx, f.make_req());
            f.prompter.wait_shown(1);
            let revoked = crate::agent::runtime::revoke_granted_rule(
                &f.store,
                &f.policy_runtime,
                &f.escalation,
                &f.audit_gate,
                &f.profile_id,
                "example.com",
                crate::agent::granted_rules::GrantedAction::Authenticate,
            );
            assert_eq!(revoked.unwrap_err().code, ErrorCode::NotFound);
            let err = ceremony.join().unwrap().unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert_eq!(f.reasons(), vec!["policy_revoked"]);
            assert_eq!(f.prompter.withdrawn(), 1);
            assert!(kinds(&f).contains(&"escalation.revoked".to_string()));
            assert_eq!(granted(&f), 0);
            assert_eq!(f.key_provider.sign_calls(), 0);
        }

        #[test]
        fn an_approval_after_the_store_revoke_and_before_its_cancel_persists_nothing() {
            // Review M-d, with the real store: `grants revoke` has revoked the store but its
            // `cancel_rp` has not run when the human approves. The approval's grant write is
            // refused (the RP's revocation generation moved), so the ceremony is not signed and
            // no grant survives.
            let f = escalation_fixture();
            let ctx = f.make_ctx();
            let ceremony = sign_on_thread(&f, &ctx, f.make_req());
            f.prompter.wait_shown(1);
            assert_eq!(
                f.store.revoke(
                    &f.policy_runtime,
                    &f.profile_id,
                    "example.com",
                    crate::agent::granted_rules::GrantedAction::Authenticate,
                ),
                Err(crate::agent::granted_rules::GrantStoreError::NotFound)
            );
            f.prompter.decide(PromptEvent::Approved);
            let err = ceremony.join().unwrap().unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert_eq!(granted(&f), 0);
            assert_eq!(f.key_provider.sign_calls(), 0);
            assert!(kinds(&f).contains(&"escalation.revoked".to_string()));
        }

        #[test]
        fn an_added_grant_bumps_only_the_grant_epoch() {
            let f = escalation_fixture();
            let ctx = f.make_ctx();
            let revocation = f.policy_runtime.revocation_epoch(&f.profile_id);
            let grant_epoch = f.policy_runtime.grant_epoch();
            let ceremony = sign_on_thread(&f, &ctx, f.make_req());
            f.prompter.approve(1);
            ceremony.join().unwrap().unwrap();
            assert_eq!(f.policy_runtime.grant_epoch(), grant_epoch + 1);
            assert_eq!(f.policy_runtime.revocation_epoch(&f.profile_id), revocation);
            // Active sessions stay valid.
            assert!(ctx.session.check(&f.policy_runtime).is_ok());
        }

        #[test]
        fn a_grant_is_inert_once_its_rule_is_removed() {
            let mut f = escalation_fixture();
            let ceremony = sign_on_thread(&f, &f.make_ctx(), f.make_req());
            f.prompter.approve(1);
            ceremony.join().unwrap().unwrap();
            assert_eq!(granted(&f), 1);

            // The rule is gone: the grant stays stored but permits nothing (ADR 0014 section
            // 6.2), and nothing is prompted.
            f.reload_rules(vec![]);
            let err = f
                .make_handler()
                .sign(&f.make_ctx(), &f.req_with_challenge(b"after removal"))
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert_eq!(f.reasons().last().unwrap(), "action_not_allowed");
            f.reload_rules(vec![deny_rule("example.com")]);
            assert!(
                f.make_handler()
                    .sign(&f.make_ctx(), &f.req_with_challenge(b"after deny"))
                    .is_err()
            );
            assert_eq!(granted(&f), 1);
            assert_eq!(f.prompter.shown(), 1);
            assert_eq!(f.key_provider.sign_calls(), 1);

            // Restoring the `request` rule revives it without a prompt.
            f.reload_rules(vec![request_rule("example.com")]);
            f.make_handler()
                .sign(&f.make_ctx(), &f.req_with_challenge(b"restored"))
                .expect("the stored grant applies again");
            assert_eq!(f.prompter.shown(), 1);
        }

        #[test]
        fn automatic_interaction_mode_does_not_affect_escalation() {
            // `PASSLESS_INTERACTION_MODE=automatic` auto-approves the human path's prompts only;
            // an escalation still prompts and a deny is still a deny (ADR 0014 section 7, E2E-44).
            // SAFETY: only this test sets the variable; nothing else in the test binary reads it
            // concurrently (the human notification path is never exercised by unit tests).
            unsafe { std::env::set_var("PASSLESS_INTERACTION_MODE", "automatic") };
            let f = escalation_fixture();
            let ctx = f.make_ctx();
            let ceremony = sign_on_thread(&f, &ctx, f.make_req());
            f.prompter.wait_shown(1);
            f.prompter.decide(PromptEvent::Denied(
                crate::agent::audit_events::EscalationDenyCause::User,
            ));
            let result = ceremony.join().unwrap();
            unsafe { std::env::remove_var("PASSLESS_INTERACTION_MODE") };
            assert_eq!(result.unwrap_err().code, ErrorCode::Forbidden);
            assert_eq!(f.prompter.shown(), 1, "prompted, never auto-approved");
            assert_eq!(f.key_provider.sign_calls(), 0);
            assert_eq!(granted(&f), 0);
        }

        #[test]
        fn registration_grant_credentials_join_the_configured_pins() {
            // The profile pins the stored credential 1; credential B exists but is not pinned.
            // A registration grant for B adds it to the pinned set (ADR 0014 section 8.3).
            let f = escalation_fixture();
            let id_b = vec![0xB2u8; 32];
            get_write_counting_storage(&f.storage).add_cred(soft_fido2::Credential {
                id: id_b.clone(),
                rp: RelyingParty::new("example.com".into()),
                user: User::new(vec![9]),
                sign_count: 0,
                alg: -7,
                key: SoftwareCredentialKeyProvider.generate(-7).unwrap().key,
                created: 5,
                discoverable: true,
                backup_state: CredentialBackupState::NotEligible,
                extensions: soft_fido2::Extensions::default(),
            });
            let mut req = f.make_req();
            req.allow_credentials = vec![b64u_encode(&id_b)];

            // An escalation grant for the RP alone does not widen the pins.
            f.store
                .add(
                    &f.policy_runtime,
                    &f.profile_id,
                    crate::agent::granted_rules::GrantedRule::new(
                        "example.com",
                        crate::agent::granted_rules::GrantKind::Escalation,
                        "esc-1",
                        "https://example.com",
                        crate::agent::granted_rules::PermittingRule::Exact,
                        None,
                    ),
                    64,
                )
                .unwrap();
            assert_eq!(
                f.make_handler().sign(&f.make_ctx(), &req).unwrap_err().code,
                ErrorCode::Forbidden
            );
            assert_eq!(f.reasons(), vec!["allow_credentials_mismatch"]);

            f.store
                .add(
                    &f.policy_runtime,
                    &f.profile_id,
                    crate::agent::granted_rules::GrantedRule::new(
                        "example.com",
                        crate::agent::granted_rules::GrantKind::Registration,
                        "esc-2",
                        "https://example.com",
                        crate::agent::granted_rules::PermittingRule::Exact,
                        Some(cred_ref_of(&id_b)),
                    ),
                    64,
                )
                .unwrap();
            let mut req = f.req_with_challenge(b"pinned");
            req.allow_credentials = vec![b64u_encode(&id_b)];
            assert_eq!(
                signed_credential(f.make_handler().sign(&f.make_ctx(), &req)),
                id_b,
                "the registration grant's credential is in the pinned set"
            );
            assert_eq!(f.prompter.shown(), 0);
        }

        #[test]
        fn the_human_operation_lock_is_free_while_a_waiter_is_parked() {
            // LOCKING.md rule 3: a parked escalation waiter holds no lock, so the human CTAP path
            // (which takes the shared operation lock) runs while it waits. The debug lock-order
            // checks run on both threads.
            let f = escalation_fixture();
            let ctx = f.make_ctx();
            let ceremony = sign_on_thread(&f, &ctx, f.make_req());
            f.prompter.wait_shown(1);
            {
                let _human = lock_order::lock(&f.operation_lock, LockLevel::Operation);
                let _storage = lock_order::lock(&f.storage, LockLevel::Storage);
                assert!(!ceremony.is_finished());
            }
            assert!(lock_order::held_levels().is_empty());
            f.prompter.decide(PromptEvent::Approved);
            ceremony.join().unwrap().expect("signs after approval");
        }

        // --- operation records and terminal records (ADR 0014 section 12) ---

        fn records_of_kind<'a>(
            events: &'a [serde_json::Value],
            kind: &str,
        ) -> Vec<&'a serde_json::Value> {
            events.iter().filter(|e| e["kind"] == kind).collect()
        }

        /// Every reservation (`policy.allow`) is closed by exactly one `operation.terminal` record
        /// with the same request ID, written after it. Returns the terminal records.
        fn assert_one_terminal_per_reservation(
            events: &[serde_json::Value],
        ) -> Vec<&serde_json::Value> {
            let allows = records_of_kind(events, "policy.allow");
            let terminals = records_of_kind(events, "operation.terminal");
            assert_eq!(allows.len(), terminals.len(), "{events:#?}");
            for allow in &allows {
                let request_id = &allow["request_id"];
                assert!(
                    request_id.is_string(),
                    "a reservation carries its request ID"
                );
                let closing = terminals
                    .iter()
                    .filter(|t| t["request_id"] == *request_id)
                    .count();
                assert_eq!(closing, 1, "exactly one terminal record for {request_id}");
            }
            terminals
        }

        fn test_deployment() -> AuditDeployment {
            AuditDeployment {
                mode: Some("same-user".to_string()),
                principal_relationship: Some("shared-uid".to_string()),
                backend: Some("local".to_string()),
                key_provider: Some("software".to_string()),
            }
        }

        #[test]
        fn a_successful_sign_is_one_reservation_and_one_terminal_record_with_every_field() {
            let mut f = AuditTestFixture::default_allow();
            // A real counter, so counter_before and counter_after differ.
            f.security_config.constant_signature_counter = false;
            let mut handler = f.make_handler();
            handler.audit_deployment = test_deployment();
            handler.sign(&f.make_ctx(), &f.make_req()).unwrap();
            let events = read_audit_events(&f.audit_dir);
            let terminals = assert_one_terminal_per_reservation(&events);
            let allow = records_of_kind(&events, "policy.allow")[0];
            let terminal = terminals[0];
            let credential = serde_json::to_value(cred_ref_of(&[1u8; 32])).unwrap();
            for record in [allow, terminal] {
                assert_eq!(record["profile_id"], "test-profile");
                assert_eq!(record["mode"], "same-user");
                assert_eq!(record["principal_relationship"], "shared-uid");
                assert_eq!(record["backend"], "local");
                assert_eq!(record["key_provider"], "software");
                assert_eq!(record["action"], "authenticate");
                assert_eq!(record["rp_id"], "example.com");
                assert_eq!(record["origin"], "https://example.com");
                assert!(
                    record.get("top_origin").is_some_and(|v| v.is_null()),
                    "top_origin is always written, null on the proxy path"
                );
                assert_eq!(record["cross_origin"], false);
                assert_eq!(record["rule"], "exact", "the matched exact rule");
                assert_eq!(record["grant_source"], "config");
                assert_eq!(record["decision"], "allow");
                assert_eq!(record["evidence_source"], "agent");
                assert_eq!(record["selection_rule"], "single");
                assert_eq!(record["credential_ref"], credential);
                assert_eq!(record["counter_before"], 0);
                assert!(record["revocation_epoch"].is_u64());
                assert!(record["grant_epoch"].is_u64());
                assert_eq!(record["session_id_hash"].as_str().unwrap().len(), 64);
                assert!(record["escalation_id"].is_null());
            }
            assert_eq!(allow["request_id"], terminal["request_id"]);
            assert_eq!(allow["session_id_hash"], terminal["session_id_hash"]);
            assert!(allow["result"].is_null() && allow["failure_class"].is_null());
            assert!(allow["counter_after"].is_null(), "not known at reservation");
            assert_eq!(terminal["result"], "success");
            assert!(terminal["failure_class"].is_null());
            assert_eq!(terminal["counter_after"], 1);
            assert!(
                records_of_kind(&events, "policy.deny").is_empty(),
                "a success writes no refusal"
            );
        }

        #[test]
        fn an_agent_signs_the_clock_unless_the_counter_is_constant() {
            let clock = crate::storage::test_clock::Clock::at(5_000);
            let mut f = AuditTestFixture::default_allow();
            f.security_config.signature_counter = None;
            for (now, constant, expected) in [
                (5_000, false, 5_000u32),
                (5_000, false, 5_001),
                (100, false, 5_002),
                (6_000, false, 6_000),
                (7_000, true, 0),
            ] {
                clock.set(now);
                f.security_config.constant_signature_counter = constant;
                let writes = get_write_counting_storage(&f.storage).writes();
                let response = f.make_handler().sign(&f.make_ctx(), &f.make_req()).unwrap();
                let PrincipalResponse::SignAssertionResult(response) = response else {
                    panic!("expected SignAssertionResult");
                };
                let auth_data = super::b64u_decode(&response.authenticator_data_b64u).unwrap();
                assert_eq!(auth_data[33..37], expected.to_be_bytes());
                let written = get_write_counting_storage(&f.storage).writes() - writes;
                assert_eq!(written, u64::from(!constant));
            }
            let events = read_audit_events(&f.audit_dir);
            let counters: Vec<_> = records_of_kind(&events, "operation.terminal")
                .iter()
                .map(|r| [&r["counter_before"], &r["counter_after"]].map(|c| c.as_u64().unwrap()))
                .collect();
            assert_eq!(
                counters,
                [
                    [0, 5_000],
                    [5_000, 5_001],
                    [5_001, 5_002],
                    [5_002, 6_000],
                    [6_000, 0]
                ]
            );
        }

        #[test]
        fn a_passkey_keeps_the_backup_flags_of_its_registration() {
            for enabled in [false, true] {
                let provider = Arc::new(SoftwareCredentialKeyProvider);
                let (registered, storage) = register_with_backup(provider, enabled);
                assert_eq!(registered & 0x18, if enabled { 0x08 } else { 0 });

                let mut f = AuditTestFixture::from_spec(FixtureSpec {
                    dynamic_grant: true,
                    ..FixtureSpec::new(vec![allow_rule(ANY_RP_ID)], vec!["*"])
                });
                f.storage = storage;
                for setting_later in [enabled, !enabled] {
                    f.security_config.enable_credential_backup = setting_later;
                    let response = f.make_handler().sign(&f.make_ctx(), &f.make_req()).unwrap();
                    let PrincipalResponse::SignAssertionResult(response) = response else {
                        panic!("expected SignAssertionResult");
                    };
                    let signed = super::b64u_decode(&response.authenticator_data_b64u).unwrap()[32];
                    assert_eq!(signed & 0x18, registered & 0x18, "enabled: {enabled}");
                }
            }
        }

        #[test]
        fn an_agent_signs_in_with_a_passkey_from_sync() {
            let _clock = crate::storage::test_clock::Clock::at(5_000);
            let mut f = AuditTestFixture::default_allow();
            f.security_config.signature_counter = None;
            f.security_config.constant_signature_counter = false;
            let (private, public) = soft_fido2_crypto::ecdsa::generate_keypair();
            let mut passkey = f.storage.lock().unwrap().read(&[1; 32]).unwrap();
            passkey.key = soft_fido2::CredentialKey::software(soft_fido2_ctap::SecBytes::new(
                private.to_vec(),
            ));
            passkey.sign_count = 4_000;
            let (_dir, storage) = crate::agent::sync::tests::synced(&passkey);
            f.storage = Arc::new(Mutex::new(storage));

            let response = f.make_handler().sign(&f.make_ctx(), &f.make_req()).unwrap();
            let PrincipalResponse::SignAssertionResult(response) = response else {
                panic!("expected SignAssertionResult");
            };
            let part = |text: &str| super::b64u_decode(text).unwrap();
            assert_eq!(part(&response.credential_id_b64u), passkey.id);
            assert_eq!(part(&response.user_handle_b64u), passkey.user.id);
            let mut signed = part(&response.authenticator_data_b64u);
            assert_eq!(signed[33..37], 5_000u32.to_be_bytes());
            signed.extend(Sha256::digest(part(&response.client_data_json_b64u)));
            soft_fido2_crypto::ecdsa::verify(&public, &signed, &part(&response.signature_b64u))
                .unwrap();
        }

        #[test]
        fn the_counter_the_store_chose_is_signed_and_audited() {
            let mut f = AuditTestFixture::default_allow();
            f.security_config.constant_signature_counter = false;
            get_write_counting_storage(&f.storage)
                .taken
                .store(4, Ordering::Release);
            let response = f.make_handler().sign(&f.make_ctx(), &f.make_req()).unwrap();
            let PrincipalResponse::SignAssertionResult(response) = response else {
                panic!("expected SignAssertionResult");
            };
            let auth_data = super::b64u_decode(&response.authenticator_data_b64u).unwrap();
            assert_eq!(auth_data[33..37], 5u32.to_be_bytes());
            let events = read_audit_events(&f.audit_dir);
            let terminal = assert_one_terminal_per_reservation(&events)[0];
            assert_eq!(terminal["counter_before"], 0, "as reserved");
            assert_eq!(terminal["counter_after"], 5);

            let metrics = f.audit_gate.metrics().snapshot();
            let sign_ins = &metrics.ceremonies[&CeremonyAction::Authenticate];
            assert_eq!(sign_ins[&OperationResult::Success], 1);
            for operation in [
                StorageOperation::Find,
                StorageOperation::Read,
                StorageOperation::Count,
            ] {
                assert_eq!(metrics.storage[&operation].results[&StorageResult::Ok], 1);
            }
        }

        #[test]
        fn a_store_that_is_down_is_an_error_and_a_missing_passkey_is_not() {
            for (down, listed, reason, result, storage) in [
                (
                    true,
                    false,
                    "credential_unavailable",
                    OperationResult::Error,
                    StorageResult::Error,
                ),
                (
                    true,
                    true,
                    "credential_unavailable",
                    OperationResult::Error,
                    StorageResult::Error,
                ),
                (
                    false,
                    true,
                    "allow_credentials_mismatch",
                    OperationResult::Denied,
                    StorageResult::Ok,
                ),
            ] {
                let f = AuditTestFixture::default_allow();
                get_write_counting_storage(&f.storage)
                    .down
                    .store(down, Ordering::Release);
                let mut req = f.make_req();
                if listed {
                    req.allow_credentials = vec!["d3Jvbmc".to_string()];
                }
                f.make_handler().sign(&f.make_ctx(), &req).unwrap_err();

                assert_eq!(
                    f.policy_records().last().unwrap().1.as_deref(),
                    Some(reason)
                );
                let metrics = f.audit_gate.metrics().snapshot();
                let sign_ins = &metrics.ceremonies[&CeremonyAction::Authenticate];
                assert_eq!(sign_ins[&result], 1);
                let finds = &metrics.storage[&StorageOperation::Find];
                assert_eq!(finds.results[&storage], 1);
            }
        }

        #[test]
        fn a_wildcard_match_is_audited_as_rule_star() {
            let f = AuditTestFixture::from_spec(FixtureSpec {
                dynamic_grant: true,
                ..FixtureSpec::new(vec![allow_rule(ANY_RP_ID)], vec!["*"])
            });
            f.make_handler().sign(&f.make_ctx(), &f.make_req()).unwrap();
            let events = read_audit_events(&f.audit_dir);
            let terminals = assert_one_terminal_per_reservation(&events);
            assert_eq!(records_of_kind(&events, "policy.allow")[0]["rule"], "*");
            assert_eq!(terminals[0]["rule"], "*");
            assert_eq!(terminals[0]["grant_source"], "config");
        }

        #[test]
        fn a_refused_wildcard_request_is_audited_as_rule_star() {
            // The E2E-12 shape: a wildcard `request` rule with no prompt available is denied.
            let f = AuditTestFixture::from_spec(FixtureSpec {
                dynamic_grant: true,
                ..FixtureSpec::new(vec![request_rule(ANY_RP_ID)], vec!["*"])
            });
            f.make_handler()
                .sign(&f.make_ctx(), &f.make_req())
                .unwrap_err();
            let events = read_audit_events(&f.audit_dir);
            let denies = records_of_kind(&events, "policy.deny");
            assert_eq!(denies.len(), 1, "{events:#?}");
            assert_eq!(denies[0]["rule"], "*");
            assert_eq!(denies[0]["decision"], "deny");
            assert_eq!(denies[0]["result"], "denied");
            assert_eq!(denies[0]["failure_class"], "escalation_unavailable");
            assert_eq!(denies[0]["reason"], "escalation_unavailable");
            assert!(denies[0]["request_id"].is_string());
            assert!(
                records_of_kind(&events, "policy.allow").is_empty()
                    && records_of_kind(&events, "operation.terminal").is_empty(),
                "a refusal before the reservation owes no terminal record"
            );
        }

        #[test]
        fn a_granted_rule_is_audited_with_its_grant_source() {
            let f = AuditTestFixture::new(vec![request_rule("example.com")], vec!["example.com"]);
            f.granted_rules.set(true);
            f.make_handler().sign(&f.make_ctx(), &f.make_req()).unwrap();
            let events = read_audit_events(&f.audit_dir);
            let terminals = assert_one_terminal_per_reservation(&events);
            assert_eq!(terminals[0]["rule"], "exact");
            assert_eq!(terminals[0]["grant_source"], "granted");
        }

        #[test]
        fn a_refusal_before_the_reservation_carries_the_operation_fields_without_a_terminal() {
            let f = AuditTestFixture::default_allow();
            let mut req = f.make_req();
            req.origin = "https://evil.example".to_string();
            f.make_handler().sign(&f.make_ctx(), &req).unwrap_err();
            let events = read_audit_events(&f.audit_dir);
            let denies = records_of_kind(&events, "policy.deny");
            assert_eq!(denies.len(), 1);
            let deny = denies[0];
            assert_eq!(deny["failure_class"], "origin_invalid");
            assert_eq!(deny["result"], "denied");
            assert_eq!(deny["origin"], "https://evil.example");
            assert!(
                deny["rule"].is_null(),
                "origin validation precedes resolution"
            );
            assert!(deny["credential_ref"].is_null());
            assert!(deny["session_id_hash"].is_string());
            assert!(deny["revocation_epoch"].is_u64());
            assert!(assert_one_terminal_per_reservation(&events).is_empty());
        }

        /// The single terminal record of the one reservation in `f`'s audit log.
        fn only_terminal(f: &AuditTestFixture) -> serde_json::Value {
            let events = read_audit_events(&f.audit_dir);
            let terminals = assert_one_terminal_per_reservation(&events);
            assert_eq!(terminals.len(), 1, "{events:#?}");
            assert!(
                records_of_kind(&events, "policy.deny").is_empty(),
                "after the reservation a failure is the terminal record, not a second refusal"
            );
            terminals[0].clone()
        }

        #[test]
        fn a_revocation_before_key_use_ends_in_a_revoked_terminal_record() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let runtime = f.policy_runtime.clone();
            let changed = test_agent_config(AuditTestFixture::profile_config(&FixtureSpec::new(
                vec![allow_rule("example.com"), allow_rule("other.example")],
                vec!["example.com"],
            )));
            let _hook = super::super::super::session::test_hooks::set_before_key_use(move || {
                assert!(runtime.reload(&changed).unwrap().changed());
            });
            handler.sign(&ctx, &f.make_req()).unwrap_err();
            let terminal = only_terminal(&f);
            assert_eq!(terminal["result"], "revoked");
            assert_eq!(terminal["failure_class"], "policy_revoked");
            assert!(terminal["counter_after"].is_null(), "no key use");
        }

        #[test]
        fn an_abort_after_the_reservation_ends_in_an_aborted_terminal_record() {
            let f = AuditTestFixture::default_allow();
            let calls = std::sync::atomic::AtomicUsize::new(0);
            // The first check (before the replay key) passes; the re-check before key use sees it.
            let cancelled = || calls.fetch_add(1, Ordering::AcqRel) >= 1;
            let deadline = ceremony_deadline(None, Instant::now());
            f.make_handler()
                .sign_with(&f.make_ctx(), &f.make_req(), deadline, &cancelled)
                .unwrap_err();
            let terminal = only_terminal(&f);
            assert_eq!(terminal["result"], "aborted");
            assert_eq!(terminal["failure_class"], "aborted");
            assert_eq!(f.key_provider.sign_calls(), 0);
        }

        #[test]
        fn what_ends_while_the_counter_is_stored_is_not_signed() {
            for (session_ends, result, failure_class) in [
                (false, "aborted", "aborted"),
                (true, "revoked", "session_expired"),
            ] {
                let mut f = AuditTestFixture::default_allow();
                f.security_config.constant_signature_counter = false;
                let ctx = f.make_ctx();
                let calls = std::sync::atomic::AtomicUsize::new(0);
                // The third check is the one after the counter was stored.
                let cancelled = || {
                    let now = calls.fetch_add(1, Ordering::AcqRel) == 2;
                    if now && session_ends {
                        ctx.session.expire_now();
                    }
                    now && !session_ends
                };
                let deadline = ceremony_deadline(None, Instant::now());
                f.make_handler()
                    .sign_with(&ctx, &f.make_req(), deadline, &cancelled)
                    .unwrap_err();
                assert_eq!(f.key_provider.sign_calls(), 0);
                assert_eq!(get_write_counting_storage(&f.storage).writes(), 1);
                let terminal = only_terminal(&f);
                assert_eq!(terminal["result"], result);
                assert_eq!(terminal["failure_class"], failure_class);
                assert_eq!(terminal["counter_after"], 1, "used up");
            }
        }

        #[test]
        fn a_signing_failure_ends_in_an_error_terminal_record() {
            let mut f = AuditTestFixture::default_allow();
            f.security_config.constant_signature_counter = false;
            f.key_provider.set_fail_sign(true);
            f.make_handler()
                .sign(&f.make_ctx(), &f.make_req())
                .unwrap_err();
            let terminal = only_terminal(&f);
            assert_eq!(terminal["result"], "error");
            assert_eq!(terminal["failure_class"], "signing_failed");
            assert_eq!(terminal["counter_after"], 1, "the counter was persisted");
        }

        #[test]
        fn a_withheld_assertion_ends_in_an_error_terminal_record() {
            let f = AuditTestFixture::default_allow();
            let mut ctx = f.make_ctx();
            ctx.lease_activation = Some(Arc::new(TestActivation {
                calls: std::sync::atomic::AtomicUsize::new(0),
                fail: true,
                gate: None,
            }));
            f.make_handler().sign(&ctx, &f.make_req()).unwrap_err();
            let terminal = only_terminal(&f);
            assert_eq!(terminal["result"], "error");
            assert_eq!(terminal["failure_class"], "lease_activation_failed");
        }

        #[test]
        fn a_ceremony_that_panics_still_gets_its_terminal_record() {
            let f = AuditTestFixture::default_allow();
            f.key_provider
                .set_on_sign(Some(Arc::new(|| panic!("the key provider panicked"))));
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let req = f.make_req();
            let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = handler.sign(&ctx, &req);
            }));
            assert!(unwound.is_err());
            let terminal = only_terminal(&f);
            assert_eq!(terminal["result"], "error");
            assert_eq!(terminal["failure_class"], "abandoned");
        }

        #[test]
        fn a_durable_but_unacknowledged_reservation_blocks_key_use_and_is_closed_at_restart() {
            use crate::agent::audit::{FailAt, FaultPoint};
            let mut f = AuditTestFixture::default_allow();
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("audit");
            // The reservation's frame is synced, then the directory fsync fails: the gate breaks
            // its circuit although the record is on disk.
            f.audit_gate = Arc::new(
                AuditGate::open_with_faults(
                    &path,
                    8 * 1024 * 1024,
                    Box::new(FailAt(FaultPoint::FsyncDir)),
                )
                .unwrap(),
            );
            f.audit_dir = path.clone();
            let handler = f.make_handler();
            let err = handler.sign(&f.make_ctx(), &f.make_req()).unwrap_err();
            assert_eq!(err.code, ErrorCode::Internal);
            assert_eq!(
                f.key_provider.sign_calls(),
                0,
                "no key use without a reservation ack"
            );
            let events = read_audit_events(&path);
            assert_eq!(
                records_of_kind(&events, "policy.allow").len(),
                1,
                "it is durable"
            );
            assert!(
                records_of_kind(&events, "operation.terminal").is_empty(),
                "the broken circuit refuses the terminal record"
            );
            // The next start closes it.
            drop(handler);
            let other = tempfile::tempdir().unwrap();
            f.audit_gate = Arc::new(AuditGate::open(other.path().join("audit")).unwrap());
            let gate = AuditGate::open(&path).unwrap();
            assert_eq!(
                crate::agent::operation_audit::recover_orphan_reservations(&gate),
                1
            );
            let events = read_audit_events(&path);
            let terminals = assert_one_terminal_per_reservation(&events);
            assert_eq!(terminals[0]["failure_class"], "abandoned");
        }

        #[test]
        fn a_duplicate_whose_deadline_passes_while_it_waits_is_audited_as_a_join_timeout() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let req = f.make_req();
            let (reached_tx, reached_rx) = std::sync::mpsc::channel::<()>();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let release_rx = Mutex::new(release_rx);
            std::thread::scope(|scope| {
                let original = scope.spawn(|| {
                    // Park the original between its audit reservation and key use.
                    let _hook =
                        super::super::super::session::test_hooks::set_before_key_use(move || {
                            reached_tx.send(()).unwrap();
                            release_rx.lock().unwrap().recv().unwrap();
                        });
                    handler.sign(&ctx, &req)
                });
                reached_rx.recv().unwrap();
                let deadline = Instant::now() + Duration::from_millis(100);
                let err = handler
                    .sign_with(&ctx, &req, deadline, &|| false)
                    .unwrap_err();
                assert_eq!(err.code, ErrorCode::Timeout);
                release_tx.send(()).unwrap();
                original.join().unwrap().expect("the original signs");
            });
            let events = read_audit_events(&f.audit_dir);
            let denies = records_of_kind(&events, "policy.deny");
            assert_eq!(denies.len(), 1, "{events:#?}");
            assert_eq!(denies[0]["failure_class"], "join_timeout");
            assert_eq!(denies[0]["result"], "timeout");
            assert_eq!(denies[0]["reason"], "join_timeout");
            assert_eq!(assert_one_terminal_per_reservation(&events).len(), 1);
        }

        #[test]
        fn a_served_duplicate_is_not_a_second_reservation() {
            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            handler.sign(&ctx, &f.make_req()).unwrap();
            handler.sign(&ctx, &f.make_req()).unwrap();
            let events = read_audit_events(&f.audit_dir);
            assert_eq!(assert_one_terminal_per_reservation(&events).len(), 1);
            let served = records_of_kind(&events, "policy.replay_served");
            assert_eq!(served.len(), 1);
            assert_eq!(served[0]["result"], "replay_served");
            assert_eq!(served[0]["decision"], "allow");
        }

        #[test]
        fn an_agent_panic_under_the_shared_locks_leaves_the_human_path_working() {
            // ADR 0014 invariant 23 (review M1). A same-user ceremony panics while it holds the
            // human operation lock and the shared credential storage (test builds unwind); both
            // locks are poisoned. The human CTAP path then still runs a command and reads storage.
            use crate::authenticator::{AuthenticatorService, PasslessCallbacks};
            use passless_core::config::PinConfig;
            use soft_fido2::AuthenticatorCallbacks;
            use soft_fido2_transport::{Cmd, CommandHandler};

            let f = AuditTestFixture::default_allow();
            let handler = f.make_handler();
            let ctx = f.make_ctx();
            let req = f.make_req();
            let ceremony = std::thread::spawn(move || {
                let _hook = super::super::super::session::test_hooks::set_before_key_use(|| {
                    assert_eq!(
                        lock_order::held_levels(),
                        vec![LockLevel::Operation, LockLevel::Storage],
                        "the hook runs under the shared locks"
                    );
                    panic!("an agent ceremony panicked under the human locks");
                });
                handler.sign(&ctx, &req)
            });
            assert!(ceremony.join().is_err(), "the ceremony panicked");
            assert!(f.operation_lock.is_poisoned());
            assert!(f.storage.is_poisoned());
            // The panic closed the reservation (P8 drop guard): the audit is consistent.
            let terminal = only_terminal(&f);
            assert_eq!(terminal["failure_class"], "abandoned");

            // A human CTAP command (authenticatorGetInfo) through the same locks.
            let service =
                AuthenticatorService::<Box<dyn CredentialStorage>, ()>::with_shared_storage(
                    f.storage.clone(),
                    None,
                    SecurityConfig::default(),
                    PinConfig::default(),
                )
                .expect("the human service builds over the shared storage");
            let mut human =
                crate::ServiceHandler::with_operation_lock(service, f.operation_lock.clone());
            let info = human
                .handle_command(Cmd::Cbor, &[0x04])
                .expect("the human path answers after an agent panic");
            assert_eq!(info.first(), Some(&0x00), "CTAP2_OK");
            assert!(!f.operation_lock.is_poisoned(), "the poison was cleared");
            assert!(!f.storage.is_poisoned(), "the poison was cleared");

            // And a human storage read finds the shared credential.
            let callbacks = PasslessCallbacks::<Box<dyn CredentialStorage>, ()>::new(
                f.storage.clone(),
                None,
                SecurityConfig::default(),
                PinConfig::default(),
            );
            let listed = callbacks
                .list_credentials("example.com", None)
                .expect("the human path reads storage after an agent panic");
            assert_eq!(listed.len(), 1);
        }

        // --- ADR 0014 amendment 2.1 and 2.2 item 3: the candidate source per matched rule ---

        fn req_at(f: &AuditTestFixture, rp_id: &str) -> SignAssertionRequest {
            SignAssertionRequest {
                rp_id: rp_id.to_string(),
                origin: format!("https://{rp_id}"),
                challenge_b64u: b64u_encode(rp_id.as_bytes()),
                ..f.make_req()
            }
        }

        /// The `credential_scope` of the last operation record about `rp_id`.
        fn last_scope(f: &AuditTestFixture, rp_id: &str) -> serde_json::Value {
            read_audit_events(&f.audit_dir)
                .into_iter()
                .rev()
                .find(|e| {
                    e["rp_id"] == rp_id
                        && e["kind"]
                            .as_str()
                            .is_some_and(|k| k.starts_with("policy.") || k == "operation.terminal")
                })
                .map(|e| {
                    assert!(
                        e.as_object().unwrap().contains_key("credential_scope"),
                        "{e}"
                    );
                    e["credential_scope"].clone()
                })
                .expect("an operation record")
        }

        fn evidence(upgraded: bool, escalation: bool, refs: &[&CredentialRef]) -> GrantEvidence {
            GrantEvidence {
                upgraded,
                registration_refs: refs.iter().map(|r| (*r).clone()).collect(),
                escalation,
            }
        }

        #[test]
        fn candidate_source_table() {
            let pinned = cred_ref_of(&[1; 32]);
            let granted = cred_ref_of(&[2; 32]);
            let exact = RuleIdentity::Exact("github.com".to_string());
            let pins = ProfilePins::Configured(vec![pinned.clone()]);
            let unset = ProfilePins::Unset;

            // exact, pins set, no upgrade: pins plus registration-granted refs.
            assert_eq!(
                CandidateSource::choose(&exact, Some(&pins), evidence(false, false, &[&granted])),
                Some(CandidateSource::Pinned(vec![
                    pinned.clone(),
                    granted.clone()
                ]))
            );
            assert_eq!(
                CandidateSource::choose(&exact, Some(&pins), evidence(false, false, &[&pinned])),
                Some(CandidateSource::Pinned(vec![pinned.clone()]))
            );
            // An empty pin list pins to nothing but the registration-granted refs.
            assert_eq!(
                CandidateSource::choose(
                    &exact,
                    Some(&ProfilePins::Configured(vec![])),
                    GrantEvidence::default()
                ),
                Some(CandidateSource::Pinned(vec![]))
            );
            // exact, pins unset, no upgrade: discovery, also with registration-granted refs.
            assert_eq!(
                CandidateSource::choose(&exact, Some(&unset), evidence(false, false, &[&granted])),
                Some(CandidateSource::Discovered)
            );
            // exact, upgraded by registration grants only (review M1): only the credential those
            // grants recorded, never discovery and never the profile pins.
            for pins in [&pins, &unset] {
                assert_eq!(
                    CandidateSource::choose(&exact, Some(pins), evidence(true, false, &[&granted])),
                    Some(CandidateSource::RegistrationPinned(vec![granted.clone()]))
                );
                // The refs are gone (a revoke between resolution and here): nothing may be used.
                assert_eq!(
                    CandidateSource::choose(&exact, Some(pins), evidence(true, false, &[])),
                    Some(CandidateSource::RegistrationPinned(vec![]))
                );
            }
            // exact, upgraded by an escalation grant ("Allow always"): today's behaviour.
            assert_eq!(
                CandidateSource::choose(&exact, Some(&unset), evidence(true, true, &[])),
                Some(CandidateSource::Discovered)
            );
            assert_eq!(
                CandidateSource::choose(&exact, Some(&pins), evidence(true, true, &[&granted])),
                Some(CandidateSource::Pinned(vec![
                    pinned.clone(),
                    granted.clone()
                ]))
            );
            // `*`, either: discovery, unless the RP has registration-granted refs; never the pins.
            for pins in [&pins, &unset] {
                assert_eq!(
                    CandidateSource::choose(
                        &RuleIdentity::Wildcard,
                        Some(pins),
                        GrantEvidence::default()
                    ),
                    Some(CandidateSource::Discovered)
                );
                assert_eq!(
                    CandidateSource::choose(
                        &RuleIdentity::Wildcard,
                        Some(pins),
                        evidence(true, false, &[&granted])
                    ),
                    Some(CandidateSource::RegistrationPinned(vec![granted.clone()]))
                );
            }
            // No rule, or an unknown profile: nothing (fail closed).
            assert_eq!(
                CandidateSource::choose(
                    &RuleIdentity::None,
                    Some(&unset),
                    GrantEvidence::default()
                ),
                None
            );
            assert_eq!(
                CandidateSource::choose(&exact, None, GrantEvidence::default()),
                None
            );
            assert_eq!(
                CandidateSource::Pinned(vec![]).scope(),
                crate::agent::audit_events::CredentialScope::Pinned
            );
        }

        /// One profile with pins, an exact rule and `*`: the exact RP signs with its pinned
        /// credential only, an unlisted RP discovers through `*`.
        fn pins_with_wildcard() -> AuditTestFixture {
            let mut spec = FixtureSpec::new(
                vec![
                    allow_rule("github.com"),
                    rule("*", RuleAction::Allow, RuleAction::Deny),
                ],
                vec!["*"],
            );
            spec.credentials = vec![
                stored(1, "github.com", 0),
                stored(2, "github.com", 1),
                stored(3, "unlisted.example", 0),
            ];
            spec.pins = Some(vec![1]);
            AuditTestFixture::from_spec(spec)
        }

        #[test]
        fn pins_constrain_exact_rules_and_the_wildcard_discovers() {
            let f = pins_with_wildcard();
            let handler = f.make_handler();

            // github.com holds two credentials; the pin narrows to one, so `single` succeeds.
            let signed = signed_credential(handler.sign(&f.make_ctx(), &req_at(&f, "github.com")));
            assert_eq!(signed, vec![1; 32]);
            assert_eq!(last_scope(&f, "github.com"), "pinned");

            // The unpinned credential of the exact RP is never used, even when the page asks.
            let mut asked = req_at(&f, "github.com");
            asked.challenge_b64u = b64u_encode(b"asked");
            asked.allow_credentials = vec![b64u_encode(&[2; 32])];
            assert!(handler.sign(&f.make_ctx(), &asked).is_err());
            assert_eq!(
                f.policy_records().last().unwrap().1.as_deref(),
                Some("allow_credentials_mismatch")
            );

            // The unlisted RP is matched by `*` and discovers its credential: the pins do not
            // apply to it.
            let signed =
                signed_credential(handler.sign(&f.make_ctx(), &req_at(&f, "unlisted.example")));
            assert_eq!(signed, vec![3; 32]);
            assert_eq!(last_scope(&f, "unlisted.example"), "discovered");
        }

        #[test]
        fn a_stale_pin_at_an_exact_rp_fails_closed_without_falling_through_to_the_wildcard() {
            let mut spec = FixtureSpec::new(
                vec![
                    allow_rule("github.com"),
                    rule("*", RuleAction::Allow, RuleAction::Deny),
                ],
                vec!["*"],
            );
            // The pinned credential is gone; the RP still holds another one, which `*` would
            // discover if the exact RP ever fell through to it.
            spec.credentials = vec![stored(2, "github.com", 0)];
            spec.pins = Some(vec![9]);
            let f = AuditTestFixture::from_spec(spec);
            let result = f
                .make_handler()
                .sign(&f.make_ctx(), &req_at(&f, "github.com"));
            assert!(result.is_err());
            assert_eq!(f.key_provider.sign_calls(), 0);
            assert_eq!(
                f.policy_records().last().unwrap(),
                &(
                    "policy.deny".to_string(),
                    Some("credential_not_match".to_string())
                )
            );
            assert_eq!(last_scope(&f, "github.com"), "pinned");
            let deny = read_audit_events(&f.audit_dir)
                .into_iter()
                .rev()
                .find(|e| e["kind"] == "policy.deny")
                .unwrap();
            assert_eq!(deny["rule"], "exact");
        }

        #[test]
        fn pins_are_read_from_the_live_policy() {
            let mut f = pins_with_wildcard();
            // A reload that pins credential 2 instead: the next session signs with it.
            f.spec.pins = Some(vec![2]);
            let rules = f.spec.rules.clone();
            f.reload_rules(rules);
            let signed = signed_credential(
                f.make_handler()
                    .sign(&f.make_ctx(), &req_at(&f, "github.com")),
            );
            assert_eq!(signed, vec![2; 32]);
        }

        #[test]
        fn after_a_wildcard_registration_the_agent_signs_in_there_only_with_its_own_credential() {
            let mut spec = FixtureSpec::new(
                vec![rule("*", RuleAction::Request, RuleAction::Request)],
                vec!["*"],
            );
            // The human already holds a passkey at the site; the agent registered another.
            spec.credentials = vec![stored(1, "example.org", 0), stored(2, "example.org", 1)];
            spec.dynamic_grant = true;
            spec.escalation = true;
            let f = AuditTestFixture::from_spec(spec);
            let agent_credential = cred_ref_of(&[2; 32]);
            f.store
                .add(
                    &f.policy_runtime,
                    &f.profile_id,
                    crate::agent::granted_rules::GrantedRule::new(
                        "example.org",
                        crate::agent::granted_rules::GrantKind::Registration,
                        "esc-registered",
                        "https://example.org",
                        PermittingRule::Wildcard,
                        Some(agent_credential),
                    ),
                    64,
                )
                .unwrap();

            // The registration grant upgrades `*`'s `request` to allow, and the candidate set is
            // the agent's own credential: `single` succeeds although discovery would find two.
            let signed = signed_credential(
                f.make_handler()
                    .sign(&f.make_ctx(), &req_at(&f, "example.org")),
            );
            assert_eq!(signed, vec![2; 32]);
            assert_eq!(last_scope(&f, "example.org"), "registration_pinned");
            assert_eq!(f.prompter.shown(), 0, "no prompt: the grant allows it");

            // Even when the page asks for the human's credential, it is not used.
            let mut asked = req_at(&f, "example.org");
            asked.challenge_b64u = b64u_encode(b"human");
            asked.allow_credentials = vec![b64u_encode(&[1; 32])];
            assert!(f.make_handler().sign(&f.make_ctx(), &asked).is_err());
            assert_eq!(f.key_provider.sign_calls(), 1);
        }

        fn registration_grant(
            rp_id: &str,
            rule: PermittingRule,
            credential: u8,
        ) -> crate::agent::granted_rules::GrantedRule {
            crate::agent::granted_rules::GrantedRule::new(
                rp_id,
                crate::agent::granted_rules::GrantKind::Registration,
                "esc-registered",
                "https://example.org",
                rule,
                Some(cred_ref_of(&[credential; 32])),
            )
        }

        /// Review M1: a registration approved through `*` is a grant for the `*` rule only. When
        /// the operator later lists the site with an exact `authenticate = "request"` rule, the
        /// old grant must not upgrade it, and above all must not switch candidate selection to
        /// discovery, which would let a page that names the human's passkey sign without a prompt.
        #[test]
        fn a_wildcard_registration_grant_does_not_upgrade_a_later_exact_request() {
            let mut spec = FixtureSpec::new(
                vec![rule("*", RuleAction::Request, RuleAction::Request)],
                vec!["*"],
            );
            spec.credentials = vec![stored(1, "example.org", 0), stored(2, "example.org", 1)];
            spec.dynamic_grant = true;
            spec.escalation = true;
            let mut f = AuditTestFixture::from_spec(spec);
            f.store
                .add(
                    &f.policy_runtime,
                    &f.profile_id,
                    registration_grant("example.org", PermittingRule::Wildcard, 2),
                    64,
                )
                .unwrap();
            // Operator later lists the site with an exact rule that ASKS (request), no pins.
            f.reload_rules(vec![
                rule("*", RuleAction::Request, RuleAction::Request),
                rule("example.org", RuleAction::Request, RuleAction::Deny),
            ]);
            let matched =
                f.policy_runtime
                    .resolve(&f.profile_id, &GrantAction::Authenticate, "example.org");
            assert_eq!(matched.action, RuleAction::Request);
            assert!(!matched.granted, "the `*` grant is not for the exact rule");

            let mut asked = req_at(&f, "example.org");
            asked.challenge_b64u = b64u_encode(b"human");
            asked.allow_credentials = vec![b64u_encode(&[1; 32])];
            let ctx = f.make_ctx();
            let ceremony = sign_on_thread(&f, &ctx, asked);
            f.prompter.wait_shown(1);
            f.prompter.decide(PromptEvent::Denied(
                crate::agent::audit_events::EscalationDenyCause::User,
            ));
            let err = ceremony.join().unwrap().unwrap_err();
            assert_eq!(err.code, ErrorCode::Forbidden);
            assert_eq!(f.prompter.shown(), 1, "the human is asked");
            assert_eq!(f.key_provider.sign_calls(), 0, "nothing was signed");
        }

        /// The pre-existing sibling of M1: an exact rule with `register = "request"` and
        /// `authenticate = "request"`. After "Register once" the sign-in is upgraded, but only the
        /// credential that was registered is usable: the prompt promised no more.
        #[test]
        fn an_exact_registration_grant_signs_only_with_the_registered_credential() {
            let mut spec = FixtureSpec::new(
                vec![rule(
                    "example.org",
                    RuleAction::Request,
                    RuleAction::Request,
                )],
                vec!["example.org"],
            );
            // The human already holds a passkey at the site; the agent registered another.
            spec.credentials = vec![stored(1, "example.org", 0), stored(2, "example.org", 1)];
            spec.dynamic_grant = true;
            spec.escalation = true;
            let f = AuditTestFixture::from_spec(spec);
            f.store
                .add(
                    &f.policy_runtime,
                    &f.profile_id,
                    registration_grant("example.org", PermittingRule::Exact, 2),
                    64,
                )
                .unwrap();

            // Even when the page names the human's credential, it is not used and no prompt is
            // raised: the upgraded set is the registered credential, which `allowCredentials`
            // does not name.
            let mut asked = req_at(&f, "example.org");
            asked.challenge_b64u = b64u_encode(b"human");
            asked.allow_credentials = vec![b64u_encode(&[1; 32])];
            assert!(f.make_handler().sign(&f.make_ctx(), &asked).is_err());
            assert_eq!(f.key_provider.sign_calls(), 0);
            assert_eq!(f.prompter.shown(), 0, "the grant allows it, no prompt");
            assert_eq!(last_scope(&f, "example.org"), "registration_pinned");

            // Without a selection from the page, it signs with the registered credential.
            let signed = signed_credential(
                f.make_handler()
                    .sign(&f.make_ctx(), &req_at(&f, "example.org")),
            );
            assert_eq!(signed, vec![2; 32]);
            assert_eq!(last_scope(&f, "example.org"), "registration_pinned");
        }

        /// An escalation grant ("Allow always" on a sign-in) keeps discovery for its own rule.
        #[test]
        fn an_exact_escalation_grant_keeps_discovery_for_its_rule() {
            let mut spec = FixtureSpec::new(
                vec![rule("example.org", RuleAction::Request, RuleAction::Deny)],
                vec!["example.org"],
            );
            spec.credentials = vec![stored(1, "example.org", 0)];
            spec.dynamic_grant = true;
            spec.escalation = true;
            let f = AuditTestFixture::from_spec(spec);
            f.store
                .add(
                    &f.policy_runtime,
                    &f.profile_id,
                    crate::agent::granted_rules::GrantedRule::new(
                        "example.org",
                        crate::agent::granted_rules::GrantKind::Escalation,
                        "esc-signin",
                        "https://example.org",
                        PermittingRule::Exact,
                        None,
                    ),
                    64,
                )
                .unwrap();
            let signed = signed_credential(
                f.make_handler()
                    .sign(&f.make_ctx(), &req_at(&f, "example.org")),
            );
            assert_eq!(signed, vec![1; 32]);
            assert_eq!(last_scope(&f, "example.org"), "discovered");
            assert_eq!(f.prompter.shown(), 0);
        }

        #[test]
        fn a_wildcard_sign_in_grant_without_a_credential_still_discovers() {
            // An approved `authenticate` escalation through `*` carries no credential: discovery
            // continues, and `single` refuses to choose between the human's two passkeys.
            let mut spec = FixtureSpec::new(
                vec![rule("*", RuleAction::Request, RuleAction::Deny)],
                vec!["*"],
            );
            spec.credentials = vec![stored(1, "example.org", 0), stored(2, "example.org", 1)];
            spec.dynamic_grant = true;
            spec.escalation = true;
            let f = AuditTestFixture::from_spec(spec);
            f.store
                .add(
                    &f.policy_runtime,
                    &f.profile_id,
                    crate::agent::granted_rules::GrantedRule::new(
                        "example.org",
                        crate::agent::granted_rules::GrantKind::Escalation,
                        "esc-signin",
                        "https://example.org",
                        PermittingRule::Wildcard,
                        None,
                    ),
                    64,
                )
                .unwrap();
            let err = f
                .make_handler()
                .sign(&f.make_ctx(), &req_at(&f, "example.org"))
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Conflict);
            assert_eq!(last_scope(&f, "example.org"), "discovered");
        }

        #[test]
        fn credential_scope_is_null_before_the_candidate_set_is_chosen() {
            let f = AuditTestFixture::default_allow();
            let mut req = f.make_req();
            req.origin = "https://evil.example".to_string();
            assert!(f.make_handler().sign(&f.make_ctx(), &req).is_err());
            assert!(last_scope(&f, "example.com").is_null());
        }
    }

    mod registration_lease_tests {
        use super::*;
        use crate::agent::audit::test_support::read_audit_events;
        use crate::agent::transport::tests::{TestServer, create_body};
        use passless_core::agent::protocol::RegisterCredentialRequest;
        use soft_fido2::SoftwareCredentialKeyProvider;

        struct Rig {
            registry: Arc<SignContextRegistry>,
            handler: Arc<RegisterHandler>,
            ctx: RegisterContext,
            storage: Arc<Mutex<Box<dyn CredentialStorage>>>,
            audit_dir: PathBuf,
            _dirs: Vec<tempfile::TempDir>,
        }

        impl Rig {
            fn new() -> Self {
                let audit_tmp = tempfile::tempdir().unwrap();
                let audit_dir = audit_tmp.path().join("audit");
                std::fs::create_dir_all(&audit_dir).unwrap();
                std::fs::set_permissions(&audit_dir, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
                let store_tmp = tempfile::tempdir().unwrap();

                let profile_config = sign_handler_tests::test_profile_config(
                    vec![sign_handler_tests::rule(
                        "example.com",
                        RuleAction::Deny,
                        RuleAction::Allow,
                    )],
                    None,
                    CredentialSelection::Single,
                );
                let clock = Arc::new(sign_handler_tests::MockClock::new());
                let policy_runtime = Arc::new(
                    PolicyRuntime::new(
                        &sign_handler_tests::test_agent_config(profile_config),
                        clock,
                        None,
                    )
                    .unwrap(),
                );
                let storage: Arc<Mutex<Box<dyn CredentialStorage>>> =
                    Arc::new(Mutex::new(Box::new(
                        crate::storage::LocalStorageAdapter::new(store_tmp.path().into()).unwrap(),
                    )));
                let audit_gate = Arc::new(AuditGate::open(&audit_dir).unwrap());
                let handler = Arc::new(RegisterHandler {
                    policy_runtime,
                    credential_storage: storage.clone(),
                    audit_gate: audit_gate.clone(),
                    key_provider: Arc::new(SoftwareCredentialKeyProvider),
                    security_config: SecurityConfig::default(),
                    operation_lock: Arc::new(Mutex::new(())),
                    escalation: crate::agent::escalation::test_support::idle_service(
                        audit_gate.clone(),
                    ),
                    audit_deployment: Default::default(),
                });
                let profile_id = ProfileId::new("test-profile").unwrap();
                let ctx = RegisterContext::new(profile_id.clone(), test_session(&profile_id));
                Self {
                    registry: Arc::new(SignContextRegistry::new()),
                    handler,
                    ctx,
                    storage,
                    audit_dir,
                    _dirs: vec![audit_tmp, store_tmp],
                }
            }

            /// Register a bearer, optionally bound to `lease`.
            /// A registration bearer with its own session (one bearer, one session).
            fn bearer(&self, lease: Option<&str>) -> String {
                let token = generate_bearer_token().unwrap();
                let ctx = RegisterContext::new(
                    self.ctx.profile_id.clone(),
                    test_session(&self.ctx.profile_id),
                );
                self.registry
                    .register_pending_registration(token.clone(), ctx, self.handler.clone())
                    .unwrap();
                if let Some(lease) = lease {
                    self.registry
                        .bind_registration_lease(&token, lease.to_string())
                        .unwrap();
                }
                token
            }

            fn credential_count(&self) -> usize {
                self.storage.lock().unwrap().count_credentials()
            }

            fn registration_body(&self, challenge: &str) -> Vec<u8> {
                serde_json::to_vec(&RegisterCredentialRequest {
                    extensions: Vec::new(),
                    attestation: None,
                    timeout_ms: None,
                    authenticator_attachment: None,
                    origin: "https://example.com".to_string(),
                    top_origin: None,
                    rp_id: "example.com".to_string(),
                    challenge_b64u: challenge.to_string(),
                    user_id_b64u: "dXNlcg".to_string(),
                    user_name: "testuser".to_string(),
                    user_display_name: None,
                    rp_name: None,
                    exclude_credentials: vec![],
                    pub_key_cred_params: vec![-7],
                    user_verification: false,
                    cross_origin: false,
                })
                .unwrap()
            }

            fn policy_denies(&self) -> Vec<serde_json::Value> {
                read_audit_events(&self.audit_dir)
                    .into_iter()
                    .filter(|e| e["kind"] == "policy.deny")
                    .collect()
            }
        }

        #[test]
        fn unbound_registration_bearer_is_unusable() {
            let rig = Rig::new();
            let token = rig.bearer(None);
            assert!(rig.registry.lookup_registration(&token).is_none());
            rig.registry
                .bind_registration_lease(&token, "lease-1".into())
                .unwrap();
            assert!(rig.registry.lookup_registration(&token).is_some());
            assert!(
                rig.registry
                    .bind_registration_lease(&token, "lease-2".into())
                    .is_err(),
                "a bearer binds to one lease only"
            );
        }

        #[test]
        fn revoke_by_lease_revokes_registration_bearers_only_for_that_lease() {
            let rig = Rig::new();
            let a = rig.bearer(Some("lease-a"));
            let b = rig.bearer(Some("lease-b"));

            assert_eq!(rig.registry.revoke_by_lease("lease-a"), 1);

            assert!(rig.registry.lookup_registration(&a).is_none());
            assert!(rig.registry.lookup_revoked_registration(&a).is_some());
            assert!(rig.registry.lookup_registration(&b).is_some());
            assert!(rig.registry.lookup_revoked_registration(&b).is_none());
        }

        #[test]
        fn revoke_by_lease_covers_sign_and_registration_bearers_of_one_token() {
            let rig = Rig::new();
            let token = rig.bearer(Some("lease-x"));
            let f = sign_handler_tests::TestFixture::new(true);
            // One bearer, one session: the sign context must share the registration's session.
            let mut ctx = f.make_ctx();
            assert!(
                rig.registry
                    .register_pending(token.clone(), ctx.clone(), Arc::new(f.make_handler()))
                    .is_err(),
                "a second session for one bearer is refused"
            );
            ctx.session = rig
                .registry
                .lookup_registration(&token)
                .unwrap()
                .context
                .session;
            rig.registry
                .register_pending(token.clone(), ctx.clone(), Arc::new(f.make_handler()))
                .unwrap();
            rig.registry.bind_lease(&token, "lease-x".into()).unwrap();

            assert_eq!(rig.registry.revoke_by_lease("lease-x"), 2);
            assert!(ctx.session.is_revoked());
            assert!(rig.registry.lookup_bound(&token).is_none());
            assert!(rig.registry.lookup_registration(&token).is_none());
        }

        #[test]
        fn registration_after_lease_revocation_is_refused_and_audited() {
            let rig = Rig::new();
            let server = TestServer::start(rig.registry.clone());
            let token = rig.bearer(Some("lease-1"));
            let mut client = server.connect();
            client.hello(&token);

            // While the lease is alive, registration works.
            client.request(1, "create", &create_body(b"challenge1"));
            let ok = client.result();
            assert_eq!(ok["ok"], true, "{ok:?}");
            assert_eq!(rig.credential_count(), 1);
            assert!(rig.policy_denies().is_empty());

            // The browser exits / the lease is revoked: the old bearer no longer registers.
            rig.registry.revoke_by_lease("lease-1");
            client.request(2, "create", &create_body(b"challenge2"));
            let refused = client.result();
            assert_eq!(refused["error"]["code"], "unauthorized", "{refused:?}");
            assert_eq!(rig.credential_count(), 1, "no credential may be created");

            let denies = rig.policy_denies();
            assert_eq!(denies.len(), 1, "{denies:?}");
            assert_eq!(denies[0]["action"], "register");
            assert_eq!(denies[0]["reason"], "bearer_revoked");
            assert_eq!(denies[0]["profile_id"], "test-profile");
            assert_eq!(denies[0]["rp_id"], "example.com");
        }

        #[test]
        fn request_in_flight_when_the_lease_is_revoked_creates_no_credential() {
            let rig = Rig::new();
            let token = rig.bearer(Some("lease-inflight"));
            // The request has passed authentication (the entry is in hand) ...
            let entry = rig.registry.lookup_registration(&token).unwrap();
            // ... when the browser exits.
            rig.registry.revoke_by_lease("lease-inflight");

            let req: RegisterCredentialRequest =
                serde_json::from_slice(&rig.registration_body("Y2hhbGxlbmdl")).unwrap();
            let err = entry.handler.register(&entry.context, &req).unwrap_err();

            assert_eq!(err.code, ErrorCode::Unauthorized);
            assert_eq!(rig.credential_count(), 0);
            let denies = rig.policy_denies();
            assert_eq!(denies.len(), 1, "{denies:?}");
            assert_eq!(denies[0]["reason"], "bearer_revoked");
        }

        #[test]
        fn unknown_registration_bearer_is_refused_without_audit() {
            let rig = Rig::new();
            let server = TestServer::start(rig.registry.clone());
            let token = generate_bearer_token().unwrap();
            let mut client = server.connect();
            let refused = client.hello_with(&token, true);
            assert_eq!(refused["code"], "unauthorized", "{refused:?}");
            assert!(client.closed());
            assert!(rig.policy_denies().is_empty());
        }

        #[test]
        fn refusals_of_a_revoked_bearer_are_coalesced_into_a_bounded_number_of_records() {
            let rig = Rig::new();
            let server = TestServer::start(rig.registry.clone());
            let token = rig.bearer(Some("lease-flood"));
            let mut client = server.connect();
            client.hello(&token);
            rig.registry.revoke_by_lease("lease-flood");

            let full = crate::agent::refusal_ledger::FULL_RECORDS_PER_WINDOW as usize;
            let attempts = full + 4;
            for i in 0..attempts {
                client.request(
                    i as u32 + 1,
                    "create",
                    &create_body(format!("challenge{i}").as_bytes()),
                );
                let refused = client.result();
                assert_eq!(refused["error"]["code"], "unauthorized", "{refused:?}");
            }
            // The rest are counted and written as one summary when the session ends.
            assert_eq!(rig.policy_denies().len(), full);
            assert_eq!(rig.credential_count(), 0);
        }

        #[test]
        fn revoked_registration_memory_is_bounded() {
            let rig = Rig::new();
            let mut first = None;
            for i in 0..(MAX_REVOKED_REGISTRATIONS + 8) {
                let token = rig.bearer(Some(&format!("lease-{i}")));
                rig.registry.revoke_registration(&token);
                first.get_or_insert(token);
            }
            let remembered = rig.registry.revoked_registrations.lock().unwrap();
            assert_eq!(remembered.entries.len(), MAX_REVOKED_REGISTRATIONS);
            let first = first.unwrap();
            assert!(!remembered.entries.contains_key(&first));
            drop(remembered);
            // The evicted bearer is gone from the live map as well, so it is still refused (as unknown).
            assert!(rig.registry.lookup_registration(&first).is_none());
        }
    }
}
