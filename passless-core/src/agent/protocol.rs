use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroize;

use super::ids::{CredentialRef, ExternalPrincipal, GrantId, PrincipalSessionId, ProfileId};

use crate::metrics::DaemonMetrics;
use crate::sync;

#[cfg(target_os = "linux")]
use std::os::unix::io::RawFd;

pub const MAX_MESSAGE_SIZE: usize = 16_384;
pub const CAPABILITY_PROOF_BYTES: usize = 32;
const MAX_ARGV_LEN: usize = 256;
const MAX_ARGV_COUNT: usize = 64;
const MAX_CDP_REQUEST_LEN: usize = 8 * 1024;
const MAX_CDP_TIMEOUT_MS: u32 = 30_000;
const MAX_START_URL_LEN: usize = 2048;

/// Minor 3 (ADR 0014 amendment section 2.3): `PrincipalRequest::RequestAccess`.
/// Minor 4: `RequestAccess.account` and `ListCredentials.rp_id` (session account selection).
/// Minor 5: `ListSessions.after` (pages).
/// Minor 6: `AdminRequest::Sync` and `SyncKey`.
/// Minor 7: `BrowserCookies`, and `EnsureBrowser { direct_cdp }` for a pipe-mode profile, which
/// earlier daemons refuse.
/// Minor 8: `Sites`, `AwaitSignIn` and `SignInResult`.
/// Minor 9: `AdminRequest::RevokeAllSessions`.
/// Minor 10: `AdminRequest::Quota`.
pub const CURRENT_VERSION: ProtocolVersion = ProtocolVersion {
    major: 1,
    minor: 10,
};

const MAX_RP_ID_LEN: usize = 253;
const MAX_USER_NAME_LEN: usize = 256;
const MAX_DISPLAY_NAME_LEN: usize = 256;
const MAX_DIAGNOSTIC_LEN: usize = 4096;
const MAX_REG_ORIGIN_LEN: usize = 2048;
const MAX_REG_CHALLENGE_B64U_LEN: usize = 1376;
const MAX_REG_USER_ID_B64U_LEN: usize = 88;
const MAX_REG_EXCLUDE_CREDENTIALS: usize = 64;
const MAX_REG_EXCLUDE_CREDENTIAL_ENTRY_LEN: usize = 344;
/// Longest `RequestAccess.note` accepted on the wire. The daemon sanitizes it and keeps at most
/// [`MAX_ACCESS_NOTE_BYTES`] for the audit log; anything longer is refused rather than cut silently.
pub const MAX_ACCESS_NOTE_WIRE_LEN: usize = 1024;
/// The bytes of an agent note the audit record keeps (ADR 0014 amendment section 2.3).
pub const MAX_ACCESS_NOTE_BYTES: usize = 200;
/// Longest a `RequestAccess` call waits for the human before it answers `pending`.
pub const MAX_ACCESS_WAIT_MS: u64 = 120_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolVersion {
    pub major: u16,
    pub minor: u16,
}

impl ProtocolVersion {
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    pub fn negotiate(offer: ProtocolVersion) -> Result<ProtocolVersion, ProtocolError> {
        if offer.major == 0 {
            return Err(ProtocolError {
                code: ErrorCode::VersionMismatch,
                message: "major version must be >= 1".into(),
                recommended_action: RecommendedAction::UpgradeClient,
            });
        }
        if offer.major != CURRENT_VERSION.major {
            return Err(ProtocolError {
                code: ErrorCode::VersionMismatch,
                message: format!(
                    "incompatible major version: offered {}, supported {}",
                    offer.major, CURRENT_VERSION.major,
                ),
                recommended_action: RecommendedAction::UpgradeClient,
            });
        }
        Ok(ProtocolVersion {
            major: CURRENT_VERSION.major,
            #[allow(clippy::unnecessary_min_or_max)]
            minor: offer.minor.min(CURRENT_VERSION.minor),
        })
    }
}

impl Default for ProtocolVersion {
    fn default() -> Self {
        CURRENT_VERSION
    }
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PrincipalCapabilityProof(#[serde(with = "hex_32")] [u8; CAPABILITY_PROOF_BYTES]);

mod hex_32 {
    use serde::de;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        let v = hex::decode(&s).map_err(de::Error::custom)?;
        if v.len() != 32 {
            return Err(de::Error::custom(format!(
                "expected 32 bytes, got {}",
                v.len()
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&v);
        Ok(arr)
    }
}

impl PrincipalCapabilityProof {
    pub fn from_bytes(bytes: [u8; CAPABILITY_PROOF_BYTES]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; CAPABILITY_PROOF_BYTES] {
        &self.0
    }

    pub fn verify_constant_time(&self, other: &Self) -> bool {
        let mut diff = 0u8;
        for i in 0..CAPABILITY_PROOF_BYTES {
            diff |= self.0[i] ^ other.0[i];
        }
        diff == 0
    }
}

impl fmt::Debug for PrincipalCapabilityProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrincipalCapabilityProof(***)")
    }
}

impl fmt::Display for PrincipalCapabilityProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    Admin,
    Principal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    Internal,
    VersionMismatch,
    MessageTooLarge,
    MalformedMessage,
    /// The RP asked for an option, extension or algorithm the agent authenticator cannot honor
    /// (WebAuthn `NotSupportedError`, ADR 0014 section 10.3).
    NotSupported,
    /// A credential in `excludeCredentials` already exists (WebAuthn `InvalidStateError`).
    InvalidState,
    /// The origin is not valid for the RP ID (WebAuthn `SecurityError`).
    OriginInvalid,
    /// The daemon is at a concurrency cap; the request was not processed (plan R11).
    Busy,
    /// The ceremony deadline passed before an outcome was available.
    Timeout,
    /// The replay key of the request was already used in this session (ADR 0014 section 9).
    Replayed,
    /// The session's operation budget is used up.
    BudgetExhausted,
    /// The browser cancelled the request (`onRequestCanceled`) before an outcome was available
    /// (WebAuthn `AbortError`).
    Aborted,
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadRequest => write!(f, "bad_request"),
            Self::Unauthorized => write!(f, "unauthorized"),
            Self::Forbidden => write!(f, "forbidden"),
            Self::NotFound => write!(f, "not_found"),
            Self::Conflict => write!(f, "conflict"),
            Self::Internal => write!(f, "internal"),
            Self::VersionMismatch => write!(f, "version_mismatch"),
            Self::MessageTooLarge => write!(f, "message_too_large"),
            Self::MalformedMessage => write!(f, "malformed_message"),
            Self::NotSupported => write!(f, "not_supported"),
            Self::InvalidState => write!(f, "invalid_state"),
            Self::OriginInvalid => write!(f, "origin_invalid"),
            Self::Busy => write!(f, "busy"),
            Self::Timeout => write!(f, "timeout"),
            Self::Replayed => write!(f, "replayed"),
            Self::BudgetExhausted => write!(f, "budget_exhausted"),
            Self::Aborted => write!(f, "aborted"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecommendedAction {
    None,
    Retry,
    RetryWithBackoff,
    FixRequest,
    UpgradeClient,
    Abort,
}

impl fmt::Display for RecommendedAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => write!(f, "none"),
            Self::Retry => write!(f, "retry"),
            Self::RetryWithBackoff => write!(f, "retry_with_backoff"),
            Self::FixRequest => write!(f, "fix_request"),
            Self::UpgradeClient => write!(f, "upgrade_client"),
            Self::Abort => write!(f, "abort"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolError {
    pub code: ErrorCode,
    pub message: String,
    pub recommended_action: RecommendedAction,
}

impl ProtocolError {
    pub fn new(code: ErrorCode, message: impl Into<String>, action: RecommendedAction) -> Self {
        Self {
            code,
            message: message.into(),
            recommended_action: action,
        }
    }

    pub fn malformed(message: impl Into<String>) -> Self {
        Self::new(
            ErrorCode::MalformedMessage,
            message,
            RecommendedAction::FixRequest,
        )
    }

    pub fn oversized(size: usize, max: usize) -> Self {
        Self::new(
            ErrorCode::MessageTooLarge,
            format!("message size {} exceeds maximum {}", size, max),
            RecommendedAction::FixRequest,
        )
    }

    pub fn version_mismatch(offer: &ProtocolVersion) -> Self {
        Self::new(
            ErrorCode::VersionMismatch,
            format!(
                "incompatible protocol version {}: supported {}",
                offer, CURRENT_VERSION,
            ),
            RecommendedAction::UpgradeClient,
        )
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for ProtocolError {}

impl ProtocolError {
    pub fn validate_message(message: &str) -> Result<(), ValidationErrors> {
        let mut errors = Vec::new();
        if message.len() > MAX_DIAGNOSTIC_LEN {
            errors.push(format!(
                "error message exceeds maximum length {} (got {})",
                MAX_DIAGNOSTIC_LEN,
                message.len()
            ));
        }
        if message.contains('\0') {
            errors.push("error message must not contain null bytes".to_string());
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(ValidationErrors(errors))
        }
    }
}

/// Longest user token [`AdminRequest::UnlockProfile`] and [`AdminRequest::Sync`] take.
pub const MAX_USER_TOKEN_LEN: usize = 12_288;

/// A user's access token: never shown by `Debug`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UserToken(String);

impl UserToken {
    pub fn new(token: String) -> Self {
        Self(token)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for UserToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for UserToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserToken(..)")
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum AdminRequest {
    Ping,
    Status,
    ListCredentials {
        #[serde(skip_serializing_if = "Option::is_none")]
        rp_id: Option<String>,
    },
    DeleteCredential {
        credential_ref: CredentialRef,
    },
    RenameCredential {
        credential_ref: CredentialRef,
        #[serde(skip_serializing_if = "Option::is_none")]
        user_name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        display_name: Option<String>,
    },
    ProfileStatus {
        profile_id: ProfileId,
    },
    ReloadPolicy {
        profile_id: ProfileId,
    },
    ListGrants {
        #[serde(skip_serializing_if = "Option::is_none")]
        profile_id: Option<ProfileId>,
    },
    ShowGrant {
        grant_id: GrantId,
    },
    RevokeGrant {
        grant_id: GrantId,
    },
    ListSessions {
        #[serde(skip_serializing_if = "Option::is_none")]
        profile_id: Option<ProfileId>,
        /// The last session of the page before.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<PrincipalSessionId>,
    },
    ShowSession {
        session_id: PrincipalSessionId,
    },
    RevokeSession {
        session_id: PrincipalSessionId,
    },
    /// End every session of every profile at once.
    RevokeAllSessions,
    /// Who used how much of `[agents.quota]`.
    Quota,
    AuditStatus,
    AuditVerify,
    AuditExport {
        format: AuditExportFormat,
    },
    ListProfiles,
    ShowProfile {
        profile_id: ProfileId,
    },
    EnableProfile {
        profile_id: ProfileId,
    },
    DisableProfile {
        profile_id: ProfileId,
    },
    ShowPolicy {
        profile_id: ProfileId,
    },
    ShowCredential {
        credential_ref: CredentialRef,
    },
    RevokeCredential {
        credential_ref: CredentialRef,
    },
    ShowDelegation {
        grant_id: GrantId,
    },
    ListDelegations {
        #[serde(skip_serializing_if = "Option::is_none")]
        profile_id: Option<ProfileId>,
    },
    RevokeDelegation {
        grant_id: GrantId,
    },
    LaunchPrincipal {
        profile_id: ProfileId,
        command: Vec<String>,
        /// The identity the launching administrative client asserts for the session (a remote
        /// gateway's token, `token:<id>`): recorded on the session and in its audit records.
        /// Absent from the frame when unset, so a launch without it is unchanged on the wire; a
        /// daemon that predates the field refuses a launch that sets it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        external_principal: Option<ExternalPrincipal>,
    },
    TerminatePrincipal {
        profile_id: ProfileId,
    },
    /// Open the profile's store (`storage.vault`) with its user's access token.
    UnlockProfile {
        profile_id: ProfileId,
        user_token: UserToken,
    },
    /// End what `UnlockProfile` started.
    LockProfile {
        profile_id: ProfileId,
    },
    WaitPrincipal {
        session_id: PrincipalSessionId,
        timeout_ms: u32,
    },
    ProfileCheck {
        profile_id: ProfileId,
    },
    LaunchBrowser {
        profile_id: ProfileId,
        #[serde(skip_serializing_if = "Option::is_none")]
        start_url: Option<String>,
    },
    /// List the persistent granted rules (ADR 0014 section 8.4). Distinct from `ListGrants`,
    /// which lists browser session grants.
    ListGrantedRules {
        #[serde(skip_serializing_if = "Option::is_none")]
        profile_id: Option<ProfileId>,
    },
    /// Revoke the granted rule of one RP and action.
    RevokeGrantedRule {
        profile_id: ProfileId,
        rp_id: String,
        action: GrantAction,
    },
    /// Revoke every granted rule of a profile.
    ClearGrantedRules {
        profile_id: ProfileId,
    },
    Shutdown,
    /// Whether a principal session is still running and, once it ended, why (the daemon keeps
    /// the reason for a while). Unlike `WaitPrincipal` it never consumes the record. A daemon
    /// that predates it refuses the request as malformed, which a caller reads as "reason
    /// unknown".
    SessionEnd {
        session_id: PrincipalSessionId,
    },
    /// What the daemon counted since it started. It waits for nothing. A daemon that predates it
    /// refuses the request as malformed.
    Metrics,
    /// Copy the user's own passkeys into the profile's store ([`crate::sync`]). For a gateway that
    /// checked who the user is. No request returns a passkey.
    Sync {
        profile_id: ProfileId,
        /// The user's token for sync. Vault checks it; a `local` store does not need it.
        user_token: UserToken,
        /// Whom the gateway says the request is from, for the audit.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        external_principal: Option<ExternalPrincipal>,
        action: SyncAction,
    },
    /// The key that synced passkeys are sealed to.
    SyncKey,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum SyncAction {
    Info,
    List {
        /// `next` of the page before.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<String>,
    },
    Put {
        /// Base64url.
        id: String,
        body: sync::PutBody,
    },
    Delete {
        id: String,
        body: sync::DeleteBody,
    },
}

/// Without the IDs, which belong into no log.
impl fmt::Debug for SyncAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "Info",
            Self::List { .. } => "List(..)",
            Self::Put { .. } => "Put(..)",
            Self::Delete { .. } => "Delete(..)",
        })
    }
}

/// The answer to [`AdminRequest::Sync`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncAnswer {
    Info(sync::Info),
    List(sync::PasskeyList),
    Put(sync::PutResult),
    /// Also if there was none.
    Deleted,
    Refused(sync::SyncError),
}

impl fmt::Debug for SyncAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Info(_) => f.write_str("Info(..)"),
            Self::List(_) => f.write_str("List(..)"),
            Self::Put(result) => write!(f, "Put({result:?})"),
            Self::Deleted => f.write_str("Deleted"),
            Self::Refused(error) => write!(f, "Refused({error:?})"),
        }
    }
}

/// Why a principal session ended, as the daemon that ended it recorded it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionEndReason {
    /// Its `max_session_ttl` ran out.
    Expired,
    /// `RevokeSession` (`agent-admin principals revoke`).
    Revoked,
    /// `TerminatePrincipal`.
    Terminated,
    /// Its profile was disabled.
    ProfileDisabled,
    /// The session's process exited by itself.
    Exited,
    /// The client that launched it is gone.
    ClientGone,
    /// The daemon shut down.
    DaemonShutdown,
    /// A reason this build does not know (sent by a newer daemon).
    #[serde(other)]
    Unknown,
}

/// The answer to `AdminRequest::SessionEnd`: `running`, or the reason it ended. A session the
/// daemon does not know (never launched, or its record expired) is a `NotFound` error.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionEndResponse {
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<SessionEndReason>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum AdminResponse {
    Pong,
    Status(DaemonStatus),
    CredentialList(CredentialList),
    Deleted,
    Renamed,
    ProfileStatus(ProfileStatusResponse),
    PolicyReloaded,
    PolicyRecompiled,
    GrantList(GrantList),
    GrantInfo(GrantInfo),
    SessionList(SessionList),
    SessionInfo(SessionInfo),
    GrantRevoked,
    SessionRevoked,
    AllSessionsRevoked {
        /// The principal sessions that ended.
        sessions: u32,
    },
    Quota(QuotaReport),
    AuditStatus(AuditStatusResponse),
    AuditVerified(AuditVerifyResponse),
    AuditExported(AuditExportedResponse),
    ProfileList(ProfileList),
    ProfileInfo(ProfileInfo),
    ProfileEnabled,
    ProfileDisabled,
    PolicyInfo(PolicyInfo),
    CredentialInfo(CredentialInfo),
    CredentialRevoked,
    DelegationInfo(GrantInfo),
    DelegationList(GrantList),
    DelegationRevoked,
    PrincipalLaunched(PrincipalLaunchedResponse),
    BrowserLaunched(BrowserLaunchedResponse),
    PrincipalTerminated,
    ProfileUnlocked {
        credentials: u32,
    },
    ProfileLocked,
    PrincipalWait(PrincipalWaitResponse),
    ProfileCheck(ProfileDiagnosticReport),
    GrantedRuleList(GrantedRuleList),
    GrantedRulesRevoked {
        revoked: u32,
    },
    ShutdownAccepted,
    SessionEnd(SessionEndResponse),
    Metrics(Box<DaemonMetrics>),
    Sync(SyncAnswer),
    SyncKey(sync::PublicKey),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum PrincipalRequest {
    Ping,
    Status,
    Authority,
    Instructions,
    Doctor,
    /// The accounts (credentials) this profile may sign in with. With `rp_id` the answer lists
    /// the credentials a sign-in at that site could use, with their user names, and only when the
    /// live policy has a non-deny rule for the site (exact, or the `*` rule); without it the
    /// profile's pinned `credential_refs`.
    ListCredentials {
        profile_id: ProfileId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rp_id: Option<String>,
    },
    BrowserStatus,
    EnsureBrowser {
        #[serde(skip_serializing_if = "Option::is_none")]
        start_url: Option<String>,
        /// Start a headed browser instead of the default `--headless=new`. Honoured only when the
        /// profile sets no `browser_command` (that command carries its own flags).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        headed: bool,
        /// The caller can only use a CDP endpoint (the Playwright bootstrap, the chrome-devtools
        /// adapter). For a pipe-mode browser the daemon serves one through its filter to one
        /// client (the CDP relay), and `browser-control` is refused from then on. `agent browser`
        /// leaves it out: in pipe mode it drives the browser through `browser-control`.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        direct_cdp: bool,
    },
    BrowserControl {
        request_json: String,
        timeout_ms: u32,
    },
    /// The cookies this session's browser would send to `url`, for `passless_scrape` on a
    /// pipe-mode browser. Only for an `https` page of `[agents.firecrawl]` `sites` at which the
    /// profile may sign in.
    BrowserCookies {
        url: String,
    },
    /// Ask the human, before navigating, for `action` at `rp_id` (ADR 0014 amendment section
    /// 2.3). It can only lead to what a ceremony-time `request` for the same key could lead to,
    /// and only where the live policy resolves the key to `request`. `note` goes to the audit log
    /// only (sanitized, at most [`MAX_ACCESS_NOTE_BYTES`]) and is never shown in a prompt.
    /// `wait_ms` bounds how long this call waits for a decision (at most
    /// [`MAX_ACCESS_WAIT_MS`]); the request stays pending after it, and repeating the same call
    /// from the same principal session reports its state.
    ///
    /// `account` (`authenticate` only): a user name or a credential reference among the
    /// credentials a sign-in at `rp_id` may use. Once the policy allows it (already, or after the
    /// human approved a prompt that names the account), sign-ins at the site from this session's
    /// browser use that credential. Under the `*` rule the human is always asked.
    RequestAccess {
        rp_id: String,
        action: GrantAction,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
    },
    /// The sites at which this session's profile may sign in with a passkey, from the policy in force
    /// and the rules that a person granted.
    Sites,
    /// Keep the result of the sign-ins at `rp_id` that begin in this session's browser from now on, for
    /// `SignInResult`. The answer is `policy_denied` at once when the rules refuse every sign-in there.
    AwaitSignIn {
        rp_id: String,
    },
    /// What became of the newest sign-in since `AwaitSignIn`. Each result is given once.
    SignInResult {
        rp_id: String,
    },
}

/// What the daemon knows about a sign-in that an agent waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignInState {
    /// The session did not send `AwaitSignIn` for this site.
    NotAwaited,
    /// The daemon began no ceremony for exactly this RP ID since, or gave its result already. The page may
    /// have asked nevertheless: a repeated request does not count, nor one refused before its ceremony.
    NoRequest,
    /// As `NoRequest`, but there was a ceremony for another RP ID ([`SignInStatus::asked_site`]).
    OtherSite,
    InProgress,
    /// A person has to approve it.
    WaitingForApproval,
    /// The browser got a signature for the site. The site may still refuse it.
    PasskeyUsed,
    /// The rules, their limits or a person refused it.
    PolicyDenied,
    Failed,
}

/// The answer to `AwaitSignIn` and `SignInResult`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignInStatus {
    /// The normalized RP ID.
    pub rp_id: String,
    pub state: SignInState,
    /// Why it was refused or failed, as in the audit log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// With `OtherSite`: the RP ID that was asked for, if it is a domain above `rp_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked_site: Option<String>,
}

/// Whether a profile may sign in at a site.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteAccess {
    Allowed,
    /// Each sign-in, or the first one, waits for a person to approve it.
    AsksAPerson,
    NotAllowed,
}

/// A site at which a profile may sign in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    /// Its RP ID.
    pub site: String,
    pub sign_in: SiteAccess,
}

/// The answer to `PrincipalRequest::Sites`. It says what the rules allow, not where there is a
/// passkey.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteList {
    /// The sites with a rule of their own, or that a person approved for the profile.
    pub sites: Vec<Site>,
    /// The sites whose rule refuses sign-ins.
    pub not_allowed: Vec<String>,
    /// What holds for every site that is in neither list.
    pub other_sites: SiteAccess,
    /// The lists were cut: the profile has more rules than an answer holds.
    pub more_exist: bool,
}

/// The state a `RequestAccess` call reports (ADR 0014 amendment section 2.3). Every value is a
/// normal answer; only a malformed request or a broken connection is an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessRequestState {
    /// The live policy already allows the action at the site; nothing was prompted.
    AlreadyAllowed,
    /// The human has not decided yet: call again later with the same arguments.
    Pending,
    /// Approved. For `authenticate` the grant is persisted; for `register` a one-use approval
    /// waits for this principal session's next registration at the site.
    Approved,
    /// The human denied it.
    Denied,
    /// It ended without a decision (timeout, the notification server went away, or a policy
    /// change cancelled it).
    Expired,
    /// The site and action are in their cooldown after a recent deny or timeout.
    Cooldown,
    /// This principal session has a pending pre-request already, or asked too often.
    RateLimited,
    /// The live policy does not resolve the action at the site to `request`, or this session
    /// cannot run the ceremony (a `register` from a session that does not own the browser).
    NotRequestable,
    /// The profile does not list the action in `pre_request_actions`.
    NotEnabled,
    /// No prompt can be shown (no usable notification server).
    Unavailable,
    /// Another request for the site and action is in progress, or a limit of the escalation
    /// queue was reached.
    Busy,
}

impl AccessRequestState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AlreadyAllowed => "already_allowed",
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Cooldown => "cooldown",
            Self::RateLimited => "rate_limited",
            Self::NotRequestable => "not_requestable",
            Self::NotEnabled => "not_enabled",
            Self::Unavailable => "unavailable",
            Self::Busy => "busy",
        }
    }
}

/// The answer to `PrincipalRequest::RequestAccess`. The CLI's `--json` output and the MCP tool's
/// result carry the same object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRequestStatus {
    pub state: AccessRequestState,
    /// The normalized RP ID the request was decided for (the input when it did not validate).
    pub rp_id: String,
    pub action: GrantAction,
    /// For an approved `register`: seconds until the one-use approval lapses.
    pub expires_in_secs: Option<u64>,
    /// For `cooldown` and `rate_limited`, when known: seconds before asking again can help.
    pub retry_after_secs: Option<u64>,
    /// A daemon-written sentence for the agent; it never contains agent-supplied text.
    pub message: String,
}

/// The action a rule or a granted rule applies to. The wire form is `register` or `authenticate`
/// (it was `IntentAction` before the principal intent protocol was removed; the names on the wire
/// did not change).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum GrantAction {
    Register,
    Authenticate,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum PrincipalResponse {
    Pong,
    Status(DaemonStatus),
    Authority(EffectiveAuthority),
    Instructions(PrincipalInstructions),
    Doctor(DoctorResponse),
    CredentialList(PrincipalCredentialList),
    BrowserStatus(BrowserStatusResponse),
    BrowserEnsured(BrowserStatusResponse),
    BrowserControl {
        messages: Vec<String>,
    },
    /// In the order a browser sends them; empty when the browser has no session at the site.
    BrowserCookies {
        cookies: Vec<BrowserCookie>,
    },
    SignAssertionResult(SignAssertionResponse),
    AccessRequest(AccessRequestStatus),
    Sites(SiteList),
    SignIn(SignInStatus),
}

/// One cookie of a [`PrincipalResponse::BrowserCookies`]. Its value signs in as the user: it is not
/// printed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserCookie {
    pub name: String,
    pub value: String,
}

impl std::fmt::Debug for BrowserCookie {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserCookie")
            .field("name", &self.name)
            .field("value", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterCredentialRequest {
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_origin: Option<String>,
    pub rp_id: String,
    pub challenge_b64u: String,
    pub user_id_b64u: String,
    pub user_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rp_name: Option<String>,
    pub exclude_credentials: Vec<String>,
    #[serde(default)]
    pub pub_key_cred_params: Vec<i32>,
    pub user_verification: bool,
    pub cross_origin: bool,
    /// Identifiers of the client extensions the RP requested (names only, never their inputs).
    /// An extension the daemon cannot honor fails with `NotSupportedError` (ADR 0014 section 10.3).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
    /// The RP's attestation conveyance preference (`none`, `indirect`, `direct`, `enterprise`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<String>,
    /// The page's ceremony timeout in milliseconds; bounds how long a duplicate waits (ADR 0014 section 9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// `authenticatorSelection.authenticatorAttachment`. Passless is a roaming authenticator, so
    /// `platform` cannot be honored and fails with `NotSupportedError` (ADR 0014 invariant 22).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticator_attachment: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterCredentialResponse {
    pub credential_id_b64u: String,
    pub public_key_algorithm: i32,
    pub authenticator_data_b64u: String,
    pub attestation_object_b64u: String,
    pub client_data_json_b64u: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignAssertionRequest {
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_origin: Option<String>,
    pub rp_id: String,
    pub challenge_b64u: String,
    #[serde(default)]
    pub allow_credentials: Vec<String>,
    #[serde(default)]
    pub user_verification: bool,
    #[serde(default)]
    pub cross_origin: bool,
    /// Identifiers of the client extensions the RP requested (names only, never their inputs).
    /// An extension the daemon cannot honor fails with `NotSupportedError` (ADR 0014 section 10.2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
    /// The page's ceremony timeout in milliseconds; bounds how long a duplicate waits (ADR 0014 section 9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignAssertionResponse {
    pub credential_id_b64u: String,
    pub authenticator_data_b64u: String,
    pub signature_b64u: String,
    pub user_handle_b64u: String,
    pub client_data_json_b64u: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectiveAuthority {
    pub profile_id: String,
    pub mode: String,
    pub identity: AuthorityIdentity,
    pub policy_generation: String,
    pub rp_rules: Vec<AuthorityRpRule>,
    pub credentials: AuthorityCredentialScope,
    pub session: AuthoritySession,
    pub browser: AuthorityBrowser,
    pub risk_flags: Vec<AuthorityRisk>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityIdentity {
    pub acts_as_human: bool,
    pub credential_namespace: String,
    pub rp_identity: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityRpRule {
    pub rp_id: String,
    pub wildcard: bool,
    pub authenticate: AuthorityCeremony,
    pub register: AuthorityCeremony,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityCeremony {
    pub authorization: String,
    pub user_presence: String,
    pub user_verification: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityCredentialScope {
    /// How an operation matched by an exact rule finds its credentials: `pinned` (profile
    /// `credential_refs`, plus registration-granted credentials) or `discovered` (every
    /// credential of the RP).
    pub exact_rules: String,
    /// How an operation matched by the `*` rule finds its credentials: `discovered` (or only the
    /// credentials registration grants added at that RP, when there are any), or null when the
    /// profile has no `*` rule. Profile pins never apply to it (ADR 0014 amendment 2.1).
    pub wildcard: Option<String>,
    pub configured_reference_count: u32,
    pub selection: String,
}

/// [`AuthorityCredentialScope::exact_rules`] when profile `credential_refs` is set.
pub const AUTHORITY_SCOPE_PINNED: &str = "pinned";
/// [`AuthorityCredentialScope::exact_rules`] or `wildcard` when credentials are discovered per RP.
pub const AUTHORITY_SCOPE_DISCOVERED: &str = "discovered";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoritySession {
    pub max_session_ttl_secs: u64,
    pub principal_remaining_ttl_secs: u64,
    pub max_operations: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operations_used: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operations_remaining: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityBrowser {
    pub active: bool,
    pub cdp_exposure: String,
    pub direct_cdp: bool,
    pub full_session_authority: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityRisk {
    HumanIdentity,
    GlobalRpScope,
    AutonomousAuthentication,
    HumanBackendRegistration,
    DirectCdpPort,
    AmbiguousCredentialSelection,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalInstructions {
    pub profile_id: String,
    pub mode: String,
    pub instructions: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DelegationState {
    Pending,
    Approved,
    Denied,
    Cancelled,
    Expired,
    Revoked,
}

impl fmt::Display for DelegationState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pending => write!(f, "pending"),
            Self::Approved => write!(f, "approved"),
            Self::Denied => write!(f, "denied"),
            Self::Cancelled => write!(f, "cancelled"),
            Self::Expired => write!(f, "expired"),
            Self::Revoked => write!(f, "revoked"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditExportFormat {
    Json,
    Csv,
}

impl fmt::Display for AuditExportFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json => write!(f, "json"),
            Self::Csv => write!(f, "csv"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileStatusResponse {
    pub profile_id: String,
    pub mode: String,
    pub policy_generation: u64,
    pub active_grants: u32,
    pub active_sessions: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantInfo {
    pub grant_id: GrantId,
    pub profile_id: String,
    pub rp_id: String,
    pub credential_ref: CredentialRef,
    pub state: DelegationState,
    pub created_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantList {
    pub grants: Vec<GrantInfo>,
    pub total: u32,
}

/// One persistent granted rule (ADR 0014 section 8.4).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantedRuleInfo {
    pub rp_id: String,
    pub action: String,
    /// `escalation` or `registration`.
    pub kind: String,
    /// RFC 3339 time of the approval.
    pub granted_at: String,
    /// The approving escalation's ID.
    pub request_id: String,
    /// The origin of the ceremony that requested it; empty for an `authenticate` pre-request,
    /// which has no page (granted-rules store version 2).
    pub origin: String,
    /// The permitting configuration rule: the exact RP ID or `*`.
    pub rule: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
    /// Who raised the escalation: `ceremony` or `pre_request` (ADR 0014 amendment section 7).
    /// Absent from an older daemon's answer, which means `ceremony`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// The granted rules of one profile. A store that failed to load is disabled (fail closed) and
/// lists no rules.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileGrantedRules {
    pub profile_id: String,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_reason: Option<String>,
    /// Digest of the profile's granted rules (separate from the policy digest).
    pub digest: String,
    pub rules: Vec<GrantedRuleInfo>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantedRuleList {
    pub profiles: Vec<ProfileGrantedRules>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionInfo {
    pub session_id: PrincipalSessionId,
    pub profile_id: String,
    pub pid: u32,
    pub created_at: u64,
    pub expires_at: u64,
    /// The identity the launching administrative client asserted (`LaunchPrincipal`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_principal: Option<ExternalPrincipal>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionList {
    /// Ordered by session ID. A message holds only so many: if the first one has fewer than `total`,
    /// ask again with `after` until none is returned. Sessions end meanwhile, and `total` with them.
    pub sessions: Vec<SessionInfo>,
    /// All sessions, not only those of this page.
    pub total: u32,
}

/// What users have used of `[agents.quota]`, those with the most first.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaReport {
    /// What a user may write into the audit in a day; 0: there is no quota.
    pub audit_bytes_per_day: u64,
    /// As many as fit into one message.
    pub users: Vec<QuotaUse>,
    /// How many there are.
    pub total: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaUse {
    /// The external principal, or `profile:<id>`.
    pub user: String,
    /// The profile of the last record that names one.
    pub profile_id: Option<ProfileId>,
    /// What counts of the audit now.
    pub audit_bytes: u64,
    /// Of these, refusals.
    pub refusal_bytes: u64,
    /// Seconds until something can begin again; absent if it can now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_in: Option<u64>,
}

impl QuotaReport {
    pub fn new(audit_bytes_per_day: u64, mut users: Vec<QuotaUse>) -> Self {
        let total = u32::try_from(users.len()).unwrap_or(u32::MAX);
        users.truncate(fitting(&users));
        Self {
            audit_bytes_per_day,
            users,
            total,
        }
    }
}

/// How many of these fit into one message.
fn fitting<T: Serialize>(items: &[T]) -> usize {
    /// Left for the rest of the response.
    const ENVELOPE: usize = 512;

    let mut size = ENVELOPE;
    let fit = items.iter().take_while(|item| {
        size += serde_json::to_vec(item).map_or(MAX_MESSAGE_SIZE, |json| json.len() + 1);
        size <= MAX_MESSAGE_SIZE
    });
    fit.count()
}

impl SessionList {
    /// The sessions after `after` that fit into one message.
    pub fn page(mut sessions: Vec<SessionInfo>, after: Option<&PrincipalSessionId>) -> Self {
        let total = u32::try_from(sessions.len()).unwrap_or(u32::MAX);
        sessions.sort_by(|a, b| a.session_id.as_str().cmp(b.session_id.as_str()));
        if let Some(after) = after {
            sessions.retain(|session| session.session_id.as_str() > after.as_str());
        }
        sessions.truncate(fitting(&sessions));
        Self { sessions, total }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditStatusResponse {
    pub enabled: bool,
    pub entry_count: u64,
    pub latest_entry_at: Option<u64>,
    /// Records that standard output did not get; absent when they are not written there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout_dropped: Option<u64>,
    /// Records, of `entry_count`, that are no longer in the files because of the limit; absent when
    /// all are.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub deleted: u64,
}

fn is_zero(count: &u64) -> bool {
    *count == 0
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditVerifyResponse {
    pub verified: bool,
    pub entries_checked: u64,
    pub integrity_ok: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditExportedResponse {
    pub entry_count: u64,
    pub format: AuditExportFormat,
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalLaunchedResponse {
    pub session_id: PrincipalSessionId,
    pub pid: u32,
    pub profile_id: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserLaunchedResponse {
    pub lease_id: String,
    pub profile_id: String,
    pub pid: u32,
    pub start_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdp_endpoint: Option<String>,
    /// WebAuthn interception of the lease: `attached`, `pending` (re-attaching within the grace
    /// period) or `degraded` (ADR 0014 section 7, plan D6 layer 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interception: Option<String>,
    /// The extension's last reported `isAllowedIncognitoAccess()` (enforced from P10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incognito_allowed: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalWaitResponse {
    pub running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorResponse {
    pub healthy: bool,
    pub checks: Vec<DoctorCheck>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorCheck {
    pub name: String,
    pub passed: bool,
    pub message: String,
}

impl DoctorCheck {
    /// How a report prints the check: `FAIL`, `warn` or `ok`. A warning is a passing check whose
    /// message starts with `warning:` (the JSON schema has no severity: `passed` stays what the
    /// health of the report is computed from).
    pub fn mark(&self) -> &'static str {
        if !self.passed {
            "FAIL"
        } else if self.message.starts_with("warning:") {
            "warn"
        } else {
            "ok"
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileDiagnosticReport {
    pub profile_id: String,
    pub enabled: bool,
    pub mode: String,
    pub browser_lease_state: Option<String>,
    pub policy_generation: u64,
    pub audit_gate_healthy: bool,
    pub pin_storage_available: bool,
    pub pin_set: bool,
    pub checks: Vec<DoctorCheck>,
}

impl ProfileDiagnosticReport {
    pub fn is_healthy(&self) -> bool {
        // The `pin_storage` check says whether the missing PIN storage matters for the mode.
        self.enabled && self.audit_gate_healthy && self.checks.iter().all(|c| c.passed)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserStatusResponse {
    pub running: bool,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdp_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_browser_context: Option<bool>,
    /// WebAuthn interception of the lease: `attached`, `pending` (re-attaching within the grace
    /// period) or `degraded` (ADR 0014 section 7, plan D6 layer 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interception: Option<String>,
    /// The extension's last reported `isAllowedIncognitoAccess()` (enforced from P10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incognito_allowed: Option<bool>,
    /// How CDP reaches the lease's browser: `pipe` (only through the daemon: `browser-control`, or
    /// the relay's `cdp_endpoint` for a `direct_cdp` caller) or `port` (the loopback
    /// `cdp_endpoint`). Absent when there is no browser.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdp_exposure: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalCredentialSummary {
    pub credential_ref: CredentialRef,
    pub rp_id: String,
    pub user_name: String,
    pub display_name: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalCredentialList {
    pub credentials: Vec<PrincipalCredentialSummary>,
    pub total: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonStatus {
    pub daemon_version: String,
    pub protocol_version: ProtocolVersion,
    pub backend: String,
    pub uptime_secs: u64,
    pub credential_count: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialSummary {
    pub credential_ref: CredentialRef,
    pub rp_id: String,
    pub user_name: String,
    pub display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialList {
    pub credentials: Vec<CredentialSummary>,
    pub total: u32,
    /// What is not in the list, for a human to read: passkeys that cannot be opened, and stores that
    /// cannot be read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileSummary {
    pub profile_id: String,
    pub enabled: bool,
    pub mode: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileList {
    pub profiles: Vec<ProfileSummary>,
    pub total: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileInfo {
    pub profile_id: String,
    pub enabled: bool,
    pub mode: String,
    pub policy_generation: u64,
    pub active_grants: u32,
    pub active_sessions: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyInfo {
    pub profile_id: String,
    pub policy_generation: u64,
    pub digest: String,
    /// Digest of the profile's granted rules (ADR 0014 section 8.4), reported next to the
    /// configuration digest and never folded into it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants_digest: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialInfo {
    pub credential_ref: CredentialRef,
    pub rp_id: String,
    pub user_name: String,
    pub display_name: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "role", rename_all = "lowercase")]
pub enum RequestFrame {
    Admin(AdminRequestFrame),
    Principal(PrincipalRequestFrame),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminRequestFrame {
    pub v: ProtocolVersion,
    pub seq: u64,
    pub action: AdminRequest,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalRequestFrame {
    pub v: ProtocolVersion,
    pub seq: u64,
    pub action: PrincipalRequest,
    pub capability_proof: PrincipalCapabilityProof,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "role", rename_all = "lowercase")]
pub enum ResponseFrame {
    Admin(AdminResponseFrame),
    Principal(PrincipalResponseFrame),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "status", rename_all = "lowercase")]
pub enum AdminResponseFrame {
    Ok {
        v: ProtocolVersion,
        seq: u64,
        action: AdminResponse,
    },
    Error {
        v: ProtocolVersion,
        seq: u64,
        error: ProtocolError,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "status", rename_all = "lowercase")]
pub enum PrincipalResponseFrame {
    Ok {
        v: ProtocolVersion,
        seq: u64,
        action: Box<PrincipalResponse>,
    },
    Error {
        v: ProtocolVersion,
        seq: u64,
        error: ProtocolError,
    },
}

impl RequestFrame {
    pub fn version(&self) -> ProtocolVersion {
        match self {
            Self::Admin(f) => f.v,
            Self::Principal(f) => f.v,
        }
    }

    pub fn seq(&self) -> u64 {
        match self {
            Self::Admin(f) => f.seq,
            Self::Principal(f) => f.seq,
        }
    }

    pub fn role(&self) -> Role {
        match self {
            Self::Admin(_) => Role::Admin,
            Self::Principal(_) => Role::Principal,
        }
    }
}

impl ResponseFrame {
    pub fn version(&self) -> ProtocolVersion {
        match self {
            Self::Admin(AdminResponseFrame::Ok { v, .. }) => *v,
            Self::Admin(AdminResponseFrame::Error { v, .. }) => *v,
            Self::Principal(PrincipalResponseFrame::Ok { v, .. }) => *v,
            Self::Principal(PrincipalResponseFrame::Error { v, .. }) => *v,
        }
    }

    pub fn seq(&self) -> u64 {
        match self {
            Self::Admin(AdminResponseFrame::Ok { seq, .. }) => *seq,
            Self::Admin(AdminResponseFrame::Error { seq, .. }) => *seq,
            Self::Principal(PrincipalResponseFrame::Ok { seq, .. }) => *seq,
            Self::Principal(PrincipalResponseFrame::Error { seq, .. }) => *seq,
        }
    }

    pub fn role(&self) -> Role {
        match self {
            Self::Admin(_) => Role::Admin,
            Self::Principal(_) => Role::Principal,
        }
    }

    pub fn is_ok(&self) -> bool {
        matches!(
            self,
            Self::Admin(AdminResponseFrame::Ok { .. })
                | Self::Principal(PrincipalResponseFrame::Ok { .. }),
        )
    }
}

impl AdminRequestFrame {
    pub fn new(seq: u64, action: AdminRequest) -> Self {
        Self {
            v: CURRENT_VERSION,
            seq,
            action,
        }
    }
}

impl PrincipalRequestFrame {
    pub fn new(
        seq: u64,
        action: PrincipalRequest,
        capability_proof: PrincipalCapabilityProof,
    ) -> Self {
        Self {
            v: CURRENT_VERSION,
            seq,
            action,
            capability_proof,
        }
    }
}

impl AdminResponseFrame {
    pub fn ok(seq: u64, action: AdminResponse) -> Self {
        Self::Ok {
            v: CURRENT_VERSION,
            seq,
            action,
        }
    }

    pub fn error(seq: u64, error: ProtocolError) -> Self {
        Self::Error {
            v: CURRENT_VERSION,
            seq,
            error,
        }
    }
}

impl PrincipalResponseFrame {
    pub fn ok(seq: u64, action: PrincipalResponse) -> Self {
        Self::Ok {
            v: CURRENT_VERSION,
            seq,
            action: Box::new(action),
        }
    }

    pub fn error(seq: u64, error: ProtocolError) -> Self {
        Self::Error {
            v: CURRENT_VERSION,
            seq,
            error,
        }
    }
}

pub trait Validate {
    fn validate(&self) -> Result<(), ValidationErrors>;
}

#[derive(Clone, Debug, PartialEq)]
pub struct ValidationErrors(pub Vec<String>);

impl ValidationErrors {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for ValidationErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "validation failed: {}", self.0.join("; "))
    }
}

impl std::error::Error for ValidationErrors {}

fn check_str(s: &str, field: &str, max_len: usize, errors: &mut Vec<String>) {
    if s.is_empty() {
        errors.push(format!("{}: must not be empty", field));
    } else if s.len() > max_len {
        errors.push(format!(
            "{}: exceeds maximum length {} (got {})",
            field,
            max_len,
            s.len(),
        ));
    }
    if s.contains('\0') {
        errors.push(format!("{}: must not contain null bytes", field));
    }
}

impl Validate for AdminRequest {
    fn validate(&self) -> Result<(), ValidationErrors> {
        let mut errors = Vec::new();
        match self {
            Self::Ping
            | Self::Status
            | Self::Shutdown
            | Self::AuditStatus
            | Self::AuditVerify
            | Self::Metrics
            | Self::SyncKey => {}
            Self::ListCredentials { rp_id } => {
                if let Some(id) = rp_id {
                    check_str(id, "rp_id", MAX_RP_ID_LEN, &mut errors);
                }
            }
            Self::DeleteCredential { .. } => {}
            Self::RenameCredential {
                user_name,
                display_name,
                ..
            } => {
                if user_name.is_none() && display_name.is_none() {
                    errors
                        .push("rename: at least one of user_name or display_name required".into());
                }
                if let Some(name) = user_name {
                    check_str(name, "user_name", MAX_USER_NAME_LEN, &mut errors);
                }
                if let Some(name) = display_name {
                    check_str(name, "display_name", MAX_DISPLAY_NAME_LEN, &mut errors);
                }
            }
            Self::ProfileStatus { .. }
            | Self::ReloadPolicy { .. }
            | Self::ListGrants { .. }
            | Self::ShowGrant { .. }
            | Self::RevokeGrant { .. }
            | Self::ListSessions { .. }
            | Self::ShowSession { .. }
            | Self::RevokeSession { .. }
            | Self::RevokeAllSessions
            | Self::Quota
            | Self::SessionEnd { .. }
            | Self::ListProfiles
            | Self::EnableProfile { .. }
            | Self::DisableProfile { .. }
            | Self::ShowCredential { .. }
            | Self::RevokeCredential { .. }
            | Self::ShowDelegation { .. }
            | Self::ListDelegations { .. }
            | Self::RevokeDelegation { .. } => {}
            Self::ShowProfile { .. } | Self::ShowPolicy { .. } | Self::ProfileCheck { .. } => {}
            Self::AuditExport { .. } => {}
            Self::LaunchBrowser { .. } => {}
            Self::ListGrantedRules { .. } | Self::ClearGrantedRules { .. } => {}
            Self::RevokeGrantedRule { rp_id, .. } => {
                check_str(rp_id, "rp_id", MAX_RP_ID_LEN, &mut errors);
            }
            Self::LaunchPrincipal {
                command,
                external_principal,
                ..
            } => {
                // Deserializing already checked it; a value built in-process is checked again.
                if let Some(external) = external_principal
                    && let Err(e) = ExternalPrincipal::new(external.as_str())
                {
                    errors.push(format!("launch_principal: external_principal: {e}"));
                }
                if command.is_empty() {
                    errors.push("launch_principal: command must not be empty".into());
                }
                if command.len() > MAX_ARGV_COUNT {
                    errors.push(format!(
                        "launch_principal: command exceeds maximum arg count {} (got {})",
                        MAX_ARGV_COUNT,
                        command.len()
                    ));
                }
                for (i, arg) in command.iter().enumerate() {
                    if arg.contains('\0') {
                        errors.push(format!(
                            "launch_principal: command[{}] must not contain null bytes",
                            i
                        ));
                    }
                    if arg.len() > MAX_ARGV_LEN {
                        errors.push(format!(
                            "launch_principal: command[{}] exceeds maximum length {} (got {})",
                            i,
                            MAX_ARGV_LEN,
                            arg.len()
                        ));
                    }
                }
            }
            Self::TerminatePrincipal { .. } | Self::LockProfile { .. } => {}
            Self::UnlockProfile { user_token, .. } => check_str(
                user_token.expose(),
                "user_token",
                MAX_USER_TOKEN_LEN,
                &mut errors,
            ),
            // The rest is checked where it is answered, with an error for the user's passless.
            Self::Sync { user_token, .. } => {
                let len = user_token.expose().len();
                if len > MAX_USER_TOKEN_LEN {
                    errors.push(format!(
                        "user_token: exceeds maximum length {MAX_USER_TOKEN_LEN} (got {len})"
                    ));
                }
            }
            Self::WaitPrincipal { timeout_ms, .. } => {
                if *timeout_ms > 5000 {
                    errors.push(format!(
                        "wait_principal: timeout_ms must be <= 5000 (got {})",
                        timeout_ms
                    ));
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(ValidationErrors(errors))
        }
    }
}

impl Validate for PrincipalRequest {
    fn validate(&self) -> Result<(), ValidationErrors> {
        let mut errors = Vec::new();
        match self {
            Self::Ping
            | Self::Status
            | Self::Authority
            | Self::Instructions
            | Self::Doctor
            | Self::Sites
            | Self::BrowserStatus => {}
            Self::ListCredentials { rp_id, .. } => {
                if let Some(rp_id) = rp_id {
                    check_str(rp_id, "list_credentials: rp_id", MAX_RP_ID_LEN, &mut errors);
                }
            }
            Self::EnsureBrowser { start_url, .. } => {
                if let Some(url) = start_url {
                    check_str(url, "start_url", MAX_START_URL_LEN, &mut errors);
                }
            }
            Self::BrowserControl {
                request_json,
                timeout_ms,
            } => {
                if request_json.is_empty() {
                    errors.push("browser_control: request_json must not be empty".into());
                }
                if request_json.len() > MAX_CDP_REQUEST_LEN {
                    errors.push(format!(
                        "browser_control: request_json exceeds maximum length {} (got {})",
                        MAX_CDP_REQUEST_LEN,
                        request_json.len()
                    ));
                }
                if request_json.contains('\0') {
                    errors.push("browser_control: request_json must not contain null bytes".into());
                }
                if *timeout_ms == 0 || *timeout_ms > MAX_CDP_TIMEOUT_MS {
                    errors.push(format!(
                        "browser_control: timeout_ms must be between 1 and {}",
                        MAX_CDP_TIMEOUT_MS
                    ));
                }
            }
            Self::BrowserCookies { url } => {
                check_str(url, "browser_cookies: url", MAX_START_URL_LEN, &mut errors);
            }
            Self::AwaitSignIn { rp_id } | Self::SignInResult { rp_id } => {
                check_str(rp_id, "sign_in: rp_id", MAX_RP_ID_LEN, &mut errors);
            }
            Self::RequestAccess {
                rp_id,
                action,
                note,
                wait_ms,
                account,
            } => {
                check_str(rp_id, "request_access: rp_id", MAX_RP_ID_LEN, &mut errors);
                if let Some(account) = account {
                    check_str(
                        account,
                        "request_access: account",
                        MAX_USER_NAME_LEN,
                        &mut errors,
                    );
                    if *action != GrantAction::Authenticate {
                        errors.push(
                            "request_access: account is only valid for authenticate".to_string(),
                        );
                    }
                }
                if let Some(note) = note
                    && note.len() > MAX_ACCESS_NOTE_WIRE_LEN
                {
                    errors.push(format!(
                        "request_access: note exceeds maximum length {} (got {})",
                        MAX_ACCESS_NOTE_WIRE_LEN,
                        note.len()
                    ));
                }
                if wait_ms.is_some_and(|wait| wait > MAX_ACCESS_WAIT_MS) {
                    errors.push(format!(
                        "request_access: wait_ms must be at most {}",
                        MAX_ACCESS_WAIT_MS
                    ));
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(ValidationErrors(errors))
        }
    }
}

impl Validate for RegisterCredentialRequest {
    fn validate(&self) -> Result<(), ValidationErrors> {
        let mut errors = Vec::new();
        check_str(&self.origin, "origin", MAX_REG_ORIGIN_LEN, &mut errors);
        if let Some(ref top_origin) = self.top_origin {
            check_str(top_origin, "top_origin", MAX_REG_ORIGIN_LEN, &mut errors);
        }
        check_str(&self.rp_id, "rp_id", MAX_RP_ID_LEN, &mut errors);
        check_str(
            &self.challenge_b64u,
            "challenge_b64u",
            MAX_REG_CHALLENGE_B64U_LEN,
            &mut errors,
        );
        if self.challenge_b64u.is_empty() {
            errors.push("challenge_b64u: must not be empty".into());
        }
        check_str(
            &self.user_id_b64u,
            "user_id_b64u",
            MAX_REG_USER_ID_B64U_LEN,
            &mut errors,
        );
        if self.user_id_b64u.is_empty() {
            errors.push("user_id_b64u: must not be empty".into());
        }
        check_str(&self.user_name, "user_name", MAX_USER_NAME_LEN, &mut errors);
        if let Some(ref name) = self.user_display_name {
            check_str(name, "user_display_name", MAX_DISPLAY_NAME_LEN, &mut errors);
        }
        if let Some(ref name) = self.rp_name {
            check_str(name, "rp_name", MAX_DISPLAY_NAME_LEN, &mut errors);
        }
        if self.pub_key_cred_params.is_empty() {
            errors.push("pub_key_cred_params: must contain at least one algorithm".into());
        }
        if self.pub_key_cred_params.len() > 16 {
            errors.push("pub_key_cred_params: exceeds maximum count 16".into());
        }
        if self.exclude_credentials.len() > MAX_REG_EXCLUDE_CREDENTIALS {
            errors.push(format!(
                "exclude_credentials: exceeds maximum count {} (got {})",
                MAX_REG_EXCLUDE_CREDENTIALS,
                self.exclude_credentials.len()
            ));
        }
        for (i, cred) in self.exclude_credentials.iter().enumerate() {
            if cred.len() > MAX_REG_EXCLUDE_CREDENTIAL_ENTRY_LEN {
                errors.push(format!(
                    "exclude_credentials[{}]: exceeds maximum length {} (got {})",
                    i,
                    MAX_REG_EXCLUDE_CREDENTIAL_ENTRY_LEN,
                    cred.len()
                ));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(ValidationErrors(errors))
        }
    }
}

impl Validate for RequestFrame {
    fn validate(&self) -> Result<(), ValidationErrors> {
        let mut errors = Vec::new();

        if let Err(e) = ProtocolVersion::negotiate(self.version()) {
            errors.push(e.message);
        }

        let action_result = match self {
            Self::Admin(f) => f.action.validate(),
            Self::Principal(f) => f.action.validate(),
        };
        if let Err(ve) = action_result {
            errors.extend(ve.0);
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(ValidationErrors(errors))
        }
    }
}

#[derive(Debug)]
pub enum CodecError {
    Serialize(String),
    Deserialize(String),
    Oversized { size: usize, max: usize },
    Truncated,
    Io(std::io::Error),
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Serialize(e) => write!(f, "serialization error: {}", e),
            Self::Deserialize(e) => write!(f, "deserialization error: {}", e),
            Self::Oversized { size, max } => {
                write!(f, "message too large: {} bytes (max {})", size, max)
            }
            Self::Truncated => write!(f, "message truncated (exceeds buffer)"),
            Self::Io(e) => write!(f, "I/O error: {}", e),
        }
    }
}

impl std::error::Error for CodecError {}

impl From<serde_json::Error> for CodecError {
    fn from(e: serde_json::Error) -> Self {
        Self::Deserialize(e.to_string())
    }
}

impl From<std::io::Error> for CodecError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

#[cfg(target_os = "linux")]
pub struct SeqpacketCodec;

#[cfg(target_os = "linux")]
impl SeqpacketCodec {
    pub fn encode<T: Serialize>(msg: &T) -> Result<Vec<u8>, CodecError> {
        let bytes = serde_json::to_vec(msg).map_err(|e| CodecError::Serialize(e.to_string()))?;
        if bytes.len() > MAX_MESSAGE_SIZE {
            return Err(CodecError::Oversized {
                size: bytes.len(),
                max: MAX_MESSAGE_SIZE,
            });
        }
        Ok(bytes)
    }

    pub fn decode<T: serde::de::DeserializeOwned>(buf: &[u8]) -> Result<T, CodecError> {
        if buf.len() > MAX_MESSAGE_SIZE {
            return Err(CodecError::Oversized {
                size: buf.len(),
                max: MAX_MESSAGE_SIZE,
            });
        }
        serde_json::from_slice(buf).map_err(|e| CodecError::Deserialize(e.to_string()))
    }

    pub fn send_msg<T: Serialize>(fd: RawFd, msg: &T) -> Result<usize, CodecError> {
        let bytes = Self::encode(msg)?;
        let n = unsafe { libc::send(fd, bytes.as_ptr() as *const libc::c_void, bytes.len(), 0) };
        if n < 0 {
            return Err(CodecError::Io(std::io::Error::last_os_error()));
        }
        Ok(n as usize)
    }

    pub fn recv_msg<T: serde::de::DeserializeOwned>(fd: RawFd) -> Result<T, CodecError> {
        let mut buf = vec![0u8; MAX_MESSAGE_SIZE];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: MAX_MESSAGE_SIZE,
        };
        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;

        let n = unsafe { libc::recvmsg(fd, &mut hdr, 0) };
        if n < 0 {
            return Err(CodecError::Io(std::io::Error::last_os_error()));
        }
        if hdr.msg_flags & libc::MSG_TRUNC != 0 {
            return Err(CodecError::Truncated);
        }
        Self::decode(&buf[..n as usize])
    }

    pub fn send_msg_with_fds<T: Serialize>(
        fd: RawFd,
        msg: &T,
        fds: &[RawFd],
    ) -> Result<usize, CodecError> {
        let bytes = Self::encode(msg)?;

        let mut iov = libc::iovec {
            iov_base: bytes.as_ptr() as *mut libc::c_void,
            iov_len: bytes.len(),
        };

        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;

        let mut cmsg_buf: Vec<u8> = Vec::new();
        if !fds.is_empty() {
            let fds_len = std::mem::size_of_val(fds);
            let cmsg_space = unsafe { libc::CMSG_SPACE(fds_len as libc::c_uint) } as usize;
            cmsg_buf.resize(cmsg_space, 0);

            hdr.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
            hdr.msg_controllen = cmsg_space;

            let cmsg = unsafe { libc::CMSG_FIRSTHDR(&hdr) };
            if cmsg.is_null() {
                return Err(CodecError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "CMSG_FIRSTHDR returned null",
                )));
            }

            unsafe {
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(fds_len as libc::c_uint) as usize;
                let data_ptr = libc::CMSG_DATA(cmsg);
                std::ptr::copy_nonoverlapping(fds.as_ptr() as *const u8, data_ptr, fds_len);
            }
        }

        let n = unsafe { libc::sendmsg(fd, &hdr, 0) };
        if n < 0 {
            return Err(CodecError::Io(std::io::Error::last_os_error()));
        }
        Ok(n as usize)
    }

    pub fn recv_msg_with_fds<T: serde::de::DeserializeOwned>(
        fd: RawFd,
        max_fds: usize,
    ) -> Result<(T, Vec<RawFd>), CodecError> {
        let mut buf = vec![0u8; MAX_MESSAGE_SIZE];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: MAX_MESSAGE_SIZE,
        };

        let fds_len = std::mem::size_of::<RawFd>() * max_fds;
        let cmsg_space = unsafe { libc::CMSG_SPACE(fds_len as libc::c_uint) } as usize;
        let mut cmsg_buf = vec![0u8; cmsg_space];

        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;
        hdr.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
        hdr.msg_controllen = cmsg_space;

        let n = unsafe { libc::recvmsg(fd, &mut hdr, libc::MSG_CMSG_CLOEXEC) };
        if n < 0 {
            return Err(CodecError::Io(std::io::Error::last_os_error()));
        }
        if hdr.msg_flags & libc::MSG_TRUNC != 0 {
            return Err(CodecError::Truncated);
        }
        if hdr.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(CodecError::Truncated);
        }

        let mut received_fds = Vec::new();
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&hdr) };
        while !cmsg.is_null() {
            let cmsg_ref = unsafe { &*cmsg };
            let cmsg_len_zero = unsafe { libc::CMSG_LEN(0) } as usize;
            if (cmsg_ref.cmsg_len as usize) < cmsg_len_zero {
                for &fd in &received_fds {
                    unsafe { libc::close(fd) };
                }
                return Err(CodecError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "cmsg_len < CMSG_LEN(0)",
                )));
            }
            if cmsg_ref.cmsg_level == libc::SOL_SOCKET && cmsg_ref.cmsg_type == libc::SCM_RIGHTS {
                let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
                let data_len = cmsg_ref.cmsg_len as usize - cmsg_len_zero;
                let fd_size = std::mem::size_of::<RawFd>();
                if !data_len.is_multiple_of(fd_size) {
                    for &fd in &received_fds {
                        unsafe { libc::close(fd) };
                    }
                    return Err(CodecError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "non-integral fd payload in SCM_RIGHTS",
                    )));
                }
                let fd_count = data_len / fd_size;
                if received_fds.len() + fd_count > max_fds {
                    for &fd in &received_fds {
                        unsafe { libc::close(fd) };
                    }
                    for i in 0..fd_count {
                        let excess_fd = unsafe {
                            std::ptr::read_unaligned(data_ptr.add(i * fd_size) as *const RawFd)
                        };
                        unsafe { libc::close(excess_fd) };
                    }
                    return Err(CodecError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "fd_count {} exceeds max_fds {}",
                            received_fds.len() + fd_count,
                            max_fds
                        ),
                    )));
                }
                for i in 0..fd_count {
                    let received_fd = unsafe {
                        std::ptr::read_unaligned(data_ptr.add(i * fd_size) as *const RawFd)
                    };
                    received_fds.push(received_fd);
                }
            }
            cmsg = unsafe { libc::CMSG_NXTHDR(&hdr, cmsg) };
        }

        match Self::decode(&buf[..n as usize]) {
            Ok(msg) => Ok((msg, received_fds)),
            Err(e) => {
                for &fd in &received_fds {
                    unsafe { libc::close(fd) };
                }
                Err(e)
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

#[cfg(target_os = "linux")]
impl PeerCred {
    pub fn from_fd(fd: RawFd) -> std::io::Result<Self> {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let ret = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut libc::ucred as *mut libc::c_void,
                &mut len,
            )
        };
        if ret != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(PeerCred {
            pid: cred.pid,
            uid: cred.uid,
            gid: cred.gid,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cred_ref(seed: &str) -> CredentialRef {
        CredentialRef::with_default_domain(seed.as_bytes())
    }

    fn test_capability_proof() -> PrincipalCapabilityProof {
        PrincipalCapabilityProof::from_bytes([0x42u8; CAPABILITY_PROOF_BYTES])
    }

    /// `raa-gateway` does not link this crate: its `/readyz` sends this text (`PING` in `ready.rs`).
    #[test]
    fn the_ping_of_raa_gateway_is_valid() {
        let ping = r#"{"role":"admin","v":{"major":1,"minor":0},"seq":1,"action":"ping"}"#;
        let RequestFrame::Admin(frame) = serde_json::from_str(ping).unwrap() else {
            panic!("not an administrative request");
        };
        assert_eq!(frame.action, AdminRequest::Ping);
        assert!(ProtocolVersion::negotiate(frame.v).is_ok());
    }

    fn json_roundtrip<T>(val: &T) -> T
    where
        T: Serialize + serde::de::DeserializeOwned + PartialEq + fmt::Debug,
    {
        let json = serde_json::to_string(val).unwrap();
        serde_json::from_str::<T>(&json).unwrap()
    }

    fn json_bytes_roundtrip<T>(val: &T) -> T
    where
        T: Serialize + serde::de::DeserializeOwned + PartialEq + fmt::Debug,
    {
        let bytes = serde_json::to_vec(val).unwrap();
        serde_json::from_slice::<T>(&bytes).unwrap()
    }

    /// `SessionEnd` round-trips; a reason this build does not know reads as `Unknown`, and an
    /// absent reason is allowed.
    #[test]
    fn session_end_round_trips_and_tolerates_new_reasons() {
        let request = AdminRequest::SessionEnd {
            session_id: PrincipalSessionId::new(),
        };
        assert_eq!(json_roundtrip(&request), request);
        assert!(request.validate().is_ok());
        let response = AdminResponse::SessionEnd(SessionEndResponse {
            running: false,
            reason: Some(SessionEndReason::Expired),
        });
        assert_eq!(json_roundtrip(&response), response);
        assert_eq!(
            serde_json::to_string(&SessionEndReason::ProfileDisabled).unwrap(),
            "\"profile_disabled\""
        );
        assert_eq!(
            serde_json::from_str::<SessionEndReason>("\"some_future_reason\"").unwrap(),
            SessionEndReason::Unknown
        );
        let running: SessionEndResponse = serde_json::from_str(r#"{"running":true}"#).unwrap();
        assert_eq!(running.reason, None);
    }

    #[test]
    fn version_negotiate_exact() {
        let negotiated = ProtocolVersion::negotiate(CURRENT_VERSION).unwrap();
        assert_eq!(negotiated, CURRENT_VERSION);
    }

    #[test]
    fn version_negotiate_lower_minor() {
        let offer = ProtocolVersion::new(1, 0);
        let negotiated = ProtocolVersion::negotiate(offer).unwrap();
        assert_eq!(negotiated, ProtocolVersion::new(1, 0));
    }

    #[test]
    fn version_negotiate_higher_minor_clamped() {
        let offer = ProtocolVersion::new(CURRENT_VERSION.major, CURRENT_VERSION.minor + 1);
        let negotiated = ProtocolVersion::negotiate(offer).unwrap();
        assert_eq!(negotiated, CURRENT_VERSION);
    }

    #[test]
    fn version_negotiate_rejects_incompatible_major() {
        let offer = ProtocolVersion::new(2, 0);
        let err = ProtocolVersion::negotiate(offer).unwrap_err();
        assert_eq!(err.code, ErrorCode::VersionMismatch);
        assert_eq!(err.recommended_action, RecommendedAction::UpgradeClient);
    }

    #[test]
    fn version_negotiate_rejects_zero_major() {
        let offer = ProtocolVersion::new(0, 1);
        let err = ProtocolVersion::negotiate(offer).unwrap_err();
        assert_eq!(err.code, ErrorCode::VersionMismatch);
    }

    #[test]
    fn version_display() {
        assert_eq!(ProtocolVersion::new(2, 3).to_string(), "2.3");
    }

    #[test]
    fn version_serde_roundtrip() {
        let v = ProtocolVersion::new(1, 2);
        assert_eq!(json_roundtrip(&v), v);
    }

    #[test]
    fn version_rejects_unknown_fields() {
        let json = r#"{"major":1,"minor":0,"extra":"bad"}"#;
        assert!(serde_json::from_str::<ProtocolVersion>(json).is_err());
    }

    #[test]
    fn version_ordering() {
        assert!(ProtocolVersion::new(1, 0) < ProtocolVersion::new(1, 1));
        assert!(ProtocolVersion::new(1, 1) < ProtocolVersion::new(2, 0));
    }

    #[test]
    fn version_default_is_current() {
        assert_eq!(ProtocolVersion::default(), CURRENT_VERSION);
    }

    #[test]
    fn error_code_serde_roundtrip() {
        for code in [
            ErrorCode::BadRequest,
            ErrorCode::Unauthorized,
            ErrorCode::Forbidden,
            ErrorCode::NotFound,
            ErrorCode::Conflict,
            ErrorCode::Internal,
            ErrorCode::VersionMismatch,
            ErrorCode::MessageTooLarge,
            ErrorCode::MalformedMessage,
            ErrorCode::NotSupported,
            ErrorCode::InvalidState,
            ErrorCode::OriginInvalid,
            ErrorCode::Busy,
            ErrorCode::Timeout,
            ErrorCode::Replayed,
            ErrorCode::BudgetExhausted,
            ErrorCode::Aborted,
        ] {
            assert_eq!(json_roundtrip(&code), code);
        }
    }

    #[test]
    fn recommended_action_serde_roundtrip() {
        for action in [
            RecommendedAction::None,
            RecommendedAction::Retry,
            RecommendedAction::RetryWithBackoff,
            RecommendedAction::FixRequest,
            RecommendedAction::UpgradeClient,
            RecommendedAction::Abort,
        ] {
            assert_eq!(json_roundtrip(&action), action);
        }
    }

    #[test]
    fn protocol_error_serde_roundtrip() {
        let err = ProtocolError::new(
            ErrorCode::NotFound,
            "credential not found",
            RecommendedAction::FixRequest,
        );
        assert_eq!(json_roundtrip(&err), err);
    }

    #[test]
    fn protocol_error_constructors() {
        let e = ProtocolError::malformed("bad json");
        assert_eq!(e.code, ErrorCode::MalformedMessage);
        assert_eq!(e.recommended_action, RecommendedAction::FixRequest);

        let e = ProtocolError::oversized(20_000, MAX_MESSAGE_SIZE);
        assert_eq!(e.code, ErrorCode::MessageTooLarge);

        let e = ProtocolError::version_mismatch(&ProtocolVersion::new(2, 0));
        assert_eq!(e.code, ErrorCode::VersionMismatch);
    }

    #[test]
    fn protocol_error_display() {
        let e = ProtocolError::new(ErrorCode::NotFound, "gone", RecommendedAction::Abort);
        assert_eq!(e.to_string(), "[not_found] gone");
    }

    #[test]
    fn admin_ping_request_roundtrip() {
        let frame = RequestFrame::Admin(AdminRequestFrame::new(1, AdminRequest::Ping));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn admin_status_request_roundtrip() {
        let frame = RequestFrame::Admin(AdminRequestFrame::new(2, AdminRequest::Status));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn admin_list_credentials_no_filter_roundtrip() {
        let frame = RequestFrame::Admin(AdminRequestFrame::new(
            3,
            AdminRequest::ListCredentials { rp_id: None },
        ));
        let json = serde_json::to_string(&frame).unwrap();
        assert!(!json.contains("rp_id"));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn admin_list_credentials_with_filter_roundtrip() {
        let frame = RequestFrame::Admin(AdminRequestFrame::new(
            4,
            AdminRequest::ListCredentials {
                rp_id: Some("example.com".into()),
            },
        ));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn admin_delete_credential_uses_ref() {
        let frame = RequestFrame::Admin(AdminRequestFrame::new(
            5,
            AdminRequest::DeleteCredential {
                credential_ref: test_cred_ref("abcdef01"),
            },
        ));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn admin_rename_credential_uses_ref() {
        let frame = RequestFrame::Admin(AdminRequestFrame::new(
            6,
            AdminRequest::RenameCredential {
                credential_ref: test_cred_ref("deadbeef"),
                user_name: Some("alice".into()),
                display_name: None,
            },
        ));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn admin_shutdown_roundtrip() {
        let frame = RequestFrame::Admin(AdminRequestFrame::new(7, AdminRequest::Shutdown));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn admin_granted_rule_requests_roundtrip() {
        let profile_id = ProfileId::new("agent").unwrap();
        for (seq, request) in [
            AdminRequest::ListGrantedRules { profile_id: None },
            AdminRequest::ListGrantedRules {
                profile_id: Some(profile_id.clone()),
            },
            AdminRequest::RevokeGrantedRule {
                profile_id: profile_id.clone(),
                rp_id: "example.com".into(),
                action: GrantAction::Authenticate,
            },
            AdminRequest::ClearGrantedRules { profile_id },
        ]
        .into_iter()
        .enumerate()
        {
            assert!(request.validate().is_ok());
            let frame = RequestFrame::Admin(AdminRequestFrame::new(seq as u64 + 1, request));
            assert_eq!(json_roundtrip(&frame), frame);
        }
        let json = r#"{"role":"admin","v":{"major":1,"minor":0},"seq":9,"action":{"revoke_granted_rule":{"profile_id":"agent","rp_id":"example.com","action":"authenticate"}}}"#;
        assert!(serde_json::from_str::<RequestFrame>(json).is_ok());
        let empty_rp = AdminRequest::RevokeGrantedRule {
            profile_id: ProfileId::new("agent").unwrap(),
            rp_id: String::new(),
            action: GrantAction::Authenticate,
        };
        assert!(empty_rp.validate().is_err());
    }

    #[test]
    fn admin_granted_rule_responses_roundtrip() {
        let list = GrantedRuleList {
            profiles: vec![
                ProfileGrantedRules {
                    profile_id: "agent".into(),
                    enabled: true,
                    disabled_reason: None,
                    digest: "00".repeat(32),
                    rules: vec![GrantedRuleInfo {
                        rp_id: "example.com".into(),
                        action: "authenticate".into(),
                        kind: "registration".into(),
                        granted_at: "2026-11-11T00:00:00Z".into(),
                        request_id: "esc-1".into(),
                        origin: "https://example.com".into(),
                        rule: "example.com".into(),
                        credential_ref: Some("ab".repeat(16)),
                        source: Some("pre_request".into()),
                    }],
                },
                ProfileGrantedRules {
                    profile_id: "broken".into(),
                    enabled: false,
                    disabled_reason: Some("mode 0644".into()),
                    digest: "00".repeat(32),
                    rules: vec![],
                },
            ],
        };
        for response in [
            AdminResponse::GrantedRuleList(list),
            AdminResponse::GrantedRulesRevoked { revoked: 3 },
        ] {
            let frame = ResponseFrame::Admin(AdminResponseFrame::ok(4, response));
            assert_eq!(json_roundtrip(&frame), frame);
        }
    }

    #[test]
    fn admin_pong_response_roundtrip() {
        let frame = ResponseFrame::Admin(AdminResponseFrame::ok(1, AdminResponse::Pong));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn admin_status_response_roundtrip() {
        let status = DaemonStatus {
            daemon_version: "0.13.0".into(),
            protocol_version: CURRENT_VERSION,
            backend: "local".into(),
            uptime_secs: 3600,
            credential_count: 42,
        };
        let frame = ResponseFrame::Admin(AdminResponseFrame::ok(2, AdminResponse::Status(status)));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn admin_credential_list_response_uses_ref() {
        let list = CredentialList {
            credentials: vec![CredentialSummary {
                credential_ref: test_cred_ref("abcdef01"),
                rp_id: "example.com".into(),
                user_name: "alice".into(),
                display_name: "Alice".into(),
                created_at: Some(1700000000),
            }],
            total: 1,
            problems: Vec::new(),
        };
        let frame = ResponseFrame::Admin(AdminResponseFrame::ok(
            3,
            AdminResponse::CredentialList(list),
        ));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn admin_deleted_response_roundtrip() {
        let frame = ResponseFrame::Admin(AdminResponseFrame::ok(4, AdminResponse::Deleted));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn admin_renamed_response_roundtrip() {
        let frame = ResponseFrame::Admin(AdminResponseFrame::ok(5, AdminResponse::Renamed));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn admin_error_response_roundtrip() {
        let err = ProtocolError::new(
            ErrorCode::NotFound,
            "credential not found",
            RecommendedAction::FixRequest,
        );
        let frame = ResponseFrame::Admin(AdminResponseFrame::error(6, err));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn principal_ping_request_roundtrip() {
        let frame = RequestFrame::Principal(PrincipalRequestFrame::new(
            1,
            PrincipalRequest::Ping,
            test_capability_proof(),
        ));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn principal_status_request_roundtrip() {
        let frame = RequestFrame::Principal(PrincipalRequestFrame::new(
            2,
            PrincipalRequest::Status,
            test_capability_proof(),
        ));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn principal_authority_request_roundtrip() {
        let frame = RequestFrame::Principal(PrincipalRequestFrame::new(
            4,
            PrincipalRequest::Authority,
            test_capability_proof(),
        ));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn principal_pong_response_roundtrip() {
        let frame =
            ResponseFrame::Principal(PrincipalResponseFrame::ok(1, PrincipalResponse::Pong));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn principal_error_response_roundtrip() {
        let err = ProtocolError::new(
            ErrorCode::Unauthorized,
            "not allowed",
            RecommendedAction::Abort,
        );
        let frame = ResponseFrame::Principal(PrincipalResponseFrame::error(3, err));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn bytes_roundtrip_request() {
        let frame = RequestFrame::Admin(AdminRequestFrame::new(1, AdminRequest::Ping));
        assert_eq!(json_bytes_roundtrip(&frame), frame);
    }

    #[test]
    fn bytes_roundtrip_response() {
        let frame = ResponseFrame::Admin(AdminResponseFrame::ok(1, AdminResponse::Pong));
        assert_eq!(json_bytes_roundtrip(&frame), frame);
    }

    #[test]
    fn request_json_has_role_tag() {
        let frame = RequestFrame::Admin(AdminRequestFrame::new(1, AdminRequest::Ping));
        let json = serde_json::to_string(&frame).unwrap();
        assert!(json.contains(r#""role":"admin""#));
    }

    #[test]
    fn response_json_has_role_and_status_tags() {
        let frame = ResponseFrame::Admin(AdminResponseFrame::ok(1, AdminResponse::Pong));
        let json = serde_json::to_string(&frame).unwrap();
        assert!(json.contains(r#""role":"admin""#));
        assert!(json.contains(r#""status":"ok""#));
    }

    #[test]
    fn error_response_json_has_status_error() {
        let err = ProtocolError::new(ErrorCode::Internal, "oops", RecommendedAction::Retry);
        let frame = ResponseFrame::Admin(AdminResponseFrame::error(1, err));
        let json = serde_json::to_string(&frame).unwrap();
        assert!(json.contains(r#""status":"error""#));
    }

    #[test]
    fn request_frame_accessors() {
        let frame = RequestFrame::Admin(AdminRequestFrame::new(42, AdminRequest::Status));
        assert_eq!(frame.version(), CURRENT_VERSION);
        assert_eq!(frame.seq(), 42);
        assert_eq!(frame.role(), Role::Admin);
    }

    #[test]
    fn response_frame_accessors() {
        let frame =
            ResponseFrame::Principal(PrincipalResponseFrame::ok(7, PrincipalResponse::Pong));
        assert_eq!(frame.version(), CURRENT_VERSION);
        assert_eq!(frame.seq(), 7);
        assert_eq!(frame.role(), Role::Principal);
        assert!(frame.is_ok());
    }

    #[test]
    fn error_response_is_not_ok() {
        let err = ProtocolError::new(ErrorCode::Internal, "fail", RecommendedAction::Abort);
        let frame = ResponseFrame::Admin(AdminResponseFrame::error(1, err));
        assert!(!frame.is_ok());
    }

    #[test]
    fn validate_admin_ping_ok() {
        assert!(AdminRequest::Ping.validate().is_ok());
    }

    #[test]
    fn validate_admin_status_ok() {
        assert!(AdminRequest::Status.validate().is_ok());
    }

    #[test]
    fn validate_admin_shutdown_ok() {
        assert!(AdminRequest::Shutdown.validate().is_ok());
    }

    #[test]
    fn validate_delete_credential_valid_ref() {
        let req = AdminRequest::DeleteCredential {
            credential_ref: test_cred_ref("valid"),
        };
        assert!(req.validate().is_ok());
    }

    #[test]
    fn validate_delete_credential_rejects_invalid_hex_serde() {
        let json = r#"{"delete_credential":{"credential_ref":"xyz!"}}"#;
        assert!(serde_json::from_str::<AdminRequest>(json).is_err());
    }

    #[test]
    fn validate_delete_credential_rejects_short_hex_serde() {
        let json = r#"{"delete_credential":{"credential_ref":"abc"}}"#;
        assert!(serde_json::from_str::<AdminRequest>(json).is_err());
    }

    #[test]
    fn validate_rename_with_user_name_only() {
        let req = AdminRequest::RenameCredential {
            credential_ref: test_cred_ref("a"),
            user_name: Some("alice".into()),
            display_name: None,
        };
        assert!(req.validate().is_ok());
    }

    #[test]
    fn validate_rename_with_display_name_only() {
        let req = AdminRequest::RenameCredential {
            credential_ref: test_cred_ref("b"),
            user_name: None,
            display_name: Some("Alice".into()),
        };
        assert!(req.validate().is_ok());
    }

    #[test]
    fn validate_rename_with_both_names() {
        let req = AdminRequest::RenameCredential {
            credential_ref: test_cred_ref("c"),
            user_name: Some("alice".into()),
            display_name: Some("Alice".into()),
        };
        assert!(req.validate().is_ok());
    }

    #[test]
    fn validate_rename_no_fields_rejected() {
        let req = AdminRequest::RenameCredential {
            credential_ref: test_cred_ref("d"),
            user_name: None,
            display_name: None,
        };
        let errs = req.validate().unwrap_err();
        assert!(errs.0.iter().any(|e| e.contains("at least one")));
    }

    #[test]
    fn validate_rename_empty_user_name() {
        let req = AdminRequest::RenameCredential {
            credential_ref: test_cred_ref("e"),
            user_name: Some(String::new()),
            display_name: None,
        };
        let errs = req.validate().unwrap_err();
        assert!(errs.0.iter().any(|e| e.contains("user_name")));
    }

    #[test]
    fn validate_string_with_null_bytes() {
        let req = AdminRequest::RenameCredential {
            credential_ref: test_cred_ref("f"),
            user_name: Some("alice\0bob".into()),
            display_name: None,
        };
        let errs = req.validate().unwrap_err();
        assert!(errs.0.iter().any(|e| e.contains("null")));
    }

    #[test]
    fn validate_oversized_string() {
        let req = AdminRequest::RenameCredential {
            credential_ref: test_cred_ref("g"),
            user_name: Some("x".repeat(MAX_USER_NAME_LEN + 1)),
            display_name: None,
        };
        let errs = req.validate().unwrap_err();
        assert!(errs.0.iter().any(|e| e.contains("maximum length")));
    }

    #[test]
    fn validate_list_credentials_valid_rp_id() {
        let req = AdminRequest::ListCredentials {
            rp_id: Some("example.com".into()),
        };
        assert!(req.validate().is_ok());
    }

    #[test]
    fn validate_list_credentials_empty_rp_id() {
        let req = AdminRequest::ListCredentials {
            rp_id: Some(String::new()),
        };
        let errs = req.validate().unwrap_err();
        assert!(errs.0.iter().any(|e| e.contains("rp_id")));
    }

    #[test]
    fn validate_list_credentials_oversized_rp_id() {
        let req = AdminRequest::ListCredentials {
            rp_id: Some("x".repeat(MAX_RP_ID_LEN + 1)),
        };
        let errs = req.validate().unwrap_err();
        assert!(errs.0.iter().any(|e| e.contains("rp_id")));
    }

    #[test]
    fn validate_principal_ping_ok() {
        assert!(PrincipalRequest::Ping.validate().is_ok());
    }

    #[test]
    fn validate_request_frame_version_check() {
        let frame = RequestFrame::Admin(AdminRequestFrame {
            v: ProtocolVersion::new(2, 0),
            seq: 1,
            action: AdminRequest::Ping,
        });
        let errs = frame.validate().unwrap_err();
        assert!(errs.0.iter().any(|e| e.contains("incompatible")));
    }

    #[test]
    fn validate_request_frame_propagates_action_errors() {
        let frame = RequestFrame::Admin(AdminRequestFrame {
            v: CURRENT_VERSION,
            seq: 1,
            action: AdminRequest::RenameCredential {
                credential_ref: test_cred_ref("x"),
                user_name: None,
                display_name: None,
            },
        });
        let errs = frame.validate().unwrap_err();
        assert!(errs.0.iter().any(|e| e.contains("at least one")));
    }

    #[test]
    fn validate_request_frame_ok() {
        let frame = RequestFrame::Admin(AdminRequestFrame::new(1, AdminRequest::Ping));
        assert!(frame.validate().is_ok());
    }

    #[test]
    fn reject_unknown_field_in_admin_request() {
        let json =
            r#"{"role":"admin","v":{"major":1,"minor":0},"seq":1,"action":"ping","extra":"bad"}"#;
        assert!(serde_json::from_str::<RequestFrame>(json).is_err());
    }

    #[test]
    fn reject_unknown_role() {
        let json = r#"{"role":"superadmin","v":{"major":1,"minor":0},"seq":1,"action":"ping"}"#;
        assert!(serde_json::from_str::<RequestFrame>(json).is_err());
    }

    #[test]
    fn reject_unknown_admin_action() {
        let json = r#"{"role":"admin","v":{"major":1,"minor":0},"seq":1,"action":"nuke"}"#;
        assert!(serde_json::from_str::<RequestFrame>(json).is_err());
    }

    #[test]
    fn authority_credential_scope_names_exact_and_wildcard_sources() {
        let scope = AuthorityCredentialScope {
            exact_rules: AUTHORITY_SCOPE_PINNED.to_string(),
            wildcard: None,
            configured_reference_count: 2,
            selection: "single".to_string(),
        };
        let json = serde_json::to_value(&scope).unwrap();
        assert_eq!(json["exact_rules"], "pinned");
        // Always present: null when the profile has no `*` rule.
        assert!(json.as_object().unwrap().contains_key("wildcard"));
        assert!(json["wildcard"].is_null());
        let with_wildcard = AuthorityCredentialScope {
            wildcard: Some(AUTHORITY_SCOPE_DISCOVERED.to_string()),
            ..scope.clone()
        };
        let round_trip: AuthorityCredentialScope =
            serde_json::from_value(serde_json::to_value(&with_wildcard).unwrap()).unwrap();
        assert_eq!(round_trip, with_wildcard);
        // The replaced field is refused.
        let legacy = r#"{"dynamic_per_rp":true,"exact_rules":"discovered","wildcard":null,"configured_reference_count":0,"selection":"single"}"#;
        assert!(serde_json::from_str::<AuthorityCredentialScope>(legacy).is_err());
    }

    #[test]
    fn reject_unknown_field_in_protocol_version() {
        let json =
            r#"{"role":"admin","v":{"major":1,"minor":0,"patch":1},"seq":1,"action":"ping"}"#;
        assert!(serde_json::from_str::<RequestFrame>(json).is_err());
    }

    #[test]
    fn reject_unknown_field_in_protocol_error() {
        let json = r#"{"code":"internal","message":"oops","recommended_action":"retry","extra":1}"#;
        assert!(serde_json::from_str::<ProtocolError>(json).is_err());
    }

    #[test]
    fn reject_malformed_json() {
        let json = r#"{"role":"admin","v":{"major":1,"#;
        assert!(serde_json::from_str::<RequestFrame>(json).is_err());
    }

    #[test]
    fn reject_empty_input() {
        assert!(serde_json::from_str::<RequestFrame>("").is_err());
        assert!(serde_json::from_str::<ResponseFrame>("").is_err());
    }

    #[test]
    fn reject_missing_required_field() {
        let json = r#"{"role":"admin","seq":1,"action":"ping"}"#;
        assert!(serde_json::from_str::<RequestFrame>(json).is_err());
    }

    #[test]
    fn reject_wrong_type_for_field() {
        let json = r#"{"role":"admin","v":"not_an_object","seq":1,"action":"ping"}"#;
        assert!(serde_json::from_str::<RequestFrame>(json).is_err());
    }

    #[test]
    fn codec_encode_decode_roundtrip() {
        let frame = RequestFrame::Admin(AdminRequestFrame::new(1, AdminRequest::Ping));
        let bytes = SeqpacketCodec::encode(&frame).unwrap();
        let decoded: RequestFrame = SeqpacketCodec::decode(&bytes).unwrap();
        assert_eq!(decoded, frame);
    }

    #[test]
    fn codec_encode_response_roundtrip() {
        let frame = ResponseFrame::Admin(AdminResponseFrame::ok(1, AdminResponse::Pong));
        let bytes = SeqpacketCodec::encode(&frame).unwrap();
        let decoded: ResponseFrame = SeqpacketCodec::decode(&bytes).unwrap();
        assert_eq!(decoded, frame);
    }

    #[test]
    fn codec_reject_oversized_encode() {
        let big = AdminRequest::ListCredentials {
            rp_id: Some("x".repeat(MAX_MESSAGE_SIZE)),
        };
        let frame = RequestFrame::Admin(AdminRequestFrame::new(1, big));
        let err = SeqpacketCodec::encode(&frame).unwrap_err();
        assert!(matches!(err, CodecError::Oversized { .. }));
    }

    #[test]
    fn codec_reject_oversized_decode() {
        let big_buf = vec![0u8; MAX_MESSAGE_SIZE + 1];
        let err = SeqpacketCodec::decode::<RequestFrame>(&big_buf).unwrap_err();
        assert!(matches!(err, CodecError::Oversized { .. }));
    }

    #[test]
    fn codec_reject_malformed_decode() {
        let bad = b"not json at all";
        let err = SeqpacketCodec::decode::<RequestFrame>(bad).unwrap_err();
        assert!(matches!(err, CodecError::Deserialize(_)));
    }

    #[test]
    fn codec_empty_buffer_rejected() {
        let err = SeqpacketCodec::decode::<RequestFrame>(b"").unwrap_err();
        assert!(matches!(err, CodecError::Deserialize(_)));
    }

    #[test]
    fn max_message_size_is_bounded() {
        assert_eq!(MAX_MESSAGE_SIZE, 16_384);
        const { assert!(MAX_MESSAGE_SIZE > 0) };
        const { assert!(MAX_MESSAGE_SIZE <= 65_536) };
    }

    #[test]
    fn peer_cred_construction() {
        let cred = PeerCred {
            pid: 1234,
            uid: 1000,
            gid: 1000,
        };
        assert_eq!(cred.pid, 1234);
        assert_eq!(cred.uid, 1000);
        assert_eq!(cred.gid, 1000);
    }

    #[test]
    fn peer_cred_equality() {
        let a = PeerCred {
            pid: 1,
            uid: 2,
            gid: 3,
        };
        let b = PeerCred {
            pid: 1,
            uid: 2,
            gid: 3,
        };
        let c = PeerCred {
            pid: 99,
            uid: 2,
            gid: 3,
        };
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn peer_cred_clone_and_debug() {
        let cred = PeerCred {
            pid: 42,
            uid: 0,
            gid: 0,
        };
        let cloned = cred;
        assert_eq!(cloned, cred);
        let debug = format!("{:?}", cred);
        assert!(debug.contains("42"));
    }

    #[test]
    fn daemon_status_serde_roundtrip() {
        let status = DaemonStatus {
            daemon_version: "0.13.0".into(),
            protocol_version: CURRENT_VERSION,
            backend: "pass".into(),
            uptime_secs: 7200,
            credential_count: 100,
        };
        assert_eq!(json_roundtrip(&status), status);
    }

    #[test]
    fn credential_summary_without_created_at() {
        let summary = CredentialSummary {
            credential_ref: test_cred_ref("aa"),
            rp_id: "example.com".into(),
            user_name: "alice".into(),
            display_name: "Alice".into(),
            created_at: None,
        };
        let json = serde_json::to_string(&summary).unwrap();
        assert!(!json.contains("created_at"));
        assert_eq!(json_roundtrip(&summary), summary);
    }

    #[test]
    fn credential_summary_with_created_at() {
        let summary = CredentialSummary {
            credential_ref: test_cred_ref("bb"),
            rp_id: "test.org".into(),
            user_name: "bob".into(),
            display_name: "Bob".into(),
            created_at: Some(1700000000),
        };
        let json = serde_json::to_string(&summary).unwrap();
        assert!(json.contains("created_at"));
        assert_eq!(json_roundtrip(&summary), summary);
    }

    #[test]
    fn credential_list_empty() {
        let list = CredentialList {
            credentials: vec![],
            total: 0,
            problems: Vec::new(),
        };
        assert_eq!(json_roundtrip(&list), list);
        // A client that does not know the field reads a list without problems.
        assert_eq!(
            serde_json::to_string(&list).unwrap(),
            r#"{"credentials":[],"total":0}"#
        );
        let problems = vec!["profile 'work': its passkey store cannot be read".to_string()];
        let list = CredentialList { problems, ..list };
        assert_eq!(json_roundtrip(&list), list);
    }

    #[test]
    fn credential_list_multiple() {
        let list = CredentialList {
            credentials: vec![
                CredentialSummary {
                    credential_ref: test_cred_ref("aa"),
                    rp_id: "a.com".into(),
                    user_name: "u1".into(),
                    display_name: "U1".into(),
                    created_at: None,
                },
                CredentialSummary {
                    credential_ref: test_cred_ref("bb"),
                    rp_id: "b.com".into(),
                    user_name: "u2".into(),
                    display_name: "U2".into(),
                    created_at: Some(100),
                },
            ],
            total: 2,
            problems: Vec::new(),
        };
        assert_eq!(json_roundtrip(&list), list);
    }

    #[test]
    fn data_types_reject_unknown_fields() {
        let json = r#"{"daemon_version":"1","protocol_version":{"major":1,"minor":0},"backend":"local","uptime_secs":0,"credential_count":0,"extra":true}"#;
        assert!(serde_json::from_str::<DaemonStatus>(json).is_err());

        let json =
            r#"{"credential_ref":"aa","rp_id":"x","user_name":"u","display_name":"d","extra":1}"#;
        assert!(serde_json::from_str::<CredentialSummary>(json).is_err());

        let json = r#"{"credentials":[],"total":0,"extra":1}"#;
        assert!(serde_json::from_str::<CredentialList>(json).is_err());
    }

    #[test]
    fn validation_errors_display() {
        let errs = ValidationErrors(vec!["field1: bad".into(), "field2: worse".into()]);
        let s = errs.to_string();
        assert!(s.contains("field1: bad"));
        assert!(s.contains("field2: worse"));
    }

    #[test]
    fn validation_errors_is_empty() {
        assert!(ValidationErrors(vec![]).is_empty());
        assert!(!ValidationErrors(vec!["err".into()]).is_empty());
    }

    #[test]
    fn admin_frame_rejects_principal_action() {
        let json = r#"{"role":"admin","v":{"major":1,"minor":0},"seq":1,"action":"capabilities"}"#;
        assert!(serde_json::from_str::<RequestFrame>(json).is_err());
    }

    #[test]
    fn principal_frame_rejects_admin_action() {
        let json = r#"{"role":"principal","v":{"major":1,"minor":0},"seq":1,"action":"shutdown"}"#;
        assert!(serde_json::from_str::<RequestFrame>(json).is_err());
    }

    #[test]
    fn response_rejects_unknown_status() {
        let json = r#"{"role":"admin","status":"maybe","v":{"major":1,"minor":0},"seq":1,"action":"ping"}"#;
        assert!(serde_json::from_str::<ResponseFrame>(json).is_err());
    }

    #[test]
    fn response_ok_requires_action() {
        let json = r#"{"role":"admin","status":"ok","v":{"major":1,"minor":0},"seq":1}"#;
        assert!(serde_json::from_str::<ResponseFrame>(json).is_err());
    }

    #[test]
    fn response_error_requires_error_field() {
        let json = r#"{"role":"admin","status":"error","v":{"major":1,"minor":0},"seq":1}"#;
        assert!(serde_json::from_str::<ResponseFrame>(json).is_err());
    }

    #[test]
    fn principal_has_no_uv_authority() {
        let json_ack = r#"{"role":"principal","v":{"major":1,"minor":0},"seq":1,"action":{"acknowledge_uv":{"prompt_id":1}}}"#;
        assert!(
            serde_json::from_str::<RequestFrame>(json_ack).is_err(),
            "principal must not have AcknowledgeUv"
        );

        let json_cancel = r#"{"role":"principal","v":{"major":1,"minor":0},"seq":1,"action":{"cancel_uv":{"prompt_id":1}}}"#;
        assert!(
            serde_json::from_str::<RequestFrame>(json_cancel).is_err(),
            "principal must not have CancelUv"
        );
    }

    #[cfg(target_os = "linux")]
    fn create_seqpacket_pair() -> (std::os::unix::io::RawFd, std::os::unix::io::RawFd) {
        let mut fds = [0 as std::os::unix::io::RawFd; 2];
        let ret = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(
            ret,
            0,
            "socketpair failed: {}",
            std::io::Error::last_os_error()
        );
        (fds[0], fds[1])
    }

    #[cfg(target_os = "linux")]
    fn close_fd(fd: std::os::unix::io::RawFd) {
        unsafe {
            libc::close(fd);
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn seqpacket_socketpair_send_recv_roundtrip() {
        let (fd0, fd1) = create_seqpacket_pair();
        let frame = RequestFrame::Admin(AdminRequestFrame::new(42, AdminRequest::Ping));
        let sent = SeqpacketCodec::send_msg(fd0, &frame).unwrap();
        assert!(sent > 0);
        let decoded: RequestFrame = SeqpacketCodec::recv_msg(fd1).unwrap();
        assert_eq!(decoded, frame);
        close_fd(fd0);
        close_fd(fd1);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn seqpacket_socketpair_response_roundtrip() {
        let (fd0, fd1) = create_seqpacket_pair();
        let frame = ResponseFrame::Admin(AdminResponseFrame::ok(7, AdminResponse::Pong));
        SeqpacketCodec::send_msg(fd0, &frame).unwrap();
        let decoded: ResponseFrame = SeqpacketCodec::recv_msg(fd1).unwrap();
        assert_eq!(decoded, frame);
        close_fd(fd0);
        close_fd(fd1);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn seqpacket_socketpair_multiple_messages() {
        let (fd0, fd1) = create_seqpacket_pair();
        let msg1 = RequestFrame::Admin(AdminRequestFrame::new(1, AdminRequest::Ping));
        let msg2 = RequestFrame::Admin(AdminRequestFrame::new(2, AdminRequest::Status));
        let msg3 = RequestFrame::Admin(AdminRequestFrame::new(3, AdminRequest::Shutdown));
        SeqpacketCodec::send_msg(fd0, &msg1).unwrap();
        SeqpacketCodec::send_msg(fd0, &msg2).unwrap();
        SeqpacketCodec::send_msg(fd0, &msg3).unwrap();
        let r1: RequestFrame = SeqpacketCodec::recv_msg(fd1).unwrap();
        let r2: RequestFrame = SeqpacketCodec::recv_msg(fd1).unwrap();
        let r3: RequestFrame = SeqpacketCodec::recv_msg(fd1).unwrap();
        assert_eq!(r1, msg1);
        assert_eq!(r2, msg2);
        assert_eq!(r3, msg3);
        close_fd(fd0);
        close_fd(fd1);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn seqpacket_socketpair_truncation_detected() {
        let (fd0, fd1) = create_seqpacket_pair();
        let big = AdminRequest::ListCredentials {
            rp_id: Some("x".repeat(MAX_MESSAGE_SIZE + 100)),
        };
        let frame = RequestFrame::Admin(AdminRequestFrame::new(1, big));
        let encode_err = SeqpacketCodec::send_msg(fd0, &frame).unwrap_err();
        assert!(matches!(encode_err, CodecError::Oversized { .. }));
        close_fd(fd0);
        close_fd(fd1);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn seqpacket_socketpair_peer_cred() {
        let (fd0, fd1) = create_seqpacket_pair();
        let cred = PeerCred::from_fd(fd1).unwrap();
        assert!(cred.pid > 0, "peer pid should be positive");
        assert_eq!(cred.uid, unsafe { libc::getuid() });
        assert_eq!(cred.gid, unsafe { libc::getgid() });
        let _ = fd0;
        close_fd(fd0);
        close_fd(fd1);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn seqpacket_socketpair_preserves_message_boundaries() {
        let (fd0, fd1) = create_seqpacket_pair();
        let small = RequestFrame::Admin(AdminRequestFrame::new(1, AdminRequest::Ping));
        let small_bytes = SeqpacketCodec::encode(&small).unwrap();
        let n = unsafe {
            libc::send(
                fd0,
                small_bytes.as_ptr() as *const libc::c_void,
                small_bytes.len(),
                0,
            )
        };
        assert_eq!(n as usize, small_bytes.len());
        let mut buf = vec![0u8; MAX_MESSAGE_SIZE * 2];
        let n = unsafe { libc::recv(fd1, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        assert_eq!(n as usize, small_bytes.len());
        let decoded: RequestFrame = SeqpacketCodec::decode(&buf[..n as usize]).unwrap();
        assert_eq!(decoded, small);
        close_fd(fd0);
        close_fd(fd1);
    }

    #[test]
    fn capability_proof_debug_redacted() {
        let proof = PrincipalCapabilityProof::from_bytes([0x71; CAPABILITY_PROOF_BYTES]);
        let debug = format!("{:?}", proof);
        assert_eq!(debug, "PrincipalCapabilityProof(***)");
        let hex_str = "71".repeat(CAPABILITY_PROOF_BYTES);
        assert!(!debug.contains(&hex_str));
    }

    #[test]
    fn capability_proof_display_redacted() {
        let proof = PrincipalCapabilityProof::from_bytes([0xAB; CAPABILITY_PROOF_BYTES]);
        let display = format!("{}", proof);
        assert_eq!(display, "***");
    }

    #[test]
    fn capability_proof_serde_roundtrip() {
        let proof = PrincipalCapabilityProof::from_bytes([0x42; CAPABILITY_PROOF_BYTES]);
        let json = serde_json::to_string(&proof).unwrap();
        let parsed: PrincipalCapabilityProof = serde_json::from_str(&json).unwrap();
        assert_eq!(proof, parsed);
    }

    #[test]
    fn capability_proof_verify_constant_time_matching() {
        let a = PrincipalCapabilityProof::from_bytes([0x11; CAPABILITY_PROOF_BYTES]);
        let b = PrincipalCapabilityProof::from_bytes([0x11; CAPABILITY_PROOF_BYTES]);
        assert!(a.verify_constant_time(&b));
    }

    #[test]
    fn capability_proof_verify_constant_time_mismatch() {
        let a = PrincipalCapabilityProof::from_bytes([0x00; CAPABILITY_PROOF_BYTES]);
        let mut bytes_b = [0x00; CAPABILITY_PROOF_BYTES];
        bytes_b[15] = 1;
        let b = PrincipalCapabilityProof::from_bytes(bytes_b);
        assert!(!a.verify_constant_time(&b));
    }

    #[test]
    fn capability_proof_rejects_wrong_length() {
        let json = r#""aabb""#;
        let result: Result<PrincipalCapabilityProof, _> = serde_json::from_str(json);
        assert!(result.is_err());
    }

    #[test]
    fn principal_request_frame_requires_capability_proof() {
        let json_without_proof =
            r#"{"role":"principal","v":{"major":1,"minor":0},"seq":1,"action":"ping"}"#;
        assert!(serde_json::from_str::<RequestFrame>(json_without_proof).is_err());
    }

    #[test]
    fn principal_request_frame_with_proof_deserializes() {
        let proof_hex = "42".repeat(CAPABILITY_PROOF_BYTES);
        let json = format!(
            r#"{{"role":"principal","v":{{"major":1,"minor":0}},"seq":1,"action":"ping","capability_proof":"{}"}}"#,
            proof_hex
        );
        let frame: RequestFrame = serde_json::from_str(&json).unwrap();
        assert_eq!(frame.role(), Role::Principal);
    }

    #[test]
    fn admin_launch_principal_roundtrip() {
        let frame = RequestFrame::Admin(AdminRequestFrame::new(
            10,
            AdminRequest::LaunchPrincipal {
                profile_id: ProfileId::new("test").unwrap(),
                command: vec!["/usr/bin/passless".into(), "--principal".into()],
                external_principal: None,
            },
        ));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn admin_terminate_principal_roundtrip() {
        let frame = RequestFrame::Admin(AdminRequestFrame::new(
            11,
            AdminRequest::TerminatePrincipal {
                profile_id: ProfileId::new("test").unwrap(),
            },
        ));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn admin_principal_launched_response_roundtrip() {
        let resp = PrincipalLaunchedResponse {
            session_id: PrincipalSessionId::new(),
            pid: 12345,
            profile_id: "test".into(),
        };
        let frame = ResponseFrame::Admin(AdminResponseFrame::ok(
            12,
            AdminResponse::PrincipalLaunched(resp),
        ));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn admin_principal_terminated_response_roundtrip() {
        let frame = ResponseFrame::Admin(AdminResponseFrame::ok(
            13,
            AdminResponse::PrincipalTerminated,
        ));
        assert_eq!(json_roundtrip(&frame), frame);
    }

    #[test]
    fn validate_launch_principal_empty_command() {
        let req = AdminRequest::LaunchPrincipal {
            profile_id: ProfileId::new("test").unwrap(),
            command: vec![],
            external_principal: None,
        };
        let errs = req.validate().unwrap_err();
        assert!(
            errs.0
                .iter()
                .any(|e| e.contains("command must not be empty"))
        );
    }

    #[test]
    fn validate_launch_principal_nul_in_arg() {
        let req = AdminRequest::LaunchPrincipal {
            profile_id: ProfileId::new("test").unwrap(),
            command: vec!["/bin/true\0evil".into()],
            external_principal: None,
        };
        let errs = req.validate().unwrap_err();
        assert!(errs.0.iter().any(|e| e.contains("null")));
    }

    #[test]
    fn validate_launch_principal_too_many_args() {
        let req = AdminRequest::LaunchPrincipal {
            profile_id: ProfileId::new("test").unwrap(),
            command: (0..MAX_ARGV_COUNT + 1)
                .map(|i| format!("arg{}", i))
                .collect(),
            external_principal: None,
        };
        let errs = req.validate().unwrap_err();
        assert!(errs.0.iter().any(|e| e.contains("maximum arg count")));
    }

    #[test]
    fn validate_launch_principal_valid() {
        let req = AdminRequest::LaunchPrincipal {
            profile_id: ProfileId::new("test").unwrap(),
            command: vec!["/usr/bin/passless".into(), "--flag".into()],
            external_principal: None,
        };
        assert!(req.validate().is_ok());
    }

    /// `external_principal` is optional on the wire: a request without it parses (an older
    /// gateway or CLI), one with it round-trips, and `None` is not serialized at all.
    #[test]
    fn launch_principal_external_principal_is_wire_compatible() {
        let legacy: AdminRequest = serde_json::from_str(
            r#"{"launch_principal":{"profile_id":"p","command":["/bin/true"]}}"#,
        )
        .unwrap();
        assert_eq!(
            legacy,
            AdminRequest::LaunchPrincipal {
                profile_id: ProfileId::new("p").unwrap(),
                command: vec!["/bin/true".into()],
                external_principal: None,
            }
        );
        assert_eq!(
            serde_json::to_string(&legacy).unwrap(),
            r#"{"launch_principal":{"profile_id":"p","command":["/bin/true"]}}"#
        );

        let asserted = AdminRequest::LaunchPrincipal {
            profile_id: ProfileId::new("p").unwrap(),
            command: vec!["/bin/true".into()],
            external_principal: Some("token:laptop".parse().unwrap()),
        };
        let json = serde_json::to_string(&asserted).unwrap();
        assert_eq!(
            json,
            r#"{"launch_principal":{"profile_id":"p","command":["/bin/true"],"external_principal":"token:laptop"}}"#
        );
        assert_eq!(
            serde_json::from_str::<AdminRequest>(&json).unwrap(),
            asserted
        );
        assert!(asserted.validate().is_ok());
    }

    /// A malformed label is refused when the frame is parsed, before any handler sees it.
    #[test]
    fn launch_principal_rejects_a_malformed_external_principal() {
        for bad in [
            r#""""#,
            r#""laptop""#,
            r#""token:""#,
            r#"":laptop""#,
            r#""token:a b""#,
            r#""token:""#,
            r#""token:café""#,
            "42",
        ] {
            let json = format!(
                r#"{{"launch_principal":{{"profile_id":"p","command":["/bin/true"],"external_principal":{bad}}}}}"#
            );
            assert!(
                serde_json::from_str::<AdminRequest>(&json).is_err(),
                "accepted {bad}"
            );
        }
        let too_long = format!("token:{}", "a".repeat(128));
        let json = format!(
            r#"{{"launch_principal":{{"profile_id":"p","command":["/bin/true"],"external_principal":"{too_long}"}}}}"#
        );
        assert!(serde_json::from_str::<AdminRequest>(&json).is_err());
    }

    /// Asserting an external identity is an administrative act: no principal request carries
    /// the field, so a principal frame that tries is refused as an unknown field.
    #[test]
    fn principal_requests_cannot_carry_an_external_principal() {
        for bad in [
            r#"{"ensure_browser":{"external_principal":"token:x"}}"#,
            r#"{"request_access":{"rp_id":"example.org","action":"authenticate","external_principal":"token:x"}}"#,
        ] {
            assert!(
                serde_json::from_str::<PrincipalRequest>(bad).is_err(),
                "accepted {bad}"
            );
        }
    }

    /// `SessionInfo` reports the label when present and stays byte-identical without it.
    #[test]
    fn session_info_external_principal_is_optional() {
        let mut info = SessionInfo {
            session_id: PrincipalSessionId::new(),
            profile_id: "p".into(),
            pid: 1,
            created_at: 2,
            expires_at: 3,
            external_principal: None,
        };
        assert!(
            !serde_json::to_string(&info)
                .unwrap()
                .contains("external_principal")
        );
        info.external_principal = Some("token:laptop".parse().unwrap());
        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains(r#""external_principal":"token:laptop""#));
        assert_eq!(serde_json::from_str::<SessionInfo>(&json).unwrap(), info);
    }

    #[test]
    fn validate_terminate_principal_valid() {
        let req = AdminRequest::TerminatePrincipal {
            profile_id: ProfileId::new("test").unwrap(),
        };
        assert!(req.validate().is_ok());
    }

    fn valid_sign_request() -> SignAssertionRequest {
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

    #[test]
    fn sign_assertion_valid_roundtrip() {
        let req = valid_sign_request();
        let json = serde_json::to_string(&req).unwrap();
        let decoded: SignAssertionRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, req);
    }

    #[test]
    fn sign_assertion_user_verification_roundtrip() {
        let mut req = valid_sign_request();
        req.user_verification = true;
        let json = serde_json::to_string(&req).unwrap();
        let decoded: SignAssertionRequest = serde_json::from_str(&json).unwrap();
        assert!(decoded.user_verification);
    }

    #[test]
    fn sign_assertion_rejects_unknown_fields() {
        let json = r#"{"origin":"https://example.com","rp_id":"example.com","challenge_b64u":"dGVzdA","allow_credentials":[],"user_verification":false,"cross_origin":false,"extra":"bad"}"#;
        assert!(serde_json::from_str::<SignAssertionRequest>(json).is_err());
    }

    #[test]
    fn browser_launched_response_serializes_without_cdp_endpoint_when_none() {
        let resp = BrowserLaunchedResponse {
            lease_id: "lease-123".into(),
            profile_id: "test-profile".into(),
            pid: 1234,
            start_url: Some("https://example.com".into()),
            cdp_endpoint: None,
            interception: None,
            incognito_allowed: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(!json.contains("cdp_endpoint"));
        let decoded: BrowserLaunchedResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, resp);
    }

    #[test]
    fn browser_launched_response_serializes_with_cdp_endpoint_when_some() {
        let resp = BrowserLaunchedResponse {
            lease_id: "lease-456".into(),
            profile_id: "test-profile".into(),
            pid: 5678,
            start_url: None,
            cdp_endpoint: Some("http://127.0.0.1:9222".into()),
            interception: Some("attached".into()),
            incognito_allowed: Some(false),
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("cdp_endpoint"));
        let decoded: BrowserLaunchedResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, resp);
    }

    #[test]
    fn the_list_of_sites_round_trips() {
        let json = serde_json::to_string(&PrincipalRequest::Sites).unwrap();
        assert_eq!(json, r#""sites""#);
        assert!(PrincipalRequest::Sites.validate().is_ok());
        let response = PrincipalResponse::Sites(SiteList {
            sites: vec![Site {
                site: "example.org".into(),
                sign_in: SiteAccess::AsksAPerson,
            }],
            not_allowed: vec!["bank.example".into()],
            other_sites: SiteAccess::NotAllowed,
            more_exist: false,
        });
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains(r#""sign_in":"asks_a_person""#), "{json}");
        let decoded: PrincipalResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, response);
    }

    #[test]
    fn an_awaited_sign_in_round_trips() {
        let rp_id = || "example.org".to_string();
        for (request, json) in [
            (
                PrincipalRequest::AwaitSignIn { rp_id: rp_id() },
                r#"{"await_sign_in":{"rp_id":"example.org"}}"#,
            ),
            (
                PrincipalRequest::SignInResult { rp_id: rp_id() },
                r#"{"sign_in_result":{"rp_id":"example.org"}}"#,
            ),
        ] {
            assert_eq!(serde_json::to_string(&request).unwrap(), json);
            assert!(request.validate().is_ok());
        }
        let rp_id = String::new();
        assert!(PrincipalRequest::AwaitSignIn { rp_id }.validate().is_err());

        let response = PrincipalResponse::SignIn(SignInStatus {
            rp_id: "example.org".into(),
            state: SignInState::PolicyDenied,
            reason: Some("headless".into()),
            asked_site: None,
        });
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains(r#""state":"policy_denied""#), "{json}");
        assert!(!json.contains("asked_site"), "{json}");
        let decoded: PrincipalResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, response);
    }

    #[test]
    fn browser_cookies_round_trip_and_keep_their_values_out_of_logs() {
        let request = PrincipalRequest::BrowserCookies {
            url: "https://example.org/".into(),
        };
        let json = serde_json::to_string(&request).unwrap();
        assert_eq!(
            json,
            r#"{"browser_cookies":{"url":"https://example.org/"}}"#
        );
        assert_eq!(
            serde_json::from_str::<PrincipalRequest>(&json).unwrap(),
            request
        );
        assert!(request.validate().is_ok());
        for url in ["", &"x".repeat(MAX_START_URL_LEN + 1)] {
            let request = PrincipalRequest::BrowserCookies { url: url.into() };
            assert!(request.validate().is_err());
        }

        let response = PrincipalResponse::BrowserCookies {
            cookies: vec![BrowserCookie {
                name: "sid".into(),
                value: "secret".into(),
            }],
        };
        let json = serde_json::to_string(&response).unwrap();
        assert_eq!(
            serde_json::from_str::<PrincipalResponse>(&json).unwrap(),
            response
        );
        let printed = format!("{response:?}");
        assert!(
            printed.contains("sid") && !printed.contains("secret"),
            "{printed}"
        );
    }

    #[test]
    fn request_access_round_trips_and_refuses_unknown_fields() {
        let request = PrincipalRequest::RequestAccess {
            rp_id: "example.org".into(),
            action: GrantAction::Register,
            note: Some("need to sign up".into()),
            wait_ms: Some(30_000),
            account: None,
        };
        let json = serde_json::to_string(&request).unwrap();
        assert_eq!(
            json,
            r#"{"request_access":{"rp_id":"example.org","action":"register","note":"need to sign up","wait_ms":30000}}"#
        );
        assert_eq!(
            serde_json::from_str::<PrincipalRequest>(&json).unwrap(),
            request
        );
        // Optional fields may be left out.
        let minimal: PrincipalRequest = serde_json::from_str(
            r#"{"request_access":{"rp_id":"example.org","action":"authenticate"}}"#,
        )
        .unwrap();
        assert_eq!(
            minimal,
            PrincipalRequest::RequestAccess {
                rp_id: "example.org".into(),
                action: GrantAction::Authenticate,
                note: None,
                wait_ms: None,
                account: None,
            }
        );
        let with_account: PrincipalRequest = serde_json::from_str(
            r#"{"request_access":{"rp_id":"example.org","action":"authenticate","account":"bob"}}"#,
        )
        .unwrap();
        assert!(matches!(
            with_account,
            PrincipalRequest::RequestAccess { account: Some(ref a), .. } if a == "bob"
        ));
        for bad in [
            r#"{"request_access":{"rp_id":"example.org","action":"authenticate","extra":1}}"#,
            r#"{"request_access":{"rp_id":"example.org","action":"sign"}}"#,
            r#"{"request_access":{"action":"authenticate"}}"#,
        ] {
            assert!(
                serde_json::from_str::<PrincipalRequest>(bad).is_err(),
                "accepted {bad}"
            );
        }
    }

    #[test]
    fn request_access_validation_bounds_the_rp_id_note_and_wait() {
        let request = |rp_id: &str, note: Option<String>, wait_ms: Option<u64>| {
            PrincipalRequest::RequestAccess {
                rp_id: rp_id.into(),
                action: GrantAction::Authenticate,
                note,
                wait_ms,
                account: None,
            }
        };
        assert!(request("example.org", None, None).validate().is_ok());
        assert!(
            request(
                "example.org",
                Some("x".repeat(MAX_ACCESS_NOTE_WIRE_LEN)),
                Some(MAX_ACCESS_WAIT_MS)
            )
            .validate()
            .is_ok()
        );
        assert!(request("", None, None).validate().is_err());
        assert!(request(&"a".repeat(254), None, None).validate().is_err());
        assert!(request("exa\0mple.org", None, None).validate().is_err());
        assert!(
            request(
                "example.org",
                Some("x".repeat(MAX_ACCESS_NOTE_WIRE_LEN + 1)),
                None
            )
            .validate()
            .is_err()
        );
        assert!(
            request("example.org", None, Some(MAX_ACCESS_WAIT_MS + 1))
                .validate()
                .is_err()
        );
    }

    #[test]
    fn request_access_account_is_bounded_and_for_sign_in_only() {
        let request = |action: GrantAction, account: &str| PrincipalRequest::RequestAccess {
            rp_id: "example.org".into(),
            action,
            note: None,
            wait_ms: None,
            account: Some(account.into()),
        };
        assert!(
            request(GrantAction::Authenticate, "bob@example.org")
                .validate()
                .is_ok()
        );
        assert!(request(GrantAction::Authenticate, "").validate().is_err());
        assert!(
            request(GrantAction::Authenticate, "b\0b")
                .validate()
                .is_err()
        );
        assert!(
            request(
                GrantAction::Authenticate,
                &"b".repeat(MAX_USER_NAME_LEN + 1)
            )
            .validate()
            .is_err()
        );
        assert!(request(GrantAction::Register, "bob").validate().is_err());
    }

    #[test]
    fn list_credentials_takes_an_optional_rp_id() {
        let old: PrincipalRequest =
            serde_json::from_str(r#"{"list_credentials":{"profile_id":"agent"}}"#).unwrap();
        assert!(matches!(
            old,
            PrincipalRequest::ListCredentials { rp_id: None, .. }
        ));
        let request = PrincipalRequest::ListCredentials {
            profile_id: ProfileId::new("agent").unwrap(),
            rp_id: Some("example.org".into()),
        };
        let json = serde_json::to_string(&request).unwrap();
        assert_eq!(
            json,
            r#"{"list_credentials":{"profile_id":"agent","rp_id":"example.org"}}"#
        );
        assert_eq!(
            serde_json::from_str::<PrincipalRequest>(&json).unwrap(),
            request
        );
        assert!(request.validate().is_ok());
        let bad = PrincipalRequest::ListCredentials {
            profile_id: ProfileId::new("agent").unwrap(),
            rp_id: Some(String::new()),
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn access_request_status_round_trips_with_every_state() {
        for state in [
            AccessRequestState::AlreadyAllowed,
            AccessRequestState::Pending,
            AccessRequestState::Approved,
            AccessRequestState::Denied,
            AccessRequestState::Expired,
            AccessRequestState::Cooldown,
            AccessRequestState::RateLimited,
            AccessRequestState::NotRequestable,
            AccessRequestState::NotEnabled,
            AccessRequestState::Unavailable,
            AccessRequestState::Busy,
        ] {
            let status = AccessRequestStatus {
                state,
                rp_id: "example.org".into(),
                action: GrantAction::Register,
                expires_in_secs: Some(597),
                retry_after_secs: None,
                message: "m".into(),
            };
            let response = PrincipalResponse::AccessRequest(status.clone());
            let json = serde_json::to_value(&response).unwrap();
            assert_eq!(json["access_request"]["state"], state.as_str());
            assert!(json["access_request"]["retry_after_secs"].is_null());
            let decoded: PrincipalResponse = serde_json::from_value(json).unwrap();
            assert_eq!(decoded, response);
        }
        let unknown = serde_json::json!({
            "state": "pending", "rp_id": "example.org", "action": "authenticate",
            "expires_in_secs": null, "retry_after_secs": null, "message": "m", "extra": true
        });
        assert!(serde_json::from_value::<AccessRequestStatus>(unknown).is_err());
    }

    #[test]
    fn the_pages_of_a_session_list_fit_into_a_message_and_are_complete() {
        let sessions: Vec<SessionInfo> = (0..500)
            .map(|pid| SessionInfo {
                session_id: PrincipalSessionId::new(),
                profile_id: "a-profile".to_string(),
                pid,
                created_at: 1,
                expires_at: 2,
                external_principal: None,
            })
            .collect();
        let mut found: Vec<SessionInfo> = Vec::new();
        loop {
            let after = found.last().map(|session| session.session_id.clone());
            let page = SessionList::page(sessions.clone(), after.as_ref());
            assert_eq!(page.total, 500);
            let response = AdminResponse::SessionList(page.clone());
            let frame = ResponseFrame::Admin(AdminResponseFrame::ok(u64::MAX, response));
            SeqpacketCodec::encode(&frame).expect("a page fits into a message");
            if page.sessions.is_empty() {
                break;
            }
            found.extend(page.sessions);
        }
        let mut pids: Vec<u32> = found.iter().map(|session| session.pid).collect();
        pids.sort_unstable();
        assert_eq!(pids, (0..500).collect::<Vec<_>>());
    }

    fn sync_put(token: usize, sealed: usize) -> AdminRequest {
        AdminRequest::Sync {
            profile_id: ProfileId::new("p".repeat(128)).unwrap(),
            user_token: UserToken::new("t".repeat(token)),
            external_principal: Some(format!("oidc:{}", "x".repeat(123)).parse().unwrap()),
            action: SyncAction::Put {
                id: sync::encode_id(&[255; sync::MAX_ID_LEN]),
                body: sync::PutBody {
                    v: sync::VERSION,
                    rp: "r".repeat(sync::MAX_RP_LEN),
                    key: "k".repeat(32),
                    sealed: sync::encode_id(&vec![255; sealed]),
                },
            },
        }
    }

    #[test]
    fn the_largest_sync_messages_fit() {
        let request = sync_put(MAX_USER_TOKEN_LEN, sync::MAX_SEALED_LEN);
        assert!(request.validate().is_ok());
        let frame = RequestFrame::Admin(AdminRequestFrame {
            v: CURRENT_VERSION,
            seq: u64::MAX,
            action: request,
        });
        let encoded = SeqpacketCodec::encode(&frame).unwrap();
        assert!(SeqpacketCodec::decode::<RequestFrame>(&encoded).unwrap() == frame);
        assert!(sync_put(MAX_USER_TOKEN_LEN + 1, 1).validate().is_err());

        let passkeys = (0..sync::MAX_PASSKEYS as u16).map(|n| sync::Passkey {
            id: sync::encode_id(&[&n.to_be_bytes()[..], &[1; 62]].concat()),
            rp: "r".repeat(sync::MAX_RP_LEN),
            synced: false,
        });
        let page = sync::PasskeyList::page(passkeys.collect(), None);
        SeqpacketCodec::encode(&ResponseFrame::Admin(AdminResponseFrame::Ok {
            v: CURRENT_VERSION,
            seq: u64::MAX,
            action: AdminResponse::Sync(SyncAnswer::List(page)),
        }))
        .unwrap();
    }

    /// The sockets of agents take principal requests only.
    #[test]
    fn no_principal_request_syncs() {
        for request in [sync_put(1, 1), AdminRequest::SyncKey] {
            let json = serde_json::to_vec(&request).unwrap();
            assert!(serde_json::from_slice::<AdminRequest>(&json).is_ok());
            assert!(serde_json::from_slice::<PrincipalRequest>(&json).is_err());
        }
    }

    #[test]
    fn the_debug_text_of_a_sync_request_has_no_secret_and_no_id() {
        let text = format!("{:?}", sync_put(9, 9));
        for hidden in ["ttt", "____", "rrr", "kkk"] {
            assert!(!text.contains(hidden), "{text}");
        }
    }
}
