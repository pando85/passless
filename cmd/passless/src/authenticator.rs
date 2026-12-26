use crate::credential_backup::{
    BACKUP_COMMIT_SUBCOMMAND, BACKUP_PREPARE_SUBCOMMAND, BackupError, CMD_PASSLESS_BACKUP,
    CMD_PASSLESS_RESTORE, backup_commit_auth_data, backup_prepare_auth_data, bundle_token,
    decrypt_credential, encrypt_credential, export_question, new_credential_backup_state,
    restore_auth_data,
};
use crate::credential_protection::{
    CMD_PASSLESS_SET_CRED_PROTECT, CredProtectChange, PlannedChange, apply as apply_cred_protect,
    encode_response, lowering_prompt, parse_request, plan as plan_cred_protect,
    set_cred_protect_auth_data,
};
use crate::human_prompts::{PromptHandle, desktop_prompts, lock_prompts};
use crate::notification::NotificationResult;
use crate::pin_storage::{PinStamp, PinStorage, lock_pin_storage};
use crate::prompt_text::display_rp_id;
use crate::storage::{
    CANNOT_OPEN, CredentialFilter, CredentialStorage, GitCopies, MADE_FOR_ANOTHER_SETUP,
    counter_to_increment, credential_ref, for_each_readable, is_unlisted, lock_shared_storage,
    lowest_counter, passed_over, unreadable_status,
};
use crate::util::{bytes_to_hex, shell_quote};

use passless_core::config::{PinConfig, PinEnforcement, SecurityConfig, SignatureCounter};

use soft_fido2::{
    Authenticator, AuthenticatorCallbacks, AuthenticatorConfig, AuthenticatorOptions,
    BuiltInUvState, Credential, CredentialBackupState, CredentialKey, CredentialKeyError,
    CredentialKeyProvider, CredentialKeyProviderId, CredentialRef, CtapCommand,
    Error as SoftFido2Error, GeneratedCredentialKey, PinState, Result,
    SoftwareCredentialKeyProvider, StatusCode, UpResult, UvResult,
};

use std::collections::HashMap;
use std::ops::ControlFlow;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use log::{debug, error, info, warn};

static VERSION: LazyLock<u32> = LazyLock::new(|| {
    let major = env!("CARGO_PKG_VERSION_MAJOR").parse().unwrap_or(0);
    let minor = env!("CARGO_PKG_VERSION_MINOR").parse().unwrap_or(0);
    let patch = env!("CARGO_PKG_VERSION_PATCH").parse().unwrap_or(0);

    (major << 16) | (minor << 8) | patch
});

/// Passless vendor command for resetting built-in UV retries without deleting credentials.
pub const CMD_PASSLESS_RESET_UV_RETRIES: u8 = 0x42;

pub const RESET_UV_RETRIES_SUBCOMMAND: u8 = 0x01;

fn error_status_byte(error: SoftFido2Error) -> u8 {
    match error {
        SoftFido2Error::CtapError(code) => code,
        error => StatusCode::from(error) as u8,
    }
}

fn backup_state_for_export(
    source: CredentialBackupState,
) -> core::result::Result<CredentialBackupState, BackupError> {
    if !source.is_eligible() {
        return Err(BackupError::UnsupportedCredential);
    }
    Ok(CredentialBackupState::BackedUp)
}

/// Store a credential from a backup. One that exists is not deleted first: every store replaces it
/// in one step, so the old one stays if that fails.
fn store_restored<S: CredentialStorage + ?Sized>(
    storage: &mut S,
    credential: &Credential,
    replace: bool,
) -> core::result::Result<(), StatusCode> {
    match storage.read(&credential.id) {
        Ok(_) if !replace => return Err(StatusCode::CredentialExcluded),
        // Another passkey: its file has another path, so nothing would replace it.
        Ok(existing) if existing.rp.id != credential.rp.id => {
            error!("The backup is for another site than the stored credential with its ID");
            return Err(StatusCode::InvalidCredential);
        }
        Ok(_) | Err(SoftFido2Error::DoesNotExist) => {}
        Err(e) => return Err(unreadable_status(storage, &credential.id, &e)),
    }
    storage
        .write(credential_ref(credential))
        .map_err(|_| StatusCode::Other)
}

const CTAP_MAKE_CREDENTIAL: u8 = 0x01;
const CTAP_GET_ASSERTION: u8 = 0x02;
const CTAP_RESET: u8 = 0x07;
const CTAP_CREDENTIAL_MANAGEMENT: u8 = 0x0a;
const DELETE_CREDENTIAL_SUBCOMMAND: i64 = 0x06;

/// What a request is for, as far as [`UnreadCredentials`] needs it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum RequestKind {
    Registration,
    SignIn,
    /// A sign-in that does not ask for the user's presence: the client only looks which of the named
    /// credentials are there.
    Probe,
    /// The same without names, as ssh-keygen asks before it makes a key. It says nothing about the
    /// request after it, and an error for a damaged credential would stop ssh-keygen.
    Lookup,
    /// It deletes only what it can read.
    Reset,
    Deletion,
    #[default]
    Other,
}

/// What the store did not give while a request was handled. For soft-fido2 a credential that cannot be
/// read is one that does not exist, so [`AuthenticatorService::handle_request`] corrects its answer.
#[derive(Default, Clone)]
struct UnreadCredentials {
    kind: RequestKind,
    /// The site that a sign-in or a registration is for. That it asks for a credential of another site is
    /// not told, as for one that can be read.
    site: Option<String>,
    /// [`StatusCode::IntegrityFailure`]: credentials that cannot be opened. [`StatusCode::Other`]: the
    /// store does not work.
    problem: Option<StatusCode>,
    /// The credentials that cannot be opened.
    ids: Vec<Vec<u8>>,
    /// Why one of them must not be deleted, see [`CredentialStorage::reason_to_keep`].
    keep: Option<&'static str>,
    /// The site of a credential that cannot be opened, for its deletion.
    unopened: Option<String>,
    /// The user did not agree to that deletion.
    refused: bool,
    /// The user agreed to a prompt or verified before, so they chose this authenticator for the request.
    chosen: bool,
}

/// A credential that cannot be opened, with what the store knows of it.
fn unopened(id: &[u8], rp_id: String) -> Credential {
    Credential {
        id: id.to_vec(),
        rp: soft_fido2::RelyingParty::new(rp_id),
        user: soft_fido2::User::new(Vec::new()),
        sign_count: 0,
        alg: 0,
        key: soft_fido2::CredentialKey::software(soft_fido2_ctap::SecBytes::new(Vec::new())),
        created: 0,
        discoverable: true,
        backup_state: CredentialBackupState::default(),
        extensions: soft_fido2::Extensions::default(),
    }
}

impl UnreadCredentials {
    fn during(request: &[u8]) -> Self {
        let Some((command, params)) = request.split_first() else {
            return Self::default();
        };
        let params: Option<ciborium::Value> = ciborium::from_reader(params).ok();
        let find = |map: &ciborium::Value, key: ciborium::Value| {
            let entry = map.as_map()?.iter().find(|(found, _)| *found == key)?;
            Some(entry.1.clone())
        };
        let param = |key: i64| find(params.as_ref()?, key.into());
        let (kind, site) = match *command {
            CTAP_MAKE_CREDENTIAL => {
                let site = param(2).and_then(|rp| find(&rp, "id".into()));
                (RequestKind::Registration, site)
            }
            CTAP_GET_ASSERTION => {
                let presence = param(5).and_then(|options| find(&options, "up".into()));
                let kind = match presence.and_then(|up| up.as_bool()) {
                    Some(false) if param(3).is_some() => RequestKind::Probe,
                    Some(false) => RequestKind::Lookup,
                    _ => RequestKind::SignIn,
                };
                (kind, param(1))
            }
            CTAP_RESET => (RequestKind::Reset, None),
            CTAP_CREDENTIAL_MANAGEMENT if param(1) == Some(DELETE_CREDENTIAL_SUBCOMMAND.into()) => {
                (RequestKind::Deletion, None)
            }
            _ => (RequestKind::Other, None),
        };
        // pinUvAuthParam. An empty one only asks for a touch.
        let token = match *command {
            CTAP_MAKE_CREDENTIAL => param(8),
            CTAP_GET_ASSERTION => param(6),
            _ => None,
        };
        let token = token.and_then(|token| token.into_bytes().ok());
        let has_site = matches!(*command, CTAP_MAKE_CREDENTIAL | CTAP_GET_ASSERTION);
        Self {
            kind,
            // No site: soft-fido2 refuses the request before it reads anything.
            site: has_site.then(|| {
                site.and_then(|site| site.into_text().ok())
                    .unwrap_or_default()
            }),
            chosen: token.is_some_and(|token| !token.is_empty()),
            ..Self::default()
        }
    }

    /// The credential `id` could not be read.
    fn note<S: CredentialStorage>(&mut self, storage: &S, id: &[u8], error: &SoftFido2Error) {
        let status = match *error {
            CANNOT_OPEN => StatusCode::IntegrityFailure,
            _ => StatusCode::Other,
        };
        let of = site_of(storage, id);
        let other_site = |site: &String| of.as_ref().is_some_and(|of| of != site);
        if status == StatusCode::IntegrityFailure {
            if self.site.as_ref().is_some_and(other_site) {
                return;
            }
            self.ids.push(id.to_vec());
            self.keep = self.keep.or_else(|| storage.reason_to_keep(id));
        }
        self.note_status(status);
    }

    /// A store that does not work can work again, so that is the problem to tell of the two.
    fn note_status(&mut self, status: StatusCode) {
        if self.problem != Some(StatusCode::Other) {
            self.problem = Some(status);
        }
    }

    fn store_is_down(&self) -> bool {
        self.problem == Some(StatusCode::Other)
    }

    /// What to answer instead of `answer`.
    fn corrected(&self, answer: &[u8]) -> Option<StatusCode> {
        if self.refused {
            return Some(match self.keep {
                Some(_) => MADE_FOR_ANOTHER_SETUP,
                None => StatusCode::OperationDenied,
            });
        }
        let problem = match self.problem? {
            StatusCode::IntegrityFailure if self.keep.is_some() => MADE_FOR_ANOTHER_SETUP,
            problem => problem,
        };
        let status = answer.first().copied()?;
        let succeeded = status == StatusCode::Success as u8;
        let missing = status == StatusCode::NoCredentials as u8;
        // Browsers go on with other authenticators after an error that they do not know, and the user
        // waits until the time of the site is over. This one they take as a "no" of the user.
        const ENDS_THE_REQUEST: StatusCode = StatusCode::OperationDenied;
        let (concerned, answer) = match self.kind {
            // `write_credential` refused, or the new credential is not stored at all. An excluded
            // credential that cannot be opened is excluded all the same.
            RequestKind::Registration => (
                succeeded || status == StatusCode::Other as u8,
                match problem {
                    StatusCode::Other => ENDS_THE_REQUEST,
                    _ => StatusCode::CredentialExcluded,
                },
            ),
            RequestKind::SignIn => (missing, ENDS_THE_REQUEST),
            RequestKind::Reset => (succeeded || missing, problem),
            RequestKind::Lookup => (missing && self.store_is_down(), problem),
            RequestKind::Probe | RequestKind::Deletion | RequestKind::Other => (missing, problem),
        };
        concerned.then_some(answer)
    }
}

/// About a credential with a [`CredentialStorage::reason_to_keep`].
fn kept_message(site: &str, reason: &str) -> String {
    format!(
        "You have a passkey for {site}, but it cannot be opened here: it {reason}. Do not delete it."
    )
}

/// The site of a stored credential, without opening it.
fn site_of<S: CredentialStorage + ?Sized>(storage: &S, id: &[u8]) -> Option<String> {
    let stored = storage.indexed_credentials()?;
    let found = stored.into_iter().find(|(_, stored)| stored == id)?;
    Some(found.0)
}

/// What a probe could not read, for the request that follows it.
///
/// Firefox probes each ID of an exclude list before it registers, takes any error as "not here", and leaves
/// the ID out of the registration. After a sign-in without a match it only asks for a touch, with a
/// registration for a site of its own.
struct Probed {
    unread: UnreadCredentials,
    at: Instant,
}

impl Probed {
    /// How long before a request the probe belongs to it.
    const COUNTS: Duration = Duration::from_secs(60);
}

const CRED_PROTECT_UV_REQUIRED: u8 = 0x03;

/// The parts of a GetAssertion request that decide whether it may be retried with built-in UV.
struct GetAssertionUvView {
    params: Vec<(ciborium::Value, ciborium::Value)>,
    rp_id: String,
    /// The credential IDs of the allowList.
    allow_list: Vec<Vec<u8>>,
}

impl GetAssertionUvView {
    /// Parse a GetAssertion request (parameters after the command byte) that soft-fido2 served
    /// without any user verification: `up` true, `uv` not requested, no pinUvAuthParam, and an
    /// allowList. Requests without an allowList are never retried (see
    /// [`AuthenticatorService::protected_credential_uv`]).
    ///
    /// Only called after soft-fido2 accepted the request and answered CTAP2_ERR_NO_CREDENTIALS, so
    /// its CTAP CBOR profile validation (duplicate keys, nesting depth, tags) has already passed.
    /// The byte-exact round trip additionally guarantees the rewrite re-encodes this very request.
    fn without_uv(params: &[u8]) -> Option<Self> {
        use ciborium::Value;

        let value: Value = ciborium::from_reader(params).ok()?;
        let mut reencoded = Vec::with_capacity(params.len());
        ciborium::into_writer(&value, &mut reencoded).ok()?;
        if reencoded != params {
            return None;
        }
        let Value::Map(params) = value else {
            return None;
        };

        let field = |key: u8| {
            params
                .iter()
                .find(|(k, _)| k.as_integer() == Some(key.into()))
                .map(|(_, v)| v)
        };
        if field(6).is_some() {
            return None;
        }
        if let Some(options) = field(5) {
            for (key, value) in options.as_map()? {
                match (key.as_text()?, value.as_bool()?) {
                    ("up", false) | ("uv", true) | ("rk", _) => return None,
                    _ => {}
                }
            }
        }

        let rp_id = field(1)?.as_text()?.to_string();
        let allow_list = field(3)?
            .as_array()?
            .iter()
            .map(|descriptor| {
                descriptor
                    .as_map()?
                    .iter()
                    .find(|(k, _)| k.as_text() == Some("id"))
                    .and_then(|(_, id)| id.as_bytes().cloned())
            })
            .collect::<Option<Vec<_>>>()?;

        Some(Self {
            params,
            rp_id,
            allow_list,
        })
    }

    /// Re-encode the request with `"uv": true`, keeping CTAP canonical key order.
    fn with_uv_requested(mut self) -> Option<Vec<u8>> {
        use ciborium::Value;

        // CTAP canonical (RFC 7049 section 3.9) order: shorter encoded keys first, then bytewise.
        fn encoded(key: &Value) -> Option<(usize, Vec<u8>)> {
            let mut bytes = Vec::new();
            ciborium::into_writer(key, &mut bytes).ok()?;
            Some((bytes.len(), bytes))
        }
        fn insert_canonical(map: &mut Vec<(Value, Value)>, entry: (Value, Value)) -> Option<()> {
            let key = encoded(&entry.0)?;
            let mut position = map.len();
            for (index, (existing, _)) in map.iter().enumerate() {
                if encoded(existing)? > key {
                    position = index;
                    break;
                }
            }
            map.insert(position, entry);
            Some(())
        }

        let uv = (Value::Text("uv".to_string()), Value::Bool(true));
        match self
            .params
            .iter_mut()
            .find(|(k, _)| k.as_integer() == Some(5.into()))
        {
            Some((_, Value::Map(options))) => {
                options.retain(|(key, _)| key.as_text() != Some("uv"));
                insert_canonical(options, uv)?;
            }
            Some(_) => return None,
            None => insert_canonical(
                &mut self.params,
                (Value::Integer(5.into()), Value::Map(vec![uv])),
            )?,
        }

        let mut request = vec![CTAP_GET_ASSERTION];
        ciborium::into_writer(&Value::Map(self.params), &mut request).ok()?;
        Some(request)
    }
}

/// What the human authenticator does after soft-fido2 answered CTAP2_ERR_NO_CREDENTIALS.
#[derive(Debug, PartialEq, Eq)]
enum ProtectedCredentialUv {
    /// Keep soft-fido2's response.
    AsAnswered,
    /// Retry with built-in UV (the verification prompt), as `alwaysUv` would.
    BuiltIn(Vec<u8>),
    /// A PIN is the only UV method: ask the platform for a pinUvAuthToken.
    PinRequired,
}

/// Classification of UV retry count transitions for diagnostic logging
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UvRetryTransition {
    Initialized,
    NoChange,
    NormalChange,
    Low,
    Exhausted,
    Recovered,
}

/// Logged when a request is answered CTAP2_ERR_UV_BLOCKED.
const UV_BLOCKED_HINT: &str = "CTAP request answered UV_BLOCKED (0x3c): built-in user \
    verification retries are exhausted. Run `passless client pin uv-reset` to restore them \
    (it asks for the PIN when one is set)";

/// Whether `response` is a bare CTAP2_ERR_UV_BLOCKED status answer.
fn is_uv_blocked_response(response: &[u8]) -> bool {
    response == [StatusCode::UvBlocked as u8]
}

/// authenticatorMakeCredential.
const CMD_MAKE_CREDENTIAL: u8 = 0x01;
/// authenticatorClientPIN.
const CMD_CLIENT_PIN: u8 = 0x06;
/// The key of the subcommand in authenticatorClientPIN.
const CLIENT_PIN_SUBCOMMAND: i32 = 2;
/// The authenticatorClientPIN subcommand that sets the first PIN.
const CLIENT_PIN_SET: u8 = 0x03;
/// authenticatorReset.
const CMD_RESET: u8 = 0x07;

const STORE_BLOCKED_TITLE: &str = "Passless can't save to the password store";

const PIN_RESTART_HINT: &str = "Three wrong PINs in a row. Even the right PIN is refused until \
     Passless is restarted: systemctl --user restart passless";

/// How long the same stored PIN state is not tried again after it could not be read, so that a
/// passphrase prompt the user cancelled does not come back with every request of a browser.
const PIN_STATE_RETRY_AFTER: Duration = Duration::from_secs(10);

/// The PIN state soft-fido2 has, and what it was stored as.
///
/// soft-fido2 loads the state only when it is built. This tells when the stored one is another by
/// now: soft-fido2 is then built again, and nothing it saves replaces what it does not know.
#[derive(Default)]
struct HeldPinState {
    /// As last loaded or saved. `None` until soft-fido2 has got the stored state.
    state: Option<PinState>,
    /// The file `state` is from.
    stamp: Option<PinStamp>,
    /// The lowest counters soft-fido2 had since `state`, with the lock that belongs to them. A file
    /// that comes back from elsewhere does not give attempts back.
    floor: Option<(u8, Option<u64>, u8)>,
    /// What soft-fido2 has is not what is stored: build it again.
    stale: bool,
    /// The file that could not be read, and when.
    failed: Option<(PinStamp, Instant)>,
}

/// What a request has to do about the stored PIN state.
#[derive(Debug, PartialEq, Eq)]
enum PinStateChange {
    None,
    Rebuild,
    Refuse,
}

impl HeldPinState {
    fn is_pin_set(&self) -> bool {
        self.state.as_ref().is_some_and(PinState::is_pin_set)
    }

    /// Whether nothing but the counters differs.
    fn same_pin(a: &PinState, b: &PinState) -> bool {
        let hash = |state: &PinState| state.pin_hash.as_ref().map(|hash| hash.as_array());
        hash(a) == hash(b)
            && a.min_pin_length == b.min_pin_length
            && a.force_pin_change == b.force_pin_change
            && a.credential_wrapping_generation == b.credential_wrapping_generation
    }

    fn same_counters(a: &PinState, b: &PinState) -> bool {
        (a.retries, a.uv_retries, a.locked_until) == (b.retries, b.uv_retries, b.locked_until)
    }

    /// Lower the counters of `state` to the lowest ones known. Whether that changed any.
    fn apply_floor(&self, state: &mut PinState) -> bool {
        let Some((retries, locked_until, uv_retries)) = self.floor else {
            return false;
        };
        let before = (state.retries, state.uv_retries, state.locked_until);
        if retries < state.retries {
            state.retries = retries;
            state.locked_until = locked_until;
        } else if retries == state.retries {
            state.locked_until = state.locked_until.max(locked_until);
        }
        state.uv_retries = state.uv_retries.min(uv_retries);
        before != (state.retries, state.uv_retries, state.locked_until)
    }

    /// soft-fido2 and the store have the same.
    fn set(&mut self, state: &PinState, stamp: PinStamp) {
        *self = Self {
            state: Some(state.clone()),
            stamp: Some(stamp),
            floor: Some((state.retries, state.locked_until, state.uv_retries)),
            stale: false,
            failed: None,
        };
    }

    /// `state` was not saved. soft-fido2 compares a PIN only after it saved the retry spent on it, so
    /// no PIN retry was used up. It goes on with a used up UV retry.
    fn not_saved(&mut self, state: &PinState) {
        if let Some((_, _, uv_retries)) = &mut self.floor {
            *uv_retries = state.uv_retries.min(*uv_retries);
        }
        self.stale |= self
            .state
            .as_ref()
            .is_none_or(|stored| !Self::same_pin(stored, state));
    }

    fn check<P: PinStorage>(&mut self, storage: &P) -> PinStateChange {
        let Ok(stamp) = storage.stamp() else {
            return PinStateChange::Refuse;
        };
        let missing = stamp == PinStamp::Missing;
        if missing && self.is_pin_set() {
            error!("The PIN state was deleted or its store is not mounted. A PIN is still set");
            return PinStateChange::Refuse;
        }
        let unchanged = self.stamp.is_some_and(|held| held.is_same(&stamp));
        if unchanged && !self.stale {
            return PinStateChange::None;
        }
        if self
            .failed
            .is_some_and(|(of, at)| of.is_same(&stamp) && at.elapsed() < PIN_STATE_RETRY_AFTER)
        {
            debug!("The PIN state could not be read a moment ago");
            return PinStateChange::Refuse;
        }
        let Some(held) = self.state.as_ref().filter(|_| !self.stale) else {
            return PinStateChange::Rebuild;
        };
        match storage.load_pin_state() {
            // Written again with the same contents. The counters in memory may be lower: they stay.
            Ok(stored) if Self::same_pin(held, &stored) && Self::same_counters(held, &stored) => {
                self.stamp = Some(stamp);
                self.failed = None;
                PinStateChange::None
            }
            Ok(_) => {
                info!("The PIN state was changed by something else; following it");
                // Until the new one is loaded.
                self.stale = true;
                PinStateChange::Rebuild
            }
            Err(_) => {
                self.failed = Some((stamp, Instant::now()));
                PinStateChange::Refuse
            }
        }
    }
}

fn lock_held_pin_state(held: &Mutex<HeldPinState>) -> MutexGuard<'_, HeldPinState> {
    // Every change of it is a plain assignment, so a panic leaves nothing half-done.
    held.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn lock_unread(unread: &Mutex<UnreadCredentials>) -> MutexGuard<'_, UnreadCredentials> {
    // The same.
    unread
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Wrapper to adapt passless PinStorage to soft-fido2 PinStorageCallbacks
///
/// This wrapper intercepts PIN state load/save operations to enforce the configured
/// max_uv_retries limit. We clamp the uv_retries value to the configured maximum during
/// persistence as a safety measure to ensure the configured limit is always respected.
///
/// It also tracks UV retry transitions to emit actionable warnings when retries
/// approach or reach exhaustion, independent of the storage backend.
struct PinStorageWrapper<P: PinStorage> {
    storage: Arc<Mutex<P>>,
    held: Arc<Mutex<HeldPinState>>,
    max_uv_retries: u8,
    /// `pin.min_length`. soft-fido2 takes it from the state it loads, but it is not stored.
    min_pin_length: u8,
    last_uv_retries: Mutex<Option<u8>>,
}

impl<P: PinStorage> PinStorageWrapper<P> {
    fn clamp_uv_retries(&self, state: &mut PinState) {
        if state.uv_retries > self.max_uv_retries {
            state.uv_retries = self.max_uv_retries;
        }
    }

    fn classify_uv_transition(old: Option<u8>, new: u8) -> UvRetryTransition {
        match old {
            None => UvRetryTransition::Initialized,
            Some(prev) if prev == new => UvRetryTransition::NoChange,
            Some(prev) if new == 0 && prev > 0 => UvRetryTransition::Exhausted,
            Some(prev) if new == 1 && prev > 1 => UvRetryTransition::Low,
            Some(prev) if new > prev && prev == 0 => UvRetryTransition::Recovered,
            Some(_) => UvRetryTransition::NormalChange,
        }
    }

    /// Save `state`, unless something else was stored since `held` was.
    fn save_over_held(
        storage: &P,
        held: &mut HeldPinState,
        state: &PinState,
    ) -> std::result::Result<(), StatusCode> {
        let (Some(stored), Some(base)) = (&held.state, held.stamp) else {
            error!("The stored PIN state could not be read, so it is not replaced");
            return Err(StatusCode::Other);
        };
        if held.stale {
            error!("The stored PIN state has to be read again, so it is not replaced");
            return Err(StatusCode::Other);
        }
        storage.before_save(state)?;
        let stamp = storage.stamp()?;
        if stamp != base {
            error!("The stored PIN state was changed by something else, so it is not replaced");
            held.stale = true;
            return Err(StatusCode::Other);
        }
        // Nothing new, as after most confirmed prompts. A store without a PIN stays without a file.
        if !(stamp.is_same(&base)
            && HeldPinState::same_pin(stored, state)
            && HeldPinState::same_counters(stored, state))
        {
            storage.save_pin_state(state)?;
        }
        // Saved, even when this cannot tell as what: then it is read again.
        held.set(state, storage.stamp().unwrap_or(PinStamp::Unknown));
        Ok(())
    }

    fn log_uv_retry_transition(&self, old: Option<u8>, new: u8) {
        match Self::classify_uv_transition(old, new) {
            UvRetryTransition::Initialized => {
                debug!("UV retries initialized: {} remaining", new);
            }
            UvRetryTransition::NoChange => {}
            UvRetryTransition::Exhausted => {
                error!(
                    "UV retries exhausted; built-in user verification is blocked. \
                     Run `passless client pin uv-reset` to restore UV retries"
                );
            }
            UvRetryTransition::Low => {
                warn!(
                    "UV retry limit is almost exhausted: 1 attempt remaining. \
                     Run `passless client pin uv-reset` to restore UV retries"
                );
            }
            UvRetryTransition::Recovered => {
                info!("UV retries restored from 0 to {} (reset/recovery)", new);
            }
            UvRetryTransition::NormalChange => {
                debug!(
                    "UV retries changed: {} -> {} remaining",
                    old.unwrap_or(0),
                    new
                );
            }
        }
    }
}

impl<P: PinStorage + 'static> soft_fido2::PinStorageCallbacks for PinStorageWrapper<P> {
    fn load_pin_state(&self) -> std::result::Result<PinState, soft_fido2::StatusCode> {
        let storage = lock_pin_storage(&self.storage);
        let mut held = lock_held_pin_state(&self.held);
        let before = storage.stamp()?;
        let mut load = |stamp| {
            storage
                .load_pin_state()
                .inspect_err(|_| held.failed = Some((stamp, Instant::now())))
        };
        let mut state = load(before)?;
        // Loading may have pulled another file in, and read that one.
        let mut stamp = storage.stamp()?;
        if stamp != before {
            state = load(stamp)?;
        }
        self.clamp_uv_retries(&mut state);
        let mut stored = state.clone();
        if held.apply_floor(&mut state) {
            // Used up while the stored state was another one.
            match storage.save_pin_state(&state) {
                Ok(()) => stored = state.clone(),
                Err(e) => warn!("Failed to save the PIN counters: {e:?}"),
            }
            stamp = storage.stamp()?;
        }
        held.set(&stored, stamp);
        held.floor = Some((state.retries, state.locked_until, state.uv_retries));
        *self
            .last_uv_retries
            .lock()
            .map_err(|_| soft_fido2::StatusCode::Other)? = Some(state.uv_retries);
        state.min_pin_length = state.min_pin_length.max(self.min_pin_length);
        Ok(state)
    }

    fn save_pin_state(&self, state: &PinState) -> std::result::Result<(), soft_fido2::StatusCode> {
        let storage = lock_pin_storage(&self.storage);
        let mut held = lock_held_pin_state(&self.held);
        let mut clamped_state = state.clone();
        self.clamp_uv_retries(&mut clamped_state);
        if let Some(stored) = &held.state {
            clamped_state.min_pin_length = stored.min_pin_length;
        }
        if let Err(e) = Self::save_over_held(&*storage, &mut held, &clamped_state) {
            held.not_saved(&clamped_state);
            return Err(e);
        }
        // A reset starts from the default length: load the state again to set the configured one.
        held.stale = state.min_pin_length < self.min_pin_length;
        let old = {
            let mut last = self
                .last_uv_retries
                .lock()
                .map_err(|_| soft_fido2::StatusCode::Other)?;
            let old = *last;
            *last = Some(clamped_state.uv_retries);
            old
        };
        self.log_uv_retry_transition(old, clamped_state.uv_retries);
        Ok(())
    }
}

/// The notification for a credential write that failed because its relying-party directory
/// grants group or other access. `None` when that directory is not the problem.
///
/// `is_new` is `Some(false)` when the credential already exists: soft-fido2 also writes on
/// sign-in (signature counter) and on credential-management updates, and telling the user to
/// register again there would only create a duplicate.
fn write_blocked_message(
    rp_id: &str,
    is_new: Option<bool>,
    insecure: &[(PathBuf, u32)],
) -> Option<(String, String)> {
    let (path, mode) = insecure
        .iter()
        .find(|(path, _)| path.file_name().is_some_and(|name| name == rp_id))?;
    let fix = format!("chmod 700 {}", shell_quote(&path.to_string_lossy()));
    let reason = format!(
        "Its credential folder has insecure permissions {mode:o}, so Passless refuses to write \
         to it"
    );
    Some(if is_new == Some(true) {
        (
            format!("Passkey for {rp_id} not saved"),
            format!("{reason}.\nFix it, then register again:\n{fix}"),
        )
    } else {
        (
            format!("Passkey for {rp_id} can't be updated"),
            format!("{reason}, and the request failed.\nFix it, then try again:\n{fix}"),
        )
    })
}

/// The same for a storage that says itself why it does not write ([`CredentialStorage::write_blocked`]).
fn shared_dir_message(
    rp_id: &str,
    is_new: Option<bool>,
    blocked: &str,
) -> Option<(String, String)> {
    Some(if is_new == Some(true) {
        (
            format!("Passkey for {rp_id} not saved"),
            format!("{blocked}\nThen register again."),
        )
    } else {
        (
            format!("Passkey for {rp_id} can't be updated"),
            format!("{blocked}\nThen try again."),
        )
    })
}

/// The startup notification listing relying-party directories new passkeys cannot be saved in.
/// `None` when there are none.
fn insecure_dirs_startup_message(insecure: &[(PathBuf, u32)]) -> Option<(String, String)> {
    if insecure.is_empty() {
        return None;
    }
    let sites: Vec<String> = insecure
        .iter()
        .map(|(path, _)| {
            path.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    let paths: Vec<String> = insecure
        .iter()
        .map(|(path, _)| shell_quote(&path.to_string_lossy()))
        .collect();
    let title = if insecure.len() == 1 {
        format!("New passkeys can't be saved for {}", sites[0])
    } else {
        format!("New passkeys can't be saved for {} sites", insecure.len())
    };
    Some((
        title,
        format!(
            "Credential folders readable by other users: {}.\nFix them with:\nchmod 700 {}",
            sites.join(", "),
            paths.join(" ")
        ),
    ))
}

const FIRST_PIN_TITLE: &str = "🔑 Set a PIN for your passkeys?";
const FIRST_PIN_QUESTION: &str = "A program wants to set a PIN. From then on, who knows the PIN can sign in \
     with your passkeys, change and delete them without a click from you.\n\n\
     If you did not just start this yourself, refuse it.";
const FIRST_PIN_HINT: &str = "It needs a desktop with notifications. Without one, start Passless with \
     PASSLESS_INTERACTION_MODE=automatic, set the PIN and restart Passless without it";

/// An export that was allowed. The client tells when it has saved the copy.
struct PendingBackup {
    /// The hash of the encrypted copy: who can read the copy knows it.
    token: [u8; 32],
    allowed_at: Instant,
}

impl PendingBackup {
    /// For so long, the consent to the export also covers the note that it is done.
    const COVERS_COMMIT: Duration = Duration::from_secs(60);
}

/// How the callbacks ask the user, shared with the service.
#[derive(Clone)]
struct Asking {
    prompts: PromptHandle,
    /// The command of the request being handled. soft-fido2 tells its callbacks only a text for the
    /// user, which is not made to decide by.
    command: Arc<AtomicU8>,
    /// See [`AuthenticatorService::cancelled`].
    cancelled: Arc<AtomicBool>,
    /// Whether the first question of this request was withdrawn. `None`: nothing was asked.
    withdrawn: Arc<Mutex<Option<bool>>>,
}

impl Asking {
    fn new(prompts: PromptHandle, cancelled: Arc<AtomicBool>) -> Self {
        Self {
            prompts,
            command: Arc::default(),
            cancelled,
            withdrawn: Arc::default(),
        }
    }

    fn withdrawn(&self) -> MutexGuard<'_, Option<bool>> {
        self.withdrawn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Note how the user answered. Only the first question counts: after a yes, a part of the request can
    /// be done, so it does not end as cancelled any more.
    fn note(&self, answer: &core::result::Result<NotificationResult, String>) {
        let is_yes = matches!(answer, Ok(NotificationResult::Accepted));
        self.withdrawn()
            .get_or_insert(!is_yes && self.is_cancelled());
    }

    /// By desktop notifications, which a cancel withdraws.
    fn on_desktop() -> Self {
        let cancelled = Arc::default();
        Self::new(desktop_prompts(Arc::clone(&cancelled)), cancelled)
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }
}

/// The prompts of a service on the desktop, and what withdraws them.
#[cfg(test)]
pub(crate) fn prompts_on_desktop() -> (PromptHandle, Arc<AtomicBool>) {
    let asking = Asking::on_desktop();
    (asking.prompts, asking.cancelled)
}

/// Passless authenticator callbacks implementation
pub struct PasslessCallbacks<S: CredentialStorage, P: PinStorage> {
    storage: Arc<Mutex<S>>,
    pin_storage: Option<Arc<Mutex<P>>>,
    security_config: SecurityConfig,
    pin_config: PinConfig,
    asking: Asking,
    held_pin_state: Arc<Mutex<HeldPinState>>,
    unread: Arc<Mutex<UnreadCredentials>>,
}

impl<S: CredentialStorage, P: PinStorage> PasslessCallbacks<S, P> {
    /// Delete a credential that cannot be opened, if the user agrees: the verification before it said
    /// nothing about what is deleted, or about the copy of the sync.
    fn delete_unopened(&self, id: &[u8], rp_id: &str) -> Result<()> {
        let site = display_rp_id(rp_id);
        let (copies, keep) = {
            let storage = lock_shared_storage(&self.storage);
            (storage.other_copies(rp_id), storage.reason_to_keep(id))
        };
        if let Some(reason) = keep {
            warn!("Did not delete a credential that cannot be opened here: it {reason}");
            let title = format!("Passkey for {site} not deleted");
            lock_prompts(&self.asking.prompts)
                .storage_problem(&title, &kept_message(&site, reason));
            let mut unread = lock_unread(&self.unread);
            (unread.refused, unread.keep) = (true, keep);
            return Err(soft_fido2::Error::Other);
        }
        const AT_SERVER: &str = "If the sync has sent a copy to the server, it stays there, and agents \
            can still use it. Passless tells you in a moment when you can delete it there too, with: \
            passless sync now --confirm";
        let mut body =
            "It cannot be opened, so nobody can sign in with it here. Its file is deleted from \
            this computer."
                .to_string();
        body += match copies.git {
            GitCopies::None => "",
            GitCopies::History => " The Git history of the password store keeps it.",
            GitCopies::Pushed => {
                " Git also deletes it from your other computers with this password store, which may be able \
                 to open it. Only the Git history keeps it."
            }
        };
        if copies.is_synced {
            body = format!("{body} {AT_SERVER}");
        }
        // The storage is not locked meanwhile.
        let agrees = {
            let answer = lock_prompts(&self.asking.prompts).confirm_credential_change(
                &format!("Delete the passkey for {site}?"),
                &body,
                self.security_config.notification_timeout,
            );
            self.asking.note(&answer);
            matches!(answer, Ok(NotificationResult::Accepted))
        };
        if !agrees {
            warn!("Did not delete a credential that cannot be opened: the user did not agree");
            lock_unread(&self.unread).refused = true;
            return Err(soft_fido2::Error::Other);
        }
        lock_shared_storage(&self.storage).delete_unopened(id)?;
        if copies.is_synced {
            let title = format!("Passkey for {site} deleted on this computer");
            lock_prompts(&self.asking.prompts).storage_problem(&title, AT_SERVER);
        }
        Ok(())
    }

    /// Callbacks that ask through desktop notifications (used by tests; the service wires its
    /// own prompt handle through [`Self::with_prompts`]).
    #[allow(dead_code)]
    pub fn new(
        storage: Arc<Mutex<S>>,
        pin_storage: Option<Arc<Mutex<P>>>,
        security_config: SecurityConfig,
        pin_config: PinConfig,
    ) -> Self {
        Self::with_prompts(
            storage,
            pin_storage,
            security_config,
            pin_config,
            Asking::on_desktop(),
            Arc::default(),
            Arc::default(),
        )
    }

    /// Like [`Self::new`], asking the user as `asking` says.
    fn with_prompts(
        storage: Arc<Mutex<S>>,
        pin_storage: Option<Arc<Mutex<P>>>,
        security_config: SecurityConfig,
        pin_config: PinConfig,
        asking: Asking,
        held_pin_state: Arc<Mutex<HeldPinState>>,
        unread: Arc<Mutex<UnreadCredentials>>,
    ) -> Self {
        Self {
            storage,
            pin_storage,
            security_config,
            pin_config,
            asking,
            held_pin_state,
            unread,
        }
    }

    /// soft-fido2 signs and stores one more than the counter it reads, or 0 for a passkey that is not
    /// discoverable.
    fn raise_counter(&self, credential: &mut Credential) {
        if !credential.discoverable {
            return;
        }
        let at_least = lowest_counter(self.security_config.signature_counter_mode());
        credential.sign_count = counter_to_increment(credential.sign_count, at_least);
    }
}

/// Thread-local stand-in for the desktop prompts, so unit tests can drive full CTAP ceremonies
/// on the human path without D-Bus and count the prompts the authenticator raised.
#[cfg(test)]
pub(crate) mod test_prompts {
    use std::cell::Cell;

    use soft_fido2::{UpResult, UvResult};

    /// How the stand-in answers every prompt.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Answer {
        Accept,
        Deny,
        /// The prompt cannot be shown (for example no notification server).
        Fail,
    }

    thread_local! {
        static ANSWER: Cell<Option<Answer>> = const { Cell::new(None) };
        static UP_PROMPTS: Cell<usize> = const { Cell::new(0) };
        static UV_PROMPTS: Cell<usize> = const { Cell::new(0) };
    }

    /// Answers every prompt on this thread while alive.
    pub(crate) struct Prompts;

    /// Accepts every prompt on this thread while alive.
    pub(crate) struct AutoAccept;

    impl AutoAccept {
        pub(crate) fn install() -> Prompts {
            Prompts::install(Answer::Accept)
        }
    }

    impl Prompts {
        pub(crate) fn install(answer: Answer) -> Self {
            ANSWER.with(|current| current.set(Some(answer)));
            UP_PROMPTS.with(|count| count.set(0));
            UV_PROMPTS.with(|count| count.set(0));
            Self
        }

        pub(crate) fn up_prompts(&self) -> usize {
            UP_PROMPTS.with(Cell::get)
        }

        pub(crate) fn uv_prompts(&self) -> usize {
            UV_PROMPTS.with(Cell::get)
        }
    }

    impl Drop for Prompts {
        fn drop(&mut self) {
            ANSWER.with(|current| current.set(None));
        }
    }

    pub(super) fn up_result() -> Option<soft_fido2::Result<UpResult>> {
        let answer = ANSWER.with(Cell::get)?;
        UP_PROMPTS.with(|count| count.set(count.get() + 1));
        Some(match answer {
            Answer::Accept => Ok(UpResult::Accepted),
            Answer::Deny => Ok(UpResult::Denied),
            Answer::Fail => Err(soft_fido2::Error::Other),
        })
    }

    pub(super) fn uv_result() -> Option<soft_fido2::Result<UvResult>> {
        let answer = ANSWER.with(Cell::get)?;
        UV_PROMPTS.with(|count| count.set(count.get() + 1));
        Some(match answer {
            Answer::Accept => Ok(UvResult::AcceptedWithUp),
            Answer::Deny => Ok(UvResult::Denied),
            Answer::Fail => Err(soft_fido2::Error::Other),
        })
    }
}

impl<S: CredentialStorage, P: PinStorage> AuthenticatorCallbacks for PasslessCallbacks<S, P> {
    fn request_up(&self, info: &str, user: Option<&str>, rp: &str) -> Result<UpResult> {
        #[cfg(test)]
        if let Some(result) = test_prompts::up_result() {
            return result;
        }

        // Check for E2E test mode (only available in debug builds)
        #[cfg(debug_assertions)]
        {
            if std::env::var("PASSLESS_E2E_AUTO_ACCEPT_UV").is_ok() {
                info!("E2E test mode: Auto-accepting user verification");
                return Ok(UpResult::Accepted);
            }
        }

        let should_verify = match self.asking.command.load(Ordering::Relaxed) {
            CMD_MAKE_CREDENTIAL => self.security_config.user_verification_registration,
            // It deletes every passkey.
            CMD_RESET => true,
            _ => self.security_config.user_verification_authentication,
        };

        let storage = lock_shared_storage(&self.storage);

        if !should_verify {
            if storage.disable_user_verification() {
                debug!("User verification handled by backend (e.g., GPG): {}", info);
            } else {
                debug!("User verification disabled in the configuration: {}", info);
            }
            return Ok(UpResult::Accepted);
        }

        let answer = lock_prompts(&self.asking.prompts).user_presence(
            info,
            Some(rp),
            user,
            self.security_config.notification_timeout,
        );
        self.asking.note(&answer);
        match answer {
            Ok(NotificationResult::Accepted) => {
                lock_unread(&self.unread).chosen = true;
                Ok(UpResult::Accepted)
            }
            // User presence has no retry budget: a closed or timed-out prompt refuses the
            // operation exactly like a denial.
            Ok(NotificationResult::Denied | NotificationResult::Dismissed) => Ok(UpResult::Denied),
            Err(e) => {
                error!("Failed to show notification: {}", e);
                Err(soft_fido2::Error::Other)
            }
        }
    }

    fn request_uv(&self, info: &str, user: Option<&str>, rp: &str) -> Result<UvResult> {
        #[cfg(test)]
        if let Some(result) = test_prompts::uv_result() {
            return result;
        }

        #[cfg(debug_assertions)]
        {
            if std::env::var("PASSLESS_E2E_AUTO_ACCEPT_UV").is_ok() {
                info!("E2E test mode: Auto-accepting user verification");
                return Ok(UvResult::Accepted);
            }
        }

        let pin_set;
        let uv_retries;

        if let Some(pin_storage) = &self.pin_storage {
            let storage = lock_pin_storage(pin_storage);
            match storage.load_pin_state() {
                Ok(state) => {
                    pin_set = state.is_pin_set()
                        || lock_held_pin_state(&self.held_pin_state).is_pin_set();
                    uv_retries = Some(state.uv_retries);
                }
                // A PIN may be set, which would have to be used instead.
                Err(e) => {
                    error!("Refused user verification: cannot read the PIN state: {e:?}");
                    return Err(soft_fido2::Error::Other);
                }
            }
        } else {
            pin_set = false;
            uv_retries = None;
        }

        if let Some(retries) = uv_retries {
            debug!(
                "UV request: pin_set={}, uv_retries={}, enforcement={}, always_uv={}",
                pin_set, retries, self.pin_config.enforcement, self.security_config.always_uv,
            );
            if retries == 0 {
                warn!(
                    "Built-in UV is blocked (0 retries remaining); \
                     falling back to notification-based verification because \
                     pin.enforcement={}",
                    self.pin_config.enforcement,
                );
            }
        }

        // A policy refusal is not somebody refusing: `Unavailable` fails the request like
        // `Denied` but spends no UV retry, so a stale PIN hint cannot drain the retries or turn the
        // PUAT_REQUIRED a platform needs for its PIN fallback into UV_BLOCKED.
        if pin_set {
            match self.pin_config.enforcement {
                PinEnforcement::Required => {
                    info!("PIN is set and enforcement=required, denying built-in UV to force PIN");
                    return Ok(UvResult::Unavailable);
                }
                PinEnforcement::Optional => {
                    if self.security_config.always_uv {
                        info!(
                            "PIN is set, always_uv=true, enforcement=optional, denying built-in UV"
                        );
                        return Ok(UvResult::Unavailable);
                    }
                    info!(
                        "PIN is set, always_uv=false, enforcement=optional, using notification fallback"
                    );
                }
                PinEnforcement::Never => {
                    info!("PIN is set but enforcement=never, using notification fallback");
                }
            }
        }

        let answer = lock_prompts(&self.asking.prompts).user_verification(
            info,
            Some(rp),
            user,
            self.security_config.notification_timeout,
        );
        self.asking.note(&answer);
        match answer {
            Ok(NotificationResult::Accepted) => {
                info!("User verification via notification: accepted");
                lock_unread(&self.unread).chosen = true;
                Ok(UvResult::AcceptedWithUp)
            }
            Ok(NotificationResult::Denied) => {
                warn!("User verification via notification: denied");
                Ok(UvResult::Denied)
            }
            // Nobody refused: the prompt was dismissed or timed out. soft-fido2 consumes a UV
            // retry on `Denied` only, and answers CTAP2_ERR_USER_ACTION_TIMEOUT here. The
            // operation still fails closed.
            Ok(NotificationResult::Dismissed) => {
                warn!(
                    "User verification via notification: closed or timed out \
                     (no UV retry consumed)"
                );
                Ok(UvResult::Timeout)
            }
            Err(e) => {
                error!("Failed to show notification: {}", e);
                Err(soft_fido2::Error::Other)
            }
        }
    }

    fn write_credential(&self, credential: &CredentialRef) -> Result<()> {
        {
            let unread = lock_unread(&self.unread);
            if unread.kind == RequestKind::Registration && unread.problem.is_some() {
                warn!("No new credential: an excluded one may exist, but cannot be read");
                return Err(soft_fido2::Error::Other);
            }
        }
        info!("Storing credential (COSE algorithm {})", credential.alg);

        let mut storage = lock_shared_storage(&self.storage);

        if let Err(e) = storage.write(*credential) {
            let insecure = storage.insecure_credential_dirs();
            let blocked = storage.write_blocked(Some(credential.rp_id));
            // From the path index only: nothing is decrypted on this error path.
            let is_new = storage.indexed_credentials().map(|credentials| {
                !credentials
                    .iter()
                    .any(|(_, id)| id.as_slice() == credential.id)
            });
            drop(storage);
            if let Some((title, body)) = write_blocked_message(credential.rp_id, is_new, &insecure)
                .or_else(|| shared_dir_message(credential.rp_id, is_new, &blocked?))
            {
                lock_prompts(&self.asking.prompts).storage_problem(&title, &body);
            }
            return Err(e);
        }
        info!("Credential persisted successfully");
        Ok(())
    }

    fn read_credential(&self, cred_id: &[u8]) -> Result<Option<Credential>> {
        debug!("Reading credential by ID");

        // Each question to a store that is down can take until its timeout, or ask the user again.
        if lock_unread(&self.unread).store_is_down() {
            return Err(soft_fido2::Error::Other);
        }
        let mut storage = lock_shared_storage(&self.storage);

        match storage.read(cred_id) {
            Ok(mut cred) => {
                debug!("Credential found");
                self.raise_counter(&mut cred);
                Ok(Some(cred))
            }
            Err(soft_fido2::Error::DoesNotExist) => {
                debug!("Credential not found");
                let mut unread = lock_unread(&self.unread);
                if let Some(site) = &unread.site
                    && is_unlisted(&mut *storage, site)
                {
                    unread.note_status(StatusCode::Other);
                }
                Ok(None)
            }
            Err(e) => {
                let mut unread = lock_unread(&self.unread);
                if e == CANNOT_OPEN
                    && unread.kind == RequestKind::Deletion
                    && let Some(rp_id) = site_of(&*storage, cred_id)
                {
                    unread.unopened = Some(rp_id.clone());
                    // soft-fido2 only takes the site from it, to check the authorization.
                    return Ok(Some(unopened(cred_id, rp_id)));
                }
                error!("Storage error reading credential: {:?}", e);
                unread.note(&*storage, cred_id, &e);
                Err(e)
            }
        }
    }

    fn delete_credential(&self, cred_id: &[u8]) -> Result<()> {
        info!("Removing credential");

        let unopened = lock_unread(&self.unread).unopened.clone();
        if let Some(rp_id) = unopened {
            return self.delete_unopened(cred_id, &rp_id);
        }
        let mut storage = lock_shared_storage(&self.storage);

        storage.delete(cred_id)?;
        debug!("Credential removed");
        Ok(())
    }

    fn list_credentials(&self, rp_id: &str, _user_id: Option<&[u8]>) -> Result<Vec<Credential>> {
        if rp_id.parse::<crate::storage::ValidatedRpId>().is_err() {
            warn!("Rejected list_credentials for invalid RP ID");
            return Err(soft_fido2::Error::Other);
        }

        info!("Listing credentials for requested RP");

        let mut storage = lock_shared_storage(&self.storage);

        let filter = CredentialFilter::ByRp(rp_id.to_string());

        let mut credentials = Vec::new();
        let unreadable = for_each_readable(&mut *storage, filter, |mut credential| {
            self.raise_counter(&mut credential);
            credentials.push(credential);
            ControlFlow::Continue(())
        })
        .or_else(|e| {
            error!("Storage error listing credentials: {e:?}");
            let mut unread = lock_unread(&self.unread);
            unread.note_status(StatusCode::Other);
            // The PIN is gone already, so the credentials of the other sites have to go too.
            let goes_on = unread.kind == RequestKind::Reset && is_unlisted(&mut *storage, rp_id);
            goes_on.then_some(0).ok_or(e)
        })?;
        if unreadable > 0 {
            warn!("{unreadable} credentials of the requested RP cannot be opened");
            let read = credentials.iter().map(|credential| credential.id.clone());
            let unopened = passed_over(&*storage, &read.collect()).unwrap_or_default();
            let mut unread = lock_unread(&self.unread);
            unread.note_status(StatusCode::IntegrityFailure);
            unread.ids = unopened
                .into_iter()
                .filter(|(site, _)| site == rp_id)
                .map(|(_, id)| id)
                .collect();
            unread.keep = unread.ids.iter().find_map(|id| storage.reason_to_keep(id));
        }

        info!("Total credentials found: {}", credentials.len());
        Ok(credentials)
    }

    fn enumerate_rps(&self) -> Result<Vec<(String, Option<String>, usize)>> {
        debug!("Enumerating relying parties");

        let mut storage = lock_shared_storage(&self.storage);

        let result: Vec<_> = storage
            .list_relying_parties()?
            .into_iter()
            .map(|metadata| (metadata.id, metadata.name, metadata.credential_count))
            .collect();

        debug!("Found {} relying parties", result.len());
        Ok(result)
    }

    fn credential_count(&self) -> Result<usize> {
        debug!("Counting total credentials");

        let storage = lock_shared_storage(&self.storage);

        let count = storage.count_credentials();
        debug!("Total credentials found: {}", count);
        Ok(count)
    }

    fn get_timestamp_ms(&self) -> u64 {
        let start = SystemTime::now();
        let since_the_epoch = start.duration_since(UNIX_EPOCH).unwrap_or_default();
        since_the_epoch.as_millis() as u64
    }
}

/// A key provider that a rebuilt authenticator can use again.
pub struct SharedKeyProvider<K>(Arc<K>);

impl<K: CredentialKeyProvider> CredentialKeyProvider for SharedKeyProvider<K> {
    fn provider_id(&self) -> CredentialKeyProviderId {
        self.0.provider_id()
    }

    fn supports_algorithm(&self, algorithm: i32) -> bool {
        self.0.supports_algorithm(algorithm)
    }

    fn generate(
        &self,
        algorithm: i32,
    ) -> core::result::Result<GeneratedCredentialKey, CredentialKeyError> {
        self.0.generate(algorithm)
    }

    fn sign(
        &self,
        key: &CredentialKey,
        algorithm: i32,
        message: &[u8],
    ) -> core::result::Result<Vec<u8>, CredentialKeyError> {
        self.0.sign(key, algorithm, message)
    }

    fn delete(&self, key: &CredentialKey) -> core::result::Result<(), CredentialKeyError> {
        self.0.delete(key)
    }
}

type ServiceAuthenticator<S, P, K> = Authenticator<PasslessCallbacks<S, P>, SharedKeyProvider<K>>;
type BuildAuthenticator<S, P, K> =
    Box<dyn Fn(bool) -> Result<ServiceAuthenticator<S, P, K>> + Send + Sync>;

/// Main authenticator service
///
/// This service orchestrates the FIDO2 authenticator:
/// - Storage is injected through the CredentialStorage trait
/// - Handles CTAP requests and generates responses
pub struct AuthenticatorService<
    S: CredentialStorage,
    P: PinStorage = (),
    K: CredentialKeyProvider = SoftwareCredentialKeyProvider,
> {
    /// The underlying soft_fido2 authenticator
    pub authenticator: ServiceAuthenticator<S, P, K>,
    /// Builds `authenticator` again. soft-fido2 loads the PIN state only then. Handlers of
    /// `register_custom_command` are not kept, but soft-fido2 does not dispatch to them either.
    build: BuildAuthenticator<S, P, K>,
    /// What `authenticator` has of the stored PIN state.
    held_pin_state: Arc<Mutex<HeldPinState>>,
    /// What `authenticator` could not read for the request in progress.
    unread: Arc<Mutex<UnreadCredentials>>,
    probed: Option<Probed>,
    /// The user was told that the PIN state cannot be read, and it has not been readable since.
    pin_problem_shown: bool,
    /// The user was told that the PIN works again only after a restart.
    pin_restart_shown: bool,
    /// The notification that the PIN state can't be saved is out.
    pin_blocked_shown: bool,
    /// Storage backend (injected dependency)
    pub storage: Arc<Mutex<S>>,
    /// Whether every request needs user verification (advertised as the `alwaysUv` option).
    always_uv: bool,
    /// The configured `security.always_uv`.
    configured_always_uv: bool,
    /// `pin.enforcement = "required"`: a PIN that is set makes `always_uv` true.
    pin_required: bool,
    /// Runtime feature gate for credential export/import.
    credential_backup_enabled: bool,
    /// False for TPM and other non-exportable key providers.
    credential_backup_supported: bool,
    /// Prepared bundles awaiting durable client-side persistence confirmation.
    pending_backups: HashMap<Vec<u8>, PendingBackup>,
    /// PIN storage for checking whether a PIN is configured
    pin_storage: Option<Arc<Mutex<P>>>,
    /// The questions asked of the user; shared with the callbacks.
    asking: Asking,
    /// Seconds the lowering consent prompt waits before it counts as denied.
    notification_timeout: u32,
}

impl<S: CredentialStorage + 'static> AuthenticatorService<S, (), SoftwareCredentialKeyProvider> {
    /// Create a new authenticator service without PIN storage
    #[allow(dead_code)]
    pub fn new(storage: S, security_config: SecurityConfig, pin_config: PinConfig) -> Result<Self> {
        Self::with_shared_storage(
            Arc::new(Mutex::new(storage)),
            None,
            security_config,
            pin_config,
        )
    }
}

impl<S: CredentialStorage + 'static, P: PinStorage + 'static>
    AuthenticatorService<S, P, SoftwareCredentialKeyProvider>
{
    fn build_authenticator(
        storage: Arc<Mutex<S>>,
        pin_storage: Option<Arc<Mutex<P>>>,
        security_config: SecurityConfig,
        pin_config: PinConfig,
        asking: Asking,
        held_pin_state: Arc<Mutex<HeldPinState>>,
        unread: Arc<Mutex<UnreadCredentials>>,
    ) -> Result<ServiceAuthenticator<S, P, SoftwareCredentialKeyProvider>> {
        let options = AuthenticatorOptions {
            rk: true,
            up: true,
            uv: Some(true),
            plat: false,
            client_pin: Some(true),
            pin_uv_auth_token: Some(true),
            cred_mgmt: Some(true),
            bio_enroll: None,
            large_blobs: None,
            ep: None,
            always_uv: Some(security_config.always_uv),
            make_cred_uv_not_required: Some(true),
        };

        let config = AuthenticatorConfig::builder()
            .aaguid([
                0x66, 0x69, 0x64, 0x6F, 0x2E, 0x70, 0x61, 0x73, 0x73, 0x6C, 0x65, 0x73, 0x73, 0x2E,
                0x72, 0x73,
            ])
            .options(options)
            .commands(vec![
                CtapCommand::MakeCredential,
                CtapCommand::GetAssertion,
                CtapCommand::GetInfo,
                CtapCommand::ClientPin,
                CtapCommand::GetNextAssertion,
                CtapCommand::Selection,
            ])
            .max_credentials(100)
            .extensions(vec!["credProtect".to_string()])
            .firmware_version(*VERSION)
            .constant_sign_count(
                security_config.signature_counter_mode() == SignatureCounter::Constant,
            )
            .default_credential_backup_state(new_credential_backup_state(
                security_config.enable_credential_backup,
                &SoftwareCredentialKeyProvider.provider_id(),
            ))
            .algorithms({
                let mut algorithms = vec![-7, -19];
                if security_config.enable_p384 {
                    algorithms.extend([-35, -51]);
                }
                if cfg!(feature = "experimental-ml-dsa") && security_config.enable_ml_dsa {
                    algorithms.extend([-48, -49]);
                }
                algorithms
            })
            .max_pin_retries(pin_config.max_retries)
            .auto_lock_timeout(pin_config.auto_lock_timeout)
            .build();

        let callbacks = PasslessCallbacks::with_prompts(
            storage,
            pin_storage.clone(),
            security_config,
            pin_config.clone(),
            asking,
            held_pin_state.clone(),
            unread,
        );

        let key_provider = SharedKeyProvider(Arc::new(SoftwareCredentialKeyProvider));
        let authenticator = if let Some(ps) = pin_storage {
            Authenticator::with_config_and_pin_storage_and_key_provider(
                callbacks,
                config,
                PinStorageWrapper {
                    storage: ps,
                    held: held_pin_state,
                    max_uv_retries: pin_config.max_uv_retries,
                    min_pin_length: pin_config.min_length,
                    last_uv_retries: Mutex::new(None),
                },
                key_provider,
            )
        } else {
            Authenticator::with_config_and_key_provider(callbacks, config, key_provider)
        }?;

        Ok(authenticator)
    }

    /// Create a new authenticator service with optional PIN storage
    #[cfg(any(test, feature = "tpm"))]
    pub fn with_pin_storage(
        storage: S,
        pin_storage: Option<Arc<Mutex<P>>>,
        security_config: SecurityConfig,
        pin_config: PinConfig,
    ) -> Result<Self> {
        let storage = Arc::new(Mutex::new(storage));
        Self::with_shared_storage(storage, pin_storage, security_config, pin_config)
    }

    /// Create a new authenticator service with shared (Arc-wrapped) storage
    ///
    /// This constructor accepts pre-wrapped `Arc<Mutex<S>>` and `Option<Arc<Mutex<P>>>`,
    /// allowing callers (such as `AgentStorageBundle`) to share ownership of the storage
    /// without moving it. Each call creates an independent `AuthenticatorService` that
    /// references the same underlying storage.
    pub fn with_shared_storage(
        storage: Arc<Mutex<S>>,
        pin_storage: Option<Arc<Mutex<P>>>,
        security_config: SecurityConfig,
        pin_config: PinConfig,
    ) -> Result<Self> {
        let asking = Asking::on_desktop();
        let held_pin_state = Arc::<Mutex<HeldPinState>>::default();
        let unread = Arc::<Mutex<UnreadCredentials>>::default();
        let pin_required = pin_config.enforcement == PinEnforcement::Required;
        let build: BuildAuthenticator<S, P, _> = {
            let (storage, pin_storage) = (storage.clone(), pin_storage.clone());
            let (security_config, asking) = (security_config.clone(), asking.clone());
            let (held_pin_state, unread) = (held_pin_state.clone(), unread.clone());
            Box::new(move |always_uv| {
                Self::build_authenticator(
                    storage.clone(),
                    pin_storage.clone(),
                    SecurityConfig {
                        always_uv,
                        ..security_config.clone()
                    },
                    pin_config.clone(),
                    asking.clone(),
                    held_pin_state.clone(),
                    unread.clone(),
                )
            })
        };

        let mut service = Self {
            authenticator: build(security_config.always_uv)?,
            build,
            held_pin_state,
            unread,
            probed: None,
            pin_problem_shown: false,
            pin_restart_shown: false,
            pin_blocked_shown: false,
            storage,
            always_uv: security_config.always_uv,
            configured_always_uv: security_config.always_uv,
            pin_required,
            credential_backup_enabled: security_config.enable_credential_backup,
            credential_backup_supported: true,
            pending_backups: HashMap::new(),
            pin_storage,
            asking,
            notification_timeout: security_config.notification_timeout,
        };
        service.refresh_pin_state()?;
        Ok(service)
    }
}

impl<
    S: CredentialStorage + 'static,
    P: PinStorage + 'static,
    K: CredentialKeyProvider + Send + Sync + 'static,
> AuthenticatorService<S, P, K>
{
    #[cfg(feature = "tpm")]
    #[allow(clippy::too_many_arguments)]
    fn build_authenticator_with_key_provider(
        storage: Arc<Mutex<S>>,
        pin_storage: Option<Arc<Mutex<P>>>,
        security_config: SecurityConfig,
        pin_config: PinConfig,
        key_provider: SharedKeyProvider<K>,
        asking: Asking,
        held_pin_state: Arc<Mutex<HeldPinState>>,
        unread: Arc<Mutex<UnreadCredentials>>,
    ) -> Result<ServiceAuthenticator<S, P, K>> {
        let options = AuthenticatorOptions {
            rk: true,
            up: true,
            uv: Some(true),
            plat: false,
            client_pin: Some(true),
            pin_uv_auth_token: Some(true),
            cred_mgmt: Some(true),
            bio_enroll: None,
            large_blobs: None,
            ep: None,
            always_uv: Some(security_config.always_uv),
            make_cred_uv_not_required: Some(true),
        };

        let config = AuthenticatorConfig::builder()
            .aaguid([
                0x66, 0x69, 0x64, 0x6F, 0x2E, 0x70, 0x61, 0x73, 0x73, 0x6C, 0x65, 0x73, 0x73, 0x2E,
                0x72, 0x73,
            ])
            .options(options)
            .commands(vec![
                CtapCommand::MakeCredential,
                CtapCommand::GetAssertion,
                CtapCommand::GetInfo,
                CtapCommand::ClientPin,
                CtapCommand::GetNextAssertion,
                CtapCommand::Selection,
            ])
            .max_credentials(100)
            .extensions(vec!["credProtect".to_string()])
            .firmware_version(*VERSION)
            .constant_sign_count(
                security_config.signature_counter_mode() == SignatureCounter::Constant,
            )
            .default_credential_backup_state(new_credential_backup_state(
                security_config.enable_credential_backup,
                &key_provider.provider_id(),
            ))
            .algorithms(vec![-7])
            .max_pin_retries(pin_config.max_retries)
            .auto_lock_timeout(pin_config.auto_lock_timeout)
            .build();

        let callbacks = PasslessCallbacks::with_prompts(
            storage,
            pin_storage.clone(),
            security_config,
            pin_config.clone(),
            asking,
            held_pin_state.clone(),
            unread,
        );

        let authenticator = if let Some(ps) = pin_storage {
            Authenticator::with_config_and_pin_storage_and_key_provider(
                callbacks,
                config,
                PinStorageWrapper {
                    storage: ps,
                    held: held_pin_state,
                    max_uv_retries: pin_config.max_uv_retries,
                    min_pin_length: pin_config.min_length,
                    last_uv_retries: Mutex::new(None),
                },
                key_provider,
            )
        } else {
            Authenticator::with_config_and_key_provider(callbacks, config, key_provider)
        }?;

        Ok(authenticator)
    }

    /// Create a new authenticator service with optional PIN storage and a custom key provider
    #[cfg(feature = "tpm")]
    pub fn with_pin_storage_and_key_provider(
        storage: S,
        pin_storage: Option<Arc<Mutex<P>>>,
        key_provider: K,
        security_config: SecurityConfig,
        pin_config: PinConfig,
    ) -> Result<Self> {
        let storage = Arc::new(Mutex::new(storage));
        Self::with_shared_storage_and_key_provider(
            storage,
            pin_storage,
            key_provider,
            security_config,
            pin_config,
        )
    }

    /// Create a new authenticator service with shared (Arc-wrapped) storage and a custom key provider
    #[cfg(feature = "tpm")]
    pub fn with_shared_storage_and_key_provider(
        storage: Arc<Mutex<S>>,
        pin_storage: Option<Arc<Mutex<P>>>,
        key_provider: K,
        security_config: SecurityConfig,
        pin_config: PinConfig,
    ) -> Result<Self> {
        let asking = Asking::on_desktop();
        let held_pin_state = Arc::<Mutex<HeldPinState>>::default();
        let unread = Arc::<Mutex<UnreadCredentials>>::default();
        let pin_required = pin_config.enforcement == PinEnforcement::Required;
        let build: BuildAuthenticator<S, P, _> = {
            let (storage, pin_storage) = (storage.clone(), pin_storage.clone());
            let (security_config, asking) = (security_config.clone(), asking.clone());
            let (held_pin_state, unread) = (held_pin_state.clone(), unread.clone());
            let key_provider = Arc::new(key_provider);
            Box::new(move |always_uv| {
                Self::build_authenticator_with_key_provider(
                    storage.clone(),
                    pin_storage.clone(),
                    SecurityConfig {
                        always_uv,
                        ..security_config.clone()
                    },
                    pin_config.clone(),
                    SharedKeyProvider(key_provider.clone()),
                    asking.clone(),
                    held_pin_state.clone(),
                    unread.clone(),
                )
            })
        };

        let mut service = Self {
            authenticator: build(security_config.always_uv)?,
            build,
            held_pin_state,
            unread,
            probed: None,
            pin_problem_shown: false,
            pin_restart_shown: false,
            pin_blocked_shown: false,
            storage,
            always_uv: security_config.always_uv,
            configured_always_uv: security_config.always_uv,
            pin_required,
            credential_backup_enabled: false,
            credential_backup_supported: false,
            pending_backups: HashMap::new(),
            pin_storage,
            asking,
            notification_timeout: security_config.notification_timeout,
        };
        service.refresh_pin_state()?;
        Ok(service)
    }

    /// Follow the stored PIN state. False when it cannot be: then every request is refused,
    /// because a PIN may be set.
    fn refresh_pin_state(&mut self) -> Result<bool> {
        let change = match &self.pin_storage {
            Some(storage) => {
                let storage = lock_pin_storage(storage);
                lock_held_pin_state(&self.held_pin_state).check(&*storage)
            }
            None => PinStateChange::None,
        };
        match change {
            PinStateChange::None => {}
            PinStateChange::Refuse => return Ok(false),
            PinStateChange::Rebuild => {
                if !self.rebuild(self.always_uv)? {
                    return Ok(false);
                }
                info!("The stored PIN state was read again");
            }
        }

        let pin_set = lock_held_pin_state(&self.held_pin_state).is_pin_set();
        let always_uv = self.configured_always_uv || (self.pin_required && pin_set);
        if always_uv != self.always_uv && !self.rebuild(always_uv)? {
            return Ok(false);
        }
        self.authenticator.set_built_in_uv_state(if pin_set {
            BuiltInUvState::SupportedNotConfigured
        } else {
            BuiltInUvState::Configured
        })?;
        Ok(true)
    }

    /// Build soft-fido2 again. False when it did not get the stored PIN state: the old one stays, and
    /// the next request tries again.
    fn rebuild(&mut self, always_uv: bool) -> Result<bool> {
        lock_held_pin_state(&self.held_pin_state).stale = true;
        let authenticator = (self.build)(always_uv)?;
        if lock_held_pin_state(&self.held_pin_state).stale {
            return Ok(false);
        }
        self.authenticator = authenticator;
        self.always_uv = always_uv;
        self.pin_restart_shown = false;
        Ok(true)
    }

    /// Say why requests are refused: always in the log, and once per problem on the desktop.
    fn report_unreadable_pin_state(&mut self) {
        error!(
            "Refused a request: the stored PIN state cannot be read (see above). Passless works \
             again when it can be read, without a restart"
        );
        if !std::mem::replace(&mut self.pin_problem_shown, true) {
            lock_prompts(&self.asking.prompts).storage_problem(
                "Passless can't read its PIN state",
                "Passkeys can't be used until it can be read, because a PIN may be set. Check that \
                 the GPG key, the TPM or the disk is available, then try again. The log has the \
                 details.",
            );
        }
    }

    /// Say what to do after three wrong PINs in a row: soft-fido2 then refuses the right one too,
    /// until it is built again. Platforms ask to reinsert the key, which nobody can do here.
    fn report_pin_restart(&mut self, response: &[u8]) {
        match response.first() {
            Some(&status) if status == StatusCode::PinAuthBlocked as u8 => {}
            // PINs are compared again.
            Some(&status) if status == StatusCode::PinInvalid as u8 => {
                self.pin_restart_shown = false;
                return;
            }
            _ => return,
        }
        error!("{PIN_RESTART_HINT}");
        if !std::mem::replace(&mut self.pin_restart_shown, true) {
            lock_prompts(&self.asking.prompts).storage_problem(
                "Passless must be restarted to use the PIN",
                PIN_RESTART_HINT,
            );
        }
    }

    /// Say why no PIN is accepted when other users can write to the folder of the PIN state.
    fn report_blocked_pin_save(&mut self, response: &[u8]) {
        let failed = response == [StatusCode::Other as u8];
        let Some(storage) = &self.pin_storage else {
            return;
        };
        if !failed && !self.pin_blocked_shown {
            return;
        }
        let Some(blocked) = lock_pin_storage(storage).write_blocked() else {
            self.pin_blocked_shown = false;
            return;
        };
        if !failed {
            return;
        }
        error!("The PIN state can't be saved, so no PIN is accepted. {blocked}");
        if !std::mem::replace(&mut self.pin_blocked_shown, true) {
            lock_prompts(&self.asking.prompts).storage_problem(
                "The PIN can't be used",
                &format!("{blocked}\nThen try again."),
            );
        }
    }

    fn reset_uv_retries(&mut self) -> core::result::Result<(), StatusCode> {
        self.authenticator
            .reset_uv_retries()
            .map_err(|_| StatusCode::Other)?;

        Ok(())
    }

    /// Read authoritative PIN state for the privileged UV reset command.
    ///
    /// Unlike GetInfo, do not use the cached PIN configuration hint: a
    /// synchronized password store can acquire a PIN while that cache still
    /// reports "not configured". Backend failures must fail closed.
    fn pin_configured_for_uv_reset(&self) -> core::result::Result<bool, StatusCode> {
        match &self.pin_storage {
            Some(storage) => {
                let stored = lock_pin_storage(storage).load_pin_state()?;
                Ok(stored.is_pin_set() || lock_held_pin_state(&self.held_pin_state).is_pin_set())
            }
            None => Ok(false),
        }
    }

    fn backup_error_status(error: BackupError) -> StatusCode {
        match error {
            BackupError::InvalidInput => StatusCode::InvalidParameter,
            BackupError::InvalidBundle => StatusCode::InvalidCredential,
            BackupError::UnsupportedCredential => StatusCode::UnsupportedOption,
            BackupError::CryptoUnavailable | BackupError::CryptoFailed => {
                StatusCode::IntegrityFailure
            }
            BackupError::TooLarge => StatusCode::RequestTooLarge,
        }
    }

    fn verify_credential_management_authorization(
        &mut self,
        protocol: u8,
        param: &[u8],
        auth_data: &[u8],
    ) -> core::result::Result<(), u8> {
        self.authenticator
            .verify_credential_management_pin_uv_auth(protocol, param, auth_data)
            .map_err(error_status_byte)
    }

    fn handle_backup_command(&mut self, payload: &[u8], response: &mut Vec<u8>) {
        response.clear();
        if !self.credential_backup_enabled || !self.credential_backup_supported {
            response.push(StatusCode::UnsupportedOption as u8);
            return;
        }

        let parser = match soft_fido2_ctap::cbor::MapParser::from_bytes(payload) {
            Ok(parser) => parser,
            Err(status) => {
                response.push(status as u8);
                return;
            }
        };
        let subcommand: u8 = match parser.get(1) {
            Ok(value) => value,
            Err(status) => {
                response.push(status as u8);
                return;
            }
        };

        match subcommand {
            BACKUP_PREPARE_SUBCOMMAND => {
                let credential_id = match parser.get_bytes(2) {
                    Ok(value) => value,
                    Err(status) => {
                        response.push(status as u8);
                        return;
                    }
                };
                let recipient: String = match parser.get(3) {
                    Ok(value) => value,
                    Err(status) => {
                        response.push(status as u8);
                        return;
                    }
                };
                let protocol: u8 = match parser.get(4) {
                    Ok(value) => value,
                    Err(status) => {
                        response.push(status as u8);
                        return;
                    }
                };
                let param = match parser.get_bytes(5) {
                    Ok(value) => value,
                    Err(status) => {
                        response.push(status as u8);
                        return;
                    }
                };
                let auth_data = backup_prepare_auth_data(&credential_id, &recipient);
                if let Err(status) =
                    self.verify_credential_management_authorization(protocol, &param, &auth_data)
                {
                    response.push(status);
                    return;
                }

                let mut credential = {
                    let mut storage = lock_shared_storage(&self.storage);
                    match storage.read(&credential_id) {
                        Ok(credential) => credential,
                        Err(soft_fido2::Error::DoesNotExist) => {
                            response.push(StatusCode::NoCredentials as u8);
                            return;
                        }
                        Err(e) => {
                            let status = unreadable_status(&*storage, &credential_id, &e);
                            response.push(status as u8);
                            return;
                        }
                    }
                };
                let export_state = match backup_state_for_export(credential.backup_state) {
                    Ok(state) => state,
                    Err(error) => {
                        response.push(Self::backup_error_status(error) as u8);
                        return;
                    }
                };
                credential.backup_state = export_state;
                // Before the question, so that the user is not asked for what cannot be done.
                let bundle = match encrypt_credential(&credential, &recipient) {
                    Ok(bundle) => bundle,
                    Err(error) => {
                        response.push(Self::backup_error_status(error) as u8);
                        return;
                    }
                };
                let (title, question) = export_question(&credential, &recipient);
                drop(credential);
                if let Err(status) = self.confirm_export(&title, &question) {
                    response.push(status as u8);
                    return;
                }
                let token = bundle_token(&bundle);
                let pending = PendingBackup {
                    token,
                    allowed_at: Instant::now(),
                };
                self.pending_backups.insert(credential_id, pending);

                match soft_fido2_ctap::cbor::MapBuilder::new()
                    .insert_bytes(1, &bundle)
                    .and_then(|builder| builder.insert_bytes(2, &token))
                    .and_then(|builder| builder.build())
                {
                    Ok(body) => {
                        response.push(StatusCode::Success as u8);
                        response.extend_from_slice(&body);
                    }
                    Err(_) => response.push(StatusCode::Other as u8),
                }
            }
            BACKUP_COMMIT_SUBCOMMAND => {
                let credential_id = match parser.get_bytes(2) {
                    Ok(value) => value,
                    Err(status) => {
                        response.push(status as u8);
                        return;
                    }
                };
                let token = match parser.get_bytes(3) {
                    Ok(value) => value,
                    Err(status) => {
                        response.push(status as u8);
                        return;
                    }
                };
                let pending = self
                    .pending_backups
                    .get(&credential_id)
                    .filter(|pending| pending.token.as_slice() == token);
                let is_pending = pending.is_some();
                match (parser.get::<u8>(4), parser.get_bytes(5)) {
                    (Ok(protocol), Ok(param)) => {
                        let auth_data = backup_commit_auth_data(&credential_id, &token);
                        if let Err(status) = self.verify_credential_management_authorization(
                            protocol, &param, &auth_data,
                        ) {
                            response.push(status);
                            return;
                        }
                    }
                    // The user has just allowed the export of this very copy.
                    (Err(StatusCode::MissingParameter), Err(StatusCode::MissingParameter))
                        if pending.is_some_and(|pending| {
                            pending.allowed_at.elapsed() < PendingBackup::COVERS_COMMIT
                        }) => {}
                    _ => {
                        response.push(StatusCode::PuatRequired as u8);
                        return;
                    }
                }
                if !is_pending {
                    response.push(StatusCode::IntegrityFailure as u8);
                    return;
                }

                let result = (|| -> Result<()> {
                    let mut storage = lock_shared_storage(&self.storage);
                    let mut credential = storage.read(&credential_id)?;
                    credential.backup_state = CredentialBackupState::BackedUp;
                    storage.write(credential_ref(&credential))
                })();
                match result {
                    Ok(()) => {
                        self.pending_backups.remove(&credential_id);
                        response.push(StatusCode::Success as u8);
                        response.push(0xa0);
                    }
                    Err(soft_fido2::Error::DoesNotExist) => {
                        response.push(StatusCode::NoCredentials as u8)
                    }
                    Err(e) => {
                        let storage = lock_shared_storage(&self.storage);
                        response.push(unreadable_status(&*storage, &credential_id, &e) as u8);
                    }
                }
            }
            _ => response.push(StatusCode::InvalidSubcommand as u8),
        }
    }

    fn handle_restore_command(&mut self, payload: &[u8], response: &mut Vec<u8>) {
        response.clear();
        if !self.credential_backup_enabled || !self.credential_backup_supported {
            response.push(StatusCode::UnsupportedOption as u8);
            return;
        }

        let parser = match soft_fido2_ctap::cbor::MapParser::from_bytes(payload) {
            Ok(parser) => parser,
            Err(status) => {
                response.push(status as u8);
                return;
            }
        };
        let bundle = match parser.get_bytes(1) {
            Ok(value) => value,
            Err(status) => {
                response.push(status as u8);
                return;
            }
        };
        let replace: bool = parser.get(2).unwrap_or(false);
        let protocol: u8 = match parser.get(3) {
            Ok(value) => value,
            Err(status) => {
                response.push(status as u8);
                return;
            }
        };
        let param = match parser.get_bytes(4) {
            Ok(value) => value,
            Err(status) => {
                response.push(status as u8);
                return;
            }
        };
        let auth_data = restore_auth_data(&bundle, replace);
        if let Err(status) =
            self.verify_credential_management_authorization(protocol, &param, &auth_data)
        {
            response.push(status);
            return;
        }

        let mut credential = match decrypt_credential(&bundle) {
            Ok(credential) => credential,
            Err(error) => {
                response.push(Self::backup_error_status(error) as u8);
                return;
            }
        };
        credential.backup_state = CredentialBackupState::BackedUp;
        let credential_id = credential.id.clone();

        let result = store_restored(
            &mut *lock_shared_storage(&self.storage),
            &credential,
            replace,
        );

        match result {
            Ok(()) => match soft_fido2_ctap::cbor::MapBuilder::new()
                .insert_bytes(1, &credential_id)
                .and_then(|builder| builder.build())
            {
                Ok(body) => {
                    response.push(StatusCode::Success as u8);
                    response.extend_from_slice(&body);
                }
                Err(_) => response.push(StatusCode::Other as u8),
            },
            Err(status) => response.push(status as u8),
        }
    }

    /// Decide what to do after soft-fido2 answered a GetAssertion with CTAP2_ERR_NO_CREDENTIALS.
    ///
    /// Before soft-fido2 0.18, MakeCredential with UV and no credProtect extension stored credProtect
    /// level 3 (userVerificationRequired); 0.18 stores level 2, so only credentials created by
    /// earlier passless versions need this. `alwaysUv` made every enrollment do so, including a
    /// plain `ssh-keygen -t ed25519-sk` key, and release builds from v0.16.0
    /// to v0.21.0 forced `alwaysUv` regardless of `security.always_uv`. Once
    /// `always_uv = false` is honored, OpenSSH's `{"up": true}` assertion for such a key filters
    /// it out and fails with CTAP2_ERR_NO_CREDENTIALS (issue #588).
    ///
    /// The retry only applies when all of these hold, so it never answers differently for an RP
    /// the caller cannot already name a credential of:
    /// - `always_uv = false`: with `alwaysUv`, soft-fido2 already performs UV (or asks for a PIN)
    ///   before looking credentials up, and its answer stays untouched;
    /// - the request asks for presence (`up` true), not `uv`, carries no pinUvAuthParam, and has
    ///   an allowList, so the caller already holds the random credential IDs. OpenSSH always
    ///   sends one; discoverable (no allowList) requests keep soft-fido2's answer, which is
    ///   identical whether or not the RP has protected credentials;
    /// - every allowList entry stored for this RP is at credProtect level 3 (entries that are not
    ///   stored here cannot be served either: soft-fido2 already failed to unwrap them).
    ///
    /// Retrying with UV keeps credProtect enforced: the credential is only used after UV, as with
    /// `alwaysUv`. With a PIN set, built-in UV is unavailable, so the platform is asked for a
    /// pinUvAuthToken instead (OpenSSH then prompts for the PIN and retries).
    fn protected_credential_uv(&self, params: &[u8]) -> ProtectedCredentialUv {
        if self.always_uv || lock_unread(&self.unread).store_is_down() {
            return ProtectedCredentialUv::AsAnswered;
        }
        let Some(view) = GetAssertionUvView::without_uv(params) else {
            return ProtectedCredentialUv::AsAnswered;
        };

        let cred_protects: Vec<u8> = {
            let mut storage = lock_shared_storage(&self.storage);
            view.allow_list
                .iter()
                .filter_map(|id| storage.read(id).ok())
                .filter(|credential| credential.rp.id == view.rp_id)
                .map(|credential| credential.extensions.cred_protect.unwrap_or(1))
                .collect()
        };
        if cred_protects.is_empty()
            || cred_protects
                .iter()
                .any(|cred_protect| *cred_protect != CRED_PROTECT_UV_REQUIRED)
        {
            return ProtectedCredentialUv::AsAnswered;
        }

        match self.authenticator.built_in_uv_state() {
            Ok(BuiltInUvState::Configured) => {
                info!(
                    "GetAssertion for RP {}: the allowed credentials require user verification \
                     (credProtect); retrying with built-in UV",
                    view.rp_id
                );
                view.with_uv_requested().map_or(
                    ProtectedCredentialUv::AsAnswered,
                    ProtectedCredentialUv::BuiltIn,
                )
            }
            Ok(BuiltInUvState::SupportedNotConfigured) => {
                info!(
                    "GetAssertion for RP {}: the allowed credentials require user verification \
                     (credProtect); requesting a PIN/UV auth token",
                    view.rp_id
                );
                ProtectedCredentialUv::PinRequired
            }
            _ => ProtectedCredentialUv::AsAnswered,
        }
    }

    /// Serve a GetAssertion, retrying once with UV for credProtect-protected credentials.
    ///
    /// soft-fido2 always answers first, so its CTAP CBOR validation and every other error stays
    /// authoritative; only a CTAP2_ERR_NO_CREDENTIALS answer can change. That first attempt has
    /// no effect worth undoing: in soft-fido2-ctap 0.17.0 `get_assertion::handle`, a request with
    /// `up` true, no `uv`, no pinUvAuthParam and `alwaysUv` off skips the alwaysUv (step 5) and
    /// UV (step 7) blocks, then step 8 reads the allowed credentials and returns NO_CREDENTIALS
    /// before the user-presence prompt (step 10), the sign counter update and signing (step 14).
    /// It touches no UV retry counter and no PIN token; it only clears the GetNextAssertion state
    /// (as any GetAssertion does, and the retry does again) and reads storage, whose cache holds
    /// the same credentials the retry reads.
    fn handle_get_assertion(
        &mut self,
        request: &[u8],
        response_buffer: &mut Vec<u8>,
    ) -> Result<usize> {
        let answered = self.authenticator.handle(request, response_buffer)?;
        if response_buffer.as_slice() != [StatusCode::NoCredentials as u8] {
            return Ok(answered);
        }

        match self.protected_credential_uv(&request[1..]) {
            ProtectedCredentialUv::AsAnswered => Ok(answered),
            ProtectedCredentialUv::BuiltIn(with_uv) => {
                self.authenticator.handle(&with_uv, response_buffer)
            }
            ProtectedCredentialUv::PinRequired => {
                *response_buffer = vec![StatusCode::PuatRequired as u8];
                Ok(response_buffer.len())
            }
        }
    }

    /// Handle the Passless vendor command that changes stored `credProtect` levels.
    ///
    /// Wire format and rationale: `crate::credential_protection`. Authorization is mandatory in
    /// every mode: the request must carry a pinUvAuthParam computed with a live pinUvAuthToken
    /// that has the credential-management permission (a PIN token, or the token issued after the
    /// built-in user verification when no PIN is set). There is deliberately no path without it.
    fn handle_set_cred_protect_command(&mut self, payload: &[u8], response: &mut Vec<u8>) {
        response.clear();

        let request = match parse_request(payload) {
            Ok(request) => request,
            Err(status) => {
                response.push(status as u8);
                return;
            }
        };
        let Some((protocol, param)) = request.auth else {
            warn!("Rejected credProtect change without PIN/UV authorization");
            response.push(StatusCode::PuatRequired as u8);
            return;
        };
        let auth_data = set_cred_protect_auth_data(request.level, &request.credential_ids);
        if let Err(status) =
            self.verify_credential_management_authorization(protocol, &param, &auth_data)
        {
            warn!(
                "Rejected credProtect change: PIN/UV authorization failed (status 0x{:02x})",
                status
            );
            response.push(status);
            return;
        }

        // Read what would change, then ask for consent before any write.
        let planned = {
            let mut storage = lock_shared_storage(&self.storage);
            plan_cred_protect(&mut *storage, &request.credential_ids)
        };
        let planned = match planned {
            Ok(planned) => planned,
            Err(status) => {
                response.push(status as u8);
                return;
            }
        };
        if let Err(status) = self.confirm_lowering(&planned, request.level) {
            response.push(status as u8);
            return;
        }

        let result: core::result::Result<Vec<CredProtectChange>, StatusCode> = {
            let mut storage = lock_shared_storage(&self.storage);
            apply_cred_protect(&mut *storage, &request.credential_ids, request.level)
        };
        match result.and_then(|changes| encode_response(&changes)) {
            Ok(body) => {
                response.push(StatusCode::Success as u8);
                response.extend_from_slice(&body);
            }
            Err(status) => response.push(status as u8),
        }
    }

    /// Whether the user typed a PIN to get the credential-management token, which is itself the
    /// consent. With a PIN configured the built-in UV state is "supported, not configured"
    /// (`refresh_pin_state`), so soft-fido2 issues no UV token: the PIN is the only way.
    /// Reads the authoritative PIN state and fails closed.
    fn pin_is_the_only_consent(&self) -> core::result::Result<bool, StatusCode> {
        self.pin_configured_for_uv_reset()
    }

    /// Consent for lowering protection (raising and no-ops need none).
    ///
    /// When the token may have come from one click on the generic built-in UV prompt, which says
    /// nothing about what it authorizes, ask a dedicated question built from storage. Refuse
    /// outright when the human path auto-approves its prompts, and on any denial, timeout or
    /// error. Nothing has been written at this point.
    fn confirm_lowering(
        &self,
        planned: &[PlannedChange],
        level: u8,
    ) -> core::result::Result<(), StatusCode> {
        let Some((summary, body)) = lowering_prompt(planned, level) else {
            return Ok(());
        };
        if self.pin_is_the_only_consent()? {
            return Ok(());
        }

        let mut prompts = lock_prompts(&self.asking.prompts);
        match prompts.interaction_is_automatic() {
            Ok(false) => {}
            Ok(true) => {
                warn!(
                    "Refused to lower credential protection: no PIN gates the request and the \
                     human path auto-approves prompts (PASSLESS_INTERACTION_MODE=automatic)"
                );
                return Err(StatusCode::NotAllowed);
            }
            Err(error) => {
                warn!("Refused to lower credential protection: {}", error);
                return Err(StatusCode::Other);
            }
        }
        let answer = prompts.confirm_credential_change(&summary, &body, self.notification_timeout);
        self.asking.note(&answer);
        match answer {
            Ok(NotificationResult::Accepted) => {
                info!("Lowering credential protection confirmed by the user");
                Ok(())
            }
            Ok(NotificationResult::Denied | NotificationResult::Dismissed) => {
                warn!("Refused to lower credential protection: denied, closed or timed out");
                Err(StatusCode::OperationDenied)
            }
            Err(error) => {
                warn!(
                    "Refused to lower credential protection: the prompt failed: {}",
                    error
                );
                Err(StatusCode::Other)
            }
        }
    }

    /// Ask before a copy of a passkey leaves Passless, also after a PIN: the client that sent it says
    /// nothing to the user about what it is for.
    ///
    /// Where Passless answers its own questions, the PIN is the consent, and without one there is none.
    /// `NotAllowed` says that nobody could be asked.
    fn confirm_export(&self, title: &str, question: &str) -> core::result::Result<(), StatusCode> {
        let mut prompts = lock_prompts(&self.asking.prompts);
        let answer = match prompts.interaction_is_automatic() {
            Ok(true) if self.pin_is_the_only_consent()? => {
                info!("Exporting a passkey with the PIN (PASSLESS_INTERACTION_MODE=automatic)");
                return Ok(());
            }
            Ok(true) => Err("PASSLESS_INTERACTION_MODE=automatic, and no PIN is set".to_string()),
            Ok(false) => {
                let answer =
                    prompts.confirm_credential_change(title, question, self.notification_timeout);
                self.asking.note(&answer);
                answer
            }
            Err(error) => Err(error),
        };
        match answer {
            Ok(NotificationResult::Accepted) => {
                info!("The user allowed the export of a passkey");
                Ok(())
            }
            Ok(NotificationResult::Denied | NotificationResult::Dismissed) => {
                warn!("No passkey was exported: denied, closed or timed out");
                Err(StatusCode::OperationDenied)
            }
            Err(error) => {
                error!("No passkey was exported, because Passless could not ask: {error}");
                Err(StatusCode::NotAllowed)
            }
        }
    }

    /// Process a CTAP request and generate a response
    pub fn handle(&mut self, request: &[u8], response_buffer: &mut Vec<u8>) -> Result<()> {
        let command = request.first().copied().unwrap_or_default();
        self.asking.command.store(command, Ordering::Relaxed);
        // Cancelled while it waited: nobody wants it any more, also if there is nothing to ask.
        if self.asking.is_cancelled() {
            *response_buffer = vec![StatusCode::KeepaliveCancel as u8];
            return Ok(());
        }
        *self.asking.withdrawn() = None;
        let result = self.handle_request(request, response_buffer);
        // Whatever it failed with: the question to the user was withdrawn, and nothing is done.
        if *self.asking.withdrawn() == Some(true) && response_buffer.first() != Some(&0) {
            *response_buffer = vec![StatusCode::KeepaliveCancel as u8];
            return Ok(());
        }
        // soft-fido2 reports a CTAP error as a one-byte status response, not as an `Err`, so
        // inspect what is actually answered, whichever handler answered it.
        if result.is_ok() && is_uv_blocked_response(response_buffer) {
            error!("{UV_BLOCKED_HINT}");
        }
        if result.is_ok() && request.first() == Some(&CMD_CLIENT_PIN) {
            self.report_pin_restart(response_buffer);
            self.report_blocked_pin_save(response_buffer);
        }
        result
    }

    fn handle_request(&mut self, request: &[u8], response_buffer: &mut Vec<u8>) -> Result<()> {
        if !self.refresh_pin_state()? {
            self.report_unreadable_pin_state();
            *response_buffer = vec![StatusCode::Other as u8];
            return Ok(());
        }
        self.pin_problem_shown = false;

        if request.first() == Some(&CMD_CLIENT_PIN)
            && let Err(status) = self.confirm_first_pin(&request[1..])
        {
            *response_buffer = vec![status as u8];
            return Ok(());
        }
        if request.first() == Some(&CMD_PASSLESS_BACKUP) {
            self.handle_backup_command(&request[1..], response_buffer);
            return Ok(());
        }
        if request.first() == Some(&CMD_PASSLESS_RESTORE) {
            self.handle_restore_command(&request[1..], response_buffer);
            return Ok(());
        }
        if request.first() == Some(&CMD_PASSLESS_SET_CRED_PROTECT) {
            self.handle_set_cred_protect_command(&request[1..], response_buffer);
            return Ok(());
        }
        if request.first() == Some(&CMD_PASSLESS_RESET_UV_RETRIES) {
            response_buffer.clear();

            let payload = &request[1..];
            let parser = match soft_fido2_ctap::cbor::MapParser::from_bytes(payload) {
                Ok(parser) => parser,
                Err(status) => {
                    response_buffer.push(status as u8);
                    return Ok(());
                }
            };

            let sub_command: u8 = match parser.get(1) {
                Ok(sub_command) => sub_command,
                Err(status) => {
                    response_buffer.push(status as u8);
                    return Ok(());
                }
            };

            if sub_command != RESET_UV_RETRIES_SUBCOMMAND {
                response_buffer.push(StatusCode::InvalidParameter as u8);
                return Ok(());
            }

            // The reset is a privileged operation when a PIN is configured.
            // Missing, partially supplied, or malformed authorization must fail
            // closed rather than falling through to the unauthenticated path.
            let pin_configured = match self.pin_configured_for_uv_reset() {
                Ok(configured) => configured,
                Err(status) => {
                    response_buffer.push(status as u8);
                    return Ok(());
                }
            };

            match (parser.get::<u8>(3), parser.get_bytes(4)) {
                (Ok(pin_uv_auth_protocol), Ok(pin_uv_auth_param)) => {
                    let auth_data = [CMD_PASSLESS_RESET_UV_RETRIES, RESET_UV_RETRIES_SUBCOMMAND];
                    if let Err(error) = self.authenticator.verify_credential_management_pin_uv_auth(
                        pin_uv_auth_protocol,
                        &pin_uv_auth_param,
                        &auth_data,
                    ) {
                        response_buffer.push(error_status_byte(error));
                        return Ok(());
                    }
                }
                (Err(_), Err(_)) if !pin_configured => {
                    // Preserve the existing local recovery path without a PIN.
                }
                _ => {
                    response_buffer.push(StatusCode::PuatRequired as u8);
                    return Ok(());
                }
            }

            match self.reset_uv_retries() {
                Ok(()) => {
                    // Report the counter that is actually in effect. soft-fido2 refills its
                    // in-memory counter to its own maximum (`pin.max_retries`), not to
                    // `pin.max_uv_retries`, so the configured value may not be what the daemon
                    // now allows.
                    let in_effect = match self.authenticator.uv_retries() {
                        Ok(retries) => retries,
                        Err(_) => {
                            response_buffer.push(StatusCode::Other as u8);
                            return Ok(());
                        }
                    };
                    response_buffer.push(0x00);
                    if let Ok(cbor_data) = soft_fido2_ctap::cbor::MapBuilder::new()
                        .insert(1, in_effect)
                        .and_then(|b| b.build())
                    {
                        response_buffer.extend_from_slice(&cbor_data);
                    } else {
                        response_buffer.push(0xa0);
                    }
                }
                Err(status) => response_buffer.push(status as u8),
            }
            return Ok(());
        }

        let mut unread = UnreadCredentials::during(request);
        if unread.kind != RequestKind::Other {
            // So that a site that can be listed again is read.
            lock_shared_storage(&self.storage).unlisted_sites();
        }
        let mut probed = None;
        if unread.site.is_some() && unread.kind != RequestKind::Lookup {
            probed = self.probed.take();
            probed = probed.filter(|probed| probed.at.elapsed() < Probed::COUNTS);
        }
        let mut probed = probed.map(|probed| probed.unread);
        if unread.kind == RequestKind::Registration
            && let Some(probed) = probed.take()
        {
            if probed.site == unread.site {
                (unread.problem, unread.ids) = (probed.problem, probed.ids);
                unread.keep = probed.keep;
            } else {
                // The request is for a touch. It must not wait for the user to close this.
                let (title, reason) = Self::unread_message(&probed);
                lock_prompts(&self.asking.prompts).storage_problem(&title, &reason);
            }
        }
        *lock_unread(&self.unread) = unread;
        let result = if request.first() == Some(&CTAP_GET_ASSERTION) {
            self.handle_get_assertion(request, response_buffer)
        } else {
            self.authenticator.handle(request, response_buffer)
        };
        let mut unread = std::mem::take(&mut *lock_unread(&self.unread));
        result?;
        let corrected = unread.corrected(response_buffer);
        if let Some(status) = corrected {
            *response_buffer = vec![status as u8];
        }
        match unread.kind {
            RequestKind::Probe => {
                // The IDs of one list can come in several requests.
                if let Some(before) = probed.filter(|probed| probed.site == unread.site) {
                    if let Some(problem) = before.problem {
                        unread.note_status(problem);
                    }
                    unread.ids.extend(before.ids);
                    unread.keep = unread.keep.or(before.keep);
                }
                self.probed = unread.problem.is_some().then(|| Probed {
                    unread,
                    at: Instant::now(),
                });
            }
            RequestKind::Registration | RequestKind::SignIn
                if corrected.is_some() && !self.asking.is_cancelled() =>
            {
                let (title, reason) = Self::unread_message(&unread);
                let mut prompts = lock_prompts(&self.asking.prompts);
                if unread.chosen {
                    prompts.storage_problem(&title, &reason);
                    return Ok(());
                }
                // As a hardware key waits for a touch before it tells that it has no passkey: the
                // answer ends the request, and meanwhile the user can take another key.
                let limit = self.notification_timeout;
                prompts.refusal(&title, &reason, limit, &|| !self.asking.is_cancelled());
                self.asking.note(&Ok(NotificationResult::Dismissed));
            }
            _ => {}
        }
        Ok(())
    }

    /// To set when the client cancels the request that is handled, and to clear before the next one.
    pub fn cancelled(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.asking.cancelled)
    }

    /// Why there is no sign-in or no new passkey, for the user: the browser does not tell it.
    fn unread_message(unread: &UnreadCredentials) -> (String, String) {
        let site = display_rp_id(unread.site.as_deref().unwrap_or_default());
        let title = match unread.kind {
            RequestKind::Registration => format!("Passkey for {site} not saved"),
            _ => format!("No sign-in to {site}"),
        };
        let reason = match unread.ids.first() {
            Some(_) if !unread.store_is_down() && unread.keep.is_some() => {
                kept_message(&site, unread.keep.unwrap_or_default())
            }
            Some(id) if !unread.store_is_down() => format!(
                "You have a passkey for {site}, but it cannot be opened: it is damaged, or encrypted with \
                 a key that Passless does not have. If you cannot get the key back, delete it and \
                 register again: passless client delete {}",
                bytes_to_hex(id)
            ),
            _ => format!(
                "The passkey store cannot be read, so Passless cannot tell which passkeys you have for \
                 {site}. Its log tells why."
            ),
        };
        (title, reason)
    }

    /// Ask before the first PIN is set, whatever the settings: from then on it answers in place of a
    /// click. Changing a PIN needs the old one, so that is not asked.
    ///
    /// `NotAllowed` says that the question could not be shown.
    fn confirm_first_pin(&self, params: &[u8]) -> core::result::Result<(), StatusCode> {
        // soft-fido2 reads the subcommand in the same way, and refuses what cannot be read.
        let subcommand = soft_fido2_ctap::cbor::MapParser::from_bytes(params)
            .and_then(|parser| parser.get::<u8>(CLIENT_PIN_SUBCOMMAND));
        if subcommand != Ok(CLIENT_PIN_SET) || self.pin_is_the_only_consent()? {
            return Ok(());
        }

        let mut prompts = lock_prompts(&self.asking.prompts);
        let answer = match prompts.interaction_is_automatic() {
            Ok(true) => {
                warn!(
                    "Setting the first PIN without a question (PASSLESS_INTERACTION_MODE=automatic)"
                );
                return Ok(());
            }
            Ok(false) => prompts.confirm_credential_change(
                FIRST_PIN_TITLE,
                FIRST_PIN_QUESTION,
                self.notification_timeout,
            ),
            Err(error) => Err(error),
        };
        match answer {
            _ if self.asking.is_cancelled() => {
                warn!("The PIN was not set: the client cancelled");
                Err(StatusCode::KeepaliveCancel)
            }
            Ok(NotificationResult::Accepted) => Ok(()),
            Ok(NotificationResult::Denied | NotificationResult::Dismissed) => {
                warn!("The PIN was not set: denied, closed or timed out");
                Err(StatusCode::OperationDenied)
            }
            Err(error) => {
                error!(
                    "The PIN was not set, because Passless could not ask: {error}. {FIRST_PIN_HINT}"
                );
                Err(StatusCode::NotAllowed)
            }
        }
    }

    pub fn pin_storage_handle(&self) -> Option<Arc<Mutex<P>>> {
        self.pin_storage.clone()
    }

    /// Tell the user, once, about credential directories new passkeys cannot be saved in.
    ///
    /// Human (UHID) path only: agent-only daemons do not call it.
    pub fn notify_insecure_credential_dirs(&self) {
        let (insecure, blocked) = {
            let storage = lock_shared_storage(&self.storage);
            (
                storage.insecure_credential_dirs(),
                storage.write_blocked(None),
            )
        };
        if let Some((title, body)) = insecure_dirs_startup_message(&insecure) {
            lock_prompts(&self.asking.prompts).storage_problem(&title, &body);
        }
        if let Some(blocked) = blocked {
            lock_prompts(&self.asking.prompts).storage_problem(STORE_BLOCKED_TITLE, &blocked);
        }
    }

    /// Get storage information
    pub fn storage_info(&self) -> String {
        let storage = lock_shared_storage(&self.storage);
        format!("Credentials in storage: {}", storage.count_credentials())
    }

    /// Replace the questions asked of the user (tests).
    #[cfg(test)]
    pub fn set_prompts(&self, prompts: impl crate::human_prompts::HumanPrompts + 'static) {
        *lock_prompts(&self.asking.prompts) = Box::new(prompts);
    }

    /// Register a custom CTAP command handler
    pub fn register_custom_command<F>(&mut self, command: u8, handler: F)
    where
        F: Fn(&[u8]) -> core::result::Result<Vec<u8>, soft_fido2::StatusCode>
            + Send
            + Sync
            + 'static,
    {
        self.authenticator.register_custom_command(command, handler);
    }
}

/// How the service reads, follows and saves the stored PIN state.
#[cfg(test)]
mod pin_state_tests {
    use super::*;

    use crate::human_prompts::HumanPrompts;
    use crate::pin_storage::LocalPinStorage;
    use crate::storage::tests::{BOTH_ORDERS, Damaged};
    use crate::storage::{LocalStorageAdapter, OtherCopies};

    use soft_fido2_ctap::SecPinHash;

    use sha2::{Digest, Sha256};

    use super::tests::platform;

    use std::fs;
    use std::path::Path;

    const GET_INFO: &[u8] = &[0x04];
    /// authenticatorClientPIN: getPinRetries, answered with {3: retries, 4: false}, and
    /// getKeyAgreement, which precedes setPin.
    const GET_PIN_RETRIES: &[u8] = &[0x06, 0xa1, 0x02, 0x01];
    const GET_KEY_AGREEMENT: &[u8] = &[0x06, 0xa2, 0x01, 0x02, 0x02, 0x02];
    const RESET_UV_RETRIES: &[u8] = &[CMD_PASSLESS_RESET_UV_RETRIES, 0xa1, 0x01, 0x01];
    const RESET: &[u8] = &[0x07];
    const REFUSED: &[u8] = &[StatusCode::Other as u8];
    const DENIED: &[u8] = &[StatusCode::OperationDenied as u8];

    type Service<P = LocalPinStorage> = AuthenticatorService<LocalStorageAdapter, P>;

    type Meanwhile = Box<dyn Fn() + Send>;

    /// Accepts everything, and counts what it was asked and told.
    #[derive(Clone, Default)]
    struct Accepting {
        asked: Arc<Mutex<usize>>,
        told: Arc<Mutex<Vec<(String, String)>>>,
        /// What was asked before a change of a credential.
        changes: Arc<Mutex<Vec<(String, String)>>>,
        refuses_changes: Arc<Mutex<bool>>,
        /// The limits of the refusals it showed.
        refusals: Arc<Mutex<Vec<u32>>>,
        /// What happens while a refusal is shown, or a question, which is then withdrawn.
        meanwhile: Arc<Mutex<Option<Meanwhile>>>,
        /// What happens right after a yes.
        after_yes: Arc<Mutex<Option<Meanwhile>>>,
    }

    impl Accepting {
        fn answer(&self) -> core::result::Result<NotificationResult, String> {
            *self.asked.lock().unwrap() += 1;
            Ok(match &*self.meanwhile.lock().unwrap() {
                Some(happens) => {
                    happens();
                    NotificationResult::Dismissed
                }
                None => {
                    if let Some(happens) = &*self.after_yes.lock().unwrap() {
                        happens();
                    }
                    NotificationResult::Accepted
                }
            })
        }

        /// The client cancels right after the user said yes.
        fn cancel_after_yes(&self, cancelled: Arc<AtomicBool>) {
            let cancel = move || cancelled.store(true, Ordering::Relaxed);
            *self.after_yes.lock().unwrap() = Some(Box::new(cancel));
        }
    }

    impl HumanPrompts for Accepting {
        fn user_presence(
            &mut self,
            _: &str,
            _: Option<&str>,
            _: Option<&str>,
            _: u32,
        ) -> core::result::Result<NotificationResult, String> {
            self.answer()
        }

        fn user_verification(
            &mut self,
            _: &str,
            _: Option<&str>,
            _: Option<&str>,
            _: u32,
        ) -> core::result::Result<NotificationResult, String> {
            self.answer()
        }

        fn confirm_credential_change(
            &mut self,
            summary: &str,
            body: &str,
            _: u32,
        ) -> core::result::Result<NotificationResult, String> {
            let change = (summary.into(), body.into());
            self.changes.lock().unwrap().push(change);
            let answer = self.answer();
            match *self.refuses_changes.lock().unwrap() {
                true => Ok(NotificationResult::Dismissed),
                false => answer,
            }
        }

        /// Such a daemon refuses changes too.
        fn interaction_is_automatic(&self) -> core::result::Result<bool, String> {
            Ok(*self.refuses_changes.lock().unwrap())
        }

        fn storage_problem(&mut self, title: &str, body: &str) {
            self.told.lock().unwrap().push((title.into(), body.into()));
        }

        fn refusal(
            &mut self,
            title: &str,
            reason: &str,
            timeout_seconds: u32,
            is_wanted: &dyn Fn() -> bool,
        ) {
            self.storage_problem(title, reason);
            self.refusals.lock().unwrap().push(timeout_seconds);
            assert!(is_wanted());
            if let Some(happens) = &*self.meanwhile.lock().unwrap() {
                happens();
                assert!(!is_wanted());
            }
        }
    }

    fn service(dir: &Path) -> (Service, Accepting) {
        service_with(dir, LocalPinStorage::new(dir.to_path_buf()))
    }

    fn service_with<P: PinStorage + 'static>(
        dir: &Path,
        pin_storage: P,
    ) -> (Service<P>, Accepting) {
        let service = AuthenticatorService::with_pin_storage(
            LocalStorageAdapter::new(dir.to_path_buf()).unwrap(),
            Some(Arc::new(Mutex::new(pin_storage))),
            SecurityConfig::default(),
            PinConfig::default(),
        )
        .expect("the daemon starts whatever the PIN state is");
        let prompts = Accepting::default();
        service.set_prompts(prompts.clone());
        (service, prompts)
    }

    fn answer<S: CredentialStorage + 'static, P: PinStorage + 'static>(
        service: &mut AuthenticatorService<S, P>,
        request: &[u8],
    ) -> Vec<u8> {
        let mut response = Vec::new();
        service.handle(request, &mut response).unwrap();
        response
    }

    /// `clientPin` (a PIN is set) and `uv` (one click is enough) of authenticatorGetInfo.
    fn options<S: CredentialStorage + 'static, P: PinStorage + 'static>(
        service: &mut AuthenticatorService<S, P>,
    ) -> (bool, bool) {
        let response = answer(service, GET_INFO);
        assert_eq!(response[0], 0x00);
        let info: std::collections::BTreeMap<u8, serde_cbor::Value> =
            serde_cbor::from_slice(&response[1..]).unwrap();
        let options: std::collections::BTreeMap<String, bool> =
            serde_cbor::value::from_value(info[&4].clone()).unwrap();
        (options["clientPin"], options["uv"])
    }

    fn pin_state(pin: &str) -> PinState {
        PinState {
            pin_hash: Some(SecPinHash::new(Sha256::digest(pin.as_bytes()).into())),
            ..PinState::new()
        }
    }

    /// A PIN token of protocol 2, or the status.
    fn use_pin<S: CredentialStorage + 'static, P: PinStorage + 'static>(
        service: &mut AuthenticatorService<S, P>,
        pin: &str,
    ) -> core::result::Result<(), u8> {
        platform::pin_token(service, pin, 0x04, None).map(|_| ())
    }

    fn pin_retries<S: CredentialStorage + 'static, P: PinStorage + 'static>(
        service: &mut AuthenticatorService<S, P>,
    ) -> u8 {
        let response = answer(service, GET_PIN_RETRIES);
        assert_eq!(response[..4], [0x00, 0xa2, 0x03, response[3]]);
        response[3]
    }

    fn with_pin(dir: &Path, retries: u8) -> std::path::PathBuf {
        let storage = LocalPinStorage::new(dir.to_path_buf());
        storage
            .save_pin_state(&PinState {
                retries,
                ..pin_state("9999")
            })
            .unwrap();
        dir.join("pin_state.json")
    }

    #[test]
    fn a_damaged_state_is_refused_kept_and_followed_once_it_is_readable() {
        let dir = tempfile::tempdir().unwrap();
        let path = with_pin(dir.path(), 3);
        let good = fs::read(&path).unwrap();

        // Empty and cut off.
        for damaged in [&b""[..], &good[..good.len() / 2]] {
            fs::write(&path, damaged).unwrap();
            let (mut service, prompts) = service(dir.path());

            for request in [
                GET_INFO,
                GET_PIN_RETRIES,
                GET_KEY_AGREEMENT,
                RESET_UV_RETRIES,
            ] {
                assert_eq!(answer(&mut service, request), REFUSED, "{request:02x?}");
            }
            assert_eq!(*prompts.asked.lock().unwrap(), 0);
            assert_eq!(
                prompts.told.lock().unwrap().len(),
                1,
                "told once, not each time"
            );

            // No save replaces the state either.
            service.authenticator.reset_uv_retries().unwrap();
            assert_eq!(fs::read(&path).unwrap(), damaged);

            // Readable again: the PIN and its counter are followed without a restart.
            fs::write(&path, &good).unwrap();
            assert_eq!(options(&mut service), (true, false));
            assert_eq!(
                answer(&mut service, GET_PIN_RETRIES),
                [0x00, 0xa2, 0x03, 0x03, 0x04, 0xf4]
            );
            assert_eq!(
                answer(&mut service, RESET_UV_RETRIES),
                [StatusCode::PuatRequired as u8]
            );

            // A new problem is told again.
            fs::write(&path, damaged).unwrap();
            assert_eq!(answer(&mut service, GET_INFO), REFUSED);
            assert_eq!(prompts.told.lock().unwrap().len(), 2);
        }
    }

    #[test]
    fn a_state_that_is_out_of_reach_is_not_a_missing_one() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("not-mounted");
        std::os::unix::fs::symlink(&elsewhere, dir.path().join("pin_state.json")).unwrap();

        let (mut service, _) = service(dir.path());
        assert_eq!(answer(&mut service, GET_INFO), REFUSED);

        fs::create_dir(&elsewhere).unwrap();
        assert_eq!(answer(&mut service, GET_INFO), REFUSED);
    }

    #[test]
    fn a_store_without_a_state_has_no_pin() {
        let dir = tempfile::tempdir().unwrap();
        let (mut service, prompts) = service(dir.path());

        assert_eq!(options(&mut service), (false, true));
        assert_eq!(answer(&mut service, GET_KEY_AGREEMENT)[0], 0x00);
        assert_eq!(answer(&mut service, RESET_UV_RETRIES)[0], 0x00);
        assert_eq!(prompts.told.lock().unwrap().len(), 0);
        assert!(
            !dir.path().join("pin_state.json").exists(),
            "nothing to save yet"
        );
    }

    #[test]
    fn a_state_of_an_older_version_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let state = serde_json::json!({
            "pin_hash": vec![0x42; 32], "retries": 5, "min_pin_length": 4, "version": 7,
        });
        fs::write(dir.path().join("pin_state.json"), state.to_string()).unwrap();

        let (mut service, _) = service(dir.path());
        assert_eq!(options(&mut service), (true, false));
        assert_eq!(
            answer(&mut service, GET_PIN_RETRIES),
            [0x00, 0xa2, 0x03, 0x05, 0x04, 0xf4]
        );
    }

    #[test]
    fn a_later_problem_does_not_set_the_counters_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = with_pin(dir.path(), 5);
        let (mut service, _) = service(dir.path());
        assert_eq!(options(&mut service), (true, false));

        // The running authenticator counted down to 5; the readable state that comes back is older.
        fs::write(&path, b"{").unwrap();
        assert_eq!(answer(&mut service, GET_PIN_RETRIES), REFUSED);
        with_pin(dir.path(), 8);
        assert_eq!(
            answer(&mut service, GET_PIN_RETRIES),
            [0x00, 0xa2, 0x03, 0x05, 0x04, 0xf4]
        );
    }

    #[test]
    fn built_in_verification_asks_nobody_without_the_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = with_pin(dir.path(), 8);
        fs::write(&path, b"{").unwrap();
        let prompts = Accepting::default();
        let callbacks = PasslessCallbacks::with_prompts(
            Arc::new(Mutex::new(
                LocalStorageAdapter::new(dir.path().to_path_buf()).unwrap(),
            )),
            Some(Arc::new(Mutex::new(LocalPinStorage::new(
                dir.path().to_path_buf(),
            )))),
            SecurityConfig::default(),
            PinConfig::default(),
            Asking::new(
                Arc::new(Mutex::new(Box::new(prompts.clone()))),
                Arc::default(),
            ),
            Arc::default(),
            Arc::default(),
        );

        assert!(callbacks.request_uv("Verify", None, "example.com").is_err());
        assert_eq!(*prompts.asked.lock().unwrap(), 0);
    }

    #[test]
    fn a_state_that_appears_is_followed() {
        let dir = tempfile::tempdir().unwrap();
        let (mut service, _) = service(dir.path());
        assert_eq!(options(&mut service), (false, true));

        let stored = fs::read(with_pin(dir.path(), 3)).unwrap();
        assert_eq!(options(&mut service), (true, false));
        assert_eq!(pin_retries(&mut service), 3);
        assert_ne!(platform::set_pin(&mut service, "1234"), 0x00);
        assert_eq!(fs::read(dir.path().join("pin_state.json")).unwrap(), stored);
        assert_eq!(use_pin(&mut service, "9999"), Ok(()));
    }

    #[test]
    fn a_state_that_changes_is_followed_and_gives_no_attempts_back() {
        let dir = tempfile::tempdir().unwrap();
        with_pin(dir.path(), 8);
        let (mut service, _) = service(dir.path());
        assert_eq!(
            use_pin(&mut service, "0000"),
            Err(StatusCode::PinInvalid as u8)
        );
        assert_eq!(pin_retries(&mut service), 7);

        let storage = LocalPinStorage::new(dir.path().to_path_buf());
        storage.save_pin_state(&pin_state("5555")).unwrap();
        assert_eq!(pin_retries(&mut service), 7);
        assert_eq!(storage.load_pin_state().unwrap().retries, 7, "also stored");
        assert_eq!(
            use_pin(&mut service, "9999"),
            Err(StatusCode::PinInvalid as u8)
        );
        assert_eq!(use_pin(&mut service, "5555"), Ok(()));
        assert_eq!(pin_retries(&mut service), 8);

        // The PIN was removed.
        storage.save_pin_state(&PinState::new()).unwrap();
        assert_eq!(options(&mut service), (false, true));
    }

    #[test]
    fn the_lower_counters_of_memory_and_store_count() {
        let dir = tempfile::tempdir().unwrap();
        with_pin(dir.path(), 8);
        let (mut service, _) = service(dir.path());
        assert!(use_pin(&mut service, "0000").is_err());
        with_pin(dir.path(), 4);
        assert_eq!(pin_retries(&mut service), 4);
        with_pin(dir.path(), 8);
        assert_eq!(pin_retries(&mut service), 4);
        let storage = LocalPinStorage::new(dir.path().to_path_buf());
        assert_eq!(storage.load_pin_state().unwrap().retries, 4, "also stored");
        assert_eq!(use_pin(&mut service, "9999"), Ok(()));
        assert_eq!(pin_retries(&mut service), 8);
    }

    #[test]
    fn lowered_counters_that_could_not_be_saved_are_saved_later() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Breakable::new(pin_state("9999"));
        let (mut service, _) = service_with(dir.path(), storage.clone());
        assert!(use_pin(&mut service, "0000").is_err());
        *storage.writable.lock().unwrap() = false;

        // Another PIN is stored, and the counters can't be lowered for it yet.
        *storage.state.lock().unwrap() = pin_state("5555");
        *storage.version.lock().unwrap() += 1;
        assert_eq!(pin_retries(&mut service), 7);
        assert_eq!(storage.state.lock().unwrap().retries, 8);
        // And once more.
        *storage.state.lock().unwrap() = pin_state("6666");
        *storage.version.lock().unwrap() += 1;
        assert_eq!(pin_retries(&mut service), 7);

        *storage.writable.lock().unwrap() = true;
        let held = service.held_pin_state.clone();
        let wrapper = PinStorageWrapper {
            storage: Arc::new(Mutex::new(storage.clone())),
            held,
            max_uv_retries: 8,
            min_pin_length: 4,
            last_uv_retries: Mutex::new(None),
        };
        use soft_fido2::PinStorageCallbacks;
        let mut same = pin_state("6666");
        same.retries = 7;
        wrapper.save_pin_state(&same).unwrap();
        assert_eq!(storage.state.lock().unwrap().retries, 7);
    }

    #[test]
    fn nothing_is_saved_after_a_pin_that_was_not() {
        use soft_fido2::PinStorageCallbacks;
        let storage = Breakable::new(PinState::new());
        let wrapper = PinStorageWrapper {
            storage: Arc::new(Mutex::new(storage.clone())),
            held: Arc::default(),
            max_uv_retries: 8,
            min_pin_length: 4,
            last_uv_retries: Mutex::new(None),
        };
        wrapper.load_pin_state().unwrap();
        *storage.writable.lock().unwrap() = false;
        assert!(wrapper.save_pin_state(&pin_state("1234")).is_err());
        *storage.writable.lock().unwrap() = true;
        assert!(wrapper.save_pin_state(&pin_state("1234")).is_err());
        assert!(!storage.state.lock().unwrap().is_pin_set());
        wrapper.load_pin_state().unwrap();
        wrapper.save_pin_state(&pin_state("1234")).unwrap();
        assert!(storage.state.lock().unwrap().is_pin_set());
    }

    #[test]
    fn a_state_that_vanishes_is_refused_until_it_is_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = with_pin(dir.path(), 8);
        let (mut service, prompts) = service(dir.path());
        assert!(use_pin(&mut service, "0000").is_err());

        let away = dir.path().join("away");
        fs::rename(&path, &away).unwrap();
        for request in [GET_INFO, GET_KEY_AGREEMENT, RESET_UV_RETRIES] {
            assert_eq!(answer(&mut service, request), REFUSED);
        }
        assert!(!path.exists());
        assert_eq!(*prompts.asked.lock().unwrap(), 0);

        fs::rename(&away, &path).unwrap();
        assert_eq!(pin_retries(&mut service), 7);
        assert_eq!(use_pin(&mut service, "9999"), Ok(()));
    }

    /// The stored state changes during a request: after the check at its start, before the save.
    #[test]
    fn a_save_does_not_replace_a_state_it_does_not_know() {
        let dir = tempfile::tempdir().unwrap();
        let held = Arc::<Mutex<HeldPinState>>::default();
        let wrapper = PinStorageWrapper {
            storage: Arc::new(Mutex::new(LocalPinStorage::new(dir.path().to_path_buf()))),
            held: held.clone(),
            max_uv_retries: 8,
            min_pin_length: 4,
            last_uv_retries: Mutex::new(None),
        };
        use soft_fido2::PinStorageCallbacks;
        wrapper.load_pin_state().unwrap();

        let path = with_pin(dir.path(), 6);
        let stored = fs::read(&path).unwrap();
        for attempt in [pin_state("1234"), PinState::new()] {
            assert!(wrapper.save_pin_state(&attempt).is_err());
            assert_eq!(fs::read(&path).unwrap(), stored);
        }
        assert_eq!(
            lock_held_pin_state(&held).check(&*wrapper.storage.lock().unwrap()),
            PinStateChange::Rebuild
        );
        assert_eq!(wrapper.load_pin_state().unwrap().retries, 6);
        let mut used = pin_state("9999");
        used.retries = 5;
        wrapper.save_pin_state(&used).unwrap();
        assert_ne!(fs::read(&path).unwrap(), stored);
    }

    /// Storage that a test breaks, and that counts how often it is read.
    #[derive(Clone)]
    struct Breakable {
        state: Arc<Mutex<PinState>>,
        version: Arc<Mutex<u64>>,
        /// How many more loads succeed. `None`: all.
        readable_loads: Arc<Mutex<Option<usize>>>,
        writable: Arc<Mutex<bool>>,
        loads: Arc<Mutex<usize>>,
    }

    impl Breakable {
        fn new(state: PinState) -> Self {
            Self {
                state: Arc::new(Mutex::new(state)),
                version: Arc::new(Mutex::new(1)),
                readable_loads: Arc::default(),
                writable: Arc::new(Mutex::new(true)),
                loads: Arc::default(),
            }
        }
    }

    impl PinStorage for Breakable {
        fn load_pin_state(&self) -> core::result::Result<PinState, StatusCode> {
            *self.loads.lock().unwrap() += 1;
            if let Some(left) = self.readable_loads.lock().unwrap().as_mut() {
                *left = left.checked_sub(1).ok_or(StatusCode::Other)?;
            }
            Ok(self.state.lock().unwrap().clone())
        }

        fn save_pin_state(&self, state: &PinState) -> core::result::Result<(), StatusCode> {
            if !*self.writable.lock().unwrap() {
                return Err(StatusCode::Other);
            }
            *self.state.lock().unwrap() = state.clone();
            *self.version.lock().unwrap() += 1;
            Ok(())
        }

        fn stamp(&self) -> core::result::Result<PinStamp, StatusCode> {
            Ok(PinStamp::File {
                dev: 1,
                ino: *self.version.lock().unwrap(),
                size: 1,
                modified: (1, 1),
                changed: (1, 1),
            })
        }
    }

    #[test]
    fn an_unchanged_state_is_read_once() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Breakable::new(pin_state("9999"));
        let (mut service, _) = service_with(dir.path(), storage.clone());
        for _ in 0..5 {
            assert_eq!(options(&mut service), (true, false));
        }
        assert_eq!(*storage.loads.lock().unwrap(), 1);
    }

    /// Reading may ask for a passphrase, which a cancelled prompt must not repeat at once.
    #[test]
    fn a_state_that_could_not_be_read_is_not_tried_again_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Breakable::new(pin_state("9999"));
        *storage.readable_loads.lock().unwrap() = Some(0);
        let (mut service, _) = service_with(dir.path(), storage.clone());
        for _ in 0..5 {
            assert_eq!(answer(&mut service, GET_INFO), REFUSED);
        }
        assert_eq!(*storage.loads.lock().unwrap(), 1);

        // Another file is tried at once, and the same one after a while.
        *storage.version.lock().unwrap() += 1;
        assert_eq!(answer(&mut service, GET_INFO), REFUSED);
        assert_eq!(*storage.loads.lock().unwrap(), 2);
        *storage.readable_loads.lock().unwrap() = None;
        assert_eq!(answer(&mut service, GET_INFO), REFUSED);
        let long_ago = Instant::now().checked_sub(PIN_STATE_RETRY_AFTER).unwrap();
        lock_held_pin_state(&service.held_pin_state)
            .failed
            .as_mut()
            .unwrap()
            .1 = long_ago;
        assert_eq!(options(&mut service), (true, false));
        assert_eq!(*storage.loads.lock().unwrap(), 3);
    }

    /// The state is another one, and cannot be read when soft-fido2 loads it.
    #[test]
    fn a_state_that_changes_and_then_fails_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Breakable::new(pin_state("9999"));
        let (mut service, _) = service_with(dir.path(), storage.clone());
        *storage.state.lock().unwrap() = pin_state("5555");
        *storage.version.lock().unwrap() += 1;
        *storage.readable_loads.lock().unwrap() = Some(1);
        assert_eq!(answer(&mut service, GET_INFO), REFUSED);
        assert_eq!(answer(&mut service, GET_KEY_AGREEMENT), REFUSED);
        *storage.readable_loads.lock().unwrap() = None;
        *storage.version.lock().unwrap() += 1;
        assert_eq!(options(&mut service), (true, false));
        assert_eq!(use_pin(&mut service, "5555"), Ok(()));
    }

    #[test]
    fn a_pin_that_could_not_be_saved_is_not_used() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Breakable::new(PinState::new());
        let (mut service, _) = service_with(dir.path(), storage.clone());
        *storage.writable.lock().unwrap() = false;
        assert_ne!(platform::set_pin(&mut service, "1234"), 0x00);
        assert_eq!(options(&mut service), (false, true));

        *storage.writable.lock().unwrap() = true;
        assert_eq!(platform::set_pin(&mut service, "1234"), 0x00);
        *storage.writable.lock().unwrap() = false;
        // An attempt that can't be saved is none: nothing is compared, and nothing is used up.
        for pin in ["0000", "1234"] {
            assert_eq!(use_pin(&mut service, pin), Err(StatusCode::Other as u8));
        }
        assert_eq!(pin_retries(&mut service), 8);
        *storage.writable.lock().unwrap() = true;
        assert_eq!(use_pin(&mut service, "1234"), Ok(()));
    }

    #[test]
    fn the_last_attempt_is_not_lost_when_it_can_not_be_saved() {
        let dir = tempfile::tempdir().unwrap();
        let last = |uv_retries| PinState {
            retries: 1,
            uv_retries,
            ..pin_state("9999")
        };
        let storage = Breakable::new(last(8));
        let (mut service, _) = service_with(dir.path(), storage.clone());
        *storage.writable.lock().unwrap() = false;
        assert_eq!(use_pin(&mut service, "9999"), Err(StatusCode::Other as u8));

        // Something else changes the state, so it is loaded again.
        *storage.writable.lock().unwrap() = true;
        *storage.state.lock().unwrap() = last(7);
        *storage.version.lock().unwrap() += 1;
        assert_eq!(pin_retries(&mut service), 1);
        assert_eq!(use_pin(&mut service, "9999"), Ok(()));
        assert_eq!(pin_retries(&mut service), 8);
    }

    /// The same for a save that is refused, and what a UV retry does instead.
    #[test]
    fn only_uv_retries_are_used_up_by_a_save_that_fails() {
        use soft_fido2::PinStorageCallbacks;
        let mut stored = pin_state("9999");
        stored.retries = 1;
        let storage = Breakable::new(stored.clone());
        let wrapper = PinStorageWrapper {
            storage: Arc::new(Mutex::new(storage.clone())),
            held: Arc::default(),
            max_uv_retries: 8,
            min_pin_length: 4,
            last_uv_retries: Mutex::new(None),
        };
        wrapper.load_pin_state().unwrap();
        *storage.version.lock().unwrap() += 1;
        let mut spent = stored;
        (spent.retries, spent.uv_retries) = (0, 2);
        spent.locked_until = Some(1);
        assert!(wrapper.save_pin_state(&spent).is_err());

        let loaded = wrapper.load_pin_state().unwrap();
        assert_eq!((loaded.retries, loaded.uv_retries), (1, 2));
        assert_eq!(loaded.locked_until, None);
    }

    #[test]
    fn three_wrong_pins_in_a_row_ask_once_for_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        with_pin(dir.path(), 8);
        let (mut service, prompts) = service(dir.path());
        let problems = || prompts.told.lock().unwrap().len();
        for expected in [StatusCode::PinInvalid, StatusCode::PinInvalid] {
            assert_eq!(use_pin(&mut service, "0000"), Err(expected as u8));
        }
        assert_eq!(problems(), 0);
        for pin in ["0000", "9999", "9999"] {
            assert_eq!(
                use_pin(&mut service, pin),
                Err(StatusCode::PinAuthBlocked as u8)
            );
        }
        assert_eq!(problems(), 1);
        assert_eq!(pin_retries_after_a_block(&mut service), 5);

        let (mut service, _) = self::service(dir.path());
        assert_eq!(use_pin(&mut service, "9999"), Ok(()));
        assert_eq!(pin_retries(&mut service), 8);
    }

    /// getPINRetries, whose powerCycleState is set.
    fn pin_retries_after_a_block(service: &mut Service) -> u8 {
        let response = answer(service, GET_PIN_RETRIES);
        assert_eq!(response, [0x00, 0xa2, 0x03, response[3], 0x04, 0xf5]);
        response[3]
    }

    #[test]
    fn a_reset_removes_the_pin_for_good() {
        let dir = tempfile::tempdir().unwrap();
        with_pin(dir.path(), 8);
        reset_removes_the_pin(dir.path(), || {
            LocalPinStorage::new(dir.path().to_path_buf())
        });
    }

    fn reset_removes_the_pin<P: PinStorage + 'static>(dir: &Path, storage: impl Fn() -> P) {
        let (mut service, _) = service_with(dir, storage());
        assert_eq!(options(&mut service), (true, false));
        assert_eq!(answer(&mut service, RESET), [0x00]);
        assert_eq!(options(&mut service), (false, true));
        drop(service);
        let (mut restarted, _) = service_with(dir, storage());
        assert_eq!(options(&mut restarted), (false, true));
    }

    #[cfg(feature = "tpm")]
    struct Swtpm {
        process: std::process::Child,
        _state: tempfile::TempDir,
    }

    #[cfg(feature = "tpm")]
    impl Swtpm {
        /// On a free port, with the control channel on the next one.
        fn start() -> (Self, u16) {
            let bind = |port: u16| std::net::TcpListener::bind(("127.0.0.1", port));
            let port = loop {
                let free = bind(0).unwrap();
                let port = free.local_addr().unwrap().port();
                if port.checked_add(1).is_some_and(|next| bind(next).is_ok()) {
                    break port;
                }
            };
            let state = tempfile::tempdir().unwrap();
            let process = std::process::Command::new("swtpm")
                .args(["socket", "--tpm2", "--tpmstate"])
                .arg(format!("dir={}", state.path().display()))
                .args(["--server", &format!("type=tcp,port={port}")])
                .args(["--ctrl", &format!("type=tcp,port={}", port + 1)])
                .args(["--flags", "not-need-init,startup-clear"])
                .spawn()
                .expect("spawn swtpm");
            let swtpm = Self {
                process,
                _state: state,
            };
            (swtpm, port)
        }
    }

    #[cfg(feature = "tpm")]
    impl Drop for Swtpm {
        fn drop(&mut self) {
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }

    const RP_ID: &str = "example.com";

    fn cbor_request(code: u8, params: Vec<(i64, ciborium::Value)>) -> Vec<u8> {
        let params = params.into_iter().map(|(key, value)| (key.into(), value));
        let mut request = vec![code];
        ciborium::into_writer(&ciborium::Value::Map(params.collect()), &mut request).unwrap();
        request
    }

    fn cbor_map(entries: Vec<(&str, ciborium::Value)>) -> ciborium::Value {
        let entries = entries.into_iter().map(|(key, value)| (key.into(), value));
        ciborium::Value::Map(entries.collect())
    }

    /// Register a passkey that a sign-in may use without verification.
    fn register() -> Vec<u8> {
        register_with(vec![("rk", true.into())])
    }

    fn register_with(options: Vec<(&str, ciborium::Value)>) -> Vec<u8> {
        let algorithm = cbor_map(vec![("alg", (-7).into()), ("type", "public-key".into())]);
        let user = cbor_map(vec![("id", vec![7u8; 16].into()), ("name", "me".into())]);
        cbor_request(
            0x01,
            vec![
                (1, vec![1u8; 32].into()),
                (2, cbor_map(vec![("id", RP_ID.into())])),
                (3, user),
                (4, ciborium::Value::Array(vec![algorithm])),
                (6, cbor_map(vec![("credProtect", 1.into())])),
                (7, cbor_map(options)),
            ],
        )
    }

    /// Sign in with whatever passkey is stored for the site.
    fn sign_in(verify: bool, token: Option<[u8; 32]>) -> Vec<u8> {
        let mut params = vec![(1, RP_ID.into()), (2, vec![1u8; 32].into())];
        if verify {
            params.push((5, cbor_map(vec![("uv", true.into())])));
        }
        if let Some(token) = token {
            params.push((6, platform::authenticate(&token, &[1; 32]).into()));
            params.push((7, 2.into()));
        }
        cbor_request(0x02, params)
    }

    /// A service over a store with the passkeys `ids` of the site, of which `unreadable` cannot be opened.
    fn damaged(
        ids: &[u8],
        unreadable: &[u8],
        answers: usize,
    ) -> (AuthenticatorService<Damaged, LocalPinStorage>, Accepting) {
        damaged_with(ids, unreadable, answers, SecurityConfig::default())
    }

    fn damaged_with(
        ids: &[u8],
        unreadable: &[u8],
        answers: usize,
        security: SecurityConfig,
    ) -> (AuthenticatorService<Damaged, LocalPinStorage>, Accepting) {
        let mut store = Damaged::with(ids, unreadable);
        for credential in &mut store.stored {
            credential.rp.id = RP_ID.into();
        }
        store.answers = answers;
        let service = AuthenticatorService::with_pin_storage(
            store,
            None::<Arc<Mutex<LocalPinStorage>>>,
            security,
            PinConfig::default(),
        )
        .unwrap();
        let prompts = Accepting::default();
        service.set_prompts(prompts.clone());
        (service, prompts)
    }

    /// `request` with a list of credential IDs, allowed or excluded.
    fn naming(request: &[u8], key: i64, ids: &[u8]) -> Vec<u8> {
        let ciborium::Value::Map(mut params) = ciborium::from_reader(&request[1..]).unwrap() else {
            panic!("not a map");
        };
        let ids = ids.iter().map(|id| {
            cbor_map(vec![
                ("id", vec![*id; 4].into()),
                ("type", "public-key".into()),
            ])
        });
        params.push((key.into(), ciborium::Value::Array(ids.collect())));
        params.sort_by_key(|(key, _)| key.as_integer().map(i128::from));
        let mut changed = vec![request[0]];
        ciborium::into_writer(&ciborium::Value::Map(params), &mut changed).unwrap();
        changed
    }

    const ALLOWED: i64 = 3;
    const EXCLUDED: i64 = 5;

    #[test]
    fn a_sign_in_goes_past_a_passkey_that_cannot_be_opened() {
        let used = |response: &[u8], id: u8| {
            assert_eq!(response[0], 0x00, "{response:02x?}");
            assert!(
                response
                    .windows(5)
                    .any(|part| part == [0x44, id, id, id, id])
            );
        };
        let any = sign_in(false, None);
        let told = |prompts: &Accepting| std::mem::take(&mut *prompts.told.lock().unwrap());
        for ids in BOTH_ORDERS {
            let (mut service, prompts) = damaged(ids, &[1], usize::MAX);
            used(&answer(&mut service, &any), 2);
            used(&answer(&mut service, &naming(&any, ALLOWED, &[1, 2])), 2);
            used(&answer(&mut service, &naming(&any, ALLOWED, &[2, 1])), 2);

            assert!(told(&prompts).is_empty());

            // Named by its ID: no other one is used, and it is not "no passkey".
            let delete = |id: &str| format!("passless client delete {id}");
            for sees in [&[1][..], &[1, 9], &[9, 1]] {
                let one = naming(&any, ALLOWED, sees);
                assert_eq!(answer(&mut service, &one), DENIED);
                let told = told(&prompts);
                assert_eq!(told.len(), 1);
                assert_eq!(told[0].0, format!("No sign-in to {RP_ID}"));
                assert!(told[0].1.contains(&delete("01010101")), "{told:?}");
            }
            let (mut service, prompts) = damaged(ids, &[1, 2], usize::MAX);
            assert_eq!(answer(&mut service, &any), DENIED);
            let told = told(&prompts);
            assert!(told[0].1.contains("passless client delete 0"), "{told:?}");

            let missing = [StatusCode::NoCredentials as u8];
            let unknown = naming(&any, ALLOWED, &[3]);
            assert_eq!(answer(&mut service, &unknown), missing);
        }
        let (mut service, _) = damaged(&[], &[], usize::MAX);
        let missing = [StatusCode::NoCredentials as u8];
        assert_eq!(answer(&mut service, &any), missing);
        for answers in [0, 1] {
            let (mut service, prompts) = damaged(&[1, 2], &[], answers);
            assert_eq!(answer(&mut service, &any), DENIED);
            let told = told(&prompts);
            assert!(told[0].1.contains("store cannot be read"), "{told:?}");
        }
    }

    /// The answer ends the request for the user's other security keys too.
    #[test]
    fn a_refusal_waits_for_the_user_and_for_a_cancel() {
        let without_uv = || SecurityConfig {
            always_uv: false,
            ..SecurityConfig::default()
        };
        let damaged_one = naming(&sign_in(false, None), ALLOWED, &[1]);
        for (unreadable, answers) in [(&[1][..], usize::MAX), (&[][..], 0)] {
            let (mut service, prompts) = damaged_with(&[1, 2], unreadable, answers, without_uv());
            assert_eq!(answer(&mut service, &damaged_one), DENIED);
            let limit = without_uv().notification_timeout;
            assert_eq!(*prompts.refusals.lock().unwrap(), [limit]);
            assert_eq!(*prompts.asked.lock().unwrap(), 0);

            let cancelled = service.cancelled();
            let (cancels, store) = (Arc::clone(&cancelled), service.storage.clone());
            let cancel: Meanwhile = Box::new(move || {
                assert!(store.try_lock().is_ok(), "the store is free meanwhile");
                cancels.store(true, Ordering::Relaxed);
            });
            *prompts.meanwhile.lock().unwrap() = Some(cancel);
            let is_cancelled = [StatusCode::KeepaliveCancel as u8];
            assert_eq!(answer(&mut service, &damaged_one), is_cancelled);
            assert_eq!(prompts.refusals.lock().unwrap().len(), 2);
        }

        // Another passkey is used without it.
        let (mut service, prompts) = damaged_with(&[1, 2], &[1], usize::MAX, without_uv());
        let other = naming(&sign_in(false, None), ALLOWED, &[2]);
        assert_eq!(answer(&mut service, &other)[0], 0);
        assert!(prompts.refusals.lock().unwrap().is_empty());
    }

    /// Presence, verification, verification for a token, and the question before a deletion.
    #[test]
    fn a_cancelled_question_ends_the_request_as_cancelled() {
        const CANCELLED: u8 = StatusCode::KeepaliveCancel as u8;
        for (always_uv, damage, request) in [
            (false, &[][..], register()),
            (false, &[], sign_in(false, None)),
            (true, &[], register()),
            (true, &[], sign_in(false, None)),
            // Nothing is told about the damaged one, as nobody waits for the answer.
            (true, &[1], naming(&register(), EXCLUDED, &[1])),
            (true, &[1], naming(&sign_in(false, None), ALLOWED, &[1])),
        ] {
            let security = SecurityConfig {
                always_uv,
                ..SecurityConfig::default()
            };
            let (mut service, prompts) = damaged_with(&[1, 2], damage, usize::MAX, security);
            let cancelled = service.cancelled();
            let cancels = Arc::clone(&cancelled);
            let cancel: Meanwhile = Box::new(move || cancels.store(true, Ordering::Relaxed));
            *prompts.meanwhile.lock().unwrap() = Some(cancel);
            assert_eq!(answer(&mut service, &request), [CANCELLED]);
            assert_eq!(*prompts.asked.lock().unwrap(), 1);
            assert!(prompts.told.lock().unwrap().is_empty());
            let stored = lock_shared_storage(&service.storage).count_credentials();
            assert_eq!(stored, 2);

            // The next request is a new one.
            cancelled.store(false, Ordering::Relaxed);
            *prompts.meanwhile.lock().unwrap() = None;
            if damage.is_empty() {
                assert_eq!(answer(&mut service, &request)[0], 0x00);
            }
        }

        // The deletion of a damaged passkey.
        let (mut damaged_one, prompts) = damaged(&[1, 2], &[1], usize::MAX);
        assert_eq!(platform::set_pin(&mut damaged_one, "1234"), 0x00);
        let token = platform::pin_token(&mut damaged_one, "1234", 0x04, None).unwrap();
        let cancels = damaged_one.cancelled();
        let cancel: Meanwhile = Box::new(move || cancels.store(true, Ordering::Relaxed));
        *prompts.meanwhile.lock().unwrap() = Some(cancel);
        let deletion = delete_request(1, &token);
        assert_eq!(answer(&mut damaged_one, &deletion), [CANCELLED]);
        let stored = lock_shared_storage(&damaged_one.storage).count_credentials();
        assert_eq!(stored, 2);

        let dir = tempfile::tempdir().unwrap();
        let (mut service, prompts) = service(dir.path());
        let cancels = service.cancelled();
        let cancel: Meanwhile = Box::new(move || cancels.store(true, Ordering::Relaxed));
        *prompts.meanwhile.lock().unwrap() = Some(cancel);
        let retries = service.authenticator.uv_retries().unwrap();
        let token = platform::token(&mut service, 2, platform::Way::BuiltInUv, 0x02, Some(RP_ID));
        assert_eq!(token, Err(CANCELLED));
        assert_eq!(service.authenticator.uv_retries().unwrap(), retries);
    }

    /// The user was faster than the cancel. What was done is told, and what failed shows nothing more.
    #[test]
    fn a_cancel_after_the_answer_takes_nothing_back() {
        for always_uv in [true, false] {
            let security = || SecurityConfig {
                always_uv,
                ..SecurityConfig::default()
            };
            for (request, stored) in [(register(), 3), (sign_in(false, None), 2)] {
                let (mut service, prompts) = damaged_with(&[1, 2], &[], usize::MAX, security());
                prompts.cancel_after_yes(service.cancelled());
                assert_eq!(answer(&mut service, &request)[0], 0x00);
                assert!(service.asking.is_cancelled());
                let count = lock_shared_storage(&service.storage).count_credentials();
                assert_eq!(count, stored);
            }

            let (mut service, prompts) = damaged_with(&[1, 2], &[1], usize::MAX, security());
            prompts.cancel_after_yes(service.cancelled());
            let excluded = [StatusCode::CredentialExcluded as u8];
            let damaged_one = naming(&register(), EXCLUDED, &[1]);
            assert_eq!(answer(&mut service, &damaged_one), excluded);
            assert!(prompts.told.lock().unwrap().is_empty());
            assert!(prompts.refusals.lock().unwrap().is_empty());
        }
    }

    /// The other passkeys are gone then, so the client must not read that nothing was done.
    #[test]
    fn a_reset_that_fails_after_a_yes_does_not_end_as_cancelled() {
        let security = SecurityConfig::default();
        let (mut service, prompts) = damaged_with(&[1, 2], &[1], usize::MAX, security);
        prompts.cancel_after_yes(service.cancelled());
        let failed = answer(&mut service, &[CMD_RESET]);
        assert_eq!(failed, [StatusCode::IntegrityFailure as u8]);
        assert!(service.asking.is_cancelled());
        let stored = lock_shared_storage(&service.storage).count_credentials();
        assert!(stored < 2, "{stored}");
    }

    /// Such a question, about a damaged passkey, comes after a part of the reset.
    #[test]
    fn only_the_first_question_of_a_request_can_end_it_as_cancelled() {
        let (yes, closed) = (NotificationResult::Accepted, NotificationResult::Dismissed);
        for (answers, is_withdrawn) in [
            (&[closed, closed][..], Some(true)),
            (&[yes, closed], Some(false)),
            (&[yes], Some(false)),
            (&[], None),
        ] {
            let asking = Asking::on_desktop();
            asking.cancelled.store(true, Ordering::Relaxed);
            for answer in answers {
                asking.note(&Ok(*answer));
            }
            assert_eq!(*asking.withdrawn(), is_withdrawn, "{answers:?}");
        }
        let asking = Asking::on_desktop();
        asking.note(&Ok(closed));
        assert_eq!(*asking.withdrawn(), Some(false), "nobody cancelled");
    }

    /// With these settings nothing is asked for them, so no question could stop them.
    #[test]
    fn a_request_that_was_cancelled_while_it_waited_does_nothing() {
        let security = SecurityConfig {
            always_uv: false,
            user_verification_registration: false,
            user_verification_authentication: false,
            ..SecurityConfig::default()
        };
        let (mut service, prompts) = damaged_with(&[1, 2], &[], usize::MAX, security);
        let cancelled = service.cancelled();
        let register = register_with(vec![]);
        for request in [&register, &sign_in(false, None), &vec![CMD_RESET]] {
            cancelled.store(true, Ordering::Relaxed);
            let is_cancelled = [StatusCode::KeepaliveCancel as u8];
            assert_eq!(answer(&mut service, request), is_cancelled);
            let stored = lock_shared_storage(&service.storage).count_credentials();
            assert_eq!((stored, *prompts.asked.lock().unwrap()), (2, 0));
        }
        // The next one is a new one, and nothing is asked.
        cancelled.store(false, Ordering::Relaxed);
        assert_eq!(answer(&mut service, &register)[0], 0x00);
        let stored = lock_shared_storage(&service.storage).count_credentials();
        assert_eq!((stored, *prompts.asked.lock().unwrap()), (3, 0));
    }

    #[test]
    fn a_yes_after_a_cancel_sets_no_pin() {
        let dir = tempfile::tempdir().unwrap();
        let (mut service, prompts) = service(dir.path());
        prompts.cancel_after_yes(service.cancelled());
        assert_eq!(platform::set_pin(&mut service, "4321"), 0x2d);
        assert_eq!(*prompts.asked.lock().unwrap(), 1);

        // Only the first PIN can be set without another one.
        *prompts.after_yes.lock().unwrap() = None;
        service.cancelled().store(false, Ordering::Relaxed);
        assert_eq!(platform::set_pin(&mut service, "4321"), 0x00);
    }

    /// They chose this authenticator then, and have nothing more to answer.
    #[test]
    fn a_user_who_was_asked_is_not_asked_to_close_a_refusal() {
        let excluded = [StatusCode::CredentialExcluded as u8];
        for always_uv in [true, false] {
            let requests = [
                (naming(&register(), EXCLUDED, &[1]), &excluded[..]),
                (naming(&sign_in(false, None), ALLOWED, &[1]), DENIED),
            ];
            // Without verification, a sign-in without a passkey asks nothing.
            for (request, refused) in requests.into_iter().take(1 + usize::from(always_uv)) {
                let security = SecurityConfig {
                    always_uv,
                    ..SecurityConfig::default()
                };
                let (mut service, prompts) = damaged_with(&[1, 2], &[1], usize::MAX, security);
                assert_eq!(answer(&mut service, &request), refused);
                assert_eq!(*prompts.asked.lock().unwrap(), 1);
                assert_eq!(prompts.told.lock().unwrap().len(), 1);
                assert!(prompts.refusals.lock().unwrap().is_empty());
            }
        }

        // They entered the PIN, or accepted the verification, for a token before the request.
        for way in [platform::Way::Pin("1234"), platform::Way::BuiltInUv] {
            for always_uv in [true, false] {
                let security = SecurityConfig {
                    always_uv,
                    ..SecurityConfig::default()
                };
                let (mut service, prompts) = damaged_with(&[1, 2], &[1], usize::MAX, security);
                if let platform::Way::Pin(pin) = way {
                    assert_eq!(platform::set_pin(&mut service, pin), 0x00);
                }
                let token = platform::token(&mut service, 2, way, 0x02, Some(RP_ID)).unwrap();
                let request = naming(&sign_in(false, Some(token)), ALLOWED, &[1]);
                assert_eq!(answer(&mut service, &request), DENIED);
                assert_eq!(prompts.told.lock().unwrap().len(), 1);
                assert!(prompts.refusals.lock().unwrap().is_empty());
            }
        }
    }

    /// Browsers ask so for the credentials of a list, and ssh-keygen without one, before the request that
    /// asks the user.
    #[test]
    fn a_silent_request_shows_nothing_and_does_not_wait() {
        let silent = |verify: bool| {
            let mut options = vec![("up", false.into())];
            if verify {
                options.push(("uv", true.into()));
            }
            let params = vec![(1, RP_ID.into()), (2, vec![1u8; 32].into())];
            let options = (5, cbor_map(options));
            cbor_request(0x02, [params, vec![options]].concat())
        };
        for ids in BOTH_ORDERS {
            // One that cannot be opened, all, and a store that is down.
            for (unreadable, answers) in [
                (&[1][..], usize::MAX),
                (&[1, 2][..], usize::MAX),
                (&[][..], 0),
            ] {
                for verify in [false, true] {
                    let lookup = silent(verify);
                    let named = [&[1][..], &[9], &[1, 9], &[1, 2]];
                    let named = named.map(|ids| naming(&lookup, ALLOWED, ids));
                    for request in std::iter::once(lookup).chain(named) {
                        let (mut service, prompts) = damaged(ids, unreadable, answers);
                        answer(&mut service, &request);
                        assert!(prompts.told.lock().unwrap().is_empty(), "{request:02x?}");
                        assert!(prompts.refusals.lock().unwrap().is_empty());
                    }
                }
            }
        }
    }

    /// Each question can take until the timeout of the store.
    #[test]
    fn a_store_that_is_down_is_asked_once() {
        let down = |request: Vec<u8>| {
            let (mut service, _) = damaged(&[1, 2], &[], 0);
            assert_eq!(answer(&mut service, &request), DENIED);
            let reads = Arc::clone(&lock_shared_storage(&service.storage).reads);
            assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 1);
        };
        down(naming(&sign_in(false, None), ALLOWED, &[1, 2, 3, 4]));
        down(naming(&register(), EXCLUDED, &[1, 2, 3, 4]));
    }

    #[test]
    fn a_site_that_cannot_be_listed_does_not_look_free() {
        for (unlisted, closed) in [(RP_ID, true), ("other.example", false)] {
            for request in [
                naming(&sign_in(false, None), ALLOWED, &[9]),
                sign_in(false, None),
                naming(&register(), EXCLUDED, &[9]),
            ] {
                let (mut service, _) = damaged(&[], &[], usize::MAX);
                lock_shared_storage(&service.storage).unlisted = vec![unlisted.into()];
                let response = answer(&mut service, &request);
                assert_eq!(response == DENIED, closed, "{response:02x?}");
            }
        }
    }

    /// Firefox asks for each excluded passkey with a silent sign-in, and registers without a list.
    #[test]
    fn a_probe_that_reads_nothing_counts_for_the_request_after_it() {
        let probe = |site: &str, ids: &[u8]| {
            let options = cbor_map(vec![("up", false.into())]);
            let params = vec![(1, site.into()), (2, vec![1u8; 32].into()), (5, options)];
            naming(&cbor_request(0x02, params), ALLOWED, ids)
        };
        let registers = |service: &mut AuthenticatorService<Damaged, LocalPinStorage>| {
            let before = lock_shared_storage(&service.storage).count_credentials();
            let response = answer(service, &register());
            let after = lock_shared_storage(&service.storage).count_credentials();
            assert_eq!(after > before, response[0] == 0, "{response:02x?}");
            response
        };
        let cannot_open = [StatusCode::IntegrityFailure as u8];
        let excluded = [StatusCode::CredentialExcluded as u8];
        let missing = [StatusCode::NoCredentials as u8];
        for ids in BOTH_ORDERS {
            let (mut service, prompts) = damaged(ids, &[1], usize::MAX);
            assert_eq!(answer(&mut service, &probe(RP_ID, &[1])), cannot_open);
            // The rest of the list, and what comes between the two.
            assert_eq!(answer(&mut service, &probe(RP_ID, &[9])), missing);
            assert_eq!(answer(&mut service, GET_INFO)[0], 0);
            assert!(prompts.told.lock().unwrap().is_empty());
            assert_eq!(registers(&mut service), excluded);
            assert_eq!(prompts.told.lock().unwrap().len(), 1);
            // It counts once.
            assert_eq!(registers(&mut service)[0], 0);

            // Not for another site, nor after a sign-in, nor after a while.
            answer(&mut service, &probe(RP_ID, &[1]));
            answer(&mut service, &probe("other.example", &[9]));
            assert_eq!(registers(&mut service)[0], 0);
            answer(&mut service, &probe(RP_ID, &[1]));
            assert_eq!(answer(&mut service, &sign_in(false, None))[0], 0);
            assert_eq!(registers(&mut service)[0], 0);
            answer(&mut service, &probe(RP_ID, &[1]));
            service.probed.as_mut().unwrap().at -= Probed::COUNTS;
            assert_eq!(registers(&mut service)[0], 0);
            assert_eq!(prompts.told.lock().unwrap().len(), 1);
        }

        let (mut service, prompts) = damaged(&[1, 2], &[], 0);
        assert_eq!(answer(&mut service, &probe(RP_ID, &[1])), REFUSED);
        assert_eq!(registers(&mut service), DENIED);
        assert_eq!(prompts.told.lock().unwrap().len(), 1);

        // After a sign-in that found nothing it asks for a touch, with a registration for its own site.
        let (mut service, prompts) = damaged(&[1, 2], &[1], usize::MAX);
        lock_shared_storage(&service.storage).stored[0].rp.id = "login.example".into();
        answer(&mut service, &probe("login.example", &[1]));
        assert_eq!(registers(&mut service)[0], 0);
        let told = prompts.told.lock().unwrap().clone();
        assert_eq!(told.len(), 1);
        assert_eq!(told[0].0, "No sign-in to login.example");
        assert!(prompts.refusals.lock().unwrap().is_empty());
    }

    /// ssh-keygen asks so for a key of the same user, before it makes one that stays on the authenticator.
    #[test]
    fn a_silent_question_without_names_does_not_block_a_registration() {
        let options = cbor_map(vec![("up", false.into())]);
        let params = vec![(1, RP_ID.into()), (2, vec![1u8; 32].into()), (5, options)];
        let lookup = cbor_request(0x02, params);
        let missing = [StatusCode::NoCredentials as u8];
        for ids in BOTH_ORDERS {
            let (mut service, _) = damaged(ids, &[1], usize::MAX);
            assert_eq!(answer(&mut service, &lookup)[0], 0);
            assert_eq!(answer(&mut service, &register())[0], 0);

            let (mut service, _) = damaged(ids, &[1, 2], usize::MAX);
            assert_eq!(answer(&mut service, &lookup), missing);
            assert_eq!(answer(&mut service, &register())[0], 0);

            // What a probe with names found still counts.
            let (mut service, _) = damaged(ids, &[1], usize::MAX);
            answer(&mut service, &naming(&lookup, ALLOWED, &[1]));
            answer(&mut service, &lookup);
            let excluded = [StatusCode::CredentialExcluded as u8];
            assert_eq!(answer(&mut service, &register()), excluded);
        }
        let (mut service, _) = damaged(&[1, 2], &[], 0);
        assert_eq!(answer(&mut service, &lookup), REFUSED);
    }

    /// soft-fido2 removes the PIN first, so the reset cannot stop there.
    #[test]
    fn a_reset_goes_past_a_site_that_cannot_be_listed() {
        let (mut service, _) = damaged(&[1, 2], &[], usize::MAX);
        lock_shared_storage(&service.storage).unlisted = vec!["a.example".into()];
        assert_eq!(answer(&mut service, RESET), REFUSED);
        assert_eq!(lock_shared_storage(&service.storage).count_credentials(), 0);
    }

    /// To delete the credential `id`, by the credential management of CTAP.
    fn delete_request(id: u8, token: &[u8; 32]) -> Vec<u8> {
        let id = cbor_map(vec![
            ("id", vec![id; 4].into()),
            ("type", "public-key".into()),
        ]);
        let params = ciborium::Value::Map(vec![(2.into(), id)]);
        let mut signed = vec![0x06];
        ciborium::into_writer(&params, &mut signed).unwrap();
        let param = platform::authenticate(token, &signed);
        let request = [(1, 6.into()), (2, params), (3, 2.into()), (4, param.into())];
        cbor_request(0x0a, request.into())
    }

    #[test]
    fn a_passkey_that_cannot_be_opened_can_be_deleted() {
        const CREDENTIAL_MANAGEMENT: u8 = 0x04;
        let delete = delete_request;
        for ids in BOTH_ORDERS {
            let (mut service, prompts) = damaged(ids, &[1], usize::MAX);
            let stored = |service: &AuthenticatorService<Damaged, LocalPinStorage>| {
                lock_shared_storage(&service.storage).count_credentials()
            };
            assert_eq!(platform::set_pin(&mut service, "1234"), 0x00);
            let asked = prompts.changes.lock().unwrap().pop().unwrap();
            assert_eq!(asked.0, FIRST_PIN_TITLE);

            assert_ne!(answer(&mut service, &delete(1, &[0; 32]))[0], 0);
            let permitted = |service: &mut _, site| {
                platform::pin_token(service, "1234", CREDENTIAL_MANAGEMENT, site).unwrap()
            };
            let token = permitted(&mut service, Some("other.example"));
            assert_ne!(answer(&mut service, &delete(1, &token))[0], 0);
            assert!(prompts.changes.lock().unwrap().is_empty());
            *prompts.refuses_changes.lock().unwrap() = true;
            let token = permitted(&mut service, None);
            assert_eq!(answer(&mut service, &delete(1, &token)), DENIED);
            assert_eq!(stored(&service), 2);

            *prompts.refuses_changes.lock().unwrap() = false;
            let is_synced = ids[0] == 1;
            let git = match is_synced {
                true => GitCopies::Pushed,
                false => GitCopies::None,
            };
            lock_shared_storage(&service.storage).copies = OtherCopies { is_synced, git };
            let token = permitted(&mut service, None);
            assert_eq!(answer(&mut service, &delete(1, &token))[0], 0);
            assert_eq!(stored(&service), 1);
            let asked = prompts.changes.lock().unwrap().pop().unwrap();
            assert_eq!(asked.0, format!("Delete the passkey for {RP_ID}?"));
            let names_copy = |text: &str| text.contains("passless sync now --confirm");
            assert_eq!(names_copy(&asked.1), is_synced, "{asked:?}");
            let names_git = asked
                .1
                .contains("Git also deletes it from your other computers");
            assert_eq!(names_git, is_synced, "{asked:?}");
            let told = prompts.told.lock().unwrap().clone();
            assert_eq!(told.iter().any(|told| names_copy(&told.1)), is_synced);

            // One that can be opened needs no other question, as before.
            prompts.changes.lock().unwrap().clear();
            let token = permitted(&mut service, None);
            let missing = StatusCode::NoCredentials as u8;
            assert_eq!(answer(&mut service, &delete(1, &token))[0], missing);
        }

        let (mut service, _) = damaged(&[1], &[], 0);
        assert_eq!(platform::set_pin(&mut service, "1234"), 0x00);
        let token = platform::pin_token(&mut service, "1234", CREDENTIAL_MANAGEMENT, None).unwrap();
        assert_eq!(answer(&mut service, &delete(1, &token)), REFUSED);
    }

    /// It opens again with the setting it was made with.
    #[test]
    fn a_passkey_made_for_another_setup_is_not_offered_for_deletion() {
        const CREDENTIAL_MANAGEMENT: u8 = 0x04;
        const REASON: &str = "was made for the portable TPM";
        for ids in BOTH_ORDERS {
            let (mut service, prompts) = damaged(ids, &[1], usize::MAX);
            lock_shared_storage(&service.storage).keep = Some(REASON);
            assert_eq!(platform::set_pin(&mut service, "1234"), 0x00);
            // The question before the first PIN.
            prompts.changes.lock().unwrap().clear();
            let told = || prompts.told.lock().unwrap().pop().unwrap();
            let is_kept = |(_, text): (String, String)| {
                assert!(text.contains(REASON), "{text}");
                assert!(!text.contains("client delete"), "{text}");
            };
            let excluded = [StatusCode::CredentialExcluded as u8];
            for (request, refused) in [
                (naming(&sign_in(false, None), ALLOWED, &[1]), DENIED),
                (naming(&register(), EXCLUDED, &[1]), &excluded[..]),
            ] {
                assert_eq!(answer(&mut service, &request), refused);
                is_kept(told());
            }

            let token = platform::pin_token(&mut service, "1234", CREDENTIAL_MANAGEMENT, None);
            let request = delete_request(1, &token.unwrap());
            let refused = [MADE_FOR_ANOTHER_SETUP as u8];
            assert_eq!(answer(&mut service, &request), refused);
            assert_eq!(lock_shared_storage(&service.storage).count_credentials(), 2);
            assert!(prompts.changes.lock().unwrap().is_empty());
            is_kept(told());

            // One that opens is deleted as before.
            let token = platform::pin_token(&mut service, "1234", CREDENTIAL_MANAGEMENT, None);
            let request = delete_request(2, &token.unwrap());
            assert_eq!(answer(&mut service, &request)[0], 0);
        }
    }

    #[test]
    fn an_excluded_passkey_that_cannot_be_opened_keeps_the_account() {
        let stored = |service: &AuthenticatorService<Damaged, LocalPinStorage>| {
            lock_shared_storage(&service.storage).count_credentials()
        };
        for ids in BOTH_ORDERS {
            for excluded in [&[1][..], &[1, 9], &[9, 1]] {
                let (mut service, prompts) = damaged(ids, &[1], usize::MAX);
                let request = naming(&register(), EXCLUDED, excluded);
                assert_eq!(
                    answer(&mut service, &request),
                    [StatusCode::CredentialExcluded as u8]
                );
                assert_eq!(stored(&service), 2);
                let told = prompts.told.lock().unwrap().clone();
                assert_eq!(told.len(), 1);
                assert!(told[0].0.contains(RP_ID), "{told:?}");
                assert!(told[0].1.contains("cannot be opened"), "{told:?}");

                // The next request does not inherit it.
                assert_eq!(answer(&mut service, &register())[0], 0x00);
                assert_eq!(stored(&service), 3);
            }
        }
        // One of another site is not told, as if it could be opened.
        let (mut service, _) = damaged(&[1, 2], &[1], usize::MAX);
        lock_shared_storage(&service.storage).stored[0].rp.id = "other.example".into();
        let request = naming(&register(), EXCLUDED, &[1]);
        assert_eq!(answer(&mut service, &request)[0], 0x00);

        let (mut service, prompts) = damaged(&[1, 2], &[], 0);
        let request = naming(&register(), EXCLUDED, &[9]);
        assert_eq!(answer(&mut service, &request), DENIED);
        assert_eq!(stored(&service), 2);
        let told = prompts.told.lock().unwrap().clone();
        assert!(told[0].1.contains("store cannot be read"), "{told:?}");
    }

    /// The table in docs/PIN.md.
    #[test]
    fn what_a_pin_is_asked_for() {
        for enforcement in [
            PinEnforcement::Never,
            PinEnforcement::Optional,
            PinEnforcement::Required,
        ] {
            for always_uv in [true, false] {
                let dir = tempfile::tempdir().unwrap();
                let mut service = AuthenticatorService::with_pin_storage(
                    LocalStorageAdapter::new(dir.path().to_path_buf()).unwrap(),
                    Some(Arc::new(Mutex::new(LocalPinStorage::new(
                        dir.path().to_path_buf(),
                    )))),
                    SecurityConfig {
                        always_uv,
                        ..SecurityConfig::default()
                    },
                    PinConfig {
                        enforcement,
                        ..PinConfig::default()
                    },
                )
                .unwrap();
                service.set_prompts(Accepting::default());
                let context = format!("{enforcement:?}, always_uv={always_uv}");

                // Without a PIN a click is enough, also to verify.
                assert_eq!(answer(&mut service, &register())[0], 0x00, "{context}");
                for verify in [false, true] {
                    let response = answer(&mut service, &sign_in(verify, None));
                    assert_eq!(response[0], 0x00, "{context}");
                }

                // With one, only where nobody asks to verify, and never when it is required.
                assert_eq!(platform::set_pin(&mut service, "1234"), 0x00);
                let click = !always_uv && enforcement != PinEnforcement::Required;
                for (request, click) in [
                    (sign_in(false, None), click),
                    (sign_in(true, None), false),
                    (register_with(Vec::new()), click),
                    (register_with(vec![("rk", true.into())]), false),
                    (register_with(vec![("uv", true.into())]), false),
                ] {
                    let response = answer(&mut service, &request);
                    assert_eq!(response[0] == 0x00, click, "{context}: {request:02x?}");
                }
                // Platforms are told: alwaysUv in the options of getInfo.
                let info = answer(&mut service, GET_INFO);
                let told = [b"\x68alwaysUv".as_slice(), &[0xf4 + u8::from(!click)]].concat();
                assert!(
                    info.windows(told.len()).any(|part| part == told),
                    "{context}"
                );

                let token = platform::pin_token(&mut service, "1234", 0x02, Some(RP_ID)).unwrap();
                let response = answer(&mut service, &sign_in(false, Some(token)));
                assert_eq!(response[0], 0x00, "{context}");
            }
        }
    }

    #[test]
    fn the_configured_minimum_length_counts() {
        let dir = tempfile::tempdir().unwrap();
        with_pin(dir.path(), 8);
        let stored = || LocalPinStorage::new(dir.path().to_path_buf()).load_pin_state();
        let mut service = AuthenticatorService::with_pin_storage(
            LocalStorageAdapter::new(dir.path().to_path_buf()).unwrap(),
            Some(Arc::new(Mutex::new(LocalPinStorage::new(
                dir.path().to_path_buf(),
            )))),
            SecurityConfig::default(),
            PinConfig {
                min_length: 6,
                ..PinConfig::default()
            },
        )
        .unwrap();
        service.set_prompts(Accepting::default());

        // A shorter one from before goes on working.
        assert_eq!(use_pin(&mut service, "9999"), Ok(()));
        assert_eq!(answer(&mut service, RESET), [0x00]);
        for (pin, status) in [
            ("12345", StatusCode::PinPolicyViolation as u8),
            ("123456", 0),
        ] {
            assert_eq!(platform::set_pin(&mut service, pin), status, "{pin}");
        }
        assert_eq!(use_pin(&mut service, "123456"), Ok(()));
        assert_eq!(stored().unwrap().min_pin_length, 4, "not stored");
    }

    /// Runs `test` with an auto-lock of a few seconds. It returns false when that was over before the test
    /// could see the lock, because the machine was busy, and then runs again with a longer one.
    fn with_an_auto_lock(test: impl Fn(u32) -> bool) {
        assert!([2, 20, 200].into_iter().any(test), "never seen in time");
    }

    /// Whether the PIN is blocked by an auto-lock of `seconds` that started after `before`. It may only be
    /// over when its time is.
    fn is_locked<S: CredentialStorage + 'static, P: PinStorage + 'static>(
        service: &mut AuthenticatorService<S, P>,
        pin: &str,
        before: Instant,
        seconds: u32,
    ) -> bool {
        if use_pin(service, pin) == Err(StatusCode::PinBlocked as u8) {
            return true;
        }
        // The end is in whole milliseconds, rounded down.
        let passed = before.elapsed() + Duration::from_millis(1);
        assert!(passed >= Duration::from_secs(seconds.into()), "{passed:?}");
        false
    }

    /// Until an auto-lock of `seconds` that has started is over.
    fn wait_for_the_end(seconds: u32) {
        std::thread::sleep(Duration::from_secs(seconds.into()) + Duration::from_millis(100));
    }

    /// Blocked without `pin.auto_lock_timeout`, which is set now. The wait starts with Passless.
    #[test]
    fn the_auto_lock_also_ends_an_older_block() {
        let ends = |writable: bool, seconds: u32| {
            let storage = Breakable::new(PinState {
                retries: 0,
                ..pin_state("9999")
            });
            *storage.writable.lock().unwrap() = writable;
            let dir = tempfile::tempdir().unwrap();
            let before = Instant::now();
            let mut service = AuthenticatorService::with_pin_storage(
                LocalStorageAdapter::new(dir.path().to_path_buf()).unwrap(),
                Some(Arc::new(Mutex::new(storage.clone()))),
                SecurityConfig::default(),
                PinConfig {
                    auto_lock_timeout: seconds,
                    ..PinConfig::default()
                },
            )
            .unwrap();
            service.set_prompts(Accepting::default());

            if !is_locked(&mut service, "9999", before, seconds) {
                return false;
            }
            let saved = storage.state.lock().unwrap().locked_until;
            assert_eq!(saved.is_some(), writable);
            *storage.writable.lock().unwrap() = true;
            wait_for_the_end(seconds);
            assert_eq!(use_pin(&mut service, "9999"), Ok(()), "{writable}");
            true
        };
        for writable in [true, false] {
            with_an_auto_lock(|seconds| ends(writable, seconds));
        }
    }

    #[test]
    fn a_blocked_pin_works_again_after_the_auto_lock() {
        with_an_auto_lock(|seconds| {
            let dir = tempfile::tempdir().unwrap();
            let start = || {
                let service = AuthenticatorService::with_pin_storage(
                    LocalStorageAdapter::new(dir.path().to_path_buf()).unwrap(),
                    Some(Arc::new(Mutex::new(LocalPinStorage::new(
                        dir.path().to_path_buf(),
                    )))),
                    SecurityConfig::default(),
                    PinConfig {
                        max_retries: 2,
                        auto_lock_timeout: seconds,
                        ..PinConfig::default()
                    },
                )
                .unwrap();
                service.set_prompts(Accepting::default());
                service
            };
            let mut service = start();
            assert_eq!(platform::set_pin(&mut service, "1234"), 0x00);
            assert!(use_pin(&mut service, "0000").is_err());
            let before = Instant::now();
            let blocked = Err(StatusCode::PinBlocked as u8);
            assert_eq!(use_pin(&mut service, "0000"), blocked);
            drop(service);
            let mut service = start();
            // Also after a restart.
            if !is_locked(&mut service, "1234", before, seconds) {
                return false;
            }
            wait_for_the_end(seconds);
            assert_eq!(pin_retries(&mut service), 2);
            assert_eq!(use_pin(&mut service, "1234"), Ok(()));
            true
        });
    }

    /// The steps for a blocked or forgotten PIN in docs/PIN.md: remove `files`, the first of which
    /// has the PIN.
    fn a_blocked_pin_is_removed_with_its_files<
        S: CredentialStorage + 'static,
        P: PinStorage + 'static,
    >(
        credentials: impl Fn() -> S,
        pin_storage: impl Fn() -> P,
        files: &[std::path::PathBuf],
    ) {
        let start = || {
            let service = AuthenticatorService::with_pin_storage(
                credentials(),
                Some(Arc::new(Mutex::new(pin_storage()))),
                SecurityConfig::default(),
                PinConfig::default(),
            )
            .unwrap();
            service.set_prompts(Accepting::default());
            service
        };
        let mut service = start();
        assert_eq!(answer(&mut service, &register())[0], 0x00);
        assert_eq!(platform::set_pin(&mut service, "1234"), 0x00);
        for attempt in 1..=8 {
            let expected = match attempt {
                8 => StatusCode::PinBlocked,
                3 | 6 => StatusCode::PinAuthBlocked,
                _ => StatusCode::PinInvalid,
            };
            assert_eq!(use_pin(&mut service, "0000"), Err(expected as u8));
            if attempt % 3 == 0 {
                drop(service);
                service = start();
            }
        }
        let blocked = Err(StatusCode::PinBlocked as u8);
        assert_eq!(use_pin(&mut service, "1234"), blocked);
        drop(service);
        let mut service = start();
        assert_eq!(use_pin(&mut service, "1234"), blocked, "after a restart");

        // Not while Passless runs.
        fs::remove_file(&files[0]).unwrap();
        assert_eq!(answer(&mut service, GET_INFO), REFUSED);
        assert_eq!(answer(&mut service, &sign_in(false, None)), REFUSED);
        drop(service);
        for file in &files[1..] {
            fs::remove_file(file).unwrap();
        }

        let mut service = start();
        assert_eq!(options(&mut service), (false, true));
        assert_eq!(answer(&mut service, &sign_in(false, None))[0], 0x00);
        assert_eq!(platform::set_pin(&mut service, "5678"), 0x00);
        assert_ne!(answer(&mut service, &sign_in(false, None))[0], 0x00);
        let token = platform::pin_token(&mut service, "5678", 0x02, Some(RP_ID)).unwrap();
        assert_eq!(answer(&mut service, &sign_in(false, Some(token)))[0], 0x00);
        assert_eq!(pin_retries(&mut service), 8);
    }

    #[test]
    fn a_blocked_local_pin_can_be_removed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        a_blocked_pin_is_removed_with_its_files(
            || LocalStorageAdapter::new(path.clone()).unwrap(),
            || LocalPinStorage::new(path.clone()),
            &[path.join("pin_state.json")],
        );
    }

    #[cfg(feature = "tpm")]
    #[test]
    fn a_blocked_tpm_pin_can_be_removed() {
        use crate::pin_storage::TpmPinStorage;
        use crate::storage::TpmStorageAdapter;

        let (_swtpm, port) = Swtpm::start();
        let tcti = || Some(format!("swtpm:host=127.0.0.1,port={port}"));
        let dir = tempfile::Builder::new()
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = dir.path().to_path_buf();
        let started = Instant::now();
        while TpmStorageAdapter::new_with_options(path.clone(), tcti(), true).is_err() {
            assert!(started.elapsed() < Duration::from_secs(10), "swtpm");
            std::thread::sleep(Duration::from_millis(50));
        }
        a_blocked_pin_is_removed_with_its_files(
            || TpmStorageAdapter::new_with_options(path.clone(), tcti(), true).unwrap(),
            || TpmPinStorage::new(path.clone(), tcti()),
            &[path.join("pin_state.json.tpm")],
        );
    }

    #[cfg(feature = "tpm")]
    #[test]
    fn the_tpm_state_is_followed_and_reset() {
        use crate::pin_storage::TpmPinStorage;

        let (_swtpm, server) = Swtpm::start();
        let storage_in = |dir: &Path| {
            TpmPinStorage::new(
                dir.to_path_buf(),
                Some(format!("swtpm:host=127.0.0.1,port={server}")),
            )
        };
        let private_dir = || {
            tempfile::Builder::new()
                .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .tempdir()
                .unwrap()
        };
        let probe = private_dir();
        let started = Instant::now();
        while storage_in(probe.path())
            .save_pin_state(&PinState::new())
            .is_err()
        {
            assert!(started.elapsed() < Duration::from_secs(10), "swtpm");
            std::thread::sleep(Duration::from_millis(50));
        }

        let dir = private_dir();
        let path = dir.path().join("pin_state.json.tpm");
        let storage = || storage_in(dir.path());

        let (mut service, _) = service_with(dir.path(), storage());
        assert_eq!(options(&mut service), (false, true));
        assert_eq!(answer(&mut service, RESET_UV_RETRIES)[0], 0x00);
        assert!(!path.exists(), "nothing to save yet");

        // It appears, and changes.
        storage().save_pin_state(&pin_state("9999")).unwrap();
        assert_eq!(options(&mut service), (true, false));
        assert!(use_pin(&mut service, "0000").is_err());
        storage().save_pin_state(&pin_state("5555")).unwrap();
        assert_eq!(pin_retries(&mut service), 7);
        assert_eq!(use_pin(&mut service, "5555"), Ok(()));

        // It vanishes.
        let away = dir.path().join("away");
        fs::rename(&path, &away).unwrap();
        assert_eq!(answer(&mut service, GET_INFO), REFUSED);
        fs::rename(&away, &path).unwrap();
        assert_eq!(options(&mut service), (true, false));
        drop(service);

        reset_removes_the_pin(dir.path(), storage);
    }

    mod pass {
        use super::*;

        use crate::pin_storage::PassPinStorage;
        use crate::pin_storage::SerializablePinConfig;
        use crate::pin_storage::pass::tests::{gpg_that_copies, passphrase_prompts};
        use crate::storage::pass::sync::{PassGitSync, test_support};

        fn entry(state: &PinState) -> Vec<u8> {
            SerializablePinConfig::from(state).to_json_bytes().unwrap()
        }

        /// A store whose `gpg` copies, so that an entry is plain JSON.
        fn store(root: &Path) -> std::path::PathBuf {
            let store = root.join("store");
            crate::util::create_secure_dir_all(store.join("fido2")).unwrap();
            fs::write(store.join(".gpg-id"), "test@example.invalid").unwrap();
            store
        }

        fn local_only(store: &Path) -> PassPinStorage {
            gpg_that_copies(store, PassGitSync::new(store.to_path_buf(), false, false))
        }

        #[test]
        fn a_state_that_appears_changes_or_vanishes_is_followed() {
            let dir = tempfile::tempdir().unwrap();
            let store = store(dir.path());
            let path = store.join("fido2/pin_state.gpg");
            let (mut service, _) = service_with(dir.path(), local_only(&store));
            assert_eq!(options(&mut service), (false, true));

            fs::write(&path, entry(&pin_state("9999"))).unwrap();
            assert_eq!(options(&mut service), (true, false));
            assert!(use_pin(&mut service, "0000").is_err());

            fs::write(&path, entry(&pin_state("5555"))).unwrap();
            assert_eq!(pin_retries(&mut service), 7);
            assert_eq!(use_pin(&mut service, "5555"), Ok(()));

            fs::remove_file(&path).unwrap();
            assert_eq!(answer(&mut service, GET_INFO), REFUSED);
            fs::write(&path, entry(&pin_state("5555"))).unwrap();
            assert_eq!(options(&mut service), (true, false));

            drop(service);
            reset_removes_the_pin(dir.path(), || local_only(&store));
        }

        #[test]
        fn a_blocked_pin_can_be_removed() {
            let dir = tempfile::tempdir().unwrap();
            let store = store(dir.path());
            let credentials = dir.path().join("credentials");
            crate::util::create_secure_dir_all(&credentials).unwrap();
            a_blocked_pin_is_removed_with_its_files(
                || LocalStorageAdapter::new(credentials.clone()).unwrap(),
                || local_only(&store),
                &[
                    store.join("fido2/pin_state.gpg"),
                    store.join("fido2/pin_retries.local.gpg"),
                ],
            );
        }

        #[test]
        fn a_cancelled_passphrase_is_asked_for_once() {
            let dir = tempfile::tempdir().unwrap();
            let store = store(dir.path());
            let path = store.join("fido2/pin_state.gpg");
            local_only(&store)
                .save_pin_state(&pin_state("9999"))
                .unwrap();
            fs::write(store.join("locked"), "").unwrap();

            let (mut service, _) = service_with(dir.path(), local_only(&store));
            for _ in 0..3 {
                assert_eq!(answer(&mut service, GET_INFO), REFUSED);
            }
            assert_eq!(passphrase_prompts(&store), 1);

            // Unlocked: one for the PIN and one for its counters.
            fs::remove_file(store.join("locked")).unwrap();
            fs::write(&path, fs::read(&path).unwrap()).unwrap();
            for _ in 0..3 {
                assert_eq!(options(&mut service), (true, false));
            }
            assert_eq!(passphrase_prompts(&store), 3);
        }

        #[test]
        fn unreadable_counters_keep_only_those_with_a_pin_out() {
            for contents in ["", "{"] {
                let dir = tempfile::tempdir().unwrap();
                let store = store(dir.path());
                fs::write(store.join("fido2/pin_retries.local.gpg"), contents).unwrap();
                let (mut service, _) = service_with(dir.path(), local_only(&store));
                assert_eq!(options(&mut service), (false, true));

                fs::write(store.join("fido2/pin_state.gpg"), entry(&pin_state("9999"))).unwrap();
                // Known here before, and also after a restart.
                assert_eq!(answer(&mut service, GET_INFO), REFUSED);
                let (mut service, _) = service_with(dir.path(), local_only(&store));
                assert_eq!(answer(&mut service, GET_INFO), REFUSED);

                fs::remove_file(store.join("fido2/pin_retries.local.gpg")).unwrap();
                let (mut service, _) = service_with(dir.path(), local_only(&store));
                assert_eq!(options(&mut service), (true, false));
            }
        }

        /// Git makes folders that others can read, or write with umask 002. The entries are encrypted,
        /// so only the second is refused.
        #[test]
        fn a_cloned_store_works_unless_others_can_write_to_it() {
            use crate::storage::PassStorageAdapter;
            use crate::storage::pass::GpgBackend;
            use crate::storage::pass::tests::{FAKE_GPG_WRITES_OUTPUT, write_fake_gpg};

            use std::os::unix::fs::PermissionsExt;

            if !test_support::in_isolated_git_process(
                "authenticator::pin_state_tests::pass::a_cloned_store_works_unless_others_can_write_to_it",
            ) {
                return;
            }
            let dir = tempfile::tempdir().unwrap();
            let bin = dir.path().join("bin");
            fs::create_dir(&bin).unwrap();
            write_fake_gpg(
                &bin.join("gpg"),
                &format!("#!/bin/sh\n{FAKE_GPG_WRITES_OUTPUT}"),
            );
            let path = std::env::var("PATH").unwrap();
            // SAFETY: this process runs only this test.
            unsafe { std::env::set_var("PATH", format!("{}:{path}", bin.display())) };

            let (_, remote) = test_support::store_with_remote(dir.path());
            let other = test_support::clone_of(&remote, &dir.path().join("other"));
            test_support::push_file(&other, "fido2/pin_state.gpg", &entry(&pin_state("9999")));
            let site = Path::new("fido2").join(RP_ID);
            test_support::push_file(&other, site.join(".keep").to_str().unwrap(), b"");
            let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;

            for shared in [0o755, 0o775] {
                let store = dir.path().join(format!("{shared:o}"));
                test_support::clone_of(&remote, &store);
                let folders = [store.clone(), store.join("fido2"), store.join(&site)];
                for folder in &folders {
                    fs::set_permissions(folder, fs::Permissions::from_mode(shared)).unwrap();
                }
                let sync = PassGitSync::new(store.clone(), false, false);
                let mut service = AuthenticatorService::with_pin_storage(
                    PassStorageAdapter::new_with_options_and_git_sync(
                        store.clone(),
                        "fido2".into(),
                        GpgBackend::GnupgBin,
                        true,
                        false,
                        false,
                    )
                    .unwrap(),
                    Some(Arc::new(Mutex::new(gpg_that_copies(&store, sync)))),
                    SecurityConfig {
                        always_uv: false,
                        ..SecurityConfig::default()
                    },
                    PinConfig::default(),
                )
                .unwrap();
                let prompts = Accepting::default();
                service.set_prompts(prompts.clone());
                let told = || std::mem::take(&mut *prompts.told.lock().unwrap());
                let passkeys = || {
                    fs::read_dir(store.join(&site))
                        .unwrap()
                        .map(|file| file.unwrap().path())
                        .filter(|file| file.extension().is_some_and(|gpg| gpg == "gpg"))
                        .collect::<Vec<_>>()
                };

                service.notify_insecure_credential_dirs();
                if shared == 0o775 {
                    let fix = format!("chmod -R go-rwx '{}'", store.display());
                    let titles = |told: Vec<(String, String)>| {
                        assert!(told.iter().all(|(_, body)| body.contains(&fix)), "{told:?}");
                        told.into_iter().map(|(title, _)| title).collect::<Vec<_>>()
                    };
                    assert_eq!(titles(told()), [STORE_BLOCKED_TITLE]);
                    for _ in 0..2 {
                        let refused = Err(StatusCode::Other as u8);
                        assert_eq!(use_pin(&mut service, "9999"), refused);
                        assert_eq!(pin_retries(&mut service), 8);
                    }
                    assert_eq!(titles(told()), ["The PIN can't be used"], "told once");
                    let response = answer(&mut service, &register_with(Vec::new()));
                    assert_ne!(response[0], 0x00);
                    let not_saved = format!("Passkey for {RP_ID} not saved");
                    assert_eq!(titles(told()), [not_saved]);
                    assert!(passkeys().is_empty());

                    let fixed = std::process::Command::new("sh").args(["-c", &fix]).status();
                    assert!(fixed.unwrap().success());
                    service.notify_insecure_credential_dirs();
                }
                assert_eq!(
                    use_pin(&mut service, "0000"),
                    Err(StatusCode::PinInvalid as u8)
                );
                assert_eq!(use_pin(&mut service, "9999"), Ok(()));
                let response = answer(&mut service, &register_with(Vec::new()));
                assert_eq!(response[0], 0x00, "{shared:o}");
                assert_eq!(told(), []);
                let passkeys = passkeys();
                assert_eq!(passkeys.len(), 1);
                let counters = store.join("fido2/pin_retries.local.gpg");
                assert_eq!((mode(&passkeys[0]), mode(&counters)), (0o600, 0o600));
                let left = if shared == 0o775 { 0o700 } else { shared };
                assert_eq!(folders.map(|folder| mode(&folder)), [left; 3]);
            }
        }

        /// The counters of older versions were synced. Those of this machine take over, and the
        /// old file goes.
        #[test]
        fn the_counters_of_an_older_version_are_replaced() {
            if !test_support::in_isolated_git_process(
                "authenticator::pin_state_tests::pass::the_counters_of_an_older_version_are_replaced",
            ) {
                return;
            }
            let dir = tempfile::tempdir().unwrap();
            let (store, remote) = test_support::store_with_remote(dir.path());
            let other = test_support::clone_of(&remote, &dir.path().join("other"));
            crate::util::create_secure_dir_all(store.join("fido2")).unwrap();
            let old = "fido2/pin_retries.gpg";
            let pin = entry(&pin_state("9999"));
            test_support::push_file(&other, "fido2/pin_state.gpg", &pin);
            test_support::push_file(&other, old, br#"{"retries":5,"uv_retries":3}"#);
            let credentials = dir.path().join("credentials");
            crate::util::create_secure_dir_all(&credentials).unwrap();
            let sync = PassGitSync::new(store.clone(), true, true);
            sync.begin_operation();
            sync.prepare_if_needed();
            sync.end_operation();
            assert!(store.join(old).exists());

            let (mut service, _) =
                service_with(&credentials, gpg_that_copies(&store, sync.clone()));
            assert_eq!(pin_retries(&mut service), 5);
            assert!(store.join(old).exists(), "until they are saved here");
            for (left, old_stays) in [(4, true), (3, false)] {
                // Another computer still counts in it.
                let count = format!(r#"{{"retries":{left},"uv_retries":2}}"#);
                test_support::push_file(&other, old, count.as_bytes());
                sync.begin_operation();
                assert!(use_pin(&mut service, "0000").is_err());
                sync.end_operation();
                assert_eq!(store.join(old).exists(), old_stays);
                assert_eq!(pin_retries(&mut service), left);
            }
            let clone = test_support::clone_of(&remote, &dir.path().join("clone"));
            let files = clone.workdir().unwrap().join("fido2");
            assert!(files.join("pin_state.gpg").exists());
            assert!(!files.join("pin_retries.gpg").exists());
            assert!(!files.join("pin_retries.local.gpg").exists());

            let (mut restarted, _) = service_with(&credentials, gpg_that_copies(&store, sync));
            assert_eq!(pin_retries(&mut restarted), 3);
        }

        #[test]
        fn a_pin_set_on_another_machine_is_not_overwritten() {
            if !test_support::in_isolated_git_process(
                "authenticator::pin_state_tests::pass::a_pin_set_on_another_machine_is_not_overwritten",
            ) {
                return;
            }
            let dir = tempfile::tempdir().unwrap();
            let (store, remote) = test_support::store_with_remote(dir.path());
            let other = test_support::clone_of(&remote, &dir.path().join("other"));
            crate::util::create_secure_dir_all(store.join("fido2")).unwrap();
            let credentials = dir.path().join("credentials");
            crate::util::create_secure_dir_all(&credentials).unwrap();
            let sync = PassGitSync::new(store.clone(), true, true);
            let (mut service, _) =
                service_with(&credentials, gpg_that_copies(&store, sync.clone()));
            assert_eq!(options(&mut service), (false, true));
            let file = "fido2/pin_state.gpg";
            let in_remote = |name: &str| {
                let clone = test_support::clone_of(&remote, &dir.path().join(name));
                fs::read(clone.workdir().unwrap().join(file)).unwrap()
            };

            // Set there, and then here before anything was pulled.
            let theirs = entry(&pin_state("9999"));
            test_support::push_file(&other, file, &theirs);
            sync.begin_operation();
            assert_ne!(platform::set_pin(&mut service, "1234"), 0x00);
            sync.end_operation();
            assert_eq!(fs::read(store.join(file)).unwrap(), theirs);
            assert_eq!(in_remote("first"), theirs);
            assert_eq!(options(&mut service), (true, false));
            assert_eq!(use_pin(&mut service, "9999"), Ok(()));

            // Changed there, and then reset here.
            let theirs = entry(&pin_state("5555"));
            test_support::push_file(&other, file, &theirs);
            sync.begin_operation();
            assert_ne!(answer(&mut service, RESET), [0x00]);
            sync.end_operation();
            assert_eq!(in_remote("second"), theirs);
            assert_eq!(use_pin(&mut service, "5555"), Ok(()));

            // Now it is known here, so it can be replaced.
            sync.begin_operation();
            assert_eq!(answer(&mut service, RESET), [0x00]);
            sync.end_operation();
            assert_ne!(in_remote("third"), theirs);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::credential_protection::set_cred_protect_auth_data;
    use crate::storage::LocalStorageAdapter;

    use soft_fido2_ctap::SecPinHash;

    struct TestPinStorage {
        state: Mutex<PinState>,
    }

    impl TestPinStorage {
        fn new(state: PinState) -> Self {
            Self {
                state: Mutex::new(state),
            }
        }

        fn set_state(&self, state: PinState) {
            *self.state.lock().expect("test PIN storage lock") = state;
        }
    }

    impl PinStorage for TestPinStorage {
        fn load_pin_state(&self) -> core::result::Result<PinState, StatusCode> {
            self.state
                .lock()
                .map(|state| state.clone())
                .map_err(|_| StatusCode::Other)
        }

        fn save_pin_state(&self, state: &PinState) -> core::result::Result<(), StatusCode> {
            *self.state.lock().map_err(|_| StatusCode::Other)? = state.clone();
            Ok(())
        }
    }

    /// Models a PIN backend that becomes unreadable after initialization.
    struct FailingPinConfigStorage {
        fail_load: Arc<std::sync::atomic::AtomicBool>,
    }

    impl PinStorage for FailingPinConfigStorage {
        fn load_pin_state(&self) -> core::result::Result<PinState, StatusCode> {
            if self.fail_load.load(std::sync::atomic::Ordering::SeqCst) {
                Err(StatusCode::Other)
            } else {
                Ok(pin_state_with_pin())
            }
        }

        fn save_pin_state(&self, _state: &PinState) -> core::result::Result<(), StatusCode> {
            Ok(())
        }
    }

    /// Simulates a synchronized pass backend that pulls another state during a request, so that the
    /// check at its start does not see it.
    struct PulledPinStorage {
        state: Mutex<PinState>,
    }

    impl PinStorage for PulledPinStorage {
        fn load_pin_state(&self) -> core::result::Result<PinState, StatusCode> {
            self.state
                .lock()
                .map(|state| state.clone())
                .map_err(|_| StatusCode::Other)
        }

        fn save_pin_state(&self, state: &PinState) -> core::result::Result<(), StatusCode> {
            *self.state.lock().map_err(|_| StatusCode::Other)? = state.clone();
            Ok(())
        }

        fn stamp(&self) -> core::result::Result<PinStamp, StatusCode> {
            Ok(PinStamp::File {
                dev: 1,
                ino: 1,
                size: 1,
                modified: (1, 1),
                changed: (1, 1),
            })
        }
    }

    fn pin_state_with_pin() -> PinState {
        let mut state = PinState::new();
        state.pin_hash = Some(SecPinHash::new([0x42; 32]));
        state
    }

    fn get_info_uv(response: &[u8]) -> Option<bool> {
        assert_eq!(response.first(), Some(&0x00));
        let value: serde_cbor::Value =
            serde_cbor::from_slice(&response[1..]).expect("decode authenticatorGetInfo");
        let info = match value {
            serde_cbor::Value::Map(info) => info,
            other => panic!("expected GetInfo map, got {other:?}"),
        };
        let options = match info.get(&serde_cbor::Value::Integer(4)) {
            Some(serde_cbor::Value::Map(options)) => options,
            other => panic!("expected GetInfo options map, got {other:?}"),
        };
        match options.get(&serde_cbor::Value::Text("uv".to_string())) {
            Some(serde_cbor::Value::Bool(value)) => Some(*value),
            None => None,
            other => panic!("expected boolean uv option, got {other:?}"),
        }
    }

    /// With an expired recipient, GnuPG still decrypts.
    #[test]
    fn a_restore_that_cannot_be_written_keeps_the_credential() {
        use crate::storage::PassStorageAdapter;
        use crate::storage::pass::GpgBackend;
        use crate::storage::pass::sync::test_support::in_isolated_git_process;

        use std::os::unix::fs::PermissionsExt;

        if !in_isolated_git_process(
            "authenticator::tests::a_restore_that_cannot_be_written_keeps_the_credential",
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let gpg = dir.path().join("gpg");
        std::fs::write(
            &gpg,
            r#"#!/bin/sh
output=
for argument; do
    [ "$previous" != --output ] || output=$argument
    previous=$argument
done
if [ -z "$output" ]; then exec cat; fi
[ ! -e "$0.expired" ] || exit 2
cat > "$output"
"#,
        )
        .unwrap();
        std::fs::set_permissions(&gpg, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = std::env::var("PATH").unwrap();
        // SAFETY: this process runs only this test.
        unsafe { std::env::set_var("PATH", format!("{}:{path}", dir.path().display())) };
        let store = dir.path().join("store");
        std::fs::create_dir(&store).unwrap();
        std::fs::write(store.join(".gpg-id"), "test@example.invalid\n").unwrap();
        let mut storage = PassStorageAdapter::new_with_availability(
            store,
            "fido2".into(),
            GpgBackend::GnupgBin,
            true,
            false,
            false,
            "standard".parse().unwrap(),
        )
        .unwrap();

        let name = |storage: &mut PassStorageAdapter| storage.read(&[1; 4]).unwrap().user.name;
        let mut credential = crate::storage::local::tests::credential(1);
        store_restored(&mut storage, &credential, false).unwrap();
        credential.user.name = Some("bob".to_string());
        assert_eq!(
            store_restored(&mut storage, &credential, false),
            Err(StatusCode::CredentialExcluded)
        );

        let expired = dir.path().join("gpg.expired");
        std::fs::write(&expired, "").unwrap();
        assert_eq!(
            store_restored(&mut storage, &credential, true),
            Err(StatusCode::Other)
        );
        assert_eq!(name(&mut storage).as_deref(), Some("alice"));

        std::fs::remove_file(&expired).unwrap();
        store_restored(&mut storage, &credential, true).unwrap();
        assert_eq!(name(&mut storage).as_deref(), Some("bob"));

        credential.rp.id = "example.net".to_string();
        assert_eq!(
            store_restored(&mut storage, &credential, true),
            Err(StatusCode::InvalidCredential)
        );
        assert_eq!(storage.count_credentials(), 1);
    }

    #[test]
    fn test_backup_state_for_export_preserves_be_invariant() {
        assert!(matches!(
            backup_state_for_export(CredentialBackupState::NotEligible),
            Err(BackupError::UnsupportedCredential)
        ));
        assert_eq!(
            backup_state_for_export(CredentialBackupState::Eligible).unwrap(),
            CredentialBackupState::BackedUp
        );
        assert_eq!(
            backup_state_for_export(CredentialBackupState::BackedUp).unwrap(),
            CredentialBackupState::BackedUp
        );
    }

    #[test]
    fn test_get_info_tracks_runtime_pin_policy_without_consuming_uv_retries() {
        let temp_dir = tempfile::tempdir().expect("create temp directory");
        let credential_dir = temp_dir.path().join("credentials");
        std::fs::create_dir_all(&credential_dir).expect("create credential directory");
        let storage = LocalStorageAdapter::new(credential_dir).expect("create credential storage");

        let pin_state = PinState {
            uv_retries: 5,
            ..pin_state_with_pin()
        };
        let pin_storage = Arc::new(Mutex::new(TestPinStorage::new(pin_state)));

        let security_config = SecurityConfig {
            always_uv: true,
            ..Default::default()
        };
        let pin_config = PinConfig {
            enforcement: PinEnforcement::Optional,
            ..Default::default()
        };

        let mut service = AuthenticatorService::with_pin_storage(
            storage,
            Some(pin_storage.clone()),
            security_config,
            pin_config,
        )
        .expect("create authenticator service");

        assert_eq!(
            service
                .authenticator
                .built_in_uv_state()
                .expect("read built-in UV state"),
            BuiltInUvState::SupportedNotConfigured
        );

        let mut response = Vec::new();
        service
            .handle(&[0x04], &mut response)
            .expect("handle GetInfo with PIN");
        assert_eq!(get_info_uv(&response), Some(false));
        assert_eq!(
            pin_storage
                .lock()
                .expect("test PIN storage")
                .load_pin_state()
                .expect("load PIN state")
                .uv_retries,
            5
        );

        pin_storage
            .lock()
            .expect("test PIN storage")
            .set_state(PinState {
                uv_retries: 5,
                ..PinState::new()
            });
        service
            .handle(&[0x04], &mut response)
            .expect("handle GetInfo without PIN");
        assert_eq!(get_info_uv(&response), Some(true));
        assert_eq!(
            service
                .authenticator
                .built_in_uv_state()
                .expect("read built-in UV state"),
            BuiltInUvState::Configured
        );

        let mut pin_state = pin_state_with_pin();
        pin_state.uv_retries = 5;
        pin_storage
            .lock()
            .expect("test PIN storage")
            .set_state(pin_state);
        service
            .handle(&[0x04], &mut response)
            .expect("handle GetInfo after restoring PIN");
        assert_eq!(get_info_uv(&response), Some(false));
        assert_eq!(
            pin_storage
                .lock()
                .expect("test PIN storage")
                .load_pin_state()
                .expect("load PIN state")
                .uv_retries,
            5
        );
    }

    /// The human UHID authenticator is built by `with_shared_storage` in every build: since the
    /// isolated agent route was removed, the `agent` feature no longer changes its GetInfo options
    /// (it used to advertise the agent profile: `uv = false`, `makeCredUvNotRqd = false`).
    #[test]
    fn test_human_authenticator_options_do_not_depend_on_agent_feature() {
        let temp_dir = tempfile::tempdir().expect("create temp directory");
        let credential_dir = temp_dir.path().join("credentials");
        std::fs::create_dir_all(&credential_dir).expect("create credential directory");
        let storage: Arc<Mutex<LocalStorageAdapter>> = Arc::new(Mutex::new(
            LocalStorageAdapter::new(credential_dir).expect("create credential storage"),
        ));

        let security_config = SecurityConfig {
            always_uv: false,
            ..Default::default()
        };
        let mut service = AuthenticatorService::<_, (), _>::with_shared_storage(
            storage,
            None,
            security_config,
            PinConfig::default(),
        )
        .expect("the human path constructs its authenticator");

        let mut response = Vec::new();
        service
            .handle(&[0x04], &mut response)
            .expect("handle GetInfo");
        assert_eq!(response.first(), Some(&0x00));
        let value: serde_cbor::Value =
            serde_cbor::from_slice(&response[1..]).expect("decode authenticatorGetInfo");
        let serde_cbor::Value::Map(info) = value else {
            panic!("expected GetInfo map");
        };
        let Some(serde_cbor::Value::Map(options)) = info.get(&serde_cbor::Value::Integer(4)) else {
            panic!("expected GetInfo options map");
        };
        let option = |name: &str| options.get(&serde_cbor::Value::Text(name.to_string()));
        assert_eq!(option("rk"), Some(&serde_cbor::Value::Bool(true)));
        assert_eq!(option("plat"), Some(&serde_cbor::Value::Bool(false)));
        assert_eq!(
            option("makeCredUvNotRqd"),
            Some(&serde_cbor::Value::Bool(true))
        );
        assert_eq!(option("alwaysUv"), Some(&serde_cbor::Value::Bool(false)));
    }

    #[test]
    fn test_service_creation() {
        let temp_dir = std::env::temp_dir().join("test_passless");
        if let Err(e) = std::fs::create_dir_all(&temp_dir) {
            panic!("Failed to create temp directory: {}", e);
        }
        let storage = match LocalStorageAdapter::new(temp_dir.clone()) {
            Ok(s) => s,
            Err(e) => panic!("Failed to create local storage: {}", e),
        };

        let security_config = SecurityConfig {
            encryption_key_file: String::new(),
            encryption_previous_key_file: String::new(),
            check_mlock: false,
            disable_core_dumps: false,
            signature_counter: None,
            constant_signature_counter: false,
            enable_p384: false,
            enable_ml_dsa: false,
            enable_credential_backup: false,
            always_uv: true,
            user_verification_registration: true,
            user_verification_authentication: true,
            notification_timeout: 30,
        };

        let pin_config = PinConfig::default();

        let service = AuthenticatorService::new(storage, security_config, pin_config);
        assert!(service.is_ok(), "Service creation should succeed");

        // Cleanup
        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_reset_uv_retries_rejects_missing_or_partial_pin_auth() {
        use soft_fido2_ctap::cbor::MapBuilder;

        let temp_dir = tempfile::tempdir().expect("create temp directory");
        let cred_dir = temp_dir.path().join("credentials");
        std::fs::create_dir_all(&cred_dir).expect("create credential directory");
        let storage = LocalStorageAdapter::new(cred_dir).expect("create credential storage");

        let mut pin_state = pin_state_with_pin();
        pin_state.uv_retries = 0;
        let pin_storage = Arc::new(Mutex::new(TestPinStorage::new(pin_state)));
        let mut service = AuthenticatorService::with_pin_storage(
            storage,
            Some(pin_storage.clone()),
            SecurityConfig::default(),
            PinConfig::default(),
        )
        .expect("create authenticator service");

        let requests = [
            (
                "missing authorization",
                MapBuilder::new()
                    .insert(1, RESET_UV_RETRIES_SUBCOMMAND)
                    .expect("subcommand")
                    .build()
                    .expect("CBOR payload"),
            ),
            (
                "protocol only",
                MapBuilder::new()
                    .insert(1, RESET_UV_RETRIES_SUBCOMMAND)
                    .expect("subcommand")
                    .insert(3, 2u8)
                    .expect("protocol")
                    .build()
                    .expect("CBOR payload"),
            ),
            (
                "auth parameter only",
                MapBuilder::new()
                    .insert(1, RESET_UV_RETRIES_SUBCOMMAND)
                    .expect("subcommand")
                    .insert_bytes(4, &[0u8; 32])
                    .expect("auth parameter")
                    .build()
                    .expect("CBOR payload"),
            ),
            (
                "malformed protocol",
                MapBuilder::new()
                    .insert(1, RESET_UV_RETRIES_SUBCOMMAND)
                    .expect("subcommand")
                    .insert_bytes(3, &[0xff])
                    .expect("protocol")
                    .insert_bytes(4, &[0u8; 32])
                    .expect("auth parameter")
                    .build()
                    .expect("CBOR payload"),
            ),
        ];

        for (case, payload) in requests {
            let mut request = vec![CMD_PASSLESS_RESET_UV_RETRIES];
            request.extend_from_slice(&payload);
            let mut response = Vec::new();
            service
                .handle(&request, &mut response)
                .expect("handle reset request");
            assert_eq!(response, vec![StatusCode::PuatRequired as u8], "{case}");
            assert_eq!(
                pin_storage
                    .lock()
                    .expect("PIN storage lock")
                    .load_pin_state()
                    .expect("load PIN state")
                    .uv_retries,
                0,
                "{case} must not reset exhausted UV retries"
            );
        }

        // Supplying both fields without a valid token must also be rejected.
        let bogus_payload = MapBuilder::new()
            .insert(1, RESET_UV_RETRIES_SUBCOMMAND)
            .expect("subcommand")
            .insert(3, 2u8)
            .expect("protocol")
            .insert_bytes(4, &[0u8; 32])
            .expect("auth parameter")
            .build()
            .expect("CBOR payload");
        let mut request = vec![CMD_PASSLESS_RESET_UV_RETRIES];
        request.extend_from_slice(&bogus_payload);
        let mut response = Vec::new();
        service
            .handle(&request, &mut response)
            .expect("handle unauthenticated reset");
        assert_ne!(response.first(), Some(&(StatusCode::Success as u8)));
        assert_eq!(
            pin_storage
                .lock()
                .expect("PIN storage lock")
                .load_pin_state()
                .expect("load PIN state")
                .uv_retries,
            0
        );
    }

    #[test]
    fn test_reset_uv_retries_fails_closed_when_pin_state_is_unavailable() {
        use soft_fido2_ctap::cbor::MapBuilder;

        let temp_dir = tempfile::tempdir().expect("create temp directory");
        let cred_dir = temp_dir.path().join("credentials");
        std::fs::create_dir_all(&cred_dir).expect("create credential directory");
        let storage = LocalStorageAdapter::new(cred_dir).expect("create credential storage");

        let fail_load = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let pin_storage = Arc::new(Mutex::new(FailingPinConfigStorage {
            fail_load: fail_load.clone(),
        }));
        let mut service = AuthenticatorService::with_pin_storage(
            storage,
            Some(pin_storage),
            SecurityConfig::default(),
            PinConfig::default(),
        )
        .expect("create authenticator service");

        // A backend error after successful startup must not be interpreted as
        // "no PIN" even when the GetInfo path can still query a cached hint.
        fail_load.store(true, std::sync::atomic::Ordering::SeqCst);
        let payload = MapBuilder::new()
            .insert(1, RESET_UV_RETRIES_SUBCOMMAND)
            .expect("subcommand")
            .build()
            .expect("CBOR payload");
        let mut request = vec![CMD_PASSLESS_RESET_UV_RETRIES];
        request.extend_from_slice(&payload);
        let mut response = Vec::new();
        service
            .handle(&request, &mut response)
            .expect("handle reset request");
        assert_eq!(response, vec![StatusCode::Other as u8]);
    }

    #[test]
    fn test_reset_uv_retries_follows_a_pin_state_changed_by_something_else() {
        use soft_fido2_ctap::cbor::MapBuilder;

        // Both directions matter: a newly configured PIN must be enforced,
        // while a removed PIN must not permanently block the recovery path.
        for actual_pin_configured in [true, false] {
            let temp_dir = tempfile::tempdir().expect("create temp directory");
            let cred_dir = temp_dir.path().join("credentials");
            std::fs::create_dir_all(&cred_dir).expect("create credential directory");
            let storage = LocalStorageAdapter::new(cred_dir).expect("create credential storage");

            let (mut before, mut after) = (PinState::new(), pin_state_with_pin());
            if !actual_pin_configured {
                std::mem::swap(&mut before, &mut after);
            }
            before.uv_retries = 0;
            after.uv_retries = 0;
            let pin_storage = Arc::new(Mutex::new(TestPinStorage::new(before)));
            let mut service = AuthenticatorService::with_pin_storage(
                storage,
                Some(pin_storage.clone()),
                SecurityConfig::default(),
                PinConfig::default(),
            )
            .expect("create authenticator service");

            pin_storage
                .lock()
                .expect("PIN storage lock")
                .set_state(after);

            let payload = MapBuilder::new()
                .insert(1, RESET_UV_RETRIES_SUBCOMMAND)
                .expect("subcommand")
                .build()
                .expect("CBOR payload");
            let mut request = vec![CMD_PASSLESS_RESET_UV_RETRIES];
            request.extend_from_slice(&payload);
            let mut response = Vec::new();
            service
                .handle(&request, &mut response)
                .expect("handle reset request");

            let persisted_retries = pin_storage
                .lock()
                .expect("PIN storage lock")
                .load_pin_state()
                .expect("load PIN state")
                .uv_retries;
            if actual_pin_configured {
                assert_eq!(response, vec![StatusCode::PuatRequired as u8]);
                assert_eq!(
                    persisted_retries, 0,
                    "unauthenticated reset changed UV retries"
                );
            } else {
                assert_eq!(response, vec![0x00, 0xa1, 0x01, 0x08]);
                assert_eq!(
                    persisted_retries, 8,
                    "PIN-less recovery was unexpectedly blocked"
                );
            }
        }
    }

    #[test]
    fn test_reset_uv_retries_without_pin_rejects_partial_or_invalid_auth() {
        use soft_fido2_ctap::cbor::MapBuilder;

        let temp_dir = tempfile::tempdir().expect("create temp directory");
        let cred_dir = temp_dir.path().join("credentials");
        std::fs::create_dir_all(&cred_dir).expect("create credential directory");
        let storage = LocalStorageAdapter::new(cred_dir).expect("create credential storage");

        let mut state = PinState::new();
        state.uv_retries = 0;
        let pin_storage = Arc::new(Mutex::new(TestPinStorage::new(state)));
        let mut service = AuthenticatorService::with_pin_storage(
            storage,
            Some(pin_storage.clone()),
            SecurityConfig::default(),
            PinConfig::default(),
        )
        .expect("create authenticator service");

        let payloads = [
            (
                "protocol only",
                MapBuilder::new()
                    .insert(1, RESET_UV_RETRIES_SUBCOMMAND)
                    .expect("subcommand")
                    .insert(3, 2u8)
                    .expect("protocol")
                    .build()
                    .expect("CBOR payload"),
            ),
            (
                "parameter only",
                MapBuilder::new()
                    .insert(1, RESET_UV_RETRIES_SUBCOMMAND)
                    .expect("subcommand")
                    .insert_bytes(4, &[0u8; 32])
                    .expect("parameter")
                    .build()
                    .expect("CBOR payload"),
            ),
            (
                "bogus complete authorization",
                MapBuilder::new()
                    .insert(1, RESET_UV_RETRIES_SUBCOMMAND)
                    .expect("subcommand")
                    .insert(3, 2u8)
                    .expect("protocol")
                    .insert_bytes(4, &[0u8; 32])
                    .expect("parameter")
                    .build()
                    .expect("CBOR payload"),
            ),
        ];

        for (case, payload) in payloads {
            let mut request = vec![CMD_PASSLESS_RESET_UV_RETRIES];
            request.extend_from_slice(&payload);
            let mut response = Vec::new();
            service
                .handle(&request, &mut response)
                .expect("handle reset request");
            assert_ne!(
                response.first(),
                Some(&(StatusCode::Success as u8)),
                "{case} should not bypass authorization checks"
            );
            assert_eq!(
                pin_storage
                    .lock()
                    .expect("PIN storage lock")
                    .load_pin_state()
                    .expect("load PIN state")
                    .uv_retries,
                0,
                "{case} must not change exhausted UV retries"
            );
        }
    }

    #[test]
    fn test_reset_uv_retries_without_pin_remains_available() {
        use soft_fido2_ctap::cbor::MapBuilder;

        let temp_dir = tempfile::tempdir().expect("create temp directory");
        let cred_dir = temp_dir.path().join("credentials");
        std::fs::create_dir_all(&cred_dir).expect("create credential directory");
        let storage = LocalStorageAdapter::new(cred_dir).expect("create credential storage");

        let mut pin_state = PinState::new();
        pin_state.uv_retries = 0;
        let pin_storage = Arc::new(Mutex::new(TestPinStorage::new(pin_state)));
        let mut service = AuthenticatorService::with_pin_storage(
            storage,
            Some(pin_storage.clone()),
            SecurityConfig::default(),
            PinConfig::default(),
        )
        .expect("create authenticator service");

        let payload = MapBuilder::new()
            .insert(1, RESET_UV_RETRIES_SUBCOMMAND)
            .expect("subcommand")
            .build()
            .expect("CBOR payload");
        let mut request = vec![CMD_PASSLESS_RESET_UV_RETRIES];
        request.extend_from_slice(&payload);
        let mut response = Vec::new();
        service
            .handle(&request, &mut response)
            .expect("handle reset without PIN");
        assert_eq!(response, vec![0x00, 0xa1, 0x01, 0x08]);
        assert_eq!(
            pin_storage
                .lock()
                .expect("PIN storage lock")
                .load_pin_state()
                .expect("load PIN state")
                .uv_retries,
            8
        );
    }

    #[test]
    fn test_reset_uv_retries_without_pin_storage_remains_available() {
        use soft_fido2_ctap::cbor::MapBuilder;

        let temp_dir = tempfile::tempdir().expect("create temp directory");
        let cred_dir = temp_dir.path().join("credentials");
        std::fs::create_dir_all(&cred_dir).expect("create credential directory");
        let storage = LocalStorageAdapter::new(cred_dir).expect("create credential storage");
        let mut service = AuthenticatorService::with_pin_storage(
            storage,
            None::<Arc<Mutex<()>>>,
            SecurityConfig::default(),
            PinConfig::default(),
        )
        .expect("create authenticator service");

        let payload = MapBuilder::new()
            .insert(1, RESET_UV_RETRIES_SUBCOMMAND)
            .expect("subcommand")
            .build()
            .expect("CBOR payload");
        let mut request = vec![CMD_PASSLESS_RESET_UV_RETRIES];
        request.extend_from_slice(&payload);
        let mut response = Vec::new();
        service
            .handle(&request, &mut response)
            .expect("handle reset without PIN storage");
        assert_eq!(response, vec![0x00, 0xa1, 0x01, 0x08]);
    }

    #[test]
    fn test_reset_uv_retries_command_requires_authentication() {
        let temp_dir = std::env::temp_dir().join("test_passless_reset_uv_retries");
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).expect("Failed to create temp directory");

        let storage =
            LocalStorageAdapter::new(temp_dir.clone()).expect("Failed to create local storage");
        let mut service = AuthenticatorService::with_pin_storage(
            storage,
            None::<Arc<Mutex<()>>>,
            SecurityConfig::default(),
            PinConfig::default(),
        )
        .expect("Service creation should succeed");

        let mut response = Vec::new();
        service
            .handle(&[CMD_PASSLESS_RESET_UV_RETRIES], &mut response)
            .expect("UV retry reset command should be handled");

        assert_ne!(response, vec![0x00, 0xa0]);

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_pin_storage_wrapper_clamps_on_save() {
        use crate::pin_storage::local::LocalPinStorage;
        use soft_fido2::PinStorageCallbacks;

        let temp_dir = std::env::temp_dir().join("test_passless_pin_wrapper_save");
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).expect("Failed to create temp directory");

        let pin_storage = LocalPinStorage::new(temp_dir.clone());
        let wrapper = PinStorageWrapper {
            storage: Arc::new(Mutex::new(pin_storage)),
            held: Arc::default(),
            max_uv_retries: 5,
            min_pin_length: 4,
            last_uv_retries: Mutex::new(None),
        };

        wrapper.load_pin_state().expect("Load should succeed");
        let mut state = PinState::new();
        state.uv_retries = 10;

        // Save should clamp to max_uv_retries
        wrapper.save_pin_state(&state).expect("Save should succeed");

        // Load should return clamped value
        let loaded = wrapper.load_pin_state().expect("Load should succeed");
        assert_eq!(loaded.uv_retries, 5, "uv_retries should be clamped to max");

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_pin_storage_wrapper_clamps_on_load() {
        use crate::pin_storage::local::LocalPinStorage;
        use soft_fido2::PinStorageCallbacks;

        let temp_dir = std::env::temp_dir().join("test_passless_pin_wrapper_load");
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).expect("Failed to create temp directory");

        let pin_storage = LocalPinStorage::new(temp_dir.clone());

        let wrapper_high = PinStorageWrapper {
            storage: Arc::new(Mutex::new(pin_storage)),
            held: Arc::default(),
            max_uv_retries: 8,
            min_pin_length: 4,
            last_uv_retries: Mutex::new(None),
        };
        wrapper_high.load_pin_state().expect("Load should succeed");
        let mut state = PinState::new();
        state.uv_retries = 7;
        wrapper_high
            .save_pin_state(&state)
            .expect("Save should succeed");

        let pin_storage2 = LocalPinStorage::new(temp_dir.clone());
        let wrapper_low = PinStorageWrapper {
            storage: Arc::new(Mutex::new(pin_storage2)),
            held: Arc::default(),
            max_uv_retries: 3,
            min_pin_length: 4,
            last_uv_retries: Mutex::new(None),
        };

        // Load should clamp to the lower max
        let loaded = wrapper_low.load_pin_state().expect("Load should succeed");
        assert_eq!(
            loaded.uv_retries, 3,
            "uv_retries should be clamped to lower max on load"
        );

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_uv_retry_transition_classification() {
        assert_eq!(
            PinStorageWrapper::<()>::classify_uv_transition(None, 3),
            UvRetryTransition::Initialized,
        );
        assert_eq!(
            PinStorageWrapper::<()>::classify_uv_transition(Some(3), 2),
            UvRetryTransition::NormalChange,
        );
        assert_eq!(
            PinStorageWrapper::<()>::classify_uv_transition(Some(2), 1),
            UvRetryTransition::Low,
        );
        assert_eq!(
            PinStorageWrapper::<()>::classify_uv_transition(Some(1), 0),
            UvRetryTransition::Exhausted,
        );
        assert_eq!(
            PinStorageWrapper::<()>::classify_uv_transition(Some(0), 0),
            UvRetryTransition::NoChange,
        );
        assert_eq!(
            PinStorageWrapper::<()>::classify_uv_transition(Some(0), 8),
            UvRetryTransition::Recovered,
        );
        assert_eq!(
            PinStorageWrapper::<()>::classify_uv_transition(Some(5), 5),
            UvRetryTransition::NoChange,
        );
        assert_eq!(
            PinStorageWrapper::<()>::classify_uv_transition(Some(3), 1),
            UvRetryTransition::Low,
        );
        assert_eq!(
            PinStorageWrapper::<()>::classify_uv_transition(Some(2), 0),
            UvRetryTransition::Exhausted,
        );
    }

    #[test]
    fn test_pin_storage_wrapper_tracks_uv_retry_transitions() {
        use crate::pin_storage::local::LocalPinStorage;
        use soft_fido2::PinStorageCallbacks;

        let temp_dir = std::env::temp_dir().join("test_passless_uv_transitions");
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).expect("Failed to create temp directory");

        let pin_storage = LocalPinStorage::new(temp_dir.clone());
        let wrapper = PinStorageWrapper {
            storage: Arc::new(Mutex::new(pin_storage)),
            held: Arc::default(),
            max_uv_retries: 8,
            min_pin_length: 4,
            last_uv_retries: Mutex::new(None),
        };

        wrapper.load_pin_state().expect("Load should succeed");
        let mut state = PinState::new();
        state.uv_retries = 3;
        wrapper.save_pin_state(&state).expect("Save should succeed");
        {
            let last = wrapper.last_uv_retries.lock().unwrap();
            assert_eq!(*last, Some(3));
        }

        state.uv_retries = 2;
        wrapper.save_pin_state(&state).expect("Save should succeed");
        {
            let last = wrapper.last_uv_retries.lock().unwrap();
            assert_eq!(*last, Some(2));
        }

        state.uv_retries = 1;
        wrapper.save_pin_state(&state).expect("Save should succeed");
        {
            let last = wrapper.last_uv_retries.lock().unwrap();
            assert_eq!(*last, Some(1));
        }

        state.uv_retries = 0;
        wrapper.save_pin_state(&state).expect("Save should succeed");
        {
            let last = wrapper.last_uv_retries.lock().unwrap();
            assert_eq!(*last, Some(0));
        }

        state.uv_retries = 0;
        wrapper.save_pin_state(&state).expect("Save should succeed");
        {
            let last = wrapper.last_uv_retries.lock().unwrap();
            assert_eq!(*last, Some(0));
        }

        state.uv_retries = 8;
        wrapper.save_pin_state(&state).expect("Save should succeed");
        {
            let last = wrapper.last_uv_retries.lock().unwrap();
            assert_eq!(*last, Some(8));
        }

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_pin_storage_wrapper_load_initializes_last_uv_retries() {
        use crate::pin_storage::local::LocalPinStorage;
        use soft_fido2::PinStorageCallbacks;

        let temp_dir = std::env::temp_dir().join("test_passless_uv_load_init");
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).expect("Failed to create temp directory");

        let pin_storage = LocalPinStorage::new(temp_dir.clone());
        let wrapper = PinStorageWrapper {
            storage: Arc::new(Mutex::new(pin_storage)),
            held: Arc::default(),
            max_uv_retries: 8,
            min_pin_length: 4,
            last_uv_retries: Mutex::new(None),
        };

        {
            let last = wrapper.last_uv_retries.lock().unwrap();
            assert_eq!(*last, None);
        }

        let _state = wrapper.load_pin_state().expect("Load should succeed");
        {
            let last = wrapper.last_uv_retries.lock().unwrap();
            assert!(last.is_some());
        }

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_not_eligible_credential_rejected_and_state_unchanged() {
        use soft_fido2::CredentialKey;
        use soft_fido2_ctap::SecBytes;

        let temp_dir = tempfile::tempdir().expect("create temp directory");
        let credential_dir = temp_dir.path().join("credentials");
        std::fs::create_dir_all(&credential_dir).expect("create credential directory");
        let mut storage =
            LocalStorageAdapter::new(credential_dir).expect("create credential storage");

        let credential_id = vec![0x01, 0x02, 0x03];
        let credential = Credential {
            id: credential_id.clone(),
            rp: soft_fido2::RelyingParty {
                id: "example.com".to_string(),
                name: Some("Example".to_string()),
            },
            user: soft_fido2::User {
                id: vec![0x04, 0x05, 0x06],
                name: Some("alice".to_string()),
                display_name: Some("Alice".to_string()),
            },
            sign_count: 0,
            alg: -7,
            key: CredentialKey::software(SecBytes::from_slice(&[0x9d; 32])),
            created: 123,
            discoverable: true,
            backup_state: CredentialBackupState::NotEligible,
            extensions: soft_fido2::Extensions {
                cred_protect: None,
                hmac_secret: None,
                cred_random: None,
            },
        };

        let cred_ref = CredentialRef {
            id: &credential.id,
            rp_id: &credential.rp.id,
            rp_name: credential.rp.name.as_deref(),
            user_id: &credential.user.id,
            user_name: credential.user.name.as_deref(),
            user_display_name: credential.user.display_name.as_deref(),
            sign_count: &credential.sign_count,
            alg: &credential.alg,
            key: &credential.key,
            created: &credential.created,
            discoverable: &credential.discoverable,
            cred_protect: credential.extensions.cred_protect.as_ref(),
            backup_state: &credential.backup_state,
            cred_random: credential.extensions.cred_random.as_ref(),
        };
        storage.write(cred_ref).expect("write credential");

        let loaded = storage.read(&credential_id).expect("read credential");
        assert_eq!(loaded.backup_state, CredentialBackupState::NotEligible);

        assert!(matches!(
            backup_state_for_export(loaded.backup_state),
            Err(BackupError::UnsupportedCredential)
        ));

        let reloaded = storage.read(&credential_id).expect("re-read credential");
        assert_eq!(reloaded.backup_state, CredentialBackupState::NotEligible);
    }

    /// Platform side of the PIN/UV protocol, enough to obtain a pinUvAuthToken in process.
    pub(super) mod platform {
        use super::*;

        use soft_fido2_crypto::{
            ecdh::KeyPair,
            pin_protocol::{v1, v2},
        };

        use sha2::{Digest, Sha256};
        use soft_fido2_ctap::cbor::{MapBuilder, Value, decode};
        use zeroize::Zeroizing;

        pub const PIN: &str = "1234";

        fn map_entry(value: &Value, key: i128) -> Option<Value> {
            match value {
                Value::Map(entries) => entries.iter().find_map(|(k, v)| match k {
                    Value::Integer(i) if *i == key => Some(v.clone()),
                    _ => None,
                }),
                _ => None,
            }
        }

        fn bytes(value: Option<Value>) -> Vec<u8> {
            match value {
                Some(Value::Bytes(bytes)) => bytes,
                other => panic!("expected a byte string, got {other:?}"),
            }
        }

        pub fn pin_state() -> PinState {
            let mut state = PinState::new();
            state.pin_hash = Some(SecPinHash::new(Sha256::digest(PIN.as_bytes()).into()));
            state
        }

        /// How the platform asks for the token.
        #[derive(Clone, Copy)]
        pub enum Way<'a> {
            /// getPinUvAuthTokenUsingPinWithPermissions (0x09).
            Pin(&'a str),
            /// getPinUvAuthTokenUsingUvWithPermissions (0x06): the built-in UV prompt.
            BuiltInUv,
        }

        /// getKeyAgreement: the platform's COSE key and the shared secret.
        fn agree<S: CredentialStorage + 'static, P: PinStorage + 'static>(
            service: &mut AuthenticatorService<S, P>,
            protocol: u8,
        ) -> (Value, Zeroizing<[u8; 32]>) {
            let platform = KeyPair::generate().expect("platform key pair");

            let mut request = vec![0x06];
            request.extend(
                MapBuilder::new()
                    .insert(1, protocol)
                    .and_then(|b| b.insert(2, 0x02u8))
                    .and_then(|b| b.build())
                    .expect("getKeyAgreement"),
            );
            let mut response = Vec::new();
            service.handle(&request, &mut response).expect("handle");
            assert_eq!(response.first(), Some(&0x00), "getKeyAgreement status");
            let reply: Value = decode(&response[1..]).expect("key agreement reply");
            let cose = map_entry(&reply, 1).expect("authenticator key");
            let mut peer = vec![0x04];
            peer.extend(bytes(map_entry(&cose, -2)));
            peer.extend(bytes(map_entry(&cose, -3)));
            let shared = platform.shared_secret(&peer).expect("ECDH");

            let (x, y) = platform.public_key_cose();
            let platform_cose = Value::Map(vec![
                (Value::Integer(1), Value::Integer(2)),
                (Value::Integer(3), Value::Integer(-25)),
                (Value::Integer(-1), Value::Integer(1)),
                (Value::Integer(-2), Value::Bytes(x.to_vec())),
                (Value::Integer(-3), Value::Bytes(y.to_vec())),
            ]);
            (platform_cose, shared)
        }

        /// setPIN, protocol 2. Returns the status.
        pub fn set_pin<S: CredentialStorage + 'static, P: PinStorage + 'static>(
            service: &mut AuthenticatorService<S, P>,
            pin: &str,
        ) -> u8 {
            let (platform_cose, shared) = agree(service, 2);
            let mut padded = [0u8; 64];
            padded[..pin.len()].copy_from_slice(pin.as_bytes());
            let new_pin_enc =
                v2::encrypt(&v2::derive_encryption_key(&shared), &padded).expect("encrypt PIN");
            let param = v2::authenticate(&v2::derive_hmac_key(&shared), &new_pin_enc);
            let mut request = vec![0x06];
            request.extend(
                MapBuilder::new()
                    .insert(1, 2u8)
                    .and_then(|b| b.insert(2, 0x03u8))
                    .and_then(|b| b.insert(3, &platform_cose))
                    .and_then(|b| b.insert_bytes(4, &param))
                    .and_then(|b| b.insert_bytes(5, &new_pin_enc))
                    .and_then(|b| b.build())
                    .expect("setPIN"),
            );
            let mut response = Vec::new();
            service.handle(&request, &mut response).expect("handle");
            response[0]
        }

        /// Run getKeyAgreement and the token request for `protocol` (1 or 2) against `service`.
        ///
        /// Returns the pinUvAuthToken, or the status the authenticator answered.
        pub fn token<S: CredentialStorage + 'static, P: PinStorage + 'static>(
            service: &mut AuthenticatorService<S, P>,
            protocol: u8,
            way: Way<'_>,
            permissions: u8,
            rp_id: Option<&str>,
        ) -> core::result::Result<[u8; 32], u8> {
            let (platform_cose, shared) = agree(service, protocol);
            let enc_key: Zeroizing<[u8; 32]> = if protocol == 1 {
                v1::derive_keys(&shared).0
            } else {
                v2::derive_encryption_key(&shared)
            };

            let mut builder = MapBuilder::new()
                .insert(1, protocol)
                .and_then(|b| b.insert(3, &platform_cose))
                .and_then(|b| b.insert(9, permissions))
                .expect("token request");
            builder = match way {
                Way::Pin(pin) => {
                    let pin_hash = Sha256::digest(pin.as_bytes());
                    let pin_hash_enc = if protocol == 1 {
                        v1::encrypt(&enc_key, &pin_hash[..16])
                    } else {
                        v2::encrypt(&enc_key, &pin_hash[..16])
                    }
                    .expect("encrypt PIN hash");
                    builder
                        .insert(2, 0x09u8)
                        .and_then(|b| b.insert_bytes(6, &pin_hash_enc))
                        .expect("PIN token request")
                }
                Way::BuiltInUv => builder.insert(2, 0x06u8).expect("UV token request"),
            };
            if let Some(rp_id) = rp_id {
                builder = builder.insert(10, rp_id).expect("rp id");
            }
            let mut request = vec![0x06];
            request.extend(builder.build().expect("token request"));
            let mut response = Vec::new();
            service.handle(&request, &mut response).expect("handle");
            if response.first() != Some(&0x00) {
                return Err(response.first().copied().unwrap_or(0xff));
            }
            let reply: Value = decode(&response[1..]).expect("token reply");
            let encrypted = bytes(map_entry(&reply, 2));
            let token = if protocol == 1 {
                v1::decrypt(&enc_key, &encrypted)
            } else {
                v2::decrypt(&enc_key, &encrypted)
            }
            .expect("decrypt token");
            Ok(token[..32].try_into().expect("32-byte token"))
        }

        /// A protocol 2 PIN token.
        pub fn pin_token<S: CredentialStorage + 'static, P: PinStorage + 'static>(
            service: &mut AuthenticatorService<S, P>,
            pin: &str,
            permissions: u8,
            rp_id: Option<&str>,
        ) -> core::result::Result<[u8; 32], u8> {
            token(service, 2, Way::Pin(pin), permissions, rp_id)
        }

        /// pinUvAuthParam, protocol 2.
        pub fn authenticate(token: &[u8; 32], data: &[u8]) -> Vec<u8> {
            v2::authenticate(token, data).to_vec()
        }

        /// pinUvAuthParam, protocol 1 (16 bytes).
        pub fn authenticate_v1(token: &[u8; 32], data: &[u8]) -> Vec<u8> {
            v1::authenticate(token, data).to_vec()
        }
    }

    /// Records and scripts the questions asked of the user.
    #[derive(Default)]
    struct PromptLog {
        verifications: usize,
        /// The operation that every verification prompt named.
        operations: Vec<String>,
        presences: usize,
        /// `(summary, body)` of every lowering consent question.
        lowerings: Vec<(String, String)>,
    }

    struct ScriptedPrompts {
        log: Arc<Mutex<PromptLog>>,
        verification: NotificationResult,
        lowering: core::result::Result<NotificationResult, String>,
        automatic: core::result::Result<bool, String>,
        /// Set during the lowering question: the client cancels.
        cancels: Arc<AtomicBool>,
    }

    impl ScriptedPrompts {
        fn new(
            lowering: core::result::Result<NotificationResult, String>,
        ) -> (Self, Arc<Mutex<PromptLog>>) {
            let log = Arc::new(Mutex::new(PromptLog::default()));
            (
                Self {
                    log: log.clone(),
                    verification: NotificationResult::Accepted,
                    lowering,
                    automatic: Ok(false),
                    cancels: Arc::default(),
                },
                log,
            )
        }
    }

    impl crate::human_prompts::HumanPrompts for ScriptedPrompts {
        fn user_presence(
            &mut self,
            _: &str,
            _: Option<&str>,
            _: Option<&str>,
            _: u32,
        ) -> core::result::Result<NotificationResult, String> {
            self.log.lock().unwrap().presences += 1;
            Ok(NotificationResult::Accepted)
        }

        fn user_verification(
            &mut self,
            operation: &str,
            _: Option<&str>,
            _: Option<&str>,
            _: u32,
        ) -> core::result::Result<NotificationResult, String> {
            let mut log = self.log.lock().unwrap();
            log.verifications += 1;
            log.operations.push(operation.to_string());
            Ok(self.verification)
        }

        fn confirm_credential_change(
            &mut self,
            summary: &str,
            body: &str,
            _: u32,
        ) -> core::result::Result<NotificationResult, String> {
            self.log
                .lock()
                .unwrap()
                .lowerings
                .push((summary.to_string(), body.to_string()));
            self.cancels.store(true, Ordering::Relaxed);
            self.lowering.clone()
        }

        fn interaction_is_automatic(&self) -> core::result::Result<bool, String> {
            self.automatic.clone()
        }
    }

    /// Service over a local store seeded with `credentials` and a configured PIN.
    fn cred_protect_service(
        credentials: &[Credential],
        with_pin: bool,
    ) -> (
        AuthenticatorService<LocalStorageAdapter, TestPinStorage>,
        tempfile::TempDir,
    ) {
        cred_protect_service_with(
            credentials,
            with_pin,
            SecurityConfig::default(),
            PinConfig::default(),
        )
    }

    fn cred_protect_service_with(
        credentials: &[Credential],
        with_pin: bool,
        security_config: SecurityConfig,
        pin_config: PinConfig,
    ) -> (
        AuthenticatorService<LocalStorageAdapter, TestPinStorage>,
        tempfile::TempDir,
    ) {
        let temp_dir = tempfile::tempdir().expect("create temp directory");
        let cred_dir = temp_dir.path().join("credentials");
        std::fs::create_dir_all(&cred_dir).expect("create credential directory");
        let mut storage = LocalStorageAdapter::new(cred_dir).expect("create credential storage");
        for credential in credentials {
            storage
                .write(credential_ref(credential))
                .expect("seed credential");
        }
        let state = if with_pin {
            platform::pin_state()
        } else {
            PinState::new()
        };
        let service = AuthenticatorService::with_pin_storage(
            storage,
            Some(Arc::new(Mutex::new(TestPinStorage::new(state)))),
            security_config,
            pin_config,
        )
        .expect("create authenticator service");
        (service, temp_dir)
    }

    fn stored_level(
        service: &AuthenticatorService<LocalStorageAdapter, TestPinStorage>,
        id: &[u8],
    ) -> Option<u8> {
        lock_shared_storage(&service.storage)
            .read(id)
            .expect("read credential")
            .extensions
            .cred_protect
    }

    /// Send the vendor command; `auth` is `(protocol, param)` or `None` for no authorization.
    fn send_set_cred_protect(
        service: &mut AuthenticatorService<LocalStorageAdapter, TestPinStorage>,
        ids: &[Vec<u8>],
        level: u8,
        auth: Option<(u8, Vec<u8>)>,
    ) -> Vec<u8> {
        use soft_fido2_ctap::cbor::MapBuilder;

        let mut builder = MapBuilder::new()
            .insert(1, crate::credential_protection::SET_CRED_PROTECT_SUBCOMMAND)
            .and_then(|b| {
                b.insert(
                    2,
                    ids.iter()
                        .map(|id| serde_bytes::ByteBuf::from(id.clone()))
                        .collect::<Vec<_>>(),
                )
            })
            .and_then(|b| b.insert(3, level))
            .expect("request");
        if let Some((protocol, param)) = auth {
            builder = builder
                .insert(4, protocol)
                .and_then(|b| b.insert_bytes(5, &param))
                .expect("authorization");
        }
        let mut request = vec![CMD_PASSLESS_SET_CRED_PROTECT];
        request.extend(builder.build().expect("request"));
        let mut response = Vec::new();
        service
            .handle(&request, &mut response)
            .expect("handle set-cred-protect");
        response
    }

    fn authorized(token: &[u8; 32], ids: &[Vec<u8>], level: u8) -> Option<(u8, Vec<u8>)> {
        Some((
            2,
            platform::authenticate(token, &set_cred_protect_auth_data(level, ids)),
        ))
    }

    const CM_PERMISSION: u8 = soft_fido2::request::Permission::CredentialManagement as u8;

    #[test]
    fn test_set_cred_protect_changes_only_the_level_after_pin_authorization() {
        use crate::credential_protection::{parse_response, test_support::test_credential};

        let ssh_a = test_credential(1, "ssh:", Some(3));
        let ssh_b = test_credential(2, "ssh:", Some(3));
        let other = test_credential(3, "example.com", Some(3));
        let (mut service, _dir) =
            cred_protect_service(&[ssh_a.clone(), ssh_b.clone(), other.clone()], true);
        let ids = vec![ssh_a.id.clone(), ssh_b.id.clone()];

        let token = platform::pin_token(&mut service, platform::PIN, CM_PERMISSION, None)
            .expect("PIN token");
        let response = send_set_cred_protect(&mut service, &ids, 1, authorized(&token, &ids, 1));
        assert_eq!(response.first(), Some(&0x00), "status {response:02x?}");
        let changes = parse_response(&response[1..]).expect("response");
        assert_eq!(changes.len(), 2);
        assert!(changes.iter().all(|c| c.previous == 3 && c.current == 1));
        assert_eq!(changes[0].credential_id, ssh_a.id);

        for original in [&ssh_a, &ssh_b] {
            let stored = lock_shared_storage(&service.storage)
                .read(&original.id)
                .expect("read");
            let mut expected = original.clone();
            expected.extensions.cred_protect = Some(1);
            assert_eq!(stored, expected, "only credProtect may differ");
        }
        assert_eq!(
            stored_level(&service, &other.id),
            Some(3),
            "other RP untouched"
        );

        // Raising works too (a fresh token: the previous one covered other data).
        let token = platform::pin_token(&mut service, platform::PIN, CM_PERMISSION, None)
            .expect("PIN token");
        let one = vec![ssh_a.id.clone()];
        let response = send_set_cred_protect(&mut service, &one, 3, authorized(&token, &one, 3));
        assert_eq!(response.first(), Some(&0x00));
        assert_eq!(stored_level(&service, &ssh_a.id), Some(3));
        assert_eq!(stored_level(&service, &ssh_b.id), Some(1));
    }

    /// A service that can export `credential`, for the key "home-backup" in `keys`.
    struct Exporting {
        service: AuthenticatorService<LocalStorageAdapter, TestPinStorage>,
        log: Arc<Mutex<PromptLog>>,
        credential: Credential,
        _dir: tempfile::TempDir,
        _keys: tempfile::TempDir,
    }

    impl Exporting {
        fn new(
            with_pin: bool,
            answer: core::result::Result<NotificationResult, String>,
            automatic: core::result::Result<bool, String>,
        ) -> Self {
            use crate::credential_backup::TEST_WRAPPING_KEY_DIR;
            use crate::credential_protection::test_support::test_credential;

            use std::os::unix::fs::OpenOptionsExt;

            let keys = tempfile::tempdir().expect("create key directory");
            let mut key = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(keys.path().join("home-backup.key"))
                .expect("create wrapping key");
            std::io::Write::write_all(&mut key, &[7; 32]).expect("write wrapping key");
            TEST_WRAPPING_KEY_DIR.set(Some(keys.path().to_path_buf()));

            let mut credential = test_credential(1, "example.com", Some(3));
            credential.backup_state = CredentialBackupState::Eligible;
            credential.user.name = Some("alice\n<b>Site: other.example</b>".to_string());
            let (service, dir) = cred_protect_service_with(
                std::slice::from_ref(&credential),
                with_pin,
                SecurityConfig {
                    enable_credential_backup: true,
                    ..Default::default()
                },
                PinConfig::default(),
            );
            let (mut prompts, log) = ScriptedPrompts::new(answer);
            prompts.automatic = automatic;
            service.set_prompts(prompts);
            Self {
                service,
                log,
                credential,
                _dir: dir,
                _keys: keys,
            }
        }

        /// From the PIN, or from the built-in verification without one.
        fn token(&mut self, with_pin: bool) -> [u8; 32] {
            let way = match with_pin {
                true => platform::Way::Pin(platform::PIN),
                false => platform::Way::BuiltInUv,
            };
            platform::token(&mut self.service, 2, way, CM_PERMISSION, None).expect("token")
        }

        fn prepare(&mut self, with_pin: bool, recipient: &str) -> Vec<u8> {
            let token = self.token(with_pin);
            let auth_data = backup_prepare_auth_data(&self.credential.id, recipient);
            let request = soft_fido2_ctap::cbor::MapBuilder::new()
                .insert(1, BACKUP_PREPARE_SUBCOMMAND)
                .and_then(|b| b.insert_bytes(2, &self.credential.id))
                .and_then(|b| b.insert(3, recipient))
                .and_then(|b| b.insert(4, 2u8))
                .and_then(|b| b.insert_bytes(5, &platform::authenticate(&token, &auth_data)))
                .and_then(|b| b.build())
                .expect("request");
            self.send(request)
        }

        fn commit(&mut self, token: &[u8], authorization: Option<(u8, Vec<u8>)>) -> Vec<u8> {
            use crate::commands::client::backup_commit_request;

            self.send(backup_commit_request(&self.credential.id, token, authorization).unwrap())
        }

        fn send(&mut self, params: Vec<u8>) -> Vec<u8> {
            let mut response = Vec::new();
            self.service
                .handle(&[vec![CMD_PASSLESS_BACKUP], params].concat(), &mut response)
                .expect("handle the export");
            response
        }

        fn questions(&self) -> Vec<(String, String)> {
            self.log.lock().unwrap().lowerings.clone()
        }

        fn is_backed_up(&self) -> bool {
            let mut storage = lock_shared_storage(&self.service.storage);
            let stored = storage.read(&self.credential.id).expect("read");
            stored.backup_state.is_backed_up()
        }
    }

    /// The copy in the answer to a prepare, and its token.
    fn exported(response: &[u8]) -> (Vec<u8>, Vec<u8>) {
        assert_eq!(response.first(), Some(&0), "{response:02x?}");
        let parser = soft_fido2_ctap::cbor::MapParser::from_bytes(&response[1..]).unwrap();
        (parser.get_bytes(1).unwrap(), parser.get_bytes(2).unwrap())
    }

    #[test]
    fn an_export_needs_a_yes_or_the_pin_where_nobody_can_be_asked() {
        const DENIED: u8 = StatusCode::OperationDenied as u8;
        const NOBODY: u8 = StatusCode::NotAllowed as u8;

        let yes = || Ok(NotificationResult::Accepted);
        let failed = || Err("no notification server".to_string());
        for (with_pin, answer, automatic, status, questions) in [
            (false, yes(), Ok(false), 0, 1),
            (true, yes(), Ok(false), 0, 1),
            (false, Ok(NotificationResult::Denied), Ok(false), DENIED, 1),
            (true, Ok(NotificationResult::Denied), Ok(false), DENIED, 1),
            (
                false,
                Ok(NotificationResult::Dismissed),
                Ok(false),
                DENIED,
                1,
            ),
            (
                true,
                Ok(NotificationResult::Dismissed),
                Ok(false),
                DENIED,
                1,
            ),
            (false, failed(), Ok(false), NOBODY, 1),
            (true, failed(), Ok(false), NOBODY, 1),
            (false, yes(), Ok(true), NOBODY, 0),
            (true, yes(), Ok(true), 0, 0),
            (false, yes(), Err("unreadable".to_string()), NOBODY, 0),
            (true, yes(), Err("unreadable".to_string()), NOBODY, 0),
        ] {
            let case = format!("PIN {with_pin}, {answer:?}, automatic {automatic:?}");
            let mut exporting = Exporting::new(with_pin, answer, automatic);
            let response = exporting.prepare(with_pin, "home-backup");
            assert_eq!(exporting.questions().len(), questions, "{case}");
            if status != 0 {
                assert_eq!(response, [status], "{case}");
                assert!(exporting.service.pending_backups.is_empty(), "{case}");
                continue;
            }
            let (bundle, _) = exported(&response);
            let copy = decrypt_credential(&bundle).expect("decrypt");
            assert_eq!(copy.id, exporting.credential.id, "{case}");
            assert!(!exporting.is_backed_up(), "{case}: not saved yet");
        }
    }

    #[test]
    fn the_question_names_the_passkey_and_the_key_of_the_copy() {
        let mut exporting = Exporting::new(true, Ok(NotificationResult::Denied), Ok(false));
        exporting.prepare(true, "home-backup");
        let (title, text) = exporting.questions().remove(0);
        assert!(title.contains("Export a passkey?"), "{title}");
        assert!(
            text.starts_with("Site: example.com\nAccount: alice bSite: other.example/b\n\n"),
            "{text}"
        );
        assert!(text.contains("\"home-backup\""), "{text}");

        // Nobody is asked for what cannot be done, or without an authorization.
        let mut exporting = Exporting::new(true, Ok(NotificationResult::Accepted), Ok(false));
        assert_ne!(exporting.prepare(true, "another-key")[0], 0);
        exporting.credential.id = vec![9; 32];
        assert_ne!(exporting.prepare(true, "home-backup")[0], 0);
        let unauthorized = soft_fido2_ctap::cbor::MapBuilder::new()
            .insert(1, BACKUP_PREPARE_SUBCOMMAND)
            .and_then(|b| b.insert_bytes(2, &[1; 32]))
            .and_then(|b| b.insert(3, "home-backup"))
            .and_then(|b| b.insert(4, 2u8))
            .and_then(|b| b.insert_bytes(5, &[0; 32]))
            .and_then(|b| b.build())
            .unwrap();
        assert_ne!(exporting.send(unauthorized)[0], 0);
        assert!(exporting.questions().is_empty());
    }

    #[test]
    fn an_export_that_the_client_cancels_gives_nothing() {
        for answer in [NotificationResult::Dismissed, NotificationResult::Denied] {
            let mut exporting = Exporting::new(true, Ok(answer), Ok(false));
            let (mut prompts, _) = ScriptedPrompts::new(Ok(answer));
            prompts.cancels = exporting.service.cancelled();
            exporting.service.set_prompts(prompts);
            assert_eq!(
                exporting.prepare(true, "home-backup"),
                [StatusCode::KeepaliveCancel as u8]
            );
            assert!(exporting.service.pending_backups.is_empty());
        }
    }

    /// The yes to the export covers the note that the copy is saved: once, for this copy, for a minute.
    #[test]
    fn a_commit_needs_no_authorization_of_its_own_right_after_the_yes() {
        const REFUSED: [u8; 1] = [StatusCode::PuatRequired as u8];

        for with_pin in [false, true] {
            let start = || Exporting::new(with_pin, Ok(NotificationResult::Accepted), Ok(false));
            let mut exporting = start();
            assert_eq!(
                exporting.commit(&[0; 32], None),
                REFUSED,
                "nothing exported"
            );
            let (_, token) = exported(&exporting.prepare(with_pin, "home-backup"));
            for wrong in [&[0; 32][..], &token[..31], &[]] {
                assert_eq!(exporting.commit(wrong, None), REFUSED);
            }
            assert!(!exporting.is_backed_up());
            let verifications = exporting.log.lock().unwrap().verifications;
            assert_eq!(exporting.commit(&token, None)[0], 0);
            assert!(exporting.is_backed_up());
            assert_eq!(exporting.log.lock().unwrap().verifications, verifications);
            assert_eq!(exporting.questions().len(), 1);
            assert_eq!(exporting.commit(&token, None), REFUSED, "only once");

            // Later, it needs an authorization, as before.
            let mut exporting = start();
            let (_, token) = exported(&exporting.prepare(with_pin, "home-backup"));
            let id = exporting.credential.id.clone();
            exporting
                .service
                .pending_backups
                .get_mut(&id)
                .unwrap()
                .allowed_at -= PendingBackup::COVERS_COMMIT;
            assert_eq!(exporting.commit(&token, None), REFUSED);
            assert_ne!(exporting.commit(&token, Some((2, vec![0; 32])))[0], 0);
            assert!(!exporting.is_backed_up());
            let puat = exporting.token(with_pin);
            let param = platform::authenticate(&puat, &backup_commit_auth_data(&id, &token));
            assert_eq!(exporting.commit(&token, Some((2, param)))[0], 0);
            assert!(exporting.is_backed_up());
        }
    }

    /// A wrong authorization is not ignored because of the yes.
    #[test]
    fn a_commit_with_a_wrong_authorization_is_refused_right_after_the_yes() {
        let mut exporting = Exporting::new(true, Ok(NotificationResult::Accepted), Ok(false));
        let (_, token) = exported(&exporting.prepare(true, "home-backup"));
        assert_ne!(exporting.commit(&token, Some((2, vec![0; 32])))[0], 0);
        assert!(!exporting.is_backed_up());
    }

    /// soft-fido2 writes back what it read, so a rename stores a counter just below the clock. The next
    /// sign-in is above it, even in the same second.
    #[test]
    fn a_rename_never_lowers_the_signature_counter() {
        use crate::credential_protection::test_support::test_credential;
        use crate::storage::test_clock::Clock;

        use soft_fido2_ctap::cbor::{MapBuilder, Value, encode};

        let _clock = Clock::at(1_000);
        for (before, after) in [(41, 999), (5_000, 5_000)] {
            let mut credential = test_credential(1, "example.com", Some(1));
            credential.sign_count = before;
            let (mut service, _dir) = cred_protect_service(std::slice::from_ref(&credential), true);
            let token = platform::pin_token(&mut service, platform::PIN, CM_PERMISSION, None)
                .expect("PIN token");
            let text = |text: &str| Value::Text(text.to_string());
            let params = Value::Map(vec![
                (
                    Value::Integer(2),
                    Value::Map(vec![
                        (text("id"), Value::Bytes(credential.id.clone())),
                        (text("type"), text("public-key")),
                    ]),
                ),
                (
                    Value::Integer(3),
                    Value::Map(vec![
                        (text("id"), Value::Bytes(credential.user.id.clone())),
                        (text("name"), text("renamed")),
                    ]),
                ),
            ]);
            let mut signed = vec![0x07];
            signed.extend(encode(&params).expect("parameters"));
            let mut request = vec![0x0a];
            request.extend(
                MapBuilder::new()
                    .insert(1, 0x07u8)
                    .and_then(|b| b.insert(2, &params))
                    .and_then(|b| b.insert(3, 2u8))
                    .and_then(|b| b.insert_bytes(4, &platform::authenticate(&token, &signed)))
                    .and_then(|b| b.build())
                    .expect("updateUserInformation"),
            );
            let mut response = Vec::new();
            service.handle(&request, &mut response).expect("handle");
            assert_eq!(response.first(), Some(&0x00), "status {response:02x?}");
            let mut storage = lock_shared_storage(&service.storage);
            let stored = storage.read(&credential.id).expect("read");
            assert_eq!(stored.user.name.as_deref(), Some("renamed"));
            assert_eq!(stored.sign_count, after);
            assert!(storage.next_counter(&stored, 1_000).expect("sign-in") >= 1_000);
        }
    }

    #[test]
    fn test_set_cred_protect_rejects_requests_without_valid_authorization() {
        use crate::credential_protection::test_support::test_credential;

        let credential = test_credential(1, "ssh:", Some(3));
        let ids = vec![credential.id.clone()];

        for with_pin in [true, false] {
            let (mut service, _dir) =
                cred_protect_service(std::slice::from_ref(&credential), with_pin);
            let unchanged = |service: &AuthenticatorService<_, _>| {
                assert_eq!(stored_level(service, &credential.id), Some(3));
            };

            // No authorization at all, whether or not a PIN is set.
            let response = send_set_cred_protect(&mut service, &ids, 1, None);
            assert_eq!(
                response,
                vec![StatusCode::PuatRequired as u8],
                "pin={with_pin}"
            );
            unchanged(&service);

            // An authorization parameter without any token having been issued.
            let response = send_set_cred_protect(&mut service, &ids, 1, Some((2, vec![0u8; 32])));
            assert_eq!(
                response,
                vec![StatusCode::PuatRequired as u8],
                "pin={with_pin}"
            );
            unchanged(&service);
        }

        let (mut service, _dir) = cred_protect_service(std::slice::from_ref(&credential), true);
        let token = platform::pin_token(&mut service, platform::PIN, CM_PERMISSION, None)
            .expect("PIN token");

        // A well-formed parameter computed over a different level does not authorize this one.
        let response = send_set_cred_protect(&mut service, &ids, 1, authorized(&token, &ids, 2));
        assert_eq!(response, vec![StatusCode::PinAuthInvalid as u8]);
        // Nor does one computed over a different credential.
        let other_ids = vec![vec![9u8; 32]];
        let response =
            send_set_cred_protect(&mut service, &ids, 1, authorized(&token, &other_ids, 1));
        assert_eq!(response, vec![StatusCode::PinAuthInvalid as u8]);
        // Nor does an unknown protocol.
        let response = send_set_cred_protect(
            &mut service,
            &ids,
            1,
            Some((7, platform::authenticate(&token, b"x"))),
        );
        assert_ne!(response.first(), Some(&0x00));
        assert_eq!(stored_level(&service, &credential.id), Some(3));

        // A genuine token without the credential-management permission is not enough.
        let token = platform::pin_token(
            &mut service,
            platform::PIN,
            soft_fido2::request::Permission::MakeCredential as u8,
            Some("ssh:"),
        )
        .expect("make-credential token");
        let response = send_set_cred_protect(&mut service, &ids, 1, authorized(&token, &ids, 1));
        assert_eq!(response, vec![StatusCode::UnauthorizedPermission as u8]);
        assert_eq!(stored_level(&service, &credential.id), Some(3));

        // And a wrong PIN yields no token at all.
        assert!(platform::pin_token(&mut service, "0000", CM_PERMISSION, None).is_err());
    }

    #[test]
    fn test_set_cred_protect_rejects_invalid_levels_and_unknown_credentials() {
        use crate::credential_protection::test_support::test_credential;

        let credential = test_credential(1, "ssh:", Some(3));
        let ids = vec![credential.id.clone()];
        let (mut service, _dir) = cred_protect_service(std::slice::from_ref(&credential), true);
        let token = platform::pin_token(&mut service, platform::PIN, CM_PERMISSION, None)
            .expect("PIN token");

        for level in [0u8, 4, 255] {
            let response =
                send_set_cred_protect(&mut service, &ids, level, authorized(&token, &ids, level));
            assert_eq!(
                response,
                vec![StatusCode::InvalidParameter as u8],
                "level {level}"
            );
        }
        assert_eq!(stored_level(&service, &credential.id), Some(3));

        let unknown = vec![vec![9u8; 32]];
        let response =
            send_set_cred_protect(&mut service, &unknown, 1, authorized(&token, &unknown, 1));
        assert_eq!(response, vec![StatusCode::NoCredentials as u8]);

        // A missing credential in a batch leaves the existing one unchanged.
        let batch = vec![credential.id.clone(), vec![9u8; 32]];
        let response =
            send_set_cred_protect(&mut service, &batch, 1, authorized(&token, &batch, 1));
        assert_eq!(response, vec![StatusCode::NoCredentials as u8]);
        assert_eq!(stored_level(&service, &credential.id), Some(3));
    }

    fn authorized_v1(token: &[u8; 32], ids: &[Vec<u8>], level: u8) -> Option<(u8, Vec<u8>)> {
        Some((
            1,
            platform::authenticate_v1(token, &set_cred_protect_auth_data(level, ids)),
        ))
    }

    fn ids_of(credentials: &[&Credential]) -> Vec<Vec<u8>> {
        credentials.iter().map(|c| c.id.clone()).collect()
    }

    /// Lower `ids` to `level` with a built-in UV token (no PIN configured), the prompts being
    /// `prompts`. Returns the response and the prompt log.
    fn lower_with_built_in_uv(
        service: &mut AuthenticatorService<LocalStorageAdapter, TestPinStorage>,
        ids: &[Vec<u8>],
        level: u8,
    ) -> Vec<u8> {
        let token = platform::token(service, 2, platform::Way::BuiltInUv, CM_PERMISSION, None)
            .expect("built-in UV token");
        send_set_cred_protect(service, ids, level, authorized(&token, ids, level))
    }

    #[test]
    fn test_set_cred_protect_without_pin_asks_a_dedicated_question_before_lowering() {
        use crate::credential_protection::{parse_response, test_support::test_credential};

        let ssh_a = test_credential(1, "ssh:", Some(3));
        let ssh_b = test_credential(2, "ssh:", Some(3));
        let (mut service, _dir) = cred_protect_service(&[ssh_a.clone(), ssh_b.clone()], false);
        let (prompts, log) = ScriptedPrompts::new(Ok(NotificationResult::Accepted));
        service.set_prompts(prompts);
        let ids = ids_of(&[&ssh_a, &ssh_b]);

        let response = lower_with_built_in_uv(&mut service, &ids, 1);
        assert_eq!(response.first(), Some(&0x00), "status {response:02x?}");
        let changes = parse_response(&response[1..]).expect("response");
        assert!(changes.iter().all(|c| c.previous == 3 && c.current == 1));
        assert_eq!(stored_level(&service, &ssh_a.id), Some(1));
        assert_eq!(stored_level(&service, &ssh_b.id), Some(1));

        let log = log.lock().unwrap();
        assert_eq!(log.verifications, 1, "the built-in UV prompt for the token");
        assert_eq!(log.lowerings.len(), 1, "exactly one dedicated question");
        let (summary, body) = &log.lowerings[0];
        assert!(summary.contains("Lower Credential Protection"), "{summary}");
        assert!(body.contains("2 credential(s)"), "{body}");
        assert!(body.contains("for ssh:"), "{body}");
        assert!(body.contains("3 \u{2192} 1"), "{body}");
        assert!(body.contains("presence only"), "{body}");
    }

    #[test]
    fn a_cancelled_question_before_lowering_ends_the_request_as_cancelled() {
        use crate::credential_protection::test_support::test_credential;

        let credential = test_credential(1, "ssh:", Some(3));
        let (mut service, _dir) = cred_protect_service(std::slice::from_ref(&credential), false);
        let (mut prompts, _) = ScriptedPrompts::new(Ok(NotificationResult::Dismissed));
        prompts.cancels = service.cancelled();
        service.set_prompts(prompts);
        let response = lower_with_built_in_uv(&mut service, &ids_of(&[&credential]), 1);
        assert_eq!(response, [StatusCode::KeepaliveCancel as u8]);
        assert_eq!(stored_level(&service, &credential.id), Some(3));
    }

    #[test]
    fn test_set_cred_protect_lowering_refuses_unless_the_user_accepts() {
        use crate::credential_protection::test_support::test_credential;

        let cases: [(
            &str,
            core::result::Result<NotificationResult, String>,
            Option<u8>,
        ); 4] = [
            ("accepted", Ok(NotificationResult::Accepted), None),
            (
                "denied",
                Ok(NotificationResult::Denied),
                Some(StatusCode::OperationDenied as u8),
            ),
            // A closed or timed-out notification refuses just like a denial.
            (
                "closed or timed out",
                Ok(NotificationResult::Dismissed),
                Some(StatusCode::OperationDenied as u8),
            ),
            (
                "prompt error",
                Err("no notification server".to_string()),
                Some(StatusCode::Other as u8),
            ),
        ];
        for (name, answer, refusal) in cases {
            let credential = test_credential(1, "ssh:", Some(3));
            let (mut service, _dir) =
                cred_protect_service(std::slice::from_ref(&credential), false);
            let (prompts, log) = ScriptedPrompts::new(answer);
            service.set_prompts(prompts);

            let response = lower_with_built_in_uv(&mut service, &ids_of(&[&credential]), 1);
            match refusal {
                None => {
                    assert_eq!(response.first(), Some(&0x00), "{name}");
                    assert_eq!(stored_level(&service, &credential.id), Some(1), "{name}");
                }
                Some(status) => {
                    assert_eq!(response, vec![status], "{name}");
                    assert_eq!(stored_level(&service, &credential.id), Some(3), "{name}");
                }
            }
            assert_eq!(log.lock().unwrap().lowerings.len(), 1, "{name}");
        }
    }

    #[test]
    fn test_set_cred_protect_refuses_to_lower_when_prompts_are_auto_approved() {
        use crate::credential_protection::test_support::test_credential;

        for (name, automatic, status) in [
            ("automatic", Ok(true), StatusCode::NotAllowed),
            (
                "unreadable setting",
                Err("invalid PASSLESS_INTERACTION_MODE".to_string()),
                StatusCode::Other,
            ),
        ] {
            let credential = test_credential(1, "ssh:", Some(3));
            let (mut service, _dir) =
                cred_protect_service(std::slice::from_ref(&credential), false);
            let (mut prompts, log) = ScriptedPrompts::new(Ok(NotificationResult::Accepted));
            prompts.automatic = automatic;
            service.set_prompts(prompts);

            let response = lower_with_built_in_uv(&mut service, &ids_of(&[&credential]), 1);
            assert_eq!(response, vec![status as u8], "{name}");
            assert_eq!(stored_level(&service, &credential.id), Some(3), "{name}");
            assert!(
                log.lock().unwrap().lowerings.is_empty(),
                "{name}: no question is shown, the refusal is outright"
            );
        }

        // Raising is still allowed in that mode: it weakens nothing.
        let credential = test_credential(1, "ssh:", Some(1));
        let (mut service, _dir) = cred_protect_service(std::slice::from_ref(&credential), false);
        let (mut prompts, _log) = ScriptedPrompts::new(Ok(NotificationResult::Denied));
        prompts.automatic = Ok(true);
        service.set_prompts(prompts);
        let response = lower_with_built_in_uv(&mut service, &ids_of(&[&credential]), 3);
        assert_eq!(response.first(), Some(&0x00));
        assert_eq!(stored_level(&service, &credential.id), Some(3));
    }

    #[test]
    fn test_set_cred_protect_raising_and_no_ops_need_no_extra_prompt() {
        use crate::credential_protection::test_support::test_credential;

        let low = test_credential(1, "ssh:", Some(1));
        let high = test_credential(2, "ssh:", Some(3));
        let (mut service, _dir) = cred_protect_service(&[low.clone(), high.clone()], false);
        // A denying prompt proves none is asked.
        let (prompts, log) = ScriptedPrompts::new(Ok(NotificationResult::Denied));
        service.set_prompts(prompts);

        // Raise one, leave the other (already 3) unchanged.
        let response = lower_with_built_in_uv(&mut service, &ids_of(&[&low, &high]), 3);
        assert_eq!(response.first(), Some(&0x00), "{response:02x?}");
        assert_eq!(stored_level(&service, &low.id), Some(3));
        assert!(log.lock().unwrap().lowerings.is_empty());
    }

    #[test]
    fn test_set_cred_protect_question_lists_only_what_is_lowered() {
        use crate::credential_protection::test_support::test_credential;

        let lowered = test_credential(1, "ssh:", Some(3));
        let raised = test_credential(2, "ssh:", Some(1));
        let (mut service, _dir) = cred_protect_service(&[lowered.clone(), raised.clone()], false);
        let (prompts, log) = ScriptedPrompts::new(Ok(NotificationResult::Accepted));
        service.set_prompts(prompts);

        // Level 2: credential 1 is lowered (3 -> 2), credential 2 is raised (1 -> 2).
        let response = lower_with_built_in_uv(&mut service, &ids_of(&[&lowered, &raised]), 2);
        assert_eq!(response.first(), Some(&0x00));
        let log = log.lock().unwrap();
        assert!(
            log.lowerings[0].1.contains("1 credential(s)"),
            "{:?}",
            log.lowerings
        );
        assert!(log.lowerings[0].1.contains("3 \u{2192} 2"));
    }

    #[test]
    fn test_set_cred_protect_with_a_pin_the_pin_is_the_consent() {
        use crate::credential_protection::test_support::test_credential;

        let credential = test_credential(1, "ssh:", Some(3));
        // Default configuration: pin.enforcement = optional and always_uv = true refuse the
        // built-in UV prompt while a PIN is set, so only the PIN can mint the token.
        let (mut service, _dir) = cred_protect_service(std::slice::from_ref(&credential), true);
        // A denying, auto-approved-looking prompt layer must not matter: nothing is asked.
        let (mut prompts, log) = ScriptedPrompts::new(Ok(NotificationResult::Denied));
        prompts.automatic = Ok(true);
        service.set_prompts(prompts);
        let ids = ids_of(&[&credential]);

        let token = platform::pin_token(&mut service, platform::PIN, CM_PERMISSION, None)
            .expect("PIN token");
        let response = send_set_cred_protect(&mut service, &ids, 1, authorized(&token, &ids, 1));
        assert_eq!(response.first(), Some(&0x00), "{response:02x?}");
        assert_eq!(stored_level(&service, &credential.id), Some(1));
        let log = log.lock().unwrap();
        assert!(log.lowerings.is_empty(), "no extra prompt");
        assert_eq!(log.verifications, 0);
    }

    #[test]
    fn test_set_cred_protect_with_a_pin_no_built_in_uv_token_can_be_minted() {
        use crate::credential_protection::test_support::test_credential;
        use passless_core::config::PinEnforcement;

        // The PIN is the only consent route in every PIN policy: while a PIN is set the
        // authenticator issues no token after the built-in UV prompt, so one click never
        // authorizes credential management (this is why no extra prompt is needed with a PIN).
        for (enforcement, always_uv) in [
            (PinEnforcement::Never, false),
            (PinEnforcement::Optional, false),
            (PinEnforcement::Optional, true),
            (PinEnforcement::Required, false),
        ] {
            let credential = test_credential(1, "ssh:", Some(3));
            let security = SecurityConfig {
                always_uv,
                ..SecurityConfig::default()
            };
            let pin_config = PinConfig {
                enforcement,
                ..PinConfig::default()
            };
            let (mut service, _dir) = cred_protect_service_with(
                std::slice::from_ref(&credential),
                true,
                security,
                pin_config,
            );
            let (prompts, log) = ScriptedPrompts::new(Ok(NotificationResult::Accepted));
            service.set_prompts(prompts);

            let status = platform::token(
                &mut service,
                2,
                platform::Way::BuiltInUv,
                CM_PERMISSION,
                None,
            )
            .expect_err("no UV token while a PIN is set");
            assert_eq!(status, StatusCode::NotAllowed as u8, "{enforcement:?}");
            assert_eq!(stored_level(&service, &credential.id), Some(3));
            assert!(log.lock().unwrap().lowerings.is_empty());
        }
    }

    #[test]
    fn test_set_cred_protect_rejects_an_rp_bound_credential_management_token() {
        use crate::credential_protection::test_support::test_credential;

        let credential = test_credential(1, "ssh:", Some(3));
        let ids = ids_of(&[&credential]);
        let (mut service, _dir) = cred_protect_service(std::slice::from_ref(&credential), true);

        // Even a token scoped to the credential's own RP is refused: the command spans
        // credentials and keeps the strict, unscoped requirement.
        let token = platform::pin_token(&mut service, platform::PIN, CM_PERMISSION, Some("ssh:"))
            .expect("RP-bound cm token");
        let response = send_set_cred_protect(&mut service, &ids, 1, authorized(&token, &ids, 1));
        assert_eq!(response, vec![StatusCode::UnauthorizedPermission as u8]);
        assert_eq!(stored_level(&service, &credential.id), Some(3));
    }

    #[test]
    fn test_set_cred_protect_accepts_a_protocol_one_pin_uv_auth_param() {
        use crate::credential_protection::test_support::test_credential;

        let credential = test_credential(1, "ssh:", Some(3));
        let ids = ids_of(&[&credential]);
        let (mut service, _dir) = cred_protect_service(std::slice::from_ref(&credential), true);

        let token = platform::token(
            &mut service,
            1,
            platform::Way::Pin(platform::PIN),
            CM_PERMISSION,
            None,
        )
        .expect("protocol 1 token");

        // A 32-byte (protocol 2) parameter does not fit the protocol 1 field.
        let wrong_length = Some((
            1,
            platform::authenticate(&token, &set_cred_protect_auth_data(1, &ids)),
        ));
        let response = send_set_cred_protect(&mut service, &ids, 1, wrong_length);
        assert_eq!(response, vec![StatusCode::PinAuthInvalid as u8]);
        assert_eq!(stored_level(&service, &credential.id), Some(3));

        let response = send_set_cred_protect(&mut service, &ids, 1, authorized_v1(&token, &ids, 1));
        assert_eq!(response.first(), Some(&0x00), "{response:02x?}");
        assert_eq!(stored_level(&service, &credential.id), Some(1));
    }

    /// What `always_uv`, `user_verification_registration` and `user_verification_authentication`
    /// change, and what they must not.
    mod verification_settings {
        use super::*;

        use crate::credential_protection::test_support::test_credential;

        use ciborium::{Value, cbor};
        use sha2::{Digest, Sha256};
        use std::sync::atomic::AtomicBool;

        /// The name of a site makes no difference.
        const SITES: [&str; 2] = ["example.com", "registration.example"];
        const HASH: [u8; 32] = [0x5a; 32];

        #[derive(Clone, Copy, Debug)]
        struct Settings {
            registration: bool,
            sign_in: bool,
            always_uv: bool,
            pin: bool,
        }

        impl Settings {
            fn all() -> impl Iterator<Item = Self> {
                (0..16u8).map(|case| {
                    let [registration, sign_in, always_uv, pin] =
                        [1, 2, 4, 8].map(|bit| case & bit != 0);
                    Self {
                        registration,
                        sign_in,
                        always_uv,
                        pin,
                    }
                })
            }
        }

        struct Human {
            service: AuthenticatorService<LocalStorageAdapter, TestPinStorage>,
            log: Arc<Mutex<PromptLog>>,
            pin: bool,
            _dir: tempfile::TempDir,
        }

        impl Human {
            fn new(passkey: &Credential, settings: Settings) -> Self {
                let (service, dir) = cred_protect_service_with(
                    std::slice::from_ref(passkey),
                    settings.pin,
                    SecurityConfig {
                        always_uv: settings.always_uv,
                        user_verification_registration: settings.registration,
                        user_verification_authentication: settings.sign_in,
                        enable_credential_backup: true,
                        ..Default::default()
                    },
                    PinConfig::default(),
                );
                let (prompts, log) = ScriptedPrompts::new(Ok(NotificationResult::Accepted));
                service.set_prompts(prompts);
                Self {
                    service,
                    log,
                    pin: settings.pin,
                    _dir: dir,
                }
            }

            fn send(&mut self, request: &[u8]) -> u8 {
                let mut response = Vec::new();
                self.service.handle(request, &mut response).expect("handle");
                response[0]
            }

            /// With the PIN if there is one, else with a click.
            fn token(&mut self, permission: u8, rp_id: Option<&str>) -> [u8; 32] {
                let way = if self.pin {
                    platform::Way::Pin(platform::PIN)
                } else {
                    platform::Way::BuiltInUv
                };
                platform::token(&mut self.service, 2, way, permission, rp_id).expect("token")
            }

            /// Presence and verification prompts since the last call.
            fn asked(&self) -> (usize, usize) {
                let log = std::mem::take(&mut *self.log.lock().unwrap());
                (log.presences, log.verifications + log.lowerings.len())
            }

            fn has(&self, passkey: &Credential) -> bool {
                stored(&self.service).contains(&passkey.id)
            }
        }

        fn stored(
            service: &AuthenticatorService<LocalStorageAdapter, TestPinStorage>,
        ) -> Vec<Vec<u8>> {
            let storage = lock_shared_storage(&service.storage);
            let all = storage.indexed_credentials().expect("index");
            all.into_iter().map(|(_, id)| id).collect()
        }

        fn command(code: u8, params: Vec<(i64, Value)>) -> Vec<u8> {
            let params = params.into_iter().map(|(k, v)| (Value::from(k), v));
            let mut request = vec![code];
            ciborium::into_writer(&Value::Map(params.collect()), &mut request).unwrap();
            request
        }

        /// `params` with the pinUvAuthParam of `token` over `data` at key `at`, and its protocol.
        fn authorized_by(
            token: &[u8; 32],
            data: &[u8],
            [param_at, protocol_at]: [i64; 2],
            mut params: Vec<(i64, Value)>,
        ) -> Vec<(i64, Value)> {
            let param = platform::authenticate(token, data);
            params.push((param_at, Value::Bytes(param)));
            params.push((protocol_at, Value::from(2)));
            params.sort_by_key(|(key, _)| *key);
            params
        }

        fn descriptor(passkey: &Credential) -> Value {
            let id = Value::Bytes(passkey.id.clone());
            cbor!({ "id" => id, "type" => "public-key" }).unwrap()
        }

        fn registration(site: &str) -> Vec<(i64, Value)> {
            let user = Value::Bytes(vec![0x42; 16]);
            vec![
                (1, Value::Bytes(HASH.to_vec())),
                (2, cbor!({ "id" => site }).unwrap()),
                (3, cbor!({ "id" => user, "name" => "user" }).unwrap()),
                (4, cbor!([{ "alg" => -7, "type" => "public-key" }]).unwrap()),
            ]
        }

        fn sign_in(site: &str, passkey: &Credential) -> Vec<(i64, Value)> {
            vec![
                (1, Value::from(site)),
                (2, Value::Bytes(HASH.to_vec())),
                (3, Value::Array(vec![descriptor(passkey)])),
            ]
        }

        /// Where a site asks for presence only, each setting decides about its own operation and not
        /// about the other. (A registration of a discoverable passkey always needs verification.)
        #[test]
        fn each_setting_decides_about_its_own_operation() {
            let mut wrong = Vec::new();
            for (site, settings) in SITES
                .into_iter()
                .flat_map(|site| Settings::all().map(move |settings| (site, settings)))
            {
                let passkey = test_credential(1, site, Some(1));
                for (registering, with_token) in
                    [(true, false), (true, true), (false, false), (false, true)]
                {
                    let mut human = Human::new(&passkey, settings);
                    let operations = [
                        (0x01, registration(site), [8, 9]),
                        (0x02, sign_in(site, &passkey), [6, 7]),
                    ];
                    // The other operation before it must not matter.
                    let (code, params, _) = operations[usize::from(registering)].clone();
                    human.send(&command(code, params));
                    human.asked();

                    let (code, mut params, keys) = operations[usize::from(!registering)].clone();
                    if with_token {
                        let token = human.token(code, Some(site));
                        params = authorized_by(&token, &HASH, keys, params);
                    }
                    let succeeded = human.send(&command(code, params)) == 0x00;
                    let own_setting = if registering {
                        settings.registration
                    } else {
                        settings.sign_in
                    };
                    let expected = match (with_token, settings.always_uv, settings.pin) {
                        // The user was verified for the token, by the PIN or by a click.
                        (true, _, pin) => (true, (0, usize::from(!pin))),
                        (false, true, true) => (false, (0, 0)),
                        (false, true, false) => (true, (0, 1)),
                        (false, false, _) => (true, (usize::from(own_setting), 0)),
                    };
                    let seen = (succeeded, human.asked());
                    if seen != expected {
                        wrong.push(format!(
                            "{site} registering={registering} token={with_token} {settings:?}: \
                             {seen:?}, expected {expected:?}"
                        ));
                    }
                }
            }
            assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        }

        #[test]
        fn a_reset_always_asks() {
            let passkey = test_credential(1, SITES[0], Some(3));
            let mut wrong = Vec::new();
            for settings in Settings::all() {
                let mut human = Human::new(&passkey, settings);
                assert_eq!(human.send(&[CMD_RESET]), 0x00, "{settings:?}");
                assert!(!human.has(&passkey), "{settings:?}");
                if human.asked() != (1, 0) {
                    wrong.push(settings);
                }
            }
            assert!(wrong.is_empty(), "{wrong:?}");
        }

        impl Human {
            fn answering(
                mut self,
                question: core::result::Result<NotificationResult, String>,
                automatic: core::result::Result<bool, String>,
            ) -> Self {
                let (mut prompts, log) = ScriptedPrompts::new(question);
                prompts.automatic = automatic;
                self.service.set_prompts(prompts);
                self.log = log;
                self
            }

            fn pin_is_set(&self) -> bool {
                self.service.pin_configured_for_uv_reset().expect("PIN")
            }
        }

        #[test]
        fn the_first_pin_always_needs_a_yes() {
            let passkey = test_credential(1, SITES[0], Some(3));
            let failed = || Err("no notification server".to_string());
            for settings in Settings::all().filter(|settings| !settings.pin) {
                for (question, automatic, status, asked) in [
                    (Ok(NotificationResult::Accepted), Ok(false), 0x00, 1),
                    (Ok(NotificationResult::Denied), Ok(false), 0x27, 1),
                    (Ok(NotificationResult::Dismissed), Ok(false), 0x27, 1),
                    (failed(), Ok(false), 0x30, 1),
                    (failed(), Err("no such mode".to_string()), 0x30, 0),
                    (failed(), Ok(true), 0x00, 0),
                ] {
                    let case = format!("{question:?} {automatic:?} {settings:?}");
                    let mut human = Human::new(&passkey, settings).answering(question, automatic);
                    assert_eq!(
                        platform::set_pin(&mut human.service, "4321"),
                        status,
                        "{case}"
                    );
                    assert_eq!(human.asked(), (0, asked), "{case}");
                    assert_eq!(human.pin_is_set(), status == 0x00, "{case}");
                }
            }
        }

        #[test]
        fn a_pin_that_is_set_is_not_asked_about() {
            let passkey = test_credential(1, SITES[0], Some(3));
            for settings in Settings::all().filter(|settings| settings.pin) {
                let mut human = Human::new(&passkey, settings);
                assert_ne!(platform::set_pin(&mut human.service, "4321"), 0x00);
                assert_eq!(human.asked(), (0, 0), "{settings:?}");
                human.token(CM_PERMISSION, None);
            }
        }

        /// While the question is open, agents can use the store.
        #[test]
        fn the_question_before_the_first_pin_leaves_the_store_free() {
            struct Looking(Arc<Mutex<LocalStorageAdapter>>, Arc<AtomicBool>);

            impl crate::human_prompts::HumanPrompts for Looking {
                fn user_presence(
                    &mut self,
                    _: &str,
                    _: Option<&str>,
                    _: Option<&str>,
                    _: u32,
                ) -> core::result::Result<NotificationResult, String> {
                    unreachable!()
                }

                fn user_verification(
                    &mut self,
                    _: &str,
                    _: Option<&str>,
                    _: Option<&str>,
                    _: u32,
                ) -> core::result::Result<NotificationResult, String> {
                    unreachable!()
                }

                fn confirm_credential_change(
                    &mut self,
                    _: &str,
                    _: &str,
                    _: u32,
                ) -> core::result::Result<NotificationResult, String> {
                    self.1.store(self.0.try_lock().is_ok(), Ordering::Relaxed);
                    Ok(NotificationResult::Accepted)
                }

                fn interaction_is_automatic(&self) -> core::result::Result<bool, String> {
                    Ok(false)
                }
            }

            let passkey = test_credential(1, SITES[0], Some(3));
            let settings = Settings::all().next().expect("settings");
            let mut human = Human::new(&passkey, settings);
            let free = Arc::new(AtomicBool::new(false));
            let storage = human.service.storage.clone();
            human.service.set_prompts(Looking(storage, free.clone()));
            assert_eq!(platform::set_pin(&mut human.service, "4321"), 0x00);
            assert!(free.load(Ordering::Relaxed));
        }

        /// They change no passkey and give none away.
        #[test]
        fn some_requests_ask_nobody() {
            let passkey = test_credential(1, SITES[0], Some(3));
            for settings in Settings::all() {
                let mut human = Human::new(&passkey, settings);
                // More attempts to click: with a PIN, that needs a token.
                let refill = command(CMD_PASSLESS_RESET_UV_RETRIES, vec![(1, Value::from(1))]);
                assert_eq!(human.send(&refill) == 0x00, !settings.pin, "{settings:?}");
                assert_eq!(human.asked(), (0, 0), "{settings:?}");
                // Which security key to use, if there are several.
                assert_eq!(human.send(&[0x0b]), 0x00, "{settings:?}");
                assert_eq!(human.asked(), (usize::from(settings.sign_in), 0));
            }
        }

        /// Without a token, whatever the settings: no passkey is listed, changed, deleted or exported.
        #[test]
        fn managing_passkeys_needs_a_token() {
            let passkey = test_credential(1, SITES[0], Some(3));
            let id = || Value::Bytes(passkey.id.clone());
            let user = cbor!({ "id" => id(), "name" => "other" }).unwrap();
            let one = Value::Map(vec![(Value::from(2), descriptor(&passkey))]);
            let renamed = Value::Map(vec![
                (Value::from(2), descriptor(&passkey)),
                (Value::from(3), user),
            ]);
            let recipient = Value::from("0123456789ABCDEF0123456789ABCDEF01234567");
            let bundle = Value::Bytes(vec![1]);
            let site = Value::Bytes(Sha256::digest(SITES[0]).to_vec());
            let requests = [
                ("count", 0x0a, vec![(1, Value::from(1))]),
                ("list", 0x0a, vec![(1, Value::from(2))]),
                (
                    "list a site",
                    0x0a,
                    vec![(1, Value::from(4)), (2, cbor!({ 1 => site }).unwrap())],
                ),
                ("delete", 0x0a, vec![(1, Value::from(6)), (2, one.clone())]),
                ("rename", 0x0a, vec![(1, Value::from(7)), (2, renamed)]),
                ("large blobs", 0x0c, vec![(1, Value::from(1024))]),
                ("settings", 0x0d, vec![(1, Value::from(2))]),
                ("Yubikey", 0x41, vec![(1, Value::from(6)), (2, one)]),
                (
                    "export",
                    CMD_PASSLESS_BACKUP,
                    vec![(1, Value::from(1)), (2, id()), (3, recipient)],
                ),
                ("restore", CMD_PASSLESS_RESTORE, vec![(1, bundle)]),
            ];
            for settings in Settings::all() {
                let mut human = Human::new(&passkey, settings);
                for (name, code, params) in &requests {
                    let status = human.send(&command(*code, params.clone()));
                    assert_ne!(status, 0x00, "{name}, {settings:?}");
                }
                let ids = ids_of(&[&passkey]);
                let lowered = send_set_cred_protect(&mut human.service, &ids, 1, None);
                assert_ne!(lowered[0], 0x00, "{settings:?}");
                assert_eq!(stored_level(&human.service, &passkey.id), Some(3));
                assert_eq!(human.asked(), (0, 0), "{settings:?}");
            }
        }

        /// The prompt names everything that the token will allow, with what can do most first.
        #[test]
        fn the_prompt_for_a_token_names_what_it_allows() {
            const REGISTER: u8 = 0x01;
            const SIGN_IN: u8 = 0x02;

            let passkey = test_credential(1, SITES[0], Some(3));
            for settings in Settings::all().filter(|settings| !settings.pin) {
                for (permissions, text) in [
                    (REGISTER, "Register a passkey"),
                    (SIGN_IN, "Sign in"),
                    (REGISTER | SIGN_IN, "Register a passkey, sign in"),
                    (CM_PERMISSION, "Manage and delete passkeys"),
                    (
                        CM_PERMISSION | SIGN_IN,
                        "Manage and delete passkeys, sign in",
                    ),
                    (
                        CM_PERMISSION | REGISTER,
                        "Manage and delete passkeys, register a passkey",
                    ),
                    (
                        CM_PERMISSION | REGISTER | SIGN_IN,
                        "Manage and delete passkeys, register a passkey, sign in",
                    ),
                ] {
                    let mut human = Human::new(&passkey, settings);
                    human.token(permissions, Some(SITES[0]));
                    assert_eq!(human.log.lock().unwrap().operations, [text]);
                }
            }
        }

        /// A token that can manage passkeys takes the PIN, or a click where there is none.
        #[test]
        fn a_token_to_manage_passkeys_always_asks() {
            let passkey = test_credential(1, SITES[0], Some(3));
            let ids = ids_of(&[&passkey]);
            for settings in Settings::all() {
                let clicks = usize::from(!settings.pin);
                let mut human = Human::new(&passkey, settings);
                if settings.pin {
                    let way = platform::Way::BuiltInUv;
                    platform::token(&mut human.service, 2, way, CM_PERMISSION, None)
                        .expect_err("a click is not enough with a PIN");
                }
                let token = human.token(CM_PERMISSION, None);
                assert_eq!(human.asked(), (0, clicks), "{settings:?}");

                // Lowering the protection asks once more where one click got the token.
                let auth = authorized(&token, &ids, 1);
                let lowered = send_set_cred_protect(&mut human.service, &ids, 1, auth);
                assert_eq!(lowered[0], 0x00, "{settings:?}");
                assert_eq!(human.asked(), (0, clicks), "{settings:?}");

                let token = human.token(CM_PERMISSION, None);
                human.asked();
                let one = Value::Map(vec![(Value::from(2), descriptor(&passkey))]);
                let mut data = vec![0x06];
                ciborium::into_writer(&one, &mut data).unwrap();
                let params = vec![(1, Value::from(6)), (2, one)];
                let params = authorized_by(&token, &data, [4, 3], params);
                assert_eq!(human.send(&command(0x0a, params)), 0x00, "{settings:?}");
                assert_eq!(human.asked(), (0, 0), "{settings:?}");
                assert!(!human.has(&passkey), "{settings:?}");
            }
        }
    }

    /// What a closed or timed-out prompt, an explicit denial and a policy denial cost: only
    /// somebody refusing may spend one of the built-in UV retries.
    mod uv_budget {
        use super::*;

        use crate::human_prompts::HumanPrompts;

        use ciborium::Value as Cbor;

        const MAX_RETRIES: u8 = 3;
        const CLIENT_DATA_HASH: [u8; 32] = [0x5a; 32];

        /// Answers every prompt with `answer` and counts the verification prompts.
        struct Answering {
            answer: NotificationResult,
            verifications: Arc<Mutex<usize>>,
        }

        impl HumanPrompts for Answering {
            fn user_presence(
                &mut self,
                _: &str,
                _: Option<&str>,
                _: Option<&str>,
                _: u32,
            ) -> core::result::Result<NotificationResult, String> {
                Ok(self.answer)
            }

            fn user_verification(
                &mut self,
                _: &str,
                _: Option<&str>,
                _: Option<&str>,
                _: u32,
            ) -> core::result::Result<NotificationResult, String> {
                *self.verifications.lock().unwrap() += 1;
                Ok(self.answer)
            }

            fn confirm_credential_change(
                &mut self,
                _: &str,
                _: &str,
                _: u32,
            ) -> core::result::Result<NotificationResult, String> {
                Ok(self.answer)
            }

            fn interaction_is_automatic(&self) -> core::result::Result<bool, String> {
                Ok(false)
            }
        }

        struct Harness {
            service: AuthenticatorService<LocalStorageAdapter, TestPinStorage>,
            verifications: Arc<Mutex<usize>>,
            _dir: tempfile::TempDir,
        }

        impl Harness {
            fn new(with_pin: bool, always_uv: bool, enforcement: PinEnforcement) -> Self {
                let (service, dir) = cred_protect_service_with(
                    &[],
                    with_pin,
                    SecurityConfig {
                        always_uv,
                        ..Default::default()
                    },
                    // soft-fido2 refills its in-memory counter to `max_retries`, so keep the two
                    // limits equal: an accepted UV then restores exactly MAX_RETRIES.
                    PinConfig {
                        enforcement,
                        max_retries: MAX_RETRIES,
                        max_uv_retries: MAX_RETRIES,
                        ..Default::default()
                    },
                );
                Self {
                    service,
                    verifications: Arc::new(Mutex::new(0)),
                    _dir: dir,
                }
            }

            fn answer(&self, answer: NotificationResult) {
                self.service.set_prompts(Answering {
                    answer,
                    verifications: self.verifications.clone(),
                });
            }

            fn prompts_shown(&self) -> usize {
                *self.verifications.lock().unwrap()
            }

            fn uv_retries(&self) -> u8 {
                self.service
                    .authenticator
                    .uv_retries()
                    .expect("read UV retries")
            }

            fn send(&mut self, request: &[u8]) -> Vec<u8> {
                let mut response = Vec::new();
                self.service
                    .handle(request, &mut response)
                    .expect("handle CTAP request");
                response
            }

            /// getPinUvAuthTokenUsingUvWithPermissions: the built-in UV prompt.
            fn uv_token(&mut self) -> core::result::Result<[u8; 32], u8> {
                platform::token(&mut self.service, 2, platform::Way::BuiltInUv, 0x04, None)
            }
        }

        fn text(value: &str) -> Cbor {
            Cbor::Text(value.to_string())
        }

        fn int(value: i64) -> Cbor {
            Cbor::Integer(value.into())
        }

        fn command(code: u8, params: Vec<(Cbor, Cbor)>) -> Vec<u8> {
            let mut request = vec![code];
            ciborium::into_writer(&Cbor::Map(params), &mut request).expect("encode request");
            request
        }

        /// MakeCredential asking for built-in user verification (`"uv": true`), no pinUvAuthParam.
        fn make_credential_with_uv(rp_id: &str) -> Vec<u8> {
            command(
                0x01,
                vec![
                    (int(1), Cbor::Bytes(CLIENT_DATA_HASH.to_vec())),
                    (int(2), Cbor::Map(vec![(text("id"), text(rp_id))])),
                    (
                        int(3),
                        Cbor::Map(vec![
                            (text("id"), Cbor::Bytes(vec![0x42; 16])),
                            (text("name"), text("user")),
                        ]),
                    ),
                    (
                        int(4),
                        Cbor::Array(vec![Cbor::Map(vec![
                            (text("alg"), int(-7)),
                            (text("type"), text("public-key")),
                        ])]),
                    ),
                    (int(7), Cbor::Map(vec![(text("uv"), Cbor::Bool(true))])),
                ],
            )
        }

        /// GetAssertion for `credential_id` asking for user verification, no pinUvAuthParam.
        fn get_assertion_with_uv(rp_id: &str, credential_id: &[u8]) -> Vec<u8> {
            command(
                0x02,
                vec![
                    (int(1), text(rp_id)),
                    (int(2), Cbor::Bytes(CLIENT_DATA_HASH.to_vec())),
                    (
                        int(3),
                        Cbor::Array(vec![Cbor::Map(vec![
                            (text("id"), Cbor::Bytes(credential_id.to_vec())),
                            (text("type"), text("public-key")),
                        ])]),
                    ),
                    (
                        int(5),
                        Cbor::Map(vec![
                            (text("up"), Cbor::Bool(true)),
                            (text("uv"), Cbor::Bool(true)),
                        ]),
                    ),
                ],
            )
        }

        fn enrolled_credential_id(response: &[u8]) -> Vec<u8> {
            assert_eq!(response.first(), Some(&0x00), "status {response:02x?}");
            let attestation: Cbor = ciborium::from_reader(&response[1..]).expect("attestation");
            let auth_data = match &attestation {
                Cbor::Map(entries) => entries
                    .iter()
                    .find_map(|(k, v)| match (k, v) {
                        (Cbor::Integer(i), Cbor::Bytes(bytes)) if i128::from(*i) == 2 => {
                            Some(bytes.clone())
                        }
                        _ => None,
                    })
                    .expect("authData"),
                other => panic!("expected a map, got {other:?}"),
            };
            let id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
            auth_data[55..55 + id_len].to_vec()
        }

        const USER_ACTION_TIMEOUT: u8 = StatusCode::UserActionTimeout as u8;

        #[test]
        fn an_explicit_deny_consumes_a_retry() {
            let mut harness = Harness::new(false, false, PinEnforcement::Optional);
            harness.answer(NotificationResult::Denied);

            assert_eq!(harness.uv_retries(), MAX_RETRIES);
            assert_eq!(
                harness.uv_token(),
                Err(StatusCode::OperationDenied as u8),
                "an explicit deny still fails closed"
            );
            assert_eq!(harness.uv_retries(), MAX_RETRIES - 1);

            let response = harness.send(&make_credential_with_uv("denied.example"));
            assert_eq!(response, vec![StatusCode::OperationDenied as u8]);
            assert_eq!(harness.uv_retries(), MAX_RETRIES - 2);

            // The last retry blocks built-in UV: the denial that spends it answers UV_BLOCKED.
            let response = harness.send(&make_credential_with_uv("denied.example"));
            assert_eq!(response, vec![StatusCode::UvBlocked as u8]);
            assert_eq!(harness.uv_retries(), 0);
        }

        #[test]
        fn a_closed_or_timed_out_prompt_costs_nothing_and_fails_closed() {
            let mut harness = Harness::new(false, false, PinEnforcement::Optional);
            harness.answer(NotificationResult::Dismissed);

            // getPinUvAuthTokenUsingUvWithPermissions
            assert_eq!(harness.uv_token(), Err(USER_ACTION_TIMEOUT));
            // MakeCredential with `uv`
            let response = harness.send(&make_credential_with_uv("closed.example"));
            assert_eq!(response, vec![USER_ACTION_TIMEOUT]);

            assert_eq!(harness.prompts_shown(), 2);
            assert_eq!(harness.uv_retries(), MAX_RETRIES, "nobody refused");
            assert_eq!(
                lock_shared_storage(&harness.service.storage).count_credentials(),
                0,
                "nothing is registered without verification"
            );
        }

        #[test]
        fn a_closed_prompt_costs_nothing_for_get_assertion_either() {
            let mut harness = Harness::new(false, false, PinEnforcement::Optional);
            harness.answer(NotificationResult::Accepted);
            let response = harness.send(&make_credential_with_uv("assert.example"));
            let credential_id = enrolled_credential_id(&response);
            // An accepted verification refills the counter.
            let full = MAX_RETRIES;
            assert_eq!(harness.uv_retries(), full);

            harness.answer(NotificationResult::Dismissed);
            let response = harness.send(&get_assertion_with_uv("assert.example", &credential_id));
            assert_eq!(response, vec![USER_ACTION_TIMEOUT]);
            assert_eq!(harness.uv_retries(), full);

            harness.answer(NotificationResult::Denied);
            let response = harness.send(&get_assertion_with_uv("assert.example", &credential_id));
            assert_eq!(response, vec![StatusCode::OperationDenied as u8]);
            assert_eq!(harness.uv_retries(), full - 1);
        }

        #[test]
        fn closing_every_prompt_never_blocks_built_in_uv() {
            let mut harness = Harness::new(false, false, PinEnforcement::Optional);
            harness.answer(NotificationResult::Dismissed);
            for attempt in 0..u32::from(MAX_RETRIES) * 4 {
                let result = harness.uv_token();
                assert_eq!(result, Err(USER_ACTION_TIMEOUT), "attempt {attempt}");
                assert_eq!(harness.uv_retries(), MAX_RETRIES, "attempt {attempt}");
            }

            // UV is still available for the next prompt that is accepted.
            harness.answer(NotificationResult::Accepted);
            assert!(harness.uv_token().is_ok(), "UV was never blocked");
            assert_ne!(harness.uv_retries(), 0);
        }

        #[test]
        fn closing_prompts_does_not_make_an_earlier_denial_worse() {
            let mut harness = Harness::new(false, false, PinEnforcement::Optional);
            harness.answer(NotificationResult::Denied);
            assert_eq!(harness.uv_token(), Err(StatusCode::OperationDenied as u8));
            harness.answer(NotificationResult::Dismissed);
            for _ in 0..10 {
                assert_eq!(harness.uv_token(), Err(USER_ACTION_TIMEOUT));
            }
            assert_eq!(harness.uv_retries(), MAX_RETRIES - 1);
        }

        #[test]
        fn a_closed_user_presence_prompt_still_refuses() {
            // `always_uv = false`, no UV requested: only user presence is asked.
            let mut harness = Harness::new(false, false, PinEnforcement::Optional);
            harness.answer(NotificationResult::Accepted);
            let enroll = command(
                0x01,
                vec![
                    (int(1), Cbor::Bytes(CLIENT_DATA_HASH.to_vec())),
                    (int(2), Cbor::Map(vec![(text("id"), text("up.example"))])),
                    (
                        int(3),
                        Cbor::Map(vec![(text("id"), Cbor::Bytes(vec![7; 16]))]),
                    ),
                    (
                        int(4),
                        Cbor::Array(vec![Cbor::Map(vec![
                            (text("alg"), int(-7)),
                            (text("type"), text("public-key")),
                        ])]),
                    ),
                ],
            );
            let credential_id = enrolled_credential_id(&harness.send(&enroll));

            let sign = command(
                0x02,
                vec![
                    (int(1), text("up.example")),
                    (int(2), Cbor::Bytes(CLIENT_DATA_HASH.to_vec())),
                    (
                        int(3),
                        Cbor::Array(vec![Cbor::Map(vec![
                            (text("id"), Cbor::Bytes(credential_id)),
                            (text("type"), text("public-key")),
                        ])]),
                    ),
                    (int(5), Cbor::Map(vec![(text("up"), Cbor::Bool(true))])),
                ],
            );
            for answer in [NotificationResult::Dismissed, NotificationResult::Denied] {
                harness.answer(answer);
                assert_eq!(
                    harness.send(&sign),
                    vec![StatusCode::OperationDenied as u8],
                    "{answer:?}: presence is refused"
                );
            }
        }

        /// `uv-reset` reports the counter the daemon now enforces, not the configured value.
        /// soft-fido2 refills its in-memory counter to `max_retries`, so with a smaller
        /// `max_uv_retries` the two differ until the next restart; the answer must not claim
        /// the configured one while the daemon allows more denials.
        #[test]
        fn uv_reset_reports_the_counter_in_effect() {
            for (max_retries, max_uv_retries) in [(3, 3), (8, 3)] {
                let (mut service, _dir) = cred_protect_service_with(
                    &[],
                    false,
                    SecurityConfig::default(),
                    PinConfig {
                        max_retries,
                        max_uv_retries,
                        ..Default::default()
                    },
                );
                service.set_prompts(Answering {
                    answer: NotificationResult::Denied,
                    verifications: Arc::new(Mutex::new(0)),
                });
                for _ in 0..max_uv_retries {
                    let _ = platform::token(&mut service, 2, platform::Way::BuiltInUv, 0x04, None);
                }
                assert_eq!(service.authenticator.uv_retries().unwrap(), 0);

                let payload = soft_fido2_ctap::cbor::MapBuilder::new()
                    .insert(1, RESET_UV_RETRIES_SUBCOMMAND)
                    .and_then(|b| b.build())
                    .expect("payload");
                let mut request = vec![CMD_PASSLESS_RESET_UV_RETRIES];
                request.extend_from_slice(&payload);
                let mut response = Vec::new();
                service.handle(&request, &mut response).expect("handle");

                let in_effect = service.authenticator.uv_retries().unwrap();
                assert!(in_effect > 0, "UV is usable again");
                assert_eq!(
                    response,
                    vec![0x00, 0xa1, 0x01, in_effect],
                    "max_retries={max_retries}, max_uv_retries={max_uv_retries}"
                );
                if max_retries == max_uv_retries {
                    assert_eq!(in_effect, max_uv_retries);
                }
            }
        }

        #[test]
        fn the_blocked_hint_fires_whenever_a_request_answers_uv_blocked() {
            let mut harness = Harness::new(false, false, PinEnforcement::Optional);
            harness.answer(NotificationResult::Denied);
            for _ in 0..MAX_RETRIES {
                let _ = harness.uv_token();
            }
            assert_eq!(harness.uv_retries(), 0);

            // getPinUvAuthTokenUsingUv answers UV_BLOCKED before it asks anything.
            let before = harness.prompts_shown();
            captured_log::clear();
            assert_eq!(harness.uv_token(), Err(StatusCode::UvBlocked as u8));
            assert_eq!(harness.prompts_shown(), before);
            let logged = captured_log::errors();
            assert_eq!(logged.len(), 1, "{logged:?}");
            assert!(
                logged[0].contains("passless client pin uv-reset"),
                "{logged:?}"
            );
            assert!(logged[0].contains("UV_BLOCKED"), "{logged:?}");

            // Any other request answered UV_BLOCKED logs it too, and others do not.
            captured_log::clear();
            let _ = harness.send(&[0x04]);
            assert!(captured_log::errors().is_empty());
        }

        /// With a PIN set (and the PIN hint current) built-in UV is not configured, so GetInfo
        /// advertises `uv: false` and soft-fido2 refuses UV requests before asking the callback:
        /// the policy denials in `request_uv` are never reached and no retry is touched.
        #[test]
        fn with_a_current_pin_hint_policy_denials_are_never_asked_for() {
            for (always_uv, enforcement) in [
                (false, PinEnforcement::Required),
                (true, PinEnforcement::Optional),
            ] {
                let mut harness = Harness::new(true, always_uv, enforcement);
                harness.answer(NotificationResult::Accepted);

                let info = harness.send(&[0x04]);
                assert_eq!(get_info_uv(&info), Some(false));
                for _ in 0..MAX_RETRIES * 2 {
                    assert_eq!(
                        harness.send(&make_credential_with_uv("pin.example")),
                        vec![StatusCode::InvalidOption as u8],
                        "always_uv={always_uv}, {enforcement:?}"
                    );
                    assert_eq!(harness.uv_token(), Err(StatusCode::NotAllowed as u8));
                }
                assert_eq!(harness.prompts_shown(), 0);
                assert_eq!(harness.uv_retries(), MAX_RETRIES);
            }
        }

        /// A PIN that is pulled during the request (a synchronized password store) leaves built-in
        /// UV configured, so `request_uv` is reached and refuses by policy.
        /// That refusal answers `UvResult::Unavailable` (soft-fido2 0.19, pando85/soft-fido2#179),
        /// which fails the request like a denial but spends no retry: the counter stays where it was
        /// and UV never becomes blocked. The next request then knows the PIN, because the stored
        /// state is another one; here it never looks like that, to repeat the first one.
        #[test]
        fn policy_denials_consume_no_retries_when_the_pin_is_pulled_meanwhile() {
            for (always_uv, enforcement) in [
                (false, PinEnforcement::Required),
                (true, PinEnforcement::Optional),
            ] {
                let dir = tempfile::tempdir().expect("create temp directory");
                let cred_dir = dir.path().join("credentials");
                std::fs::create_dir_all(&cred_dir).expect("create credential directory");
                let storage = LocalStorageAdapter::new(cred_dir).expect("create storage");
                let pin_storage = Arc::new(Mutex::new(PulledPinStorage {
                    state: Mutex::new(PinState::new()),
                }));
                let mut service = AuthenticatorService::with_pin_storage(
                    storage,
                    Some(pin_storage.clone()),
                    SecurityConfig {
                        always_uv,
                        ..Default::default()
                    },
                    PinConfig {
                        enforcement,
                        max_retries: MAX_RETRIES,
                        max_uv_retries: MAX_RETRIES,
                        ..Default::default()
                    },
                )
                .expect("create authenticator service");
                *pin_storage.lock().unwrap().state.lock().unwrap() = PinState {
                    uv_retries: MAX_RETRIES,
                    ..pin_state_with_pin()
                };
                let verifications = Arc::new(Mutex::new(0));
                service.set_prompts(Answering {
                    answer: NotificationResult::Accepted,
                    verifications: verifications.clone(),
                });
                let context = format!("always_uv={always_uv}, {enforcement:?}");

                // Well past the retry budget: never UV_BLOCKED.
                let mut answers = Vec::new();
                for _ in 0..MAX_RETRIES * 2 {
                    let mut response = Vec::new();
                    service
                        .handle(&make_credential_with_uv("pin.example"), &mut response)
                        .expect("handle CTAP request");
                    answers.push(response);
                }
                assert_eq!(
                    answers,
                    vec![vec![StatusCode::OperationDenied as u8]; MAX_RETRIES as usize * 2],
                    "{context}"
                );
                assert_eq!(
                    service.authenticator.uv_retries().unwrap(),
                    MAX_RETRIES,
                    "{context}"
                );

                // The token path answers OperationDenied each time, with no decrement either.
                for _ in 0..MAX_RETRIES * 2 {
                    assert_eq!(
                        platform::token(&mut service, 2, platform::Way::BuiltInUv, 0x04, None),
                        Err(StatusCode::OperationDenied as u8),
                        "{context}"
                    );
                    assert_eq!(
                        service.authenticator.uv_retries().unwrap(),
                        MAX_RETRIES,
                        "{context}"
                    );
                }
                assert_eq!(*verifications.lock().unwrap(), 0, "nobody was asked");
            }
        }

        #[test]
        fn recognizes_only_a_bare_uv_blocked_status() {
            assert!(is_uv_blocked_response(&[0x3c]));
            assert!(!is_uv_blocked_response(&[0x00]));
            assert!(!is_uv_blocked_response(&[0x3c, 0x00]));
            assert!(!is_uv_blocked_response(&[]));
            assert!(UV_BLOCKED_HINT.contains("passless client pin uv-reset"));
        }

        /// Collects what this thread logs at error level. The test harness runs each test on its
        /// own thread, so the buffer is thread-local.
        mod captured_log {
            use std::cell::RefCell;

            struct Capture;

            thread_local! {
                static ERRORS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
            }

            impl log::Log for Capture {
                fn enabled(&self, _: &log::Metadata) -> bool {
                    true
                }

                fn log(&self, record: &log::Record) {
                    if record.level() == log::Level::Error {
                        ERRORS.with(|errors| errors.borrow_mut().push(record.args().to_string()));
                    }
                }

                fn flush(&self) {}
            }

            static CAPTURE: Capture = Capture;

            pub fn clear() {
                let _ = log::set_logger(&CAPTURE);
                log::set_max_level(log::LevelFilter::Trace);
                ERRORS.with(|errors| errors.borrow_mut().clear());
            }

            pub fn errors() -> Vec<String> {
                ERRORS.with(|errors| errors.borrow().clone())
            }
        }
    }
}

/// Sign-ins of the human authenticator through soft-fido2, which signs and stores the counter itself.
#[cfg(test)]
mod signature_counter_tests {
    use super::*;

    use crate::credential_protection::test_support::test_credential;
    use crate::storage::LocalStorageAdapter;
    use crate::storage::test_clock::{self, Clock};

    use ciborium::Value;
    use ciborium::cbor;

    const RP_ID: &str = "example.com";
    const NEXT_ASSERTION: [u8; 1] = [0x08];

    type Store = Box<dyn CredentialStorage>;
    type Service = AuthenticatorService<Store, ()>;

    /// One copy of the passkeys `credentials`, with the human authenticator of its machine.
    struct Copy {
        service: Service,
        _dir: tempfile::TempDir,
    }

    impl Copy {
        fn new(credentials: &[Credential], security: SecurityConfig) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = LocalStorageAdapter::new(dir.path().to_path_buf()).unwrap();
            let mut store: Store = Box::new(store);
            for credential in credentials {
                store.write(credential_ref(credential)).unwrap();
            }
            let service = Service::with_shared_storage(
                Arc::new(Mutex::new(store)),
                None,
                security,
                PinConfig::default(),
            )
            .unwrap();
            Self { service, _dir: dir }
        }

        fn stored(&self, credential: &Credential) -> u32 {
            let mut store = lock_shared_storage(&self.service.storage);
            store.read(&credential.id).unwrap().sign_count
        }

        /// Send `request` and accept every prompt; returns the ID of the passkey and the counter it signed.
        fn sign(&mut self, request: &[u8]) -> (Vec<u8>, u32) {
            let _prompts = test_prompts::AutoAccept::install();
            self.send(request)
        }

        fn send(&mut self, request: &[u8]) -> (Vec<u8>, u32) {
            let mut response = Vec::new();
            self.service.handle(request, &mut response).unwrap();
            assert_eq!(response[0], 0x00, "CTAP status");
            let reply: Value = ciborium::from_reader(&response[1..]).unwrap();
            let entry = |key: i64| {
                let mut entries = reply.as_map().unwrap().iter();
                &entries.find(|(k, _)| *k == Value::from(key)).unwrap().1
            };
            let id = entry(1).as_map().unwrap()[0].1.as_bytes().unwrap().clone();
            let signed = &entry(2).as_bytes().unwrap()[33..37];
            (id, u32::from_be_bytes(signed.try_into().unwrap()))
        }

        fn sign_in(&mut self, credential: &Credential) -> u32 {
            let (id, counter) = self.sign(&assertion(Some(credential), true, false));
            assert_eq!(id, credential.id);
            assert_eq!(self.stored(credential), counter, "stored as signed");
            counter
        }
    }

    fn security(signature_counter: SignatureCounter) -> SecurityConfig {
        SecurityConfig {
            always_uv: false,
            signature_counter: Some(signature_counter),
            ..Default::default()
        }
    }

    fn passkey(id: u8, sign_count: u32) -> Credential {
        Credential {
            sign_count,
            ..test_credential(id, RP_ID, Some(1))
        }
    }

    fn assertion(allowed: Option<&Credential>, up: bool, uv: bool) -> Vec<u8> {
        let mut params = vec![
            (Value::from(1), Value::from(RP_ID)),
            (Value::from(2), Value::Bytes(vec![0x5a; 32])),
        ];
        if let Some(credential) = allowed {
            let id = Value::Bytes(credential.id.clone());
            let list = cbor!([{ "id" => id, "type" => "public-key" }]).unwrap();
            params.push((Value::from(3), list));
        }
        let options = cbor!({ "up" => up, "uv" => uv }).unwrap();
        params.push((Value::from(5), options));
        let mut request = vec![0x02];
        ciborium::into_writer(&Value::Map(params), &mut request).unwrap();
        request
    }

    #[test]
    fn a_sign_in_takes_the_clock_or_one_more_than_the_stored_counter() {
        let clock = Clock::at(0);
        for (stored, now, expected) in [
            (0, 1_000, 1_000),
            (998, 1_000, 1_000),
            (999, 1_000, 1_000),
            (1_000, 1_000, 1_001),
            (5_000, 1_000, 5_001),
            // A clock that starts at 1970, and one beyond the range of the counter.
            (7, 0, 8),
            (7, u64::from(u32::MAX) + 1, 8),
            // The counter ends: it neither wraps nor goes down.
            (u32::MAX - 1, 1_000, u32::MAX),
            (u32::MAX, 1_000, u32::MAX),
        ] {
            let passkey = passkey(1, stored);
            let mut copy = Copy::new(
                std::slice::from_ref(&passkey),
                security(SignatureCounter::Clock),
            );
            clock.set(now);
            assert_eq!(copy.sign_in(&passkey), expected, "{stored} at {now}");
        }

        let passkey = passkey(1, 0);
        let mut copy = Copy::new(
            std::slice::from_ref(&passkey),
            security(SignatureCounter::Clock),
        );
        // Twice in one second, then with the clock set back, then with the clock right again.
        let signed = [1_000, 1_000, 400, 401, 1_003, 2_000].map(|now| {
            clock.set(now);
            copy.sign_in(&passkey)
        });
        assert_eq!(signed, [1_000, 1_001, 1_002, 1_003, 1_004, 2_000]);
    }

    #[test]
    fn every_kind_of_assertion_follows_the_clock() {
        let clock = Clock::at(1_000);
        let passkeys = [passkey(1, 3), passkey(2, 1_500)];
        let mut copy = Copy::new(&passkeys, security(SignatureCounter::Clock));
        let first = Some(&passkeys[0]);
        assert_eq!(copy.sign(&assertion(first, true, false)).1, 1_000);
        assert_eq!(copy.sign(&assertion(first, false, false)).1, 1_001);
        assert_eq!(copy.sign(&assertion(first, true, true)).1, 1_002);

        // Without an allow list: the first passkey that soft-fido2 takes, then the other one.
        clock.set(2_000);
        let mut signed = [
            copy.sign(&assertion(None, true, false)),
            copy.sign(&NEXT_ASSERTION),
        ];
        signed.sort();
        assert_eq!(
            signed,
            [
                (passkeys[0].id.clone(), 2_000),
                (passkeys[1].id.clone(), 2_000)
            ]
        );
        assert_eq!(passkeys.each_ref().map(|p| copy.stored(p)), [2_000; 2]);
    }

    /// Two machines hold the same passkey and never see each other's sign-ins. On one of them an agent
    /// signs in too, through the store.
    #[test]
    fn two_copies_of_a_passkey_sign_in_by_turns() {
        let passkey = passkey(1, 0);
        let mut seen = 0;
        let clock = Clock::at(0);
        let copies = [&passkey; 2].map(|passkey| {
            Copy::new(
                std::slice::from_ref(passkey),
                security(SignatureCounter::Clock),
            )
        });
        let [mut desktop, mut server] = copies;
        for (turn, on_server) in [true, true, true, false, true, false, false]
            .into_iter()
            .enumerate()
        {
            clock.set(1_000 + turn as u64);
            let counter = match (on_server, turn % 2) {
                (false, _) => desktop.sign_in(&passkey),
                (true, 0) => server.sign_in(&passkey),
                (true, _) => {
                    let mut store = lock_shared_storage(&server.service.storage);
                    let read = store.read(&passkey.id).unwrap();
                    let lowest = lowest_counter(SignatureCounter::Clock);
                    CredentialStorage::next_counter(&mut *store, &read, lowest).unwrap()
                }
            };
            assert!(counter > seen, "turn {turn}: {seen}, then {counter}");
            seen = counter;
        }
    }

    /// Accepts, and sets the clock to when the user answered.
    struct AnswersAt(u64);

    impl crate::human_prompts::HumanPrompts for AnswersAt {
        fn user_presence(
            &mut self,
            _: &str,
            _: Option<&str>,
            _: Option<&str>,
            _: u32,
        ) -> core::result::Result<NotificationResult, String> {
            test_clock::set(self.0);
            Ok(NotificationResult::Accepted)
        }

        fn user_verification(
            &mut self,
            _: &str,
            _: Option<&str>,
            _: Option<&str>,
            _: u32,
        ) -> core::result::Result<NotificationResult, String> {
            unreachable!("presence only")
        }

        fn confirm_credential_change(
            &mut self,
            _: &str,
            _: &str,
            _: u32,
        ) -> core::result::Result<NotificationResult, String> {
            unreachable!("presence only")
        }

        fn interaction_is_automatic(&self) -> core::result::Result<bool, String> {
            Ok(false)
        }
    }

    /// soft-fido2 reads the passkey before it asks: another copy that signs in while the prompt is open
    /// has the higher counter. Trying again works.
    #[test]
    fn a_sign_in_has_the_time_before_its_prompt() {
        let _clock = Clock::at(1_000);
        let passkey = passkey(1, 0);
        let [mut desktop, mut server] = [&passkey; 2].map(|passkey| {
            Copy::new(
                std::slice::from_ref(passkey),
                security(SignatureCounter::Clock),
            )
        });
        desktop.service.set_prompts(AnswersAt(1_010));
        let request = assertion(Some(&passkey), true, false);
        assert_eq!(desktop.send(&request).1, 1_000);
        assert_eq!(server.sign_in(&passkey), 1_010);
        assert_eq!(desktop.send(&request).1, 1_010);
        assert_eq!(desktop.send(&request).1, 1_011);
    }

    #[test]
    fn a_passkey_that_is_not_discoverable_signs_zero() {
        let _clock = Clock::at(1_000);
        let passkey = Credential {
            discoverable: false,
            ..passkey(1, 0)
        };
        let mut copy = Copy::new(
            std::slice::from_ref(&passkey),
            security(SignatureCounter::Clock),
        );
        assert_eq!([(); 2].map(|()| copy.sign_in(&passkey)), [0, 0]);
    }

    #[test]
    fn the_other_modes_do_not_look_at_the_clock_and_the_old_option_wins() {
        let _clock = Clock::at(1_000);
        let passkey = passkey(1, 7);
        let old_option = SecurityConfig {
            constant_signature_counter: true,
            ..security(SignatureCounter::Clock)
        };
        for (security, signed, stored) in [
            (security(SignatureCounter::Increment), [8, 9], 9),
            (security(SignatureCounter::Constant), [0, 0], 7),
            (old_option, [0, 0], 7),
        ] {
            let mut copy = Copy::new(std::slice::from_ref(&passkey), security);
            let request = assertion(Some(&passkey), true, false);
            assert_eq!([(); 2].map(|()| copy.sign(&request).1), signed);
            assert_eq!(copy.stored(&passkey), stored);
        }
    }
}

/// Issue #588: credentials minted while `alwaysUv` was in effect (the default, and forced in
/// v0.16.0 to v0.21.0 release builds regardless of `security.always_uv`) carry credProtect level 3
/// without the client asking for it (soft-fido2 before 0.18 defaulted to level 3 after UV). An OpenSSH GetAssertion (`up` only, no `uv`, allowList with
/// the key handle) must still sign with them after `always_uv = false`, without changing any other
/// answer and without revealing which RPs hold protected credentials.
#[cfg(test)]
mod protected_credential_tests {
    use super::test_prompts::{Answer, AutoAccept, Prompts};
    use super::*;

    #[cfg(feature = "tpm")]
    use crate::credential_backup::DeviceBoundTestProvider;
    use crate::storage::LocalStorageAdapter;

    use soft_fido2_ctap::SecPinHash;

    use ciborium::Value;
    use sha2::{Digest, Sha256};

    const SSH_RP_ID: &str = "ssh:";
    const EMPTY_RP_ID: &str = "nothing.example";
    const CLIENT_DATA_HASH: [u8; 32] = [0x5a; 32];
    const UP_FLAG: u8 = 0x01;
    const UV_FLAG: u8 = 0x04;

    struct FixedPinStorage(PinState);

    impl PinStorage for FixedPinStorage {
        fn load_pin_state(&self) -> core::result::Result<PinState, StatusCode> {
            Ok(self.0.clone())
        }

        fn save_pin_state(&self, _state: &PinState) -> core::result::Result<(), StatusCode> {
            Ok(())
        }
    }

    fn text(value: &str) -> Value {
        Value::Text(value.to_string())
    }

    fn int(value: i64) -> Value {
        Value::Integer(value.into())
    }

    /// Encode a CTAP command; every map below is written in CTAP canonical key order.
    fn command(code: u8, params: Vec<(Value, Value)>) -> Vec<u8> {
        let mut request = vec![code];
        ciborium::into_writer(&Value::Map(params), &mut request).expect("encode CTAP request");
        request
    }

    /// OpenSSH `sk_enroll`. A plain `ssh-keygen -t {ed25519,ecdsa}-sk` sends no rk, no uv and no
    /// credProtect extension; `-O resident` adds rk and credProtect 2.
    fn enroll_request(alg: i64, cred_protect: Option<i64>) -> Vec<u8> {
        let mut params = vec![
            (int(1), Value::Bytes(CLIENT_DATA_HASH.to_vec())),
            (int(2), Value::Map(vec![(text("id"), text(SSH_RP_ID))])),
            (
                int(3),
                Value::Map(vec![
                    (text("id"), Value::Bytes(vec![0x42; 32])),
                    (text("name"), text("openssh")),
                ]),
            ),
            (
                int(4),
                Value::Array(vec![Value::Map(vec![
                    (text("alg"), int(alg)),
                    (text("type"), text("public-key")),
                ])]),
            ),
        ];
        if let Some(level) = cred_protect {
            params.push((int(6), Value::Map(vec![(text("credProtect"), int(level))])));
            params.push((int(7), Value::Map(vec![(text("rk"), Value::Bool(true))])));
        }
        command(0x01, params)
    }

    /// OpenSSH `sk_sign` for a key without verify-required: an allowList with the key handle and
    /// `{"up": up}`, never `uv`.
    fn sign_request(credential_ids: &[&[u8]], up: bool) -> Vec<u8> {
        let allow_list = credential_ids
            .iter()
            .map(|id| {
                Value::Map(vec![
                    (text("id"), Value::Bytes(id.to_vec())),
                    (text("type"), text("public-key")),
                ])
            })
            .collect();
        command(
            0x02,
            vec![
                (int(1), text(SSH_RP_ID)),
                (int(2), Value::Bytes(CLIENT_DATA_HASH.to_vec())),
                (int(3), Value::Array(allow_list)),
                (int(5), Value::Map(vec![(text("up"), Value::Bool(up))])),
            ],
        )
    }

    fn ssh_sign_request(credential_id: &[u8], up: bool) -> Vec<u8> {
        sign_request(&[credential_id], up)
    }

    /// A discoverable (no allowList) GetAssertion asking for presence only.
    fn discoverable_request(rp_id: &str) -> Vec<u8> {
        command(
            0x02,
            vec![
                (int(1), text(rp_id)),
                (int(2), Value::Bytes(CLIENT_DATA_HASH.to_vec())),
                (int(5), Value::Map(vec![(text("up"), Value::Bool(true))])),
            ],
        )
    }

    fn map_get<'a>(map: &'a Value, key: &Value) -> Option<&'a Value> {
        map.as_map()?
            .iter()
            .find(|(candidate, _)| candidate == key)
            .map(|(_, value)| value)
    }

    fn bytes_at(map: &Value, key: Value) -> Vec<u8> {
        map_get(map, &key)
            .and_then(Value::as_bytes)
            .cloned()
            .unwrap_or_else(|| panic!("missing byte string {key:?}"))
    }

    fn decode_success(response: &[u8]) -> Value {
        assert_eq!(
            response.first(),
            Some(&0x00),
            "CTAP status 0x{:02x}",
            response.first().copied().unwrap_or(0xff)
        );
        ciborium::from_reader(&response[1..]).expect("decode CTAP response")
    }

    fn respond<P, K>(
        service: &mut AuthenticatorService<LocalStorageAdapter, P, K>,
        request: &[u8],
    ) -> Vec<u8>
    where
        P: PinStorage + 'static,
        K: CredentialKeyProvider + Send + Sync + 'static,
    {
        let mut response = Vec::new();
        service
            .handle(request, &mut response)
            .expect("handle CTAP request");
        response
    }

    /// soft-fido2's own answer, without the human service's protected-credential retry.
    fn soft_fido2_answer<P: PinStorage + 'static>(
        service: &mut AuthenticatorService<LocalStorageAdapter, P>,
        request: &[u8],
    ) -> Vec<u8> {
        let mut response = Vec::new();
        service
            .authenticator
            .handle(request, &mut response)
            .expect("handle CTAP request");
        response
    }

    struct Enrolled {
        credential_id: Vec<u8>,
        cose_key: Value,
    }

    fn enroll<P: PinStorage + 'static>(
        service: &mut AuthenticatorService<LocalStorageAdapter, P>,
        alg: i64,
        cred_protect: Option<i64>,
    ) -> Enrolled {
        let attestation = decode_success(&respond(service, &enroll_request(alg, cred_protect)));
        let auth_data = bytes_at(&attestation, int(2));
        // rpIdHash (32) || flags (1) || signCount (4) || aaguid (16) || idLen (2) || id || key
        let id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
        let credential_id = auth_data[55..55 + id_len].to_vec();
        let cose_key = ciborium::from_reader(&auth_data[55 + id_len..]).expect("COSE key");
        Enrolled {
            credential_id,
            cose_key,
        }
    }

    fn verify_signature(cose_key: &Value, signed: &[u8], signature: &[u8]) {
        let alg = map_get(cose_key, &int(3))
            .and_then(Value::as_integer)
            .map(i64::try_from)
            .and_then(core::result::Result::ok)
            .expect("COSE alg");
        let x = bytes_at(cose_key, int(-2));
        match alg {
            -8 => soft_fido2_crypto::eddsa::verify(&x, signed, signature)
                .expect("Ed25519 assertion signature verifies"),
            -7 => {
                let mut sec1 = vec![0x04];
                sec1.extend_from_slice(&x);
                sec1.extend_from_slice(&bytes_at(cose_key, int(-3)));
                soft_fido2_crypto::ecdsa::verify(&sec1, signed, signature)
                    .expect("ES256 assertion signature verifies")
            }
            other => panic!("unexpected COSE alg {other}"),
        }
    }

    /// Assert a successful assertion with exactly the given UP/UV flags; return its credential ID.
    fn assert_signed(response: &[u8], cose_key: Option<&Value>, flags: u8) -> Vec<u8> {
        let assertion = decode_success(response);
        let auth_data = bytes_at(&assertion, int(2));
        assert_eq!(auth_data[..32], Sha256::digest(SSH_RP_ID.as_bytes())[..]);
        assert_eq!(auth_data[32] & (UP_FLAG | UV_FLAG), flags);
        if let Some(cose_key) = cose_key {
            let signed = [auth_data.as_slice(), CLIENT_DATA_HASH.as_slice()].concat();
            verify_signature(cose_key, &signed, &bytes_at(&assertion, int(3)));
        }
        let credential = map_get(&assertion, &int(1)).expect("credential descriptor");
        bytes_at(credential, text("id"))
    }

    fn security_config(always_uv: bool) -> SecurityConfig {
        SecurityConfig {
            always_uv,
            ..Default::default()
        }
    }

    fn service_without_pin(
        storage: &Arc<Mutex<LocalStorageAdapter>>,
        always_uv: bool,
    ) -> AuthenticatorService<LocalStorageAdapter, ()> {
        AuthenticatorService::<_, (), _>::with_shared_storage(
            storage.clone(),
            None,
            security_config(always_uv),
            PinConfig::default(),
        )
        .expect("create human authenticator service")
    }

    fn service_with_pin(
        storage: &Arc<Mutex<LocalStorageAdapter>>,
        always_uv: bool,
    ) -> AuthenticatorService<LocalStorageAdapter, FixedPinStorage> {
        let mut pin_state = PinState::new();
        pin_state.pin_hash = Some(SecPinHash::new([0x42; 32]));
        AuthenticatorService::with_shared_storage(
            storage.clone(),
            Some(Arc::new(Mutex::new(FixedPinStorage(pin_state)))),
            security_config(always_uv),
            PinConfig::default(),
        )
        .expect("create human authenticator service")
    }

    fn local_storage(dir: &tempfile::TempDir) -> Arc<Mutex<LocalStorageAdapter>> {
        let path = dir.path().join("credentials");
        std::fs::create_dir_all(&path).expect("create credential directory");
        Arc::new(Mutex::new(
            LocalStorageAdapter::new(path).expect("create credential storage"),
        ))
    }

    fn stored(storage: &Arc<Mutex<LocalStorageAdapter>>, id: &[u8]) -> Credential {
        lock_shared_storage(storage)
            .read(id)
            .expect("read stored credential")
    }

    /// Enroll a legacy level-3 credential, as v0.21.0 release builds stored them: user
    /// verification forced on MakeCredential. soft-fido2 0.17 defaulted to level 3 after UV;
    /// since 0.18 the default is level 2, so the fixture requests level 3 explicitly.
    fn enroll_with_forced_uv(storage: &Arc<Mutex<LocalStorageAdapter>>, alg: i64) -> Enrolled {
        let prompts = AutoAccept::install();
        let enrolled = enroll(&mut service_without_pin(storage, true), alg, Some(3));
        assert_eq!(prompts.uv_prompts(), 1, "enrollment performed built-in UV");
        assert_eq!(
            stored(storage, &enrolled.credential_id)
                .extensions
                .cred_protect,
            Some(3),
            "the fixture stores a legacy level-3 credential"
        );
        enrolled
    }

    /// Enroll with `always_uv = false` and no UV: credProtect level 1.
    fn enroll_unprotected(storage: &Arc<Mutex<LocalStorageAdapter>>, alg: i64) -> Enrolled {
        let prompts = AutoAccept::install();
        let enrolled = enroll(&mut service_without_pin(storage, false), alg, None);
        assert_eq!(prompts.uv_prompts(), 0);
        assert_eq!(
            stored(storage, &enrolled.credential_id)
                .extensions
                .cred_protect,
            Some(1)
        );
        enrolled
    }

    /// Backup flags (BE 0x08, BS 0x10) of a registration and a sign-in, and the status of an export.
    #[cfg(feature = "tpm")]
    fn backup_flags_and_export<K>(
        mut service: AuthenticatorService<LocalStorageAdapter, (), K>,
    ) -> (u8, u8, u8)
    where
        K: CredentialKeyProvider + Send + Sync + 'static,
    {
        let _prompts = AutoAccept::install();
        let flags = |response: &[u8]| bytes_at(&decode_success(response), int(2))[32] & 0x18;
        let registered = flags(&respond(&mut service, &enroll_request(-7, Some(1))));
        let signed_in = flags(&respond(&mut service, &discoverable_request(SSH_RP_ID)));
        let export = respond(&mut service, &command(CMD_PASSLESS_BACKUP, Vec::new()));
        (registered, signed_in, export[0])
    }

    /// The legacy TPM mode has software keys, which the TPM only seals.
    #[cfg(feature = "tpm")]
    #[test]
    fn passkeys_are_backup_eligible_unless_their_keys_are_device_bound() {
        const UNSUPPORTED: u8 = StatusCode::UnsupportedOption as u8;

        let dir = tempfile::tempdir().expect("create temp directory");
        let storage = |name: &str| {
            let path = dir.path().join(name);
            std::fs::create_dir(&path).expect("create credential directory");
            LocalStorageAdapter::new(path).expect("create credential storage")
        };
        let security_config = SecurityConfig {
            enable_credential_backup: true,
            ..security_config(false)
        };
        let device_bound = AuthenticatorService::<_, (), _>::with_pin_storage_and_key_provider(
            storage("device-bound"),
            None,
            DeviceBoundTestProvider,
            security_config.clone(),
            PinConfig::default(),
        )
        .expect("create authenticator service");
        let software = AuthenticatorService::<_, (), _>::with_pin_storage(
            storage("software"),
            None,
            security_config,
            PinConfig::default(),
        )
        .expect("create authenticator service");

        assert_eq!(backup_flags_and_export(device_bound), (0, 0, UNSUPPORTED));
        let (registered, signed_in, export) = backup_flags_and_export(software);
        assert_eq!((registered, signed_in), (0x08, 0x08));
        assert_ne!(export, UNSUPPORTED);
    }

    /// soft-fido2 0.18 stores level 2 after UV when the client asks for no level, so new
    /// credentials need no rescue: allowList signing with presence only works directly.
    #[test]
    fn new_credential_created_with_uv_defaults_to_level_two() {
        for alg in [-8, -7] {
            let dir = tempfile::tempdir().expect("create temp directory");
            let storage = local_storage(&dir);
            let prompts = AutoAccept::install();
            let enrolled = enroll(&mut service_without_pin(&storage, true), alg, None);
            assert_eq!(
                prompts.uv_prompts(),
                1,
                "alg {alg}: enrollment performed UV"
            );
            assert_eq!(
                stored(&storage, &enrolled.credential_id)
                    .extensions
                    .cred_protect,
                Some(2),
                "alg {alg}: UV without a credProtect request stores level 2"
            );

            // `always_uv = false`: allowList, `up = true`, no UV, answered by soft-fido2 itself.
            let mut service = service_without_pin(&storage, false);
            let prompts = AutoAccept::install();
            let response = soft_fido2_answer(
                &mut service,
                &ssh_sign_request(&enrolled.credential_id, true),
            );
            assert_signed(&response, Some(&enrolled.cose_key), UP_FLAG);
            assert_eq!(
                (prompts.up_prompts(), prompts.uv_prompts()),
                (1, 0),
                "alg {alg}: presence only, no UV prompt"
            );
        }
    }

    #[test]
    fn ssh_sign_with_protected_credential_after_always_uv_is_disabled() {
        for alg in [-8, -7] {
            let dir = tempfile::tempdir().expect("create temp directory");
            let storage = local_storage(&dir);
            let enrolled = enroll_with_forced_uv(&storage, alg);

            // The daemon restarts with the user's `always_uv = false`.
            let mut service = service_without_pin(&storage, false);
            let prompts = AutoAccept::install();
            let response = respond(
                &mut service,
                &ssh_sign_request(&enrolled.credential_id, true),
            );
            // The protected credential is used only after built-in UV.
            assert_signed(&response, Some(&enrolled.cose_key), UP_FLAG | UV_FLAG);
            assert_eq!(
                prompts.uv_prompts(),
                1,
                "alg {alg}: one verification prompt"
            );
            assert_eq!(
                prompts.up_prompts(),
                0,
                "alg {alg}: UV prompt also proves presence"
            );
        }
    }

    #[test]
    fn denied_or_failed_uv_fails_closed() {
        for (answer, status) in [
            (Answer::Deny, StatusCode::OperationDenied),
            (Answer::Fail, StatusCode::Other),
        ] {
            let dir = tempfile::tempdir().expect("create temp directory");
            let storage = local_storage(&dir);
            let enrolled = enroll_with_forced_uv(&storage, -8);
            let before = stored(&storage, &enrolled.credential_id).sign_count;

            let mut service = service_without_pin(&storage, false);
            let prompts = Prompts::install(answer);
            let response = respond(
                &mut service,
                &ssh_sign_request(&enrolled.credential_id, true),
            );
            assert_eq!(response, vec![status as u8], "{answer:?}");
            assert_eq!((prompts.up_prompts(), prompts.uv_prompts()), (0, 1));
            assert_eq!(stored(&storage, &enrolled.credential_id).sign_count, before);
        }
    }

    /// The desktop prompt the way a user who ignores it, or a timeout, answers it.
    struct Closing;

    impl crate::human_prompts::HumanPrompts for Closing {
        fn user_presence(
            &mut self,
            _: &str,
            _: Option<&str>,
            _: Option<&str>,
            _: u32,
        ) -> core::result::Result<NotificationResult, String> {
            Ok(NotificationResult::Dismissed)
        }

        fn user_verification(
            &mut self,
            _: &str,
            _: Option<&str>,
            _: Option<&str>,
            _: u32,
        ) -> core::result::Result<NotificationResult, String> {
            Ok(NotificationResult::Dismissed)
        }

        fn confirm_credential_change(
            &mut self,
            _: &str,
            _: &str,
            _: u32,
        ) -> core::result::Result<NotificationResult, String> {
            Ok(NotificationResult::Dismissed)
        }

        fn interaction_is_automatic(&self) -> core::result::Result<bool, String> {
            Ok(false)
        }
    }

    /// The rescue of a protected credential asks for built-in UV on the client's behalf. Closing
    /// that prompt refuses the request (CTAP2_ERR_USER_ACTION_TIMEOUT) and spends no retry.
    #[test]
    fn closed_uv_prompt_of_the_rescue_fails_closed_without_spending_a_retry() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let storage = local_storage(&dir);
        let enrolled = enroll_with_forced_uv(&storage, -8);
        let before = stored(&storage, &enrolled.credential_id).sign_count;

        let mut service = service_without_pin(&storage, false);
        service.set_prompts(Closing);
        let retries = service.authenticator.uv_retries().expect("UV retries");
        for _ in 0..20 {
            let response = respond(
                &mut service,
                &ssh_sign_request(&enrolled.credential_id, true),
            );
            assert_eq!(response, vec![StatusCode::UserActionTimeout as u8]);
        }
        assert_eq!(
            service.authenticator.uv_retries().expect("UV retries"),
            retries
        );
        assert_eq!(stored(&storage, &enrolled.credential_id).sign_count, before);
    }

    /// Records the storage problems the human path reported to the user.
    struct StorageProblems(Arc<Mutex<Vec<(String, String)>>>);

    impl crate::human_prompts::HumanPrompts for StorageProblems {
        fn user_presence(
            &mut self,
            _: &str,
            _: Option<&str>,
            _: Option<&str>,
            _: u32,
        ) -> core::result::Result<NotificationResult, String> {
            Ok(NotificationResult::Dismissed)
        }

        fn user_verification(
            &mut self,
            _: &str,
            _: Option<&str>,
            _: Option<&str>,
            _: u32,
        ) -> core::result::Result<NotificationResult, String> {
            Ok(NotificationResult::Dismissed)
        }

        fn confirm_credential_change(
            &mut self,
            _: &str,
            _: &str,
            _: u32,
        ) -> core::result::Result<NotificationResult, String> {
            Ok(NotificationResult::Dismissed)
        }

        fn interaction_is_automatic(&self) -> core::result::Result<bool, String> {
            Ok(false)
        }

        fn storage_problem(&mut self, title: &str, body: &str) {
            self.0
                .lock()
                .unwrap()
                .push((title.to_string(), body.to_string()));
        }
    }

    /// A relying-party directory other users can read, as older releases created them.
    fn insecure_rp_dir(dir: &tempfile::TempDir, rp_id: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let rp_dir = dir.path().join("credentials").join(rp_id);
        std::fs::create_dir(&rp_dir).expect("create RP directory");
        std::fs::set_permissions(&rp_dir, std::fs::Permissions::from_mode(0o755))
            .expect("loosen RP directory");
        rp_dir
    }

    #[test]
    fn credential_blocked_by_an_insecure_rp_directory_is_reported_to_the_user() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let storage = local_storage(&dir);
        let rp_dir = insecure_rp_dir(&dir, SSH_RP_ID);

        let mut service = service_without_pin(&storage, false);
        let problems = Arc::new(Mutex::new(Vec::new()));
        service.set_prompts(StorageProblems(problems.clone()));
        let _prompts = AutoAccept::install();
        let response = respond(&mut service, &enroll_request(-7, None));

        assert_ne!(
            response.first(),
            Some(&0),
            "the credential must not be saved"
        );
        let problems = problems.lock().unwrap();
        assert_eq!(problems.len(), 1);
        assert_eq!(problems[0].0, format!("Passkey for {SSH_RP_ID} not saved"));
        assert!(problems[0].1.contains("755"), "{}", problems[0].1);
        assert!(
            problems[0]
                .1
                .contains(&format!("chmod 700 '{}'", rp_dir.display())),
            "{}",
            problems[0].1
        );
    }

    /// Sign-in writes the signature counter back: a blocked write there must not tell the user
    /// to register again.
    #[test]
    fn sign_in_blocked_by_an_insecure_rp_directory_is_reported_as_an_update() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("create temp directory");
        let storage = local_storage(&dir);
        let enrolled = enroll_unprotected(&storage, -7);
        let rp_dir = dir.path().join("credentials").join(SSH_RP_ID);
        std::fs::set_permissions(&rp_dir, std::fs::Permissions::from_mode(0o755))
            .expect("loosen RP directory");

        let mut service = service_without_pin(&storage, false);
        let problems = Arc::new(Mutex::new(Vec::new()));
        service.set_prompts(StorageProblems(problems.clone()));
        let _prompts = AutoAccept::install();
        respond(
            &mut service,
            &ssh_sign_request(&enrolled.credential_id, true),
        );

        let problems = problems.lock().unwrap();
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert_eq!(
            problems[0].0,
            format!("Passkey for {SSH_RP_ID} can't be updated")
        );
        assert!(
            !problems[0].1.contains("register again"),
            "{}",
            problems[0].1
        );
    }

    #[test]
    fn credential_saved_normally_reports_no_storage_problem() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let storage = local_storage(&dir);

        let mut service = service_without_pin(&storage, false);
        let problems = Arc::new(Mutex::new(Vec::new()));
        service.set_prompts(StorageProblems(problems.clone()));
        let _prompts = AutoAccept::install();
        enroll(&mut service, -7, None);

        assert!(problems.lock().unwrap().is_empty());
    }

    #[test]
    fn startup_check_reports_insecure_rp_directories_once() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let storage = local_storage(&dir);
        let service = service_without_pin(&storage, false);
        let problems = Arc::new(Mutex::new(Vec::new()));
        service.set_prompts(StorageProblems(problems.clone()));

        service.notify_insecure_credential_dirs();
        assert!(problems.lock().unwrap().is_empty(), "nothing to report");

        let first = insecure_rp_dir(&dir, "a.example");
        let second = insecure_rp_dir(&dir, "b.example");
        service.notify_insecure_credential_dirs();

        let problems = problems.lock().unwrap();
        assert_eq!(problems.len(), 1);
        assert_eq!(problems[0].0, "New passkeys can't be saved for 2 sites");
        assert!(
            problems[0].1.contains(&format!(
                "chmod 700 '{}' '{}'",
                first.display(),
                second.display()
            )),
            "{}",
            problems[0].1
        );
    }

    #[test]
    fn write_blocked_message_ignores_other_rp_directories() {
        let insecure = vec![(std::path::PathBuf::from("/s/example.org"), 0o755)];
        assert!(write_blocked_message("example.com", Some(true), &insecure).is_none());
        assert!(write_blocked_message("example.org", Some(true), &insecure).is_some());
        assert!(insecure_dirs_startup_message(&[]).is_none());
        assert_eq!(
            insecure_dirs_startup_message(&insecure).unwrap().0,
            "New passkeys can't be saved for example.org"
        );
    }

    #[test]
    fn write_blocked_message_does_not_ask_to_register_an_existing_credential_again() {
        let insecure = vec![(std::path::PathBuf::from("/s/example.org"), 0o755)];
        for is_new in [Some(false), None] {
            let (title, body) = write_blocked_message("example.org", is_new, &insecure).unwrap();
            assert_eq!(title, "Passkey for example.org can't be updated");
            assert!(!body.contains("register again"), "{body}");
            assert!(body.contains("try again"), "{body}");
        }
    }

    #[test]
    fn suggested_fix_commands_quote_hostile_rp_ids() {
        let rp_id = "x'$(touch pwned);'";
        let insecure = vec![(std::path::PathBuf::from("/s").join(rp_id), 0o755)];
        let quoted = r"'/s/x'\''$(touch pwned);'\'''";

        let (_, body) = write_blocked_message(rp_id, Some(true), &insecure).unwrap();
        assert!(body.ends_with(&format!("chmod 700 {quoted}")), "{body}");
        let (_, body) = insecure_dirs_startup_message(&insecure).unwrap();
        assert!(body.ends_with(&format!("chmod 700 {quoted}")), "{body}");
    }

    #[test]
    fn mixed_allow_list_stays_on_presence_only_path() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let storage = local_storage(&dir);
        let protected = enroll_with_forced_uv(&storage, -7);
        let plain = enroll_unprotected(&storage, -7);

        let mut service = service_without_pin(&storage, false);
        for ids in [
            [
                protected.credential_id.as_slice(),
                plain.credential_id.as_slice(),
            ],
            [
                plain.credential_id.as_slice(),
                protected.credential_id.as_slice(),
            ],
        ] {
            let prompts = AutoAccept::install();
            let response = respond(&mut service, &sign_request(&ids, true));
            let used = assert_signed(&response, Some(&plain.cose_key), UP_FLAG);
            assert_eq!(used, plain.credential_id);
            assert_eq!((prompts.up_prompts(), prompts.uv_prompts()), (1, 0));
        }
    }

    #[test]
    fn unprotected_credential_still_signs_with_presence_only() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let storage = local_storage(&dir);
        let enrolled = enroll_unprotected(&storage, -8);

        let mut service = service_without_pin(&storage, false);
        let prompts = AutoAccept::install();
        let response = respond(
            &mut service,
            &ssh_sign_request(&enrolled.credential_id, true),
        );
        assert_signed(&response, Some(&enrolled.cose_key), UP_FLAG);
        assert_eq!((prompts.up_prompts(), prompts.uv_prompts()), (1, 0));
    }

    #[test]
    fn level_two_credential_keeps_soft_fido2_behaviour() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let storage = local_storage(&dir);
        // `ssh-keygen -O resident`: rk and credProtect 2 (userVerificationOptionalWithCredentialIDList).
        let prompts = AutoAccept::install();
        let enrolled = enroll(&mut service_without_pin(&storage, false), -8, Some(2));
        drop(prompts);
        assert_eq!(
            stored(&storage, &enrolled.credential_id)
                .extensions
                .cred_protect,
            Some(2)
        );

        let mut service = service_without_pin(&storage, false);
        // With an allowList the credential is usable with presence only.
        let prompts = AutoAccept::install();
        let response = respond(
            &mut service,
            &ssh_sign_request(&enrolled.credential_id, true),
        );
        assert_signed(&response, Some(&enrolled.cose_key), UP_FLAG);
        assert_eq!((prompts.up_prompts(), prompts.uv_prompts()), (1, 0));

        // Without an allowList it stays hidden, with no prompt and no retry.
        let prompts = AutoAccept::install();
        let request = discoverable_request(SSH_RP_ID);
        assert_eq!(
            respond(&mut service, &request),
            vec![StatusCode::NoCredentials as u8]
        );
        assert_eq!((prompts.up_prompts(), prompts.uv_prompts()), (0, 0));
    }

    #[test]
    fn silent_probe_of_protected_credential_does_not_prompt() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let storage = local_storage(&dir);
        let enrolled = enroll_with_forced_uv(&storage, -8);

        let mut service = service_without_pin(&storage, false);
        let prompts = AutoAccept::install();
        let response = respond(
            &mut service,
            &ssh_sign_request(&enrolled.credential_id, false),
        );
        assert_eq!(response, vec![StatusCode::NoCredentials as u8]);
        assert_eq!((prompts.up_prompts(), prompts.uv_prompts()), (0, 0));
    }

    #[test]
    fn protected_credential_with_pin_set_asks_the_client_for_the_pin() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let storage = local_storage(&dir);
        let enrolled = enroll_with_forced_uv(&storage, -8);

        let mut service = service_with_pin(&storage, false);
        let prompts = AutoAccept::install();
        // libfido2 maps 0x36 to FIDO_ERR_PIN_REQUIRED; OpenSSH then prompts for the PIN and
        // retries with a pinUvAuthToken instead of failing with "invalid format".
        assert_eq!(
            respond(
                &mut service,
                &ssh_sign_request(&enrolled.credential_id, true)
            ),
            vec![StatusCode::PuatRequired as u8]
        );
        assert_eq!((prompts.up_prompts(), prompts.uv_prompts()), (0, 0));
    }

    #[test]
    fn always_uv_keeps_soft_fido2_answer() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let storage = local_storage(&dir);
        let enrolled = enroll_with_forced_uv(&storage, -8);
        let request = ssh_sign_request(&enrolled.credential_id, true);

        // PIN set and `always_uv = true`: soft-fido2's alwaysUv step answers before any lookup.
        let mut service = service_with_pin(&storage, true);
        let prompts = AutoAccept::install();
        let expected = soft_fido2_answer(&mut service, &request);
        assert_eq!(expected, vec![StatusCode::OperationDenied as u8]);
        assert_eq!(respond(&mut service, &request), expected);
        assert_eq!((prompts.up_prompts(), prompts.uv_prompts()), (0, 0));

        // No PIN and `always_uv = true`: soft-fido2 itself performs built-in UV, once.
        let mut service = service_without_pin(&storage, true);
        let prompts = AutoAccept::install();
        let response = respond(&mut service, &request);
        assert_signed(&response, Some(&enrolled.cose_key), UP_FLAG | UV_FLAG);
        assert_eq!((prompts.up_prompts(), prompts.uv_prompts()), (0, 1));
    }

    /// No silent oracle: a discoverable request gets the same answer, and no prompt, whether or
    /// not the RP holds protected credentials.
    #[test]
    fn discoverable_requests_do_not_reveal_protected_credentials() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let storage = local_storage(&dir);
        enroll_with_forced_uv(&storage, -7);

        fn answers<P: PinStorage + 'static>(
            service: &mut AuthenticatorService<LocalStorageAdapter, P>,
            case: &str,
        ) {
            let prompts = AutoAccept::install();
            let answers: Vec<_> = [SSH_RP_ID, EMPTY_RP_ID]
                .iter()
                .map(|rp_id| {
                    let request = discoverable_request(rp_id);
                    let response = respond(service, &request);
                    assert_eq!(
                        response,
                        soft_fido2_answer(service, &request),
                        "{case}: {rp_id}"
                    );
                    response
                })
                .collect();
            assert_eq!(answers[0], answers[1], "{case}: protected vs empty RP");
            assert_ne!(answers[0].first(), Some(&0x00), "{case}");
            assert_eq!(
                (prompts.up_prompts(), prompts.uv_prompts()),
                (0, 0),
                "{case}"
            );
        }

        answers(
            &mut service_with_pin(&storage, false),
            "PIN, always_uv=false",
        );
        answers(&mut service_with_pin(&storage, true), "PIN, always_uv=true");
        answers(
            &mut service_without_pin(&storage, false),
            "no PIN, always_uv=false",
        );
    }

    #[test]
    fn malformed_requests_keep_soft_fido2_answer() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let storage = local_storage(&dir);
        let enrolled = enroll_with_forced_uv(&storage, -7);

        // Duplicate top-level key 1, which soft-fido2's CTAP CBOR profile rejects.
        let mut duplicate_key = ssh_sign_request(&enrolled.credential_id, true);
        assert_eq!(duplicate_key[1], 0xa4);
        duplicate_key[1] = 0xa5;
        duplicate_key.extend_from_slice(&[0x01, 0x63, b'a', b'b', b'c']);
        // A trailing item after the request map.
        let mut trailing = ssh_sign_request(&enrolled.credential_id, true);
        trailing.push(0x00);

        for request in [duplicate_key, trailing] {
            let mut with_pin = service_with_pin(&storage, false);
            let mut without_pin = service_without_pin(&storage, false);
            let prompts = AutoAccept::install();
            let expected = soft_fido2_answer(&mut with_pin, &request);
            assert_ne!(expected, vec![StatusCode::NoCredentials as u8]);
            assert_eq!(respond(&mut with_pin, &request), expected);
            assert_eq!(respond(&mut without_pin, &request), expected);
            assert_eq!((prompts.up_prompts(), prompts.uv_prompts()), (0, 0));
        }
    }

    #[test]
    fn uv_upgrade_keeps_ctap_canonical_encoding() {
        let id = vec![0x11; 16];
        let request = ssh_sign_request(&id, true);
        let view = GetAssertionUvView::without_uv(&request[1..]).expect("view");
        assert_eq!(view.allow_list, vec![id.clone()]);
        let upgraded = view.with_uv_requested().expect("upgrade");
        let value: Value = ciborium::from_reader(&upgraded[1..]).expect("decode");
        let options = map_get(&value, &int(5))
            .and_then(Value::as_map)
            .expect("options");
        let keys: Vec<_> = options.iter().filter_map(|(k, _)| k.as_text()).collect();
        assert_eq!(keys, ["up", "uv"]);

        // Without an options map, key 5 goes before any negative key (encoded 0x20 and up).
        let allow_list = Value::Array(vec![Value::Map(vec![
            (text("id"), Value::Bytes(id.clone())),
            (text("type"), text("public-key")),
        ])]);
        let request = command(
            0x02,
            vec![
                (int(1), text(SSH_RP_ID)),
                (int(2), Value::Bytes(CLIENT_DATA_HASH.to_vec())),
                (int(3), allow_list),
                (int(-1), Value::Bool(true)),
            ],
        );
        let view = GetAssertionUvView::without_uv(&request[1..]).expect("view");
        let upgraded = view.with_uv_requested().expect("upgrade");
        let value: Value = ciborium::from_reader(&upgraded[1..]).expect("decode");
        let keys: Vec<i128> = value
            .as_map()
            .expect("map")
            .iter()
            .filter_map(|(k, _)| k.as_integer().map(i128::from))
            .collect();
        assert_eq!(keys, [1, 2, 3, 5, -1]);

        // Requests that already involve UV, probe silently, or lack an allowList are not views.
        let pin_auth = command(
            0x02,
            vec![
                (int(1), text(SSH_RP_ID)),
                (int(2), Value::Bytes(CLIENT_DATA_HASH.to_vec())),
                (int(6), Value::Bytes(vec![0; 32])),
                (int(7), int(2)),
            ],
        );
        assert!(GetAssertionUvView::without_uv(&pin_auth[1..]).is_none());
        assert!(GetAssertionUvView::without_uv(&ssh_sign_request(&id, false)[1..]).is_none());
        assert!(GetAssertionUvView::without_uv(&discoverable_request(SSH_RP_ID)[1..]).is_none());

        // A non-canonical encoding (rpId key as a two-byte integer) is never re-encoded.
        let mut non_canonical = request[1..].to_vec();
        assert_eq!(non_canonical[1], 0x01);
        non_canonical.splice(1..2, [0x18, 0x01]);
        assert!(GetAssertionUvView::without_uv(&non_canonical).is_none());
    }
}
