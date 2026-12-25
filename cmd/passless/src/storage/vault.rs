//! HashiCorp Vault (KV version 2) credential storage for agent profiles, unlocked by the user's own
//! access token.
//!
//! The store starts locked. [`CredentialStorage::unlock`] logs in to Vault's JWT auth method with the
//! token the user's MCP client presented to the gateway, so Vault itself verifies it and its policy
//! limits the session to that user's folder; the daemon has no Vault credential of its own. The Vault
//! token is kept in memory only and revoked when the store locks: on [`CredentialStorage::lock`], or
//! [`UNLOCK_TTL`] after the last unlock. The gateway presents the user's current token again while they
//! are active, so a user removed at the identity provider or in Vault loses the store within that time.
//!
//! A credential is one secret, `<prefix>/<subject>/<RP ID>:<credential ID>`, holding an
//! [`envelope`](crate::storage::envelope): Vault, its administrators and its backups see which sites a
//! user has passkeys for, not the keys.
//!
//! What is cached while unlocked: the list of names, and the envelopes as Vault returned them. A cached
//! envelope is as safe in memory as in Vault, so a repeated sign-in needs no read from Vault while a
//! private key is only decrypted for the operation that uses it. The list is read again after
//! [`LIST_TTL`], which bounds how long a passkey deleted, or an access revoked, in Vault still works.
//!
//! Other daemons may use the same folder. Vault refuses a write that does not name the version it
//! replaces, so a signature counter that another daemon took first is read again and counted from there
//! ([`CredentialStorage::next_counter`]): no counter is signed twice.

use crate::storage::credential::Credential;
use crate::storage::envelope::{KeyRing, Record, StoreCipher};
use crate::storage::rp_id::validate_rp_id_for_storage;
use crate::storage::{
    CANNOT_OPEN, CredentialFilter, CredentialStorage, following_counter, is_same_passkey,
};
use crate::util::bytes_to_hex;

use passless_core::agent::config::VaultConfig;
use passless_core::metrics::{Metrics, VaultOperation, VaultResult};

use std::collections::HashMap;
use std::fmt;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use log::{debug, error, warn};
use rand::Rng;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

/// How long one unlock lasts at most; the Vault token's own TTL may end it earlier.
pub const UNLOCK_TTL: Duration = Duration::from_secs(15 * 60);
/// How long names and envelopes are cached. A sign-in that writes the counter also notices a deletion or
/// a revocation at once; with `constant_signature_counter` nothing is written.
pub const LIST_TTL: Duration = Duration::from_secs(60);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// How long one lookup of Vault's name may take before it is asked again. Every request looks it up, and
/// the system's resolver waits 5 seconds, all of [`REQUEST_TIMEOUT`], before it repeats a lost question.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
/// How long storing a signature counter may take. The daemon holds its operation lock and its key-use
/// gate meanwhile, and a revocation waits for them: with [`REVOKE_TIMEOUT`], 10 seconds at most.
const COUNTER_TIMEOUT: Duration = Duration::from_secs(8);
/// How long revoking the Vault token may take when the session ends while a counter is stored, even if
/// nothing is left of [`COUNTER_TIMEOUT`].
const REVOKE_TIMEOUT: Duration = Duration::from_secs(2);
/// The pause, in milliseconds, before a counter that another daemon took is tried again. Random, so that
/// two daemons do not keep colliding.
const COUNTER_PAUSE_MS: Range<u64> = 10..100;
/// How often [`VaultStorage::update`] tries again after somebody else wrote.
const UPDATE_ATTEMPTS: usize = 5;
const MAX_SUBJECT_LEN: usize = 128;

#[derive(Debug, PartialEq, Eq)]
pub enum VaultError {
    /// No user token has unlocked the store, or its Vault token ended.
    Locked,
    NotFound,
    /// Vault refused: 403, or 400 with its reason (a login that fails the role's checks).
    Refused(String),
    /// Someone else wrote the secret since it was read.
    Changed,
    Unavailable(String),
    /// The answer to a write was lost: it may have been carried out.
    Unconfirmed(String),
    /// Vault has the secret, but it is damaged, or encrypted with another key.
    CannotOpen(String),
    Invalid(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Locked => f.write_str("the Vault store is locked: no user token has unlocked it"),
            Self::NotFound => f.write_str("not found in Vault"),
            Self::Refused(reason) => write!(f, "Vault refused the request: {reason}"),
            Self::Changed => f.write_str("the secret was changed in Vault meanwhile"),
            Self::Unavailable(reason) => write!(f, "Vault is unavailable: {reason}"),
            Self::Unconfirmed(reason) => {
                write!(
                    f,
                    "Vault did not say whether it stored the change: {reason}"
                )
            }
            Self::CannotOpen(reason) | Self::Invalid(reason) => f.write_str(reason),
        }
    }
}

type Result<T> = std::result::Result<T, VaultError>;

/// Set by whoever wrote to the same folder in another session: what is cached may be out of date.
///
/// Check-and-set does not notice a secret that was deleted and created again, as its versions start
/// again at 1.
pub type Outdated = Arc<AtomicBool>;

/// The Vault token of one user.
struct Session {
    token: Zeroizing<String>,
    subject: String,
    cipher: StoreCipher,
    expires_at: Instant,
}

/// A credential as Vault has it.
struct Stored {
    credential: soft_fido2::Credential,
    /// [`CredentialStorage::is_synced`]
    synced: bool,
    /// Of the envelope it was decrypted from.
    version: u64,
}

struct CachedEnvelope {
    bytes: Vec<u8>,
    version: u64,
    read_at: Instant,
}

pub struct VaultStorage {
    client: Client,
    keys: Arc<KeyRing>,
    session: Option<Session>,
    /// Credential ID to RP ID.
    names: HashMap<Vec<u8>, String>,
    listed_at: Instant,
    envelopes: HashMap<Vec<u8>, CachedEnvelope>,
    outdated: Outdated,
    iteration: std::vec::IntoIter<Vec<u8>>,
}

impl VaultStorage {
    pub fn new(
        config: VaultConfig,
        keys: Arc<KeyRing>,
        metrics: Arc<Metrics>,
    ) -> passless_core::Result<Self> {
        Ok(Self {
            client: Client::new(config, metrics)?,
            keys,
            session: None,
            names: HashMap::new(),
            listed_at: Instant::now(),
            envelopes: HashMap::new(),
            outdated: Outdated::default(),
            iteration: Vec::new().into_iter(),
        })
    }

    /// Log in with `user_token`. Unlocking again as the same user, with a refreshed token, extends
    /// the session and keeps the cache; if that fails the current session goes on until it ends.
    fn log_in(&mut self, user_token: &str) -> Result<usize> {
        let subject = subject(user_token, &self.client.config.user_claim)?;
        self.end_if_expired();
        if self.session.as_ref().is_some_and(|s| s.subject != subject) {
            return Err(VaultError::Invalid(
                "the store is in use by another user: give each user their own profile".to_string(),
            ));
        }
        let mut auth = self.client.log_in(user_token)?;
        let Value::String(token) = auth["client_token"].take() else {
            return Err(VaultError::Unavailable(
                "no token in the login response".into(),
            ));
        };
        let token = Zeroizing::new(token);
        let names = match self.client.list(&token, &subject) {
            Ok(names) => names,
            Err(e) => {
                self.client.revoke(&token);
                return Err(e);
            }
        };
        let session = Session {
            token,
            cipher: StoreCipher::new(self.keys.clone(), store_name(&subject)),
            subject,
            expires_at: Instant::now() + lifetime(&auth),
        };
        if let Some(previous) = self.session.replace(session) {
            self.client.revoke(&previous.token);
        }
        self.set_names(names);
        Ok(self.names.len())
    }

    fn set_names(&mut self, names: Vec<(Vec<u8>, String)>) {
        self.names = names.into_iter().collect();
        self.envelopes.retain(|id, _| self.names.contains_key(id));
        self.listed_at = Instant::now();
    }

    fn log_out(&mut self) {
        if let Some(session) = self.session.take() {
            self.client.revoke(&session.token);
            debug!("the Vault session of {} ended", short(&session.subject));
        }
        self.names.clear();
        self.envelopes.clear();
        self.iteration = Vec::new().into_iter();
    }

    fn end_if_expired(&mut self) {
        let expired = self
            .session
            .as_ref()
            .is_some_and(|session| Instant::now() >= session.expires_at);
        if expired {
            debug!("the Vault session ended");
            self.log_out();
        }
    }

    /// Run `request` with the session's token. A 403 means the token was revoked or the user lost
    /// access, so the store locks and forgets what it cached.
    fn with_session<T>(
        &mut self,
        request: impl FnOnce(&Client, &Session) -> Result<T>,
    ) -> Result<T> {
        self.end_if_expired();
        let session = self.session.as_ref().ok_or(VaultError::Locked)?;
        let result = request(&self.client, session);
        if let Err(VaultError::Refused(reason)) = &result {
            warn!("Vault refused {}: {reason}", short(&session.subject));
            self.log_out();
        }
        result
    }

    fn refresh_names(&mut self) -> Result<()> {
        let outdated = self.outdated.swap(false, Ordering::AcqRel);
        if outdated {
            self.envelopes.clear();
        }
        if !outdated && self.session.is_some() && self.listed_at.elapsed() < LIST_TTL {
            self.end_if_expired();
            return Ok(());
        }
        let listed = self.list();
        if outdated && listed.is_err() {
            self.outdated.store(true, Ordering::Release);
        }
        listed.map(|_| ())
    }

    /// The current envelope of a listed credential, from the cache or Vault.
    fn envelope(&mut self, id: &[u8]) -> Result<&CachedEnvelope> {
        let fresh = self
            .envelopes
            .get(id)
            .is_some_and(|envelope| envelope.read_at.elapsed() < LIST_TTL);
        if !fresh {
            let rp_id = self.names.get(id).ok_or(VaultError::NotFound)?.clone();
            let read = self.with_session(|client, session| {
                client.read(&session.token, &session.subject, &secret_name(&rp_id, id))
            });
            match read {
                Ok(envelope) => {
                    self.envelopes.insert(id.to_vec(), envelope);
                }
                Err(e) => {
                    self.envelopes.remove(id);
                    if e == VaultError::NotFound {
                        self.names.remove(id);
                    }
                    return Err(e);
                }
            }
        }
        self.envelopes.get(id).ok_or(VaultError::NotFound)
    }

    fn load(&mut self, id: &[u8]) -> Result<soft_fido2::Credential> {
        self.load_stored(id).map(|stored| stored.credential)
    }

    fn load_stored(&mut self, id: &[u8]) -> Result<Stored> {
        self.refresh_names()?;
        let rp_id = self.names.get(id).ok_or(VaultError::NotFound)?.clone();
        self.envelope(id)?;
        let session = self.session.as_ref().ok_or(VaultError::Locked)?;
        let envelope = self.envelopes.get(id).ok_or(VaultError::NotFound)?;
        let record = Record::Credential { rp_id: &rp_id, id };
        let plaintext = session
            .cipher
            .open(record, &envelope.bytes)
            .map_err(|e| VaultError::CannotOpen(format!("a passkey of {rp_id}: {e}")))?;
        Credential::from_bytes(&plaintext)
            .map(|credential| Stored {
                credential: credential.to_soft_fido2(),
                synced: credential.synced,
                version: envelope.version,
            })
            .map_err(|_| VaultError::CannotOpen(format!("a passkey of {rp_id} is malformed")))
    }

    fn store(&mut self, credential: &soft_fido2::Credential) -> Result<()> {
        let known = self.names.contains_key(&credential.id);
        self.refresh_names()?;
        // Deleted in Vault since it was read: an update must not create it again.
        if known && !self.names.contains_key(&credential.id) {
            return Err(VaultError::NotFound);
        }
        // Check-and-set: 0 only creates, a version only replaces that version.
        let (version, synced) = if self.names.contains_key(&credential.id) {
            let version = self.envelope(&credential.id)?.version;
            let stored = self.load_stored(&credential.id);
            (version, stored.is_ok_and(|stored| stored.synced))
        } else {
            (0, false)
        };
        self.put(credential, synced, version)
    }

    /// Write `credential` in place of `version`, with or without the mark of a synced one.
    fn put(
        &mut self,
        credential: &soft_fido2::Credential,
        synced: bool,
        version: u64,
    ) -> Result<()> {
        let rp_id = validate_rp_id_for_storage(&credential.rp.id)
            .map_err(|e| VaultError::Invalid(e.to_string()))?;
        let id = &credential.id;
        let mut stored = Credential::from_soft_fido2(credential);
        stored.synced = synced;
        let plaintext = Zeroizing::new(
            stored
                .to_bytes()
                .map_err(|_| VaultError::Invalid("the credential cannot be encoded".into()))?,
        );
        let record = Record::Credential {
            rp_id: rp_id.as_str(),
            id,
        };
        let name = secret_name(rp_id.as_str(), id);
        let written = self.with_session(|client, session| {
            let bytes = session.cipher.seal(record, &plaintext);
            let version = client.write(&session.token, &session.subject, &name, &bytes, version)?;
            Ok(CachedEnvelope {
                bytes,
                version,
                read_at: Instant::now(),
            })
        });
        match written {
            Ok(envelope) => {
                self.names.insert(id.clone(), rp_id.to_string());
                self.envelopes.insert(id.clone(), envelope);
                Ok(())
            }
            Err(e) => {
                // Whether it was written is unknown: read it again next time.
                self.envelopes.remove(id);
                if e == VaultError::NotFound {
                    self.names.remove(id);
                }
                Err(e)
            }
        }
    }

    /// Store the next counter of `credential`, not below `at_least`, within `limit`, and return it.
    fn count(
        &mut self,
        credential: &soft_fido2::Credential,
        at_least: u32,
        limit: Duration,
    ) -> Result<u32> {
        let deadline = Instant::now() + limit;
        self.client.deadline = Some(deadline);
        let counted = loop {
            let result = self.try_count(credential, at_least);
            if result != Err(VaultError::Changed) {
                break result;
            }
            self.client.metrics.counter_conflict();
            let pause = Duration::from_millis(rand::thread_rng().gen_range(COUNTER_PAUSE_MS));
            if Instant::now() + pause >= deadline {
                break result;
            }
            debug!("another daemon wrote the passkey meanwhile: reading its counter again");
            std::thread::sleep(pause);
        };
        self.client.deadline = None;
        counted
    }

    /// The counter and the version it replaces come from one envelope, so a counter that somebody else
    /// stored since is never overwritten. After [`VaultError::Changed`] the envelope is read again.
    fn try_count(&mut self, credential: &soft_fido2::Credential, at_least: u32) -> Result<u32> {
        let Stored {
            credential: mut stored,
            synced,
            version,
        } = self.load_stored(&credential.id)?;
        // Vault can hold an older counter than the caller read: a restored backup or `vault kv rollback`.
        let counter = following_counter(stored.sign_count.max(credential.sign_count), at_least);
        // The caller signs with the key of `credential`. Its names may have changed, and are kept.
        if !is_same_passkey(&stored, credential) {
            return Err(VaultError::Invalid(
                "the passkey was replaced in Vault meanwhile".to_string(),
            ));
        }
        stored.sign_count = counter;
        self.put(&stored, synced, version)?;
        Ok(counter)
    }

    /// A session of its own for `user_token`, which makes no request after `deadline` or once `stop`
    /// is set. It ends when it is dropped, and other sessions do not notice it.
    pub fn open_until(
        config: VaultConfig,
        keys: Arc<KeyRing>,
        metrics: Arc<Metrics>,
        user_token: &str,
        deadline: Instant,
        stop: Arc<AtomicBool>,
    ) -> Result<Self> {
        let mut store =
            Self::new(config, keys, metrics).map_err(|e| VaultError::Unavailable(e.to_string()))?;
        store.client.deadline = Some(deadline);
        store.client.stop = stop;
        store.log_in(user_token)?;
        Ok(store)
    }

    /// The name that the envelopes of this session are bound to.
    pub fn store_name(&self) -> Result<String> {
        let session = self.session.as_ref().ok_or(VaultError::Locked)?;
        Ok(store_name(&session.subject))
    }

    /// Store what `change` makes of the credential `id`, marked as synced, or nothing if it returns
    /// `None`. It gets the present one, whether that is marked, and the number of credentials, and is
    /// called again if somebody else wrote meanwhile. [`VaultError::NotFound`]: Vault lists the
    /// credential but does not have it, as after `vault kv delete`.
    pub fn update_synced(
        &mut self,
        id: &[u8],
        mut change: impl FnMut(
            Option<(&soft_fido2::Credential, bool)>,
            usize,
        ) -> Option<soft_fido2::Credential>,
    ) -> Result<()> {
        let mut attempt = 1;
        let mut missing = false;
        loop {
            let result = self.try_update(id, &mut change);
            match result {
                Err(VaultError::Changed) if attempt < UPDATE_ATTEMPTS => {}
                // It may have been deleted since it was listed: then the new list does not have it.
                Err(VaultError::NotFound) if !missing => missing = true,
                _ => return result,
            }
            attempt += 1;
            let pause = rand::thread_rng().gen_range(COUNTER_PAUSE_MS);
            std::thread::sleep(Duration::from_millis(pause));
            self.list()?;
        }
    }

    /// The ID and the site of every credential, as Vault has them now.
    pub fn list(&mut self) -> Result<Vec<(Vec<u8>, String)>> {
        let names =
            self.with_session(|client, session| client.list(&session.token, &session.subject))?;
        self.set_names(names.clone());
        Ok(names)
    }

    fn try_update(
        &mut self,
        id: &[u8],
        change: &mut impl FnMut(
            Option<(&soft_fido2::Credential, bool)>,
            usize,
        ) -> Option<soft_fido2::Credential>,
    ) -> Result<()> {
        let stored = match self.names.contains_key(id) {
            true => Some(self.load_stored(id)?),
            false => None,
        };
        let present = stored
            .as_ref()
            .map(|stored| (&stored.credential, stored.synced));
        let version = stored.as_ref().map_or(0, |stored| stored.version);
        match change(present, self.names.len()) {
            Some(new) => self.put(&new, true, version),
            None => Ok(()),
        }
    }

    /// [`CredentialStorage::is_synced`]
    pub fn synced(&mut self, id: &[u8]) -> Result<bool> {
        self.load_stored(id).map(|stored| stored.synced)
    }

    fn remove(&mut self, id: &[u8]) -> Result<()> {
        self.refresh_names()?;
        let rp_id = self.names.get(id).ok_or(VaultError::NotFound)?.clone();
        self.remove_of(&rp_id, id)
    }

    /// Delete the credential `id` of `rp_id`, whether it is there or not.
    pub fn remove_of(&mut self, rp_id: &str, id: &[u8]) -> Result<()> {
        self.with_session(|client, session| {
            client.delete(&session.token, &session.subject, &secret_name(rp_id, id))
        })?;
        if self.names.get(id).is_some_and(|stored| stored == rp_id) {
            self.names.remove(id);
        }
        self.envelopes.remove(id);
        Ok(())
    }

    fn select(&self, filter: &CredentialFilter) -> Vec<Vec<u8>> {
        let mut ids: Vec<Vec<u8>> = self
            .names
            .iter()
            .filter(|(id, rp_id)| match filter {
                CredentialFilter::None => true,
                CredentialFilter::ById(wanted) => *id == wanted,
                CredentialFilter::ByRp(wanted) => *rp_id == wanted,
                CredentialFilter::ByHash(hash) => {
                    <[u8; 32]>::from(Sha256::digest(rp_id.as_bytes())) == *hash
                }
            })
            .map(|(id, _)| id.clone())
            .collect();
        ids.sort();
        ids
    }
}

impl Drop for VaultStorage {
    fn drop(&mut self) {
        self.log_out();
    }
}

fn reported(e: VaultError) -> soft_fido2::Error {
    match e {
        VaultError::NotFound => soft_fido2::Error::DoesNotExist,
        e => {
            error!("Vault store: {e}");
            match e {
                VaultError::CannotOpen(_) => CANNOT_OPEN,
                _ => soft_fido2::Error::Other,
            }
        }
    }
}

impl CredentialStorage for VaultStorage {
    fn read_first(
        &mut self,
        filter: CredentialFilter,
    ) -> soft_fido2::Result<soft_fido2::Credential> {
        self.refresh_names().map_err(reported)?;
        self.iteration = self.select(&filter).into_iter();
        self.read_next()
    }

    fn read_next(&mut self) -> soft_fido2::Result<soft_fido2::Credential> {
        loop {
            let id = self
                .iteration
                .next()
                .ok_or(soft_fido2::Error::DoesNotExist)?;
            match self.load(&id) {
                // Deleted since it was listed.
                Err(VaultError::NotFound) => continue,
                result => return result.map_err(reported),
            }
        }
    }

    fn read(&mut self, id: &[u8]) -> soft_fido2::Result<soft_fido2::Credential> {
        self.load(id).map_err(reported)
    }

    fn write(&mut self, credential: soft_fido2::CredentialRef) -> soft_fido2::Result<()> {
        self.store(&credential.to_owned()).map_err(reported)
    }

    fn next_counter(
        &mut self,
        credential: &soft_fido2::Credential,
        at_least: u32,
    ) -> soft_fido2::Result<u32> {
        self.count(credential, at_least, COUNTER_TIMEOUT)
            .map_err(reported)
    }

    fn delete(&mut self, id: &[u8]) -> soft_fido2::Result<()> {
        self.remove(id).map_err(reported)
    }

    fn count_credentials(&self) -> usize {
        self.names.len()
    }

    fn count_for_rp(&self, rp_id: &str) -> Option<usize> {
        self.session.as_ref()?;
        let rp_id = rp_id.trim();
        Some(
            self.names
                .values()
                .filter(|stored| stored.eq_ignore_ascii_case(rp_id))
                .count(),
        )
    }

    fn indexed_credentials(&self) -> Option<Vec<(String, Vec<u8>)>> {
        self.session.as_ref()?;
        let mut all: Vec<_> = self
            .names
            .iter()
            .map(|(id, rp_id)| (rp_id.clone(), id.clone()))
            .collect();
        all.sort();
        Some(all)
    }

    fn cleanup_expired_cache(&mut self) {
        self.end_if_expired();
        self.envelopes
            .retain(|_, envelope| envelope.read_at.elapsed() < LIST_TTL);
    }

    fn unlock(&mut self, user_token: &str) -> std::result::Result<usize, String> {
        self.log_in(user_token).map_err(|e| e.to_string())
    }

    fn lock(&mut self) {
        self.log_out();
    }

    fn outdated(&self) -> Option<Outdated> {
        Some(self.outdated.clone())
    }

    fn is_synced(&mut self, id: &[u8]) -> soft_fido2::Result<bool> {
        self.synced(id).map_err(reported)
    }
}

fn lifetime(auth: &Value) -> Duration {
    match auth["lease_duration"].as_u64() {
        // 0: the token itself never expires.
        None | Some(0) => UNLOCK_TTL,
        Some(seconds) => UNLOCK_TTL.min(Duration::from_secs(seconds)),
    }
}

/// A user for the log, which shows no subject: the first digits of its SHA-256.
fn short(subject: &str) -> String {
    let digest = Sha256::digest(subject.as_bytes());
    format!("user {}", bytes_to_hex(&digest[..4]))
}

fn store_name(subject: &str) -> String {
    format!("vault:{subject}")
}

fn secret_name(rp_id: &str, id: &[u8]) -> String {
    format!("{rp_id}:{}", bytes_to_hex(id))
}

fn parse_secret_name(name: &str) -> Option<(Vec<u8>, String)> {
    let (rp_id, id) = name.rsplit_once(':')?;
    let id = hex::decode(id).ok().filter(|id| !id.is_empty())?;
    validate_rp_id_for_storage(rp_id).ok()?;
    Some((id, rp_id.to_string()))
}

/// Whether the token says that it is over. For the reason of a refused login only: nothing verified it.
pub fn has_expired(user_token: &str) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |now| now.as_secs());
    claims(user_token)
        .and_then(|claims| claims["exp"].as_f64())
        .is_some_and(|exp| exp <= now as f64)
}

fn claims(user_token: &str) -> Option<Value> {
    let payload = user_token.split('.').nth(1)?;
    let payload = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&payload).ok()
}

/// The user's folder: the claim Vault names the user after. Read without verifying the token, as Vault
/// verifies it at login and its policy opens only that user's folder. Characters that mean something
/// in a Vault path or policy are refused.
fn subject(user_token: &str, claim: &str) -> Result<String> {
    let invalid = |reason: &str| VaultError::Invalid(format!("the user's token {reason}"));
    let payload = claims(user_token).ok_or_else(|| invalid("is not a JWT"))?;
    let subject = payload[claim]
        .as_str()
        .ok_or_else(|| invalid(&format!("has no '{claim}' claim")))?;
    let safe = |b: u8| b.is_ascii_alphanumeric() || b"-_.@|:=".contains(&b);
    if subject.is_empty()
        || subject.len() > MAX_SUBJECT_LEN
        || !subject.bytes().all(safe)
        || subject.bytes().all(|b| b == b'.')
    {
        return Err(invalid(&format!(
            "has a '{claim}' claim that cannot name a Vault folder"
        )));
    }
    Ok(subject.to_string())
}

struct Client {
    agent: ureq::Agent,
    base: Url,
    config: VaultConfig,
    /// When the requests of the present operation must have ended, if it has a limit.
    deadline: Option<Instant>,
    /// Make no more requests once it is set.
    stop: Arc<AtomicBool>,
    metrics: Arc<Metrics>,
}

impl Client {
    fn new(config: VaultConfig, metrics: Arc<Metrics>) -> passless_core::Result<Self> {
        config.validate()?;
        let base = Url::parse(&config.address)
            .map_err(|e| passless_core::Error::Config(format!("vault address: {e}")))?;
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(REQUEST_TIMEOUT))
            // A redirect would carry the token to another host.
            .max_redirects(0)
            .http_status_as_error(false)
            // The system's certificates, or those of `SSL_CERT_FILE`, as for the other services.
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                    .build(),
            )
            .build()
            .into();
        Ok(Self {
            agent,
            base,
            config,
            deadline: None,
            stop: Arc::default(),
            metrics,
        })
    }

    /// `<address>/v1/<mount>/<rest>`; `mount` may have several segments, each of `rest` is one.
    fn url(&self, mount: &str, rest: &[&str]) -> Result<Url> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|()| VaultError::Invalid("invalid Vault address".to_string()))?
            .pop_if_empty()
            .push("v1")
            .extend(mount.split('/'))
            .extend(rest);
        Ok(url)
    }

    fn secret(&self, kind: &str, subject: &str, name: Option<&str>) -> Result<Url> {
        let mut rest = vec![kind];
        rest.extend(self.config.prefix.split('/'));
        rest.push(subject);
        rest.extend(name);
        self.url(&self.config.kv_mount, &rest)
    }

    fn call(
        &self,
        operation: VaultOperation,
        method: &str,
        url: &Url,
        token: Option<&str>,
        body: Option<&Value>,
    ) -> Result<Value> {
        let timeout = self.time_left()?;
        self.call_within(timeout, operation, method, url, token, body)
    }

    /// How long the next request may take.
    fn time_left(&self) -> Result<Duration> {
        if self.stop.load(Ordering::Acquire) {
            return Err(VaultError::Unavailable("the daemon stops".to_string()));
        }
        let timeout = match self.deadline {
            None => REQUEST_TIMEOUT,
            Some(deadline) => {
                REQUEST_TIMEOUT.min(deadline.saturating_duration_since(Instant::now()))
            }
        };
        if timeout.is_zero() {
            return Err(VaultError::Unavailable("no time left".to_string()));
        }
        Ok(timeout)
    }

    /// [`Self::call`] for a request that changes something: if its answer is lost it may have.
    fn change(
        &self,
        operation: VaultOperation,
        method: &str,
        url: &Url,
        token: &str,
        body: Option<&Value>,
    ) -> Result<Value> {
        let timeout = self.time_left()?;
        self.call_within(timeout, operation, method, url, Some(token), body)
            .map_err(|e| match e {
                VaultError::Unavailable(reason) => VaultError::Unconfirmed(reason),
                e => e,
            })
    }

    fn call_within(
        &self,
        timeout: Duration,
        operation: VaultOperation,
        method: &str,
        url: &Url,
        token: Option<&str>,
        body: Option<&Value>,
    ) -> Result<Value> {
        let started = Instant::now();
        let answer = self.send(timeout, method, url, token, body);
        let result = match &answer {
            Ok(_) => VaultResult::Ok,
            Err(VaultError::NotFound) => VaultResult::NotFound,
            // Locked is not for a request.
            Err(VaultError::Refused(_) | VaultError::Locked) => VaultResult::Refused,
            Err(VaultError::Changed) => VaultResult::Conflict,
            Err(VaultError::Unavailable(_) | VaultError::Unconfirmed(_)) => {
                VaultResult::Unavailable
            }
            Err(VaultError::CannotOpen(_) | VaultError::Invalid(_)) => VaultResult::Invalid,
        };
        self.metrics.vault(operation, result, started.elapsed());
        answer
    }

    fn send(
        &self,
        timeout: Duration,
        method: &str,
        url: &Url,
        token: Option<&str>,
        body: Option<&Value>,
    ) -> Result<Value> {
        let body = Zeroizing::new(body.map(Value::to_string).unwrap_or_default());
        let mut request = ureq::http::Request::builder()
            .method(method)
            .uri(url.as_str())
            .header("X-Vault-Request", "true");
        if method == "PATCH" {
            request = request.header("Content-Type", "application/merge-patch+json");
        }
        if let Some(token) = token {
            request = request.header("X-Vault-Token", token);
        }
        if let Some(namespace) = &self.config.namespace {
            request = request.header("X-Vault-Namespace", namespace);
        }
        let request = request
            .body(body.as_str())
            .map_err(|e| VaultError::Invalid(e.to_string()))?;
        let unavailable = |e: ureq::Error| VaultError::Unavailable(e.to_string());
        let deadline = Instant::now() + timeout;
        let mut response = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let request = self
                .agent
                .configure_request(request.clone())
                .timeout_global(Some(left))
                .timeout_resolve(Some(LOOKUP_TIMEOUT))
                .build();
            match self.agent.run(request) {
                // Nothing was sent yet, so this is safe for a write too.
                Err(ureq::Error::Timeout(ureq::Timeout::Resolve)) => {
                    debug!("the lookup of Vault's name got no answer: asking again");
                }
                result => break result.map_err(unavailable)?,
            }
        };
        let status = response.status().as_u16();
        let text = Zeroizing::new(response.body_mut().read_to_string().map_err(unavailable)?);
        let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        let reason = || {
            let errors = value["errors"].as_array().into_iter().flatten();
            let reasons: Vec<&str> = errors.filter_map(Value::as_str).collect();
            let reason = reasons.join("; ").replace(char::is_control, " ");
            match reason.trim() {
                "" => format!("status {status}"),
                reason => reason.chars().take(300).collect(),
            }
        };
        match status {
            200..=299 => Ok(value),
            404 => Err(VaultError::NotFound),
            400 if reason().contains("check-and-set") => Err(VaultError::Changed),
            400 | 403 => Err(VaultError::Refused(reason())),
            _ => Err(VaultError::Unavailable(reason())),
        }
    }

    fn log_in(&self, user_token: &str) -> Result<Value> {
        let url = self.url("auth", &[])?;
        let url = {
            let mut url = url;
            url.path_segments_mut()
                .map_err(|()| VaultError::Invalid("invalid Vault address".to_string()))?
                .extend(self.config.auth_mount.split('/'))
                .push("login");
            url
        };
        let mut body = json!({ "role": self.config.role, "jwt": user_token });
        let answer = self.call(VaultOperation::Login, "POST", &url, None, Some(&body));
        if let Value::String(jwt) = &mut body["jwt"] {
            jwt.zeroize();
        }
        answer.map(|mut response| response["auth"].take())
    }

    /// Best effort: an unreachable Vault lets the token expire by itself.
    fn revoke(&self, token: &str) {
        let timeout = match self.deadline {
            None => REQUEST_TIMEOUT,
            Some(_) => REVOKE_TIMEOUT,
        };
        let revoked = self.url("auth/token", &["revoke-self"]).and_then(|url| {
            self.call_within(
                timeout,
                VaultOperation::Revoke,
                "POST",
                &url,
                Some(token),
                None,
            )
        });
        match revoked {
            // Refused: it had already ended.
            Ok(_) | Err(VaultError::Refused(_)) => {}
            Err(e) => warn!("cannot revoke the Vault token, which ends when it expires: {e}"),
        }
    }

    fn list(&self, token: &str, subject: &str) -> Result<Vec<(Vec<u8>, String)>> {
        let mut url = self.secret("metadata", subject, None)?;
        url.set_query(Some("list=true"));
        let response = match self.call(VaultOperation::List, "GET", &url, Some(token), None) {
            // A user without credentials.
            Err(VaultError::NotFound) => return Ok(Vec::new()),
            result => result?,
        };
        // An empty folder is a 404. Anything else, like a page of a proxy, is not "no passkeys".
        let keys = response["data"]["keys"]
            .as_array()
            .ok_or_else(|| VaultError::Unavailable("the answer is not a list".to_string()))?;
        Ok(keys
            .iter()
            .filter_map(Value::as_str)
            .filter_map(|name| {
                let parsed = parse_secret_name(name);
                if parsed.is_none() {
                    warn!("ignoring a Vault secret that is not a credential");
                }
                parsed
            })
            .collect())
    }

    fn read(&self, token: &str, subject: &str, name: &str) -> Result<CachedEnvelope> {
        let url = self.secret("data", subject, Some(name))?;
        let response = self.call(VaultOperation::Read, "GET", &url, Some(token), None)?;
        let data = &response["data"];
        // Without it the answer is not of the secret: a proxy can answer 200 with a page of its own.
        let version = data["metadata"]["version"]
            .as_u64()
            .ok_or_else(|| VaultError::Unavailable("the answer is not a secret".to_string()))?;
        let bytes = data["data"]["envelope"]
            .as_str()
            .and_then(|text| STANDARD.decode(text).ok())
            .ok_or_else(|| {
                let site = name.rsplit_once(':').map_or("", |(site, _)| site);
                VaultError::CannotOpen(format!("a passkey of {site}: not a passless envelope"))
            })?;
        Ok(CachedEnvelope {
            bytes,
            version,
            read_at: Instant::now(),
        })
    }

    /// Create a secret (`cas` 0), or replace the version `cas` of an existing one.
    ///
    /// Replacing is a PATCH: a plain write would bring back a secret deleted meanwhile with
    /// `vault kv delete`, which keeps its version number.
    fn write(
        &self,
        token: &str,
        subject: &str,
        name: &str,
        envelope: &[u8],
        cas: u64,
    ) -> Result<u64> {
        let url = self.secret("data", subject, Some(name))?;
        let body = json!({
            "options": { "cas": cas },
            "data": { "envelope": STANDARD.encode(envelope) },
        });
        let method = if cas == 0 { "POST" } else { "PATCH" };
        self.change(VaultOperation::Write, method, &url, token, Some(&body))?["data"]["version"]
            .as_u64()
            .ok_or_else(|| VaultError::Unconfirmed("no version in the write response".into()))
    }

    /// Every version, with the metadata.
    fn delete(&self, token: &str, subject: &str, name: &str) -> Result<()> {
        let url = self.secret("metadata", subject, Some(name))?;
        self.change(VaultOperation::Delete, "DELETE", &url, token, None)
            .map(|_| ())
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    use crate::storage::envelope::tests::keyring;
    use crate::storage::local::tests::credential;

    use passless_core::agent::config::VaultSyncConfig;

    use std::collections::HashSet;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
    use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

    /// Enough of Vault: JWT login, a KV store with check-and-set, and tokens that open only their
    /// subject's folder.
    #[derive(Default)]
    pub struct FakeVault {
        pub secrets: Secrets,
        /// Those that are valid: `<subject>#<number of the login>`.
        pub tokens: Vec<String>,
        logins: usize,
        /// The secrets that `vault kv delete` removed: they are listed, but not there.
        pub deleted: HashSet<String>,
        pub requests: Vec<String>,
        pub down: bool,
        /// Refuse so many replacements, as if somebody else wrote first.
        conflicts: usize,
        /// Carry out the next change, but cut the connection instead of answering.
        pub lose_answer: bool,
        /// Carry out the requests, but never answer them. The connections stay open.
        silent: bool,
        /// Wait before each answer.
        pub delay: Duration,
        /// What somebody else does right before the next write.
        pub before_write: Option<Interference>,
        /// Refuse so many writes, as if the token had just been revoked.
        pub refuse_writes: usize,
        /// Answer everything that is read with this.
        pub page: Option<Value>,
    }

    type Secrets = HashMap<String, (u64, Value)>;
    type Interference = Box<dyn FnOnce(&mut Secrets) + Send>;

    impl FakeVault {
        pub fn start() -> (Arc<Mutex<Self>>, VaultConfig) {
            let vault = Arc::new(Mutex::new(Self::default()));
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let config = VaultConfig {
                address: format!("http://{}", listener.local_addr().unwrap()),
                role: "passless".into(),
                auth_mount: "jwt".into(),
                kv_mount: "secret".into(),
                prefix: "passless".into(),
                user_claim: "sub".into(),
                namespace: None,
                sync: Some(VaultSyncConfig {
                    role: SYNC_ROLE.into(),
                    auth_mount: None,
                }),
            };
            let state = vault.clone();
            std::thread::spawn(move || {
                let mut unanswered = Vec::new();
                for stream in listener.incoming() {
                    let mut stream = BufReader::new(stream.unwrap());
                    let mut head = Vec::new();
                    loop {
                        let mut line = String::new();
                        stream.read_line(&mut line).unwrap();
                        if line.trim().is_empty() {
                            break;
                        }
                        head.push(line.trim().to_string());
                    }
                    if head.is_empty() {
                        continue;
                    }
                    let header = |name: &str| {
                        head.iter().find_map(|line| {
                            let (key, value) = line.split_once(": ")?;
                            key.eq_ignore_ascii_case(name).then(|| value.to_string())
                        })
                    };
                    let length = header("content-length").map_or(0, |n| n.parse().unwrap());
                    let mut body = vec![0; length];
                    stream.read_exact(&mut body).unwrap();
                    let (method, path) = head[0]
                        .trim_end_matches(" HTTP/1.1")
                        .split_once(' ')
                        .unwrap();
                    let token = header("x-vault-token").unwrap_or_default();
                    let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let delay = state.lock().unwrap().delay;
                    std::thread::sleep(delay);
                    let (status, answer) =
                        state.lock().unwrap().answer(method, path, &token, &body);
                    let changes = method != "GET" && !path.starts_with("/v1/auth/");
                    if changes && std::mem::take(&mut state.lock().unwrap().lose_answer) {
                        continue;
                    }
                    if state.lock().unwrap().silent {
                        unanswered.push(stream);
                        continue;
                    }
                    let answer = answer.to_string();
                    let _ = write!(
                        stream.get_mut(),
                        "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
                        answer.len()
                    );
                }
            });
            (vault, config)
        }

        fn answer(&mut self, method: &str, path: &str, token: &str, body: &Value) -> (u16, Value) {
            let path = path.strip_prefix("/v1/").unwrap();
            self.requests.push(format!("{method} {path}"));
            if self.down {
                return (503, json!({ "errors": ["Vault is sealed"] }));
            }
            if let (Some(page), "GET") = (&self.page, method) {
                return (200, page.clone());
            }
            if path == "auth/jwt/login" {
                let token = subject(body["jwt"].as_str().unwrap(), "sub").unwrap();
                // Each role takes the tokens of its scope only.
                let for_sync = body["jwt"] == sync_jwt(&token).as_str();
                if token == "stranger" || (body["role"] == SYNC_ROLE) != for_sync {
                    return (400, json!({ "errors": ["error validating token"] }));
                }
                self.logins += 1;
                let token = format!("{token}#{}", self.logins);
                self.tokens.push(token.clone());
                let auth = json!({ "client_token": token, "lease_duration": 900 });
                return (200, json!({ "auth": auth }));
            }
            let Some(at) = self.tokens.iter().position(|known| known == token) else {
                return (403, json!({ "errors": ["permission denied"] }));
            };
            if path == "auth/token/revoke-self" {
                self.tokens.remove(at);
                return (204, Value::Null);
            }
            let token = token.split('#').next().unwrap();
            let path = path.trim_end_matches("?list=true");
            let folder = format!("/passless/{token}");
            let Some((_, name)) = path.split_once(&folder) else {
                return (403, json!({ "errors": ["permission denied"] }));
            };
            let name = name.trim_start_matches('/').to_string();
            let key = format!("{token}/{name}");
            if matches!(method, "POST" | "PATCH") {
                if self.refuse_writes > 0 {
                    self.refuse_writes -= 1;
                    return (403, json!({ "errors": ["permission denied"] }));
                }
                if let Some(interfere) = self.before_write.take() {
                    interfere(&mut self.secrets);
                }
            }
            match (method, name.is_empty()) {
                ("GET", true) => {
                    let keys: Vec<&str> = self
                        .secrets
                        .keys()
                        .filter_map(|key| key.strip_prefix(&format!("{token}/")))
                        .collect();
                    match keys.is_empty() {
                        true => (404, json!({ "errors": [] })),
                        false => (200, json!({ "data": { "keys": keys } })),
                    }
                }
                (_, false) if method != "DELETE" && self.deleted.contains(&key) => {
                    (404, json!({ "errors": [] }))
                }
                ("GET", false) => match self.secrets.get(&key) {
                    Some((version, data)) => (
                        200,
                        json!({ "data": { "data": data, "metadata": { "version": version } } }),
                    ),
                    None => (404, json!({ "errors": [] })),
                },
                ("PATCH", _) if !self.secrets.contains_key(&key) => (404, json!({ "errors": [] })),
                ("POST" | "PATCH", _) => {
                    let version = self.secrets.get(&key).map_or(0, |(version, _)| *version);
                    let conflict = method == "PATCH" && self.conflicts > 0;
                    if conflict {
                        self.conflicts -= 1;
                    }
                    if body["options"]["cas"] != version || conflict {
                        let error = "check-and-set parameter did not match the current version";
                        return (400, json!({ "errors": [error] }));
                    }
                    self.secrets
                        .insert(key, (version + 1, body["data"].clone()));
                    (200, json!({ "data": { "version": version + 1 } }))
                }
                ("DELETE", _) => {
                    self.deleted.remove(&key);
                    self.secrets.remove(&key);
                    (204, Value::Null)
                }
                _ => (405, Value::Null),
            }
        }
    }

    const SYNC_ROLE: &str = "passless-sync";

    pub fn signed(claims: Value) -> String {
        let part = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
        format!("{}.{}.sig", part(json!({})), part(claims))
    }

    /// The token of an agent.
    pub fn jwt(subject: &str) -> String {
        signed(json!({ "sub": subject }))
    }

    /// The token of the user's passless.
    pub fn sync_jwt(subject: &str) -> String {
        signed(json!({ "sub": subject, "scope": "passless_sync" }))
    }

    fn store(config: &VaultConfig) -> VaultStorage {
        VaultStorage::new(config.clone(), keyring(1, None), Arc::default()).unwrap()
    }

    fn requests(vault: &Mutex<FakeVault>) -> Vec<String> {
        std::mem::take(&mut vault.lock().unwrap().requests)
    }

    #[test]
    fn stays_locked_without_a_token_and_forgets_everything_when_locked_again() {
        let (vault, config) = FakeVault::start();
        let mut store = store(&config);
        assert_eq!(store.load(&[1; 4]).unwrap_err(), VaultError::Locked);
        assert_eq!(store.store(&credential(1)), Err(VaultError::Locked));
        assert!(requests(&vault).is_empty(), "nothing is asked of Vault");

        assert_eq!(store.unlock(&jwt("alice")), Ok(0));
        store.store(&credential(1)).unwrap();
        assert!(store.load(&[1; 4]).is_ok());
        store.lock();
        assert!(vault.lock().unwrap().tokens.is_empty(), "token revoked");
        assert!(store.names.is_empty() && store.envelopes.is_empty());
        assert_eq!(store.load(&[1; 4]).unwrap_err(), VaultError::Locked);
        assert!(store.unlock(&jwt("stranger")).is_err());
        assert_eq!(store.load(&[1; 4]).unwrap_err(), VaultError::Locked);
    }

    #[test]
    fn repeated_sign_ins_read_nothing_and_vault_holds_only_ciphertext() {
        let (vault, config) = FakeVault::start();
        let original = credential(1);
        let mut writer = store(&config);
        writer.unlock(&jwt("alice")).unwrap();
        writer.store(&original).unwrap();
        drop(writer);
        {
            let vault = vault.lock().unwrap();
            let (_, secret) = &vault.secrets["alice/example.com:01010101"];
            let envelope = STANDARD
                .decode(secret["envelope"].as_str().unwrap())
                .unwrap();
            assert!(crate::storage::envelope::is_envelope(&envelope));
        }

        let mut store = store(&config);
        assert_eq!(store.unlock(&jwt("alice")), Ok(1));
        requests(&vault);
        for _ in 0..3 {
            let read = store
                .read_first(CredentialFilter::ByRp("example.com".into()))
                .unwrap();
            assert!(read.key.material == original.key.material);
        }
        let path = "secret/data/passless/alice/example.com:01010101";
        assert_eq!(requests(&vault), [format!("GET {path}")]);
        // Our own write replaces the cached copy.
        let mut used = original.clone();
        used.sign_count = 7;
        store.store(&used).unwrap();
        assert_eq!(store.load(&original.id).unwrap().sign_count, 7);
        assert_eq!(requests(&vault), [format!("PATCH {path}")]);

        // Deleted in Vault while cached: the counter write of the next sign-in fails.
        vault.lock().unwrap().secrets.clear();
        assert_eq!(store.store(&used), Err(VaultError::NotFound));
        assert!(vault.lock().unwrap().secrets.is_empty(), "not brought back");
        assert_eq!(store.load(&used.id).unwrap_err(), VaultError::NotFound);
    }

    #[test]
    fn a_store_serves_one_user_and_never_anothers_record() {
        let (vault, config) = FakeVault::start();
        let mut store = store(&config);
        store.unlock(&jwt("alice")).unwrap();
        store.store(&credential(1)).unwrap();
        assert!(
            store
                .unlock(&jwt("bob"))
                .unwrap_err()
                .contains("another user")
        );
        assert_eq!(store.unlock(&jwt("alice")), Ok(1), "a refreshed token");

        // Someone with write access to Vault copies alice's secret into bob's folder.
        {
            let mut vault = vault.lock().unwrap();
            let secret = vault.secrets["alice/example.com:01010101"].clone();
            vault
                .secrets
                .insert("bob/example.com:01010101".into(), secret);
        }
        let mut bob = super::tests::store(&config);
        assert_eq!(bob.unlock(&jwt("bob")), Ok(1));
        assert!(matches!(bob.load(&[1; 4]), Err(VaultError::CannotOpen(_))));
    }

    #[test]
    fn a_deletion_or_revocation_in_vault_takes_effect_when_the_list_is_due() {
        let (vault, config) = FakeVault::start();
        let mut store = store(&config);
        store.unlock(&jwt("alice")).unwrap();
        store.store(&credential(1)).unwrap();
        store.store(&credential(2)).unwrap();
        let due = |store: &mut VaultStorage| {
            store.listed_at = Instant::now().checked_sub(LIST_TTL).unwrap();
        };
        vault
            .lock()
            .unwrap()
            .secrets
            .remove("alice/example.com:01010101");
        due(&mut store);
        assert_eq!(store.store(&credential(1)), Err(VaultError::NotFound));
        assert_eq!(store.load(&[1; 4]).unwrap_err(), VaultError::NotFound);
        assert!(store.load(&[2; 4]).is_ok());

        vault.lock().unwrap().down = true;
        due(&mut store);
        assert!(matches!(
            store.load(&[2; 4]),
            Err(VaultError::Unavailable(_))
        ));
        vault.lock().unwrap().down = false;
        assert!(store.load(&[2; 4]).is_ok(), "an outage does not lock it");

        vault.lock().unwrap().tokens.clear();
        due(&mut store);
        assert!(matches!(store.load(&[2; 4]), Err(VaultError::Refused(_))));
        assert!(store.envelopes.is_empty() && store.session.is_none());
    }

    fn of_site(store: &mut VaultStorage) -> (Vec<u8>, soft_fido2::Result<usize>) {
        let mut found = Vec::new();
        let site = CredentialFilter::ByRp("example.com".into());
        let unreadable = crate::storage::for_each_readable(store, site, |credential| {
            found.push(credential.id[0]);
            std::ops::ControlFlow::Continue(())
        });
        (found, unreadable)
    }

    /// One that is still under a key that was removed, and one that is no envelope.
    #[test]
    fn a_passkey_that_cannot_be_opened_does_not_hide_the_others() {
        let (vault, config) = FakeVault::start();
        let mut old = VaultStorage::new(config.clone(), keyring(9, None), Arc::default()).unwrap();
        old.unlock(&jwt("alice")).unwrap();
        let mut store = store(&config);
        store.unlock(&jwt("alice")).unwrap();
        store.store(&credential(2)).unwrap();
        // Vault's list is read in the order of the IDs.
        for bad in [1, 3] {
            old.store(&credential(bad)).unwrap();
            let name = format!("alice/example.com:{}", format!("{bad:02x}").repeat(4));
            for damaged in [false, true] {
                if damaged {
                    let mut vault = vault.lock().unwrap();
                    vault.secrets.get_mut(&name).unwrap().1 = json!({ "note": "by hand" });
                }
                store.lock();
                store.unlock(&jwt("alice")).unwrap();
                let (found, unreadable) = of_site(&mut store);
                assert_eq!((found, unreadable.unwrap()), (vec![2], 1));
                let mut store: Box<dyn CredentialStorage> = Box::new(super::tests::store(&config));
                store.unlock(&jwt("alice")).unwrap();
                assert_eq!(store.read(&[bad; 4]).unwrap_err(), CANNOT_OPEN);
                assert_eq!(store.read(&[2; 4]).unwrap().id, [2; 4]);
            }
            vault.lock().unwrap().secrets.remove(&name);
        }
    }

    #[test]
    fn a_vault_that_does_not_work_is_not_one_without_passkeys() {
        let (vault, config) = FakeVault::start();
        let opened = || {
            let mut store = store(&config);
            store.unlock(&jwt("alice")).unwrap();
            store
        };
        let mut writer = opened();
        for id in 1..=4 {
            writer.store(&credential(id)).unwrap();
        }
        // Sealed: one question, whatever number of passkeys there is.
        let mut store = opened();
        vault.lock().unwrap().down = true;
        requests(&vault);
        let (found, result) = of_site(&mut store);
        assert_eq!(
            (found, result.unwrap_err()),
            (vec![], soft_fido2::Error::Other)
        );
        assert!(requests(&vault).len() <= 1);
        assert_eq!(
            CredentialStorage::read(&mut store, &[1; 4]).unwrap_err(),
            soft_fido2::Error::Other
        );
        vault.lock().unwrap().down = false;

        // The token was revoked, or its policy does not let it read.
        let mut store = opened();
        vault.lock().unwrap().tokens.clear();
        assert_eq!(of_site(&mut store).1.unwrap_err(), soft_fido2::Error::Other);

        // No answer.
        let mut store = opened();
        vault.lock().unwrap().silent = true;
        let start = Instant::now();
        assert_eq!(of_site(&mut store).1.unwrap_err(), soft_fido2::Error::Other);
        assert!(
            start.elapsed() < REQUEST_TIMEOUT * 2,
            "{:?}",
            start.elapsed()
        );
    }

    /// A proxy answers with a page of its own, and status 200.
    #[test]
    fn an_answer_that_is_not_from_vault_is_not_one_without_passkeys() {
        let (vault, config) = FakeVault::start();
        let mut store = store(&config);
        store.unlock(&jwt("alice")).unwrap();
        store.store(&credential(1)).unwrap();
        store.lock();
        store.unlock(&jwt("alice")).unwrap();
        for page in [Value::Null, json!({ "data": {} })] {
            vault.lock().unwrap().page = Some(page);
            store.listed_at = Instant::now().checked_sub(LIST_TTL).unwrap();
            let (found, result) = of_site(&mut store);
            assert_eq!(
                (found, result.unwrap_err()),
                (vec![], soft_fido2::Error::Other)
            );
            let error = store.load(&[1; 4]).unwrap_err();
            assert!(matches!(error, VaultError::Unavailable(_)), "{error}");
        }
    }

    #[test]
    fn a_write_never_replaces_a_version_it_has_not_seen() {
        let (vault, config) = FakeVault::start();
        let mut store = store(&config);
        store.unlock(&jwt("alice")).unwrap();
        store.store(&credential(1)).unwrap();
        vault
            .lock()
            .unwrap()
            .secrets
            .get_mut("alice/example.com:01010101")
            .unwrap()
            .0 = 5;
        assert_eq!(store.store(&credential(1)), Err(VaultError::Changed));
        assert_eq!(
            store.store(&credential(1)),
            Ok(()),
            "after reading it again"
        );
    }

    const SECRET: &str = "alice/example.com:01010101";

    /// Two daemons of one Vault, both with alice's passkey `credential(1)` in their cache.
    fn two_daemons() -> (Arc<Mutex<FakeVault>>, [VaultStorage; 2]) {
        let (vault, config) = FakeVault::start();
        let mut first = store(&config);
        first.unlock(&jwt("alice")).unwrap();
        first.store(&credential(1)).unwrap();
        let mut second = store(&config);
        second.unlock(&jwt("alice")).unwrap();
        second.load(&[1; 4]).unwrap();
        requests(&vault);
        (vault, [first, second])
    }

    fn version(vault: &Mutex<FakeVault>) -> u64 {
        vault.lock().unwrap().secrets[SECRET].0
    }

    /// As a sign-in does: read the passkey, then store its next counter.
    fn sign_in(store: &mut Box<dyn CredentialStorage>) -> u32 {
        let credential = store.read(&[1; 4]).unwrap();
        CredentialStorage::next_counter(store, &credential, 0).unwrap()
    }

    #[test]
    fn daemons_that_take_turns_continue_each_others_counter() {
        let (vault, daemons) = two_daemons();
        // Boxed, as the agent runtime holds them.
        let mut daemons = daemons.map(|daemon| Box::new(daemon) as Box<dyn CredentialStorage>);
        let turns = [0, 1, 0, 0, 1, 1, 0].map(|turn: usize| sign_in(&mut daemons[turn]));
        assert_eq!(turns, [1, 2, 3, 4, 5, 6, 7]);

        requests(&vault);
        assert_eq!(sign_in(&mut daemons[0]), 8);
        assert_eq!(sign_in(&mut daemons[1]), 9);
        let path = "secret/data/passless/alice/example.com:01010101";
        let [get, patch] = ["GET", "PATCH"].map(|method| format!("{method} {path}"));
        assert_eq!(
            requests(&vault),
            [&patch, &patch, &get, &patch].map(String::as_str),
            "only a counter that was taken is read again"
        );
    }

    #[test]
    fn daemons_that_sign_in_at_once_never_use_a_counter_twice() {
        let (vault, daemons) = two_daemons();
        let start = Arc::new(std::sync::Barrier::new(2));
        let threads = daemons.map(|daemon| {
            let start = start.clone();
            std::thread::spawn(move || {
                let mut daemon: Box<dyn CredentialStorage> = Box::new(daemon);
                start.wait();
                (0..10).map(|_| sign_in(&mut daemon)).collect::<Vec<_>>()
            })
        });
        let mut counters = threads.map(|thread| thread.join().unwrap()).concat();
        counters.sort();
        assert_eq!(counters, (1..=20).collect::<Vec<_>>());
        assert_eq!(version(&vault), 21);
    }

    #[test]
    fn a_counter_is_right_when_the_cache_ends_between_the_read_and_the_write() {
        let (vault, [mut first, mut second]) = two_daemons();
        let read = first.load(&[1; 4]).unwrap();
        assert_eq!(second.next_counter(&read, 0).unwrap(), 1);
        assert_eq!(second.next_counter(&read, 0).unwrap(), 2);
        // The next access reads the version that `second` wrote, which the old counter must not replace.
        first.envelopes.get_mut(&read.id).unwrap().read_at =
            Instant::now().checked_sub(LIST_TTL).unwrap();
        assert_eq!(first.next_counter(&read, 0).unwrap(), 3);
        assert_eq!(first.load(&read.id).unwrap().sign_count, 3);
        assert_eq!(version(&vault), 4);
    }

    #[test]
    fn daemons_count_from_the_clock_and_above_a_counter_that_was_taken() {
        let (vault, daemons) = two_daemons();
        let [mut first, mut second] =
            daemons.map(|daemon| Box::new(daemon) as Box<dyn CredentialStorage>);
        let read = first.read(&[1; 4]).unwrap();
        let count = |daemon: &mut Box<dyn CredentialStorage>, now| {
            requests(&vault);
            let counter = CredentialStorage::next_counter(daemon, &read, now).unwrap();
            let writes = requests(&vault);
            let writes = writes.iter().filter(|r| r.starts_with("PATCH")).count();
            (counter, writes)
        };
        assert_eq!(count(&mut second, 1_000), (1_000, 1));
        // In the same second, with the version that `second` replaced: refused, and tried again.
        assert_eq!(count(&mut first, 1_000), (1_001, 2));
        // The clock of `second` is behind, and it holds an old version.
        assert_eq!(count(&mut second, 400), (1_002, 2));
        assert_eq!(count(&mut first, 2_000), (2_000, 2));
        assert_eq!(count(&mut first, 2_000), (2_001, 1));
        assert_eq!(first.read(&[1; 4]).unwrap().sign_count, 2_001);
    }

    #[test]
    fn requests_and_counter_conflicts_are_counted() {
        let (_vault, [mut first, mut second]) = two_daemons();
        let read = first.load(&[1; 4]).unwrap();
        second.next_counter(&read, 0).unwrap();
        first.next_counter(&read, 0).unwrap();
        let metrics = first.client.metrics.snapshot();
        assert_eq!(metrics.counter_conflicts, 1);
        let count = |operation, result| metrics.vault[&operation].results[&result];
        assert_eq!(count(VaultOperation::Write, VaultResult::Conflict), 1);
        // The passkey, and its counter.
        assert_eq!(count(VaultOperation::Write, VaultResult::Ok), 2);
        assert_eq!(count(VaultOperation::Login, VaultResult::Ok), 1);
        assert!(metrics.vault[&VaultOperation::Write].seconds > 0.0);
        assert_eq!(second.client.metrics.snapshot().counter_conflicts, 0);
    }

    #[test]
    fn a_counter_goes_on_when_vault_is_put_back_to_an_older_version() {
        let (vault, [store, _other]) = two_daemons();
        let mut store: Box<dyn CredentialStorage> = Box::new(store);
        let backup = vault.lock().unwrap().secrets[SECRET].clone();
        assert_eq!([(); 3].map(|()| sign_in(&mut store)), [1, 2, 3]);
        // A restored backup has the old version number, and `vault kv rollback` a new one.
        for version in [backup.0, 9] {
            let old = (version, backup.1.clone());
            vault.lock().unwrap().secrets.insert(SECRET.into(), old);
            let next = store.read(&[1; 4]).unwrap().sign_count + 1;
            assert_eq!(sign_in(&mut store), next);
        }
        assert_eq!(store.read(&[1; 4]).unwrap().sign_count, 5);
    }

    #[test]
    fn a_session_that_ends_when_no_time_is_left_still_revokes_its_token() {
        let (vault, [mut store, mut other]) = two_daemons();
        let before = vault.lock().unwrap().tokens.len();
        store.client.deadline = Some(Instant::now());
        store.log_out();
        // Vault takes one request after the other: with this answer it has seen the one before, even if
        // that took longer than `REVOKE_TIMEOUT`.
        other.envelopes.clear();
        other.load(&[1; 4]).unwrap();
        assert_eq!(vault.lock().unwrap().tokens.len(), before - 1);
    }

    #[test]
    fn a_counter_whose_write_got_no_answer_is_not_signed() {
        let (vault, [mut store, _]) = two_daemons();
        let read = store.load(&[1; 4]).unwrap();
        requests(&vault);
        vault.lock().unwrap().lose_answer = true;
        assert!(matches!(
            store.count(&read, 0, COUNTER_TIMEOUT),
            Err(VaultError::Unconfirmed(_))
        ));
        assert_eq!(requests(&vault).len(), 1, "not repeated");
        assert_eq!(version(&vault), 2, "although it was written");
        assert_eq!(store.next_counter(&read, 0).unwrap(), 2, "1 may be in use");
    }

    #[test]
    fn a_passkey_replaced_or_deleted_meanwhile_is_not_counted() {
        type Change = fn(&mut soft_fido2::Credential);
        let changes: [Change; 2] =
            [
                |new| {
                    new.key = soft_fido2_ctap::CredentialKey::software(
                        soft_fido2_ctap::SecBytes::new(vec![8; 32]),
                    )
                },
                |new| new.user.id = vec![8; 16],
            ];
        for change in changes {
            let (vault, [mut first, mut second]) = two_daemons();
            let read = first.load(&[1; 4]).unwrap();
            let mut replaced = read.clone();
            change(&mut replaced);
            second.store(&replaced).unwrap();
            // At once from the cached copy, whose version is gone, and again from the new one.
            for _ in 0..2 {
                assert!(matches!(
                    first.count(&read, 0, COUNTER_TIMEOUT),
                    Err(VaultError::Invalid(_))
                ));
            }
            assert_eq!(version(&vault), 2, "the new passkey is untouched");
        }

        let (vault, [mut store, _]) = two_daemons();
        let read = store.load(&[1; 4]).unwrap();
        vault.lock().unwrap().secrets.clear();
        assert_eq!(
            store.count(&read, 0, COUNTER_TIMEOUT),
            Err(VaultError::NotFound)
        );
        assert!(vault.lock().unwrap().secrets.is_empty(), "not brought back");
    }

    #[test]
    fn a_passkey_renamed_during_a_sign_in_is_counted_and_keeps_its_new_name() {
        let (vault, [mut first, mut second]) = two_daemons();
        let read = first.load(&[1; 4]).unwrap();
        let mut renamed = read.clone();
        renamed.user.name = Some("alice@new".to_string());
        renamed.extensions.cred_protect = Some(3);
        second.store(&renamed).unwrap();
        assert_eq!(first.count(&read, 0, COUNTER_TIMEOUT), Ok(1));
        assert_eq!(version(&vault), 3);
        renamed.sign_count = 1;
        assert!(first.load(&[1; 4]).unwrap() == renamed);
    }

    #[test]
    fn a_counter_has_a_time_limit_for_all_its_requests() {
        let (vault, [mut store, _]) = two_daemons();
        let read = store.load(&[1; 4]).unwrap();
        requests(&vault);
        assert!(store.count(&read, 0, Duration::ZERO).is_err());
        assert!(requests(&vault).is_empty(), "no time for a request");

        // The limit can end the wait for any answer or the pause between two tries: which one, and so
        // which error, depends on the speed of the machine. A request without it would take
        // `REQUEST_TIMEOUT`, and the tries would never end.
        let runs_out_of_time = |store: &mut VaultStorage| {
            let start = Instant::now();
            assert!(store.count(&read, 0, Duration::from_millis(500)).is_err());
            let took = start.elapsed();
            assert!(took < REQUEST_TIMEOUT, "{took:?}");
            // The session goes on, and a counter that Vault may have stored is not used again.
            vault.lock().unwrap().conflicts = 0;
            vault.lock().unwrap().silent = false;
            let next = store.next_counter(&read, 0).unwrap();
            assert_eq!(u64::from(next), version(&vault) - 1);
        };
        // Somebody else always writes first.
        vault.lock().unwrap().conflicts = usize::MAX;
        runs_out_of_time(&mut store);
        // The write is carried out, but not answered.
        vault.lock().unwrap().silent = true;
        runs_out_of_time(&mut store);
    }

    #[test]
    fn a_counter_that_is_taken_again_and_again_is_tried_again() {
        let (vault, [mut store, _]) = two_daemons();
        let read = store.load(&[1; 4]).unwrap();
        requests(&vault);
        vault.lock().unwrap().conflicts = 3;
        assert_eq!(store.next_counter(&read, 0).unwrap(), 1);
        assert_eq!(requests(&vault).len(), 7, "a read before each new try");
    }

    /// DNS that loses the first `lost` questions, as a resolver sees it: no answer until the time is up.
    #[derive(Debug)]
    struct LossyDns {
        lost: Mutex<usize>,
        resolver: DefaultResolver,
    }

    impl Resolver for LossyDns {
        fn resolve(
            &self,
            uri: &ureq::http::Uri,
            config: &ureq::config::Config,
            timeout: NextTimeout,
        ) -> std::result::Result<ResolvedSocketAddrs, ureq::Error> {
            let mut lost = self.lost.lock().unwrap();
            if *lost > 0 {
                *lost -= 1;
                std::thread::sleep(*timeout.after);
                return Err(ureq::Error::Timeout(timeout.reason));
            }
            self.resolver.resolve(uri, config, timeout)
        }
    }

    #[test]
    fn a_sign_in_survives_a_lost_dns_question() {
        let (vault, [mut store, _]) = two_daemons();
        let lose = |store: &mut VaultStorage, lost| {
            store.client.agent = ureq::Agent::with_parts(
                store.client.agent.config().clone(),
                DefaultConnector::default(),
                LossyDns {
                    lost: Mutex::new(lost),
                    resolver: DefaultResolver::default(),
                },
            );
        };
        let read = store.load(&[1; 4]).unwrap();
        requests(&vault);
        lose(&mut store, 1);
        assert_eq!(store.next_counter(&read, 0).unwrap(), 1);
        let sent = requests(&vault);
        assert_eq!(sent.len(), 1, "written once: {sent:?}");
        assert!(sent[0].starts_with("PATCH "), "{sent:?}");

        // Without any answer it still ends in time, and nothing was sent.
        lose(&mut store, usize::MAX);
        let start = Instant::now();
        assert!(store.next_counter(&read, 0).is_err());
        assert!(start.elapsed() < COUNTER_TIMEOUT);
        assert!(requests(&vault).is_empty());
    }

    #[test]
    fn an_unlock_ends_by_itself() {
        let (vault, config) = FakeVault::start();
        let mut store = store(&config);
        store.unlock(&jwt("alice")).unwrap();
        store.session.as_mut().unwrap().expires_at = Instant::now();
        store.cleanup_expired_cache();
        assert!(store.session.is_none());
        assert!(vault.lock().unwrap().tokens.is_empty());
        assert_eq!(lifetime(&json!({ "lease_duration": 60 })).as_secs(), 60);
        assert_eq!(lifetime(&json!({ "lease_duration": 86400 })), UNLOCK_TTL);
    }

    #[test]
    fn subjects_that_could_leave_their_folder_are_refused() {
        for good in ["alice", "auth0|5f7c", "a@example.com", "3f2b-11"] {
            assert_eq!(subject(&jwt(good), "sub").unwrap(), good);
        }
        for bad in ["", ".", "..", "a/b", "a*", "+", "a b", "é", "a%2fb", "a?b"] {
            assert!(subject(&jwt(bad), "sub").is_err(), "{bad}");
        }
        assert!(subject("static-token", "sub").is_err());
        assert!(subject(&jwt("alice"), "email").is_err());
    }
}
