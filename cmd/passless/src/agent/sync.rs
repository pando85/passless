//! The server side of the sync of a user's own passkeys ([`passless_core::sync`]), behind
//! `AdminRequest::Sync`.
//!
//! Only the admin socket takes these requests, so no agent can send one, and none of them returns a
//! passkey. For Vault each request has a session of its own, with the user's sync token: the store that
//! the agents sign in with stays as it is, locked or open, and no lock of it is taken.

use super::audit::AuditGate;
use super::audit_events::{AuditEvent, SyncDeleteResult, SyncPutResult, SyncRecorder};
use super::lock_order::{LockLevel, lock};
use super::runtime::profile_store_name;

use crate::credential_backup::valid_portable_software_key;
use crate::storage::credential::Credential as StoredCredential;
use crate::storage::envelope::KeyRing;
use crate::storage::vault::{Outdated, VaultError, VaultStorage, has_expired};
use crate::storage::{
    CANNOT_OPEN, CredentialStorage, credential_ref, is_same_passkey, is_unlisted, unix_seconds,
};

use passless_core::agent::config::{AgentStorageConfig, VaultConfig};
use passless_core::agent::{ExternalPrincipal, ProfileId, SyncAction, SyncAnswer};
use passless_core::config::{SecurityConfig, SignatureCounter};
use passless_core::sync::seal::{Binding, ServerKey};
use passless_core::sync::{
    CLOCK_TOLERANCE, DeleteBody, Info, MAX_PASSKEYS, Passkey, PasskeyList, PublicKey, PutBody,
    PutResult, SyncError, VERSION, check_rp, decode_id, decode_sealed, encode_id,
};

use soft_fido2::Credential;

use std::collections::BTreeMap;
use std::fmt::Display;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use log::{error, warn};

/// Requests answered at once, one for each profile. Each can wait for Vault, on a thread of the admin
/// connections.
const MAX_ACTIVE: usize = 8;
/// How long a request can take in Vault. It then takes 2 seconds at most to end the session. The client
/// waits 15: if it gave up before the daemon, its next request could meet one that still runs.
const VAULT_TIMEOUT: Duration = Duration::from_secs(8);
/// After this time a list ends its page: one more passkey can take [`VAULT_TIMEOUT`] to the end.
const LIST_TIME: Duration = Duration::from_secs(3);
/// Within this time only the first of the same refusals of a profile is recorded.
const BURST: Duration = Duration::from_secs(60);
/// A creation time above this is in milliseconds, as agents store it: in seconds it is the year 5138.
const FIRST_MILLISECONDS: i64 = 100_000_000_000;

/// How the counters of this daemon go up, as `info` tells it.
fn counter_name(mode: SignatureCounter) -> &'static str {
    match mode {
        SignatureCounter::Clock => "clock",
        SignatureCounter::Increment => "increment",
        SignatureCounter::Constant => "constant",
    }
}

/// The store of a profile, for one request.
pub struct SyncStore<'a> {
    pub profile_id: &'a ProfileId,
    /// `storage` of the profile. `None`: it uses the human's store.
    pub config: Option<&'a AgentStorageConfig>,
    pub operation_lock: &'a Mutex<()>,
    pub storage: &'a Mutex<Box<dyn CredentialStorage>>,
    /// To tell a `storage` that caches of a change in Vault.
    pub outdated: Option<&'a Outdated>,
}

pub struct SyncService {
    keys: Option<(Arc<KeyRing>, ServerKey)>,
    /// With the login for sync tokens.
    vault: Option<VaultConfig>,
    counter: SignatureCounter,
    audit: Arc<AuditGate>,
    /// Set when the daemon stops.
    stop: Arc<AtomicBool>,
    requests: Mutex<Requests>,
}

#[derive(Default)]
struct Requests {
    /// The one in progress of each profile, with what to record if the daemon stops before it ends.
    running: BTreeMap<ProfileId, Option<AuditEvent>>,
    refused: BTreeMap<(ProfileId, SyncError), Refused>,
    closed: bool,
}

struct Refused {
    recorded: Instant,
    /// How many followed without a record.
    suppressed: u64,
}

/// A request in progress. Dropping it ends and records it, unless [`SyncService::close`] did.
struct Turn<'a> {
    service: &'a SyncService,
    profile_id: ProfileId,
    record: Option<AuditEvent>,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut requests = lock(&self.service.requests, LockLevel::SyncRequests);
        if requests.running.remove(&self.profile_id).is_some()
            && let Some(record) = self.record.take()
            && let Err(e) = self.service.audit.record(record)
        {
            error!("a request of sync is not in the audit: {e}");
        }
    }
}

/// Why a request got no answer of its own kind.
#[derive(Debug, PartialEq, Eq)]
enum Failed {
    Refused(SyncError),
    /// The store did not confirm the change, which may have been carried out.
    Unknown,
}

impl From<SyncError> for Failed {
    fn from(error: SyncError) -> Self {
        Self::Refused(error)
    }
}

impl SyncService {
    pub fn new(
        keys: Option<Arc<KeyRing>>,
        vault: Option<&VaultConfig>,
        security_config: &SecurityConfig,
        audit: Arc<AuditGate>,
        stop: Arc<AtomicBool>,
    ) -> Self {
        Self {
            keys: keys.map(|keys| {
                let key = ServerKey::derive(keys.sync_secret().as_slice());
                (keys, key)
            }),
            vault: vault.and_then(VaultConfig::for_sync),
            counter: security_config.signature_counter_mode(),
            audit,
            stop,
            requests: Mutex::default(),
        }
    }

    /// `None` without an encryption key.
    pub fn public_key(&self) -> Option<&PublicKey> {
        self.keys.as_ref().map(|(_, key)| key.public())
    }

    /// Answer `action` and record it, as asked by `principal`. A request that changes nothing because
    /// the store does not answer leaves no record.
    pub fn answer(
        &self,
        store: &SyncStore<'_>,
        user_token: &str,
        principal: Option<&ExternalPrincipal>,
        action: &SyncAction,
    ) -> SyncAnswer {
        if self.stop.load(Ordering::Acquire) {
            return SyncAnswer::Refused(SyncError::Unavailable);
        }
        let named = match action {
            SyncAction::Info | SyncAction::List { .. } => None,
            SyncAction::Put { id, body } => Some((id, body.rp.as_str())),
            SyncAction::Delete { id, body } => Some((id, body.rp.as_str())),
        };
        let named =
            named.map(|(id, rp)| check_rp(rp).and_then(|()| decode_id(id)).map(|id| (rp, id)));
        let passkey = match named.transpose() {
            Ok(passkey) => passkey,
            Err(error) => {
                let recorder = SyncRecorder::new(store.profile_id.clone(), None);
                if let Some(record) = self.refusal(store.profile_id, recorder, error) {
                    let _ = self.audit.record(record.attributed_to(principal));
                }
                return SyncAnswer::Refused(error);
            }
        };
        let passkey = passkey.as_ref().map(|(rp, id)| (*rp, id.as_slice()));
        let recorder = SyncRecorder::new(store.profile_id.clone(), passkey);
        let recorded = |event: AuditEvent| event.attributed_to(principal);
        let unknown = match action {
            SyncAction::Info | SyncAction::List { .. } => None,
            SyncAction::Put { .. } => Some(recorder.clone().put(SyncPutResult::Unknown)),
            SyncAction::Delete { .. } => Some(recorder.clone().delete(SyncDeleteResult::Unknown)),
        };
        if unknown.is_some() && self.audit.begin(store.profile_id, principal).is_err() {
            return SyncAnswer::Refused(SyncError::Busy);
        }
        let mut turn = match self.turn(store.profile_id, unknown.map(recorded)) {
            Ok(turn) => turn,
            Err(error) => return SyncAnswer::Refused(error),
        };
        let id = passkey.map_or(&[][..], |(_, id)| id);
        let result = match action {
            SyncAction::Info => self
                .info(store, user_token)
                .map(|info| (SyncAnswer::Info(info), None)),
            SyncAction::List { after } => self
                .list(store, user_token, after.as_deref())
                .map(|list| (SyncAnswer::List(list), None)),
            SyncAction::Put { body, .. } => self.put(store, user_token, id, body).map(|result| {
                let record = recorder.clone().put(result.into());
                (SyncAnswer::Put(result), Some(record))
            }),
            SyncAction::Delete { body, .. } => self
                .delete(store, user_token, id, body)
                .map(|result| (SyncAnswer::Deleted, Some(recorder.clone().delete(result)))),
        };
        let (answer, record) = match result {
            Ok(answered) => answered,
            // It stays recorded as unknown.
            Err(Failed::Unknown) => return SyncAnswer::Refused(SyncError::Unavailable),
            Err(Failed::Refused(error)) => {
                let record = self.refusal(store.profile_id, recorder, error);
                (SyncAnswer::Refused(error), record)
            }
        };
        turn.record = record.map(recorded);
        answer
    }

    /// Start a request, which is recorded when what it returns is dropped. One at a time for each
    /// profile: a delete never overtakes a put that still runs, and no user takes the place of the
    /// others. `unknown`: what to record of a change if nothing else becomes known of it.
    fn turn(
        &self,
        profile_id: &ProfileId,
        unknown: Option<AuditEvent>,
    ) -> Result<Turn<'_>, SyncError> {
        // Nothing changes unseen.
        if unknown.is_some() && self.audit.is_circuit_broken() {
            error!("sync refused a change: the audit cannot be written");
            return Err(SyncError::Unavailable);
        }
        let mut requests = lock(&self.requests, LockLevel::SyncRequests);
        if requests.closed {
            return Err(SyncError::Unavailable);
        }
        if requests.running.len() >= MAX_ACTIVE || requests.running.contains_key(profile_id) {
            return Err(SyncError::Busy);
        }
        requests.running.insert(profile_id.clone(), unknown.clone());
        Ok(Turn {
            service: self,
            profile_id: profile_id.clone(),
            record: unknown,
        })
    }

    /// The record of a refusal. `None` if the client should just try again, as nothing changed, or if
    /// the same one of the profile was recorded less than [`BURST`] ago.
    fn refusal(
        &self,
        profile_id: &ProfileId,
        recorder: SyncRecorder,
        error: SyncError,
    ) -> Option<AuditEvent> {
        if matches!(error, SyncError::Unavailable | SyncError::Busy) {
            return None;
        }
        let mut requests = lock(&self.requests, LockLevel::SyncRequests);
        let same = (profile_id.clone(), error);
        if let Some(last) = requests.refused.get_mut(&same)
            && last.recorded.elapsed() < BURST
        {
            last.suppressed += 1;
            return None;
        }
        let recorded = Instant::now();
        let last = requests.refused.insert(
            same,
            Refused {
                recorded,
                suppressed: 0,
            },
        );
        Some(recorder.refused(error, last.map_or(0, |last| last.suppressed)))
    }

    /// Record the changes that have not ended, before the daemon does, and take no more requests.
    pub fn close(&self) {
        let mut requests = lock(&self.requests, LockLevel::SyncRequests);
        requests.closed = true;
        for unknown in std::mem::take(&mut requests.running)
            .into_values()
            .flatten()
        {
            let _ = self.audit.record(unknown);
        }
    }

    /// The keys, for a store that a user's own passkeys may go to: one of the profile that is
    /// encrypted. Never the human's store, a password store or a TPM.
    fn keys_for(&self, store: &SyncStore<'_>) -> Result<&(Arc<KeyRing>, ServerKey), SyncError> {
        match store.config {
            Some(AgentStorageConfig::Local { .. } | AgentStorageConfig::Vault {}) => {}
            _ => return Err(SyncError::NoOwnStore),
        }
        self.keys.as_ref().ok_or(SyncError::NoOwnStore)
    }

    fn info(&self, store: &SyncStore<'_>, user_token: &str) -> Result<Info, Failed> {
        let (_, key) = self.keys_for(store)?;
        let name = match store.config {
            Some(AgentStorageConfig::Vault {}) => {
                self.in_vault(store, user_token, |vault| vault.store_name())?
            }
            _ => profile_store_name(store.profile_id),
        };
        Ok(Info {
            version: VERSION,
            store: name,
            key: key.public().clone(),
            counter: counter_name(self.counter).to_string(),
        })
    }

    fn list(
        &self,
        store: &SyncStore<'_>,
        user_token: &str,
        after: Option<&str>,
    ) -> Result<PasskeyList, Failed> {
        self.keys_for(store)?;
        if let Some(after) = after {
            decode_id(after)?;
        }
        let page = |stored: Option<Vec<(String, Vec<u8>)>>| {
            let passkeys = stored?.into_iter().map(|(rp, id)| Passkey {
                id: encode_id(&id),
                rp,
                synced: false,
            });
            Some(PasskeyList::page(passkeys.collect(), after))
        };
        let started = Instant::now();
        let list = if matches!(store.config, Some(AgentStorageConfig::Vault {})) {
            self.in_vault(store, user_token, |vault| {
                let Some(mut list) = page(vault.indexed_credentials()) else {
                    return Ok(None);
                };
                let mut read = 0;
                for passkey in &mut list.items {
                    if read > 0 && started.elapsed() > LIST_TIME {
                        break;
                    }
                    read += 1;
                    let id = decode_id(&passkey.id).unwrap_or_default();
                    passkey.synced = match vault.synced(&id) {
                        // Then it cannot be deleted either.
                        Err(
                            VaultError::NotFound
                            | VaultError::CannotOpen(_)
                            | VaultError::Invalid(_),
                        ) => false,
                        synced => synced?,
                    };
                }
                list.shorten(read);
                Ok(Some(list))
            })?
        } else {
            let mut storage = lock(store.storage, LockLevel::Storage);
            // The client takes what is not in the list for deleted.
            if !storage.unlisted_sites().is_empty() {
                return Err(self.unavailable(store, &soft_fido2::Error::Other));
            }
            let mut list = page(storage.indexed_credentials());
            for passkey in list.iter_mut().flat_map(|list| &mut list.items) {
                let id = decode_id(&passkey.id).unwrap_or_default();
                passkey.synced = storage.is_synced(&id).unwrap_or(false);
            }
            list
        };
        Ok(list.ok_or(SyncError::Unavailable)?)
    }

    fn put(
        &self,
        store: &SyncStore<'_>,
        user_token: &str,
        id: &[u8],
        body: &PutBody,
    ) -> Result<PutResult, Failed> {
        let sealed = decode_sealed(body)?;
        let (_, key) = self.keys_for(store)?;
        if self.counter != SignatureCounter::Clock {
            return Err(SyncError::CounterMode.into());
        }
        if body.key != key.public().id {
            return Err(SyncError::UnknownKey.into());
        }
        let open = |store_name: &str| {
            let binding = Binding {
                store: store_name,
                rp: &body.rp,
                id,
            };
            let record = key.open(binding, &sealed)?;
            // Before any look at the store, so that what is sent again later tells nothing about it.
            if record.sealed_at().abs_diff(unix_seconds()) > CLOCK_TOLERANCE {
                return Err(SyncError::Clock);
            }
            let passkey = record.into_credential(id.to_vec());
            let material = passkey.key.material.as_slice();
            if valid_portable_software_key(passkey.alg, passkey.key.format_version, material) {
                Ok(passkey)
            } else {
                Err(SyncError::Malformed)
            }
        };

        if matches!(store.config, Some(AgentStorageConfig::Vault {})) {
            let result = self.in_vault(store, user_token, |vault| {
                let sent = match open(&vault.store_name()?) {
                    Ok(sent) => sent,
                    Err(refused) => return Ok(Err(refused)),
                };
                put_in_vault(vault, &sent)
            });
            if !matches!(result, Ok(Ok(PutResult::Unchanged) | Err(_))) {
                outdate(store);
            }
            let result = result?;
            if result == Err(SyncError::DeletedInVault) {
                warn!(
                    "profile '{}': sync cannot store a passkey of {}, which was deleted in Vault but \
                     not its metadata: run `vault kv metadata delete` or `vault kv undelete` on it",
                    store.profile_id, body.rp
                );
            }
            return Ok(result?);
        }
        let sent = open(&profile_store_name(store.profile_id))?;
        let _operation = lock(store.operation_lock, LockLevel::Operation);
        let mut storage = lock(store.storage, LockLevel::Storage);
        let present = match storage.read(id) {
            Ok(present) => Some((present, storage.is_synced(id).unwrap_or(false))),
            Err(soft_fido2::Error::DoesNotExist) => None,
            // It may be another passkey, so it is not replaced.
            Err(CANNOT_OPEN) => return Err(SyncError::CannotOpen.into()),
            Err(e) => return Err(self.unavailable(store, &e)),
        };
        let present = present.as_ref().map(|(present, synced)| (present, *synced));
        let (result, passkey) = merge(present, storage.count_credentials(), &sent)?;
        if let Some(passkey) = passkey {
            storage
                .write_synced(credential_ref(&passkey))
                .map_err(|e| self.unconfirmed(store, &e))?;
        }
        Ok(result)
    }

    fn delete(
        &self,
        store: &SyncStore<'_>,
        user_token: &str,
        id: &[u8],
        body: &DeleteBody,
    ) -> Result<SyncDeleteResult, Failed> {
        if body.v != VERSION {
            return Err(SyncError::Version.into());
        }
        self.keys_for(store)?;
        let check = |storage: &dyn CredentialStorage| {
            let stored = storage.indexed_credentials().unwrap_or_default();
            match stored.iter().find(|(_, stored)| stored == id) {
                None => Ok(false),
                Some((rp, _)) if *rp == body.rp => Ok(true),
                Some(_) => Err(SyncError::DifferentKey),
            }
        };
        let deleted = if matches!(store.config, Some(AgentStorageConfig::Vault {})) {
            let deleted = self.in_vault(store, user_token, |vault| {
                let there = check(&*vault);
                if there != Ok(true) {
                    return Ok(there);
                }
                match vault.synced(id) {
                    Ok(true) => vault.remove_of(&body.rp, id).map(|()| Ok(true)),
                    Ok(false) => Ok(Err(SyncError::NotSynced)),
                    Err(VaultError::NotFound) => Ok(Err(SyncError::DeletedInVault)),
                    Err(e) => Err(e),
                }
            });
            if !matches!(deleted, Ok(Ok(false) | Err(_))) {
                outdate(store);
            }
            deleted??
        } else {
            let _operation = lock(store.operation_lock, LockLevel::Operation);
            let mut storage = lock(store.storage, LockLevel::Storage);
            // Nor for one that is deleted.
            if is_unlisted(&mut **storage, &body.rp) {
                return Err(self.unavailable(store, &soft_fido2::Error::Other));
            }
            let there = check(&**storage)?;
            if there {
                match storage.is_synced(id) {
                    Ok(true) => {}
                    Ok(false) => return Err(SyncError::NotSynced.into()),
                    Err(CANNOT_OPEN) => return Err(SyncError::CannotOpen.into()),
                    Err(e) => return Err(self.unavailable(store, &e)),
                }
                storage
                    .delete(id)
                    .map_err(|e| self.unconfirmed(store, &e))?;
            }
            there
        };
        Ok(if deleted {
            SyncDeleteResult::Deleted
        } else {
            SyncDeleteResult::Missing
        })
    }

    /// Run `request` in a session of its own for `user_token`. If Vault ends the session meanwhile, it
    /// runs once more in a new one.
    fn in_vault<T>(
        &self,
        store: &SyncStore<'_>,
        user_token: &str,
        mut request: impl FnMut(&mut VaultStorage) -> Result<T, VaultError>,
    ) -> Result<T, Failed> {
        let (keys, _) = self.keys_for(store)?;
        let config = self.vault.as_ref().ok_or(SyncError::Off)?;
        let deadline = Instant::now() + VAULT_TIMEOUT;
        let mut again = true;
        let refused = |error: &VaultError| {
            let profile_id = store.profile_id;
            warn!("profile '{profile_id}': Vault refused the token for sync: {error}");
            let expired = has_expired(user_token);
            Failed::from(if expired {
                SyncError::Expired
            } else {
                SyncError::Unauthorized
            })
        };
        loop {
            let login = VaultStorage::open_until(
                config.clone(),
                keys.clone(),
                self.audit.metrics().clone(),
                user_token,
                deadline,
                self.stop.clone(),
            );
            let error = match login {
                Ok(mut vault) => match request(&mut vault) {
                    Ok(answer) => return Ok(answer),
                    Err(VaultError::Refused(_) | VaultError::Locked) if again => {
                        again = false;
                        continue;
                    }
                    Err(error) => error,
                },
                Err(error @ VaultError::Invalid(_)) => return Err(refused(&error)),
                Err(error) => error,
            };
            return Err(match error {
                error @ (VaultError::Refused(_) | VaultError::Locked) => refused(&error),
                // Its text names the passkey.
                VaultError::CannotOpen(_) | VaultError::Invalid(_) => {
                    warn!(
                        "profile '{}': a stored passkey cannot be opened or written",
                        store.profile_id
                    );
                    SyncError::CannotOpen.into()
                }
                error @ VaultError::Unconfirmed(_) => self.unconfirmed(store, &error),
                error => self.unavailable(store, &error),
            });
        }
    }

    fn unavailable(&self, store: &SyncStore<'_>, error: &dyn Display) -> Failed {
        warn!("profile '{}': sync failed: {error}", store.profile_id);
        SyncError::Unavailable.into()
    }

    fn unconfirmed(&self, store: &SyncStore<'_>, error: &dyn Display) -> Failed {
        warn!(
            "profile '{}': a change by sync may or may not be stored: {error}",
            store.profile_id
        );
        Failed::Unknown
    }
}

/// Make the store that the agents sign in with read Vault again.
fn outdate(store: &SyncStore<'_>) {
    if let Some(outdated) = store.outdated {
        outdated.store(true, Ordering::Release);
    }
}

fn put_in_vault(
    vault: &mut VaultStorage,
    sent: &Credential,
) -> Result<Result<PutResult, SyncError>, VaultError> {
    let mut result = Err(SyncError::Unavailable);
    let updated = vault.update_synced(&sent.id, |present, count| {
        let merged = merge(present, count, sent);
        result = merged.as_ref().map(|(result, _)| *result).map_err(|e| *e);
        merged.ok().and_then(|(_, passkey)| passkey)
    });
    match updated {
        Err(VaultError::NotFound) => return Ok(Err(SyncError::DeletedInVault)),
        updated => updated?,
    }
    if result != Ok(PutResult::Created) {
        return Ok(result);
    }
    // Check-and-set covers one secret, and the site is a part of its name. So look whether somebody
    // else created another one meanwhile. Both can then be refused, and the next try succeeds.
    let stored = |e: VaultError| VaultError::Unconfirmed(e.to_string());
    let all = vault.list().map_err(stored)?;
    let other_site = |(id, rp): &(Vec<u8>, String)| *id == sent.id && *rp != sent.rp.id;
    let error = if all.iter().any(other_site) {
        SyncError::DifferentKey
    } else if all.len() > MAX_PASSKEYS {
        SyncError::TooMany
    } else {
        return Ok(result);
    };
    vault.remove_of(&sent.rp.id, &sent.id).map_err(stored)?;
    Ok(Err(error))
}

/// When the passkey was created, in seconds. Rules can prefer the newest passkey, so one from the
/// future counts from when it arrived.
fn created(sent: i64, present: Option<&Credential>) -> i64 {
    let seconds = match sent {
        FIRST_MILLISECONDS.. => sent / 1000,
        _ => sent,
    };
    let now = i64::try_from(unix_seconds()).unwrap_or(i64::MAX);
    if seconds <= now {
        seconds
    } else {
        present.map_or(now, |present| present.created.min(now))
    }
}

/// What to store, marked as synced, when `sent` arrives and `present` is there under its ID, with or
/// without the mark, in a store of `count` passkeys. One passkey never replaces another, and a counter
/// never goes back.
fn merge(
    present: Option<(&Credential, bool)>,
    count: usize,
    sent: &Credential,
) -> Result<(PutResult, Option<Credential>), SyncError> {
    let mut merged = sent.clone();
    merged.created = created(sent.created, present.map(|(present, _)| present));
    let Some((present, synced)) = present else {
        return if count < MAX_PASSKEYS {
            Ok((PutResult::Created, Some(merged)))
        } else {
            Err(SyncError::TooMany)
        };
    };
    if !is_same_passkey(present, sent) {
        return Err(SyncError::DifferentKey);
    }
    merged.sign_count = merged.sign_count.max(present.sign_count);
    // No store keeps it, and no record has it.
    merged.extensions.hmac_secret = present.extensions.hmac_secret;
    let same =
        StoredCredential::from_soft_fido2(&merged) == StoredCredential::from_soft_fido2(present);
    if same && synced {
        Ok((PutResult::Unchanged, None))
    } else {
        Ok((PutResult::Updated, Some(merged)))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use crate::agent::audit::test_support::read_audit_events;
    use crate::agent::audit::{FailAt, FaultPoint, now_ms};
    use crate::agent::audit_events::AuditEventClass;
    use crate::agent::quota::Owner;
    use crate::storage::LocalStorageAdapter;
    use crate::storage::envelope::StoreCipher;
    use crate::storage::envelope::tests::keyring;
    use crate::storage::local::tests::credential;
    use crate::storage::test_clock::Clock;
    use crate::storage::vault::tests::{FakeVault, jwt, signed, sync_jwt};

    use passless_core::sync::MAX_SEALED_LEN;
    use passless_core::sync::record::SyncRecordV1;
    use passless_core::sync::seal::seal;

    use serde_json::json;
    use tempfile::TempDir;

    const LOCAL: &str = "profile:alice";
    const VAULT: &str = "vault:alice";

    type Storage = Mutex<Box<dyn CredentialStorage>>;

    /// A service with an audit of its own.
    struct Service {
        sync: SyncService,
        audit: TempDir,
    }

    impl Service {
        fn new(
            keys: Option<Arc<KeyRing>>,
            vault: Option<&VaultConfig>,
            config: &SecurityConfig,
        ) -> Self {
            let audit = TempDir::new().unwrap();
            let gate = Arc::new(AuditGate::open(audit.path().join("audit")).unwrap());
            let sync = SyncService::new(keys, vault, config, gate, Arc::default());
            Self { sync, audit }
        }

        /// The records of sync.
        fn records(&self) -> Vec<serde_json::Value> {
            let mut records = read_audit_events(&self.audit.path().join("audit"));
            records.retain(|record| record["kind"].as_str().unwrap().starts_with("sync."));
            records
        }
    }

    impl std::ops::Deref for Service {
        type Target = SyncService;

        fn deref(&self) -> &SyncService {
            &self.sync
        }
    }

    fn service(vault: Option<&VaultConfig>) -> Service {
        Service::new(Some(keyring(1, None)), vault, &SecurityConfig::default())
    }

    #[test]
    fn a_user_without_quota_changes_nothing_and_still_reads() {
        let (service, profile) = (service(None), Profile::local());
        let quota = service.sync.audit.quota();
        quota.set(1);
        let owner = Owner::Profile(profile.id.clone());
        quota.charge(owner, None, AuditEventClass::User, 2 << 20, now_ms());
        let asked = profile.ask(&service, "", put(&service, LOCAL, &credential(1)));
        assert_eq!(asked.answer, SyncAnswer::Refused(SyncError::Busy));
        assert!(asked.record.is_none());
        let asked = profile.ask(&service, "", SyncAction::Info);
        assert!(matches!(asked.answer, SyncAnswer::Info(_)));

        quota.set(0);
        let asked = profile.ask(&service, "", put(&service, LOCAL, &credential(1)));
        assert_eq!(asked.answer, SyncAnswer::Put(PutResult::Created));
    }

    /// The store of a profile after a sync of `passkey`.
    pub(crate) fn synced(passkey: &Credential) -> (TempDir, Box<dyn CredentialStorage>) {
        let (service, profile) = (service(None), Profile::local());
        let asked = profile.ask(&service, "", put(&service, LOCAL, passkey));
        assert_eq!(asked.answer, SyncAnswer::Put(PutResult::Created));
        (profile._dir, profile.storage.into_inner().unwrap())
    }

    /// A profile with a store of its own.
    struct Profile {
        id: ProfileId,
        config: Option<AgentStorageConfig>,
        operation: Mutex<()>,
        storage: Storage,
        outdated: Option<Outdated>,
        _dir: TempDir,
    }

    impl Profile {
        fn local() -> Self {
            let dir = TempDir::new().unwrap();
            let id: ProfileId = "alice".parse().unwrap();
            let path = dir.path().join("store");
            let cipher = StoreCipher::new(keyring(1, None), profile_store_name(&id));
            let storage =
                LocalStorageAdapter::new_with_options(path.clone(), true, Some(cipher)).unwrap();
            Self {
                id,
                config: Some(AgentStorageConfig::Local {
                    path,
                    pin_path: dir.path().join("pin"),
                }),
                operation: Mutex::new(()),
                storage: Mutex::new(Box::new(storage)),
                outdated: None,
                _dir: dir,
            }
        }

        fn vault(config: &VaultConfig) -> Self {
            let storage =
                VaultStorage::new(config.clone(), keyring(1, None), Arc::default()).unwrap();
            Self {
                config: Some(AgentStorageConfig::Vault {}),
                outdated: storage.outdated(),
                storage: Mutex::new(Box::new(storage)),
                ..Self::local()
            }
        }

        fn ask(&self, service: &Service, token: &str, action: SyncAction) -> Asked {
            let store = SyncStore {
                profile_id: &self.id,
                config: self.config.as_ref(),
                operation_lock: &self.operation,
                storage: &self.storage,
                outdated: self.outdated.as_ref(),
            };
            service.requests.lock().unwrap().refused.clear();
            let before = service.records().len();
            let answer = service.answer(&store, token, None, &action);
            let mut records = service.records().split_off(before);
            assert!(records.len() <= 1, "{records:?}");
            Asked {
                answer,
                record: records.pop(),
            }
        }

        /// Open the store for the agents.
        fn unlock(&self) {
            let mut storage = self.storage.lock().unwrap();
            storage.unlock(&jwt("alice")).unwrap();
        }

        fn stored(&self, id: u8) -> Credential {
            self.storage.lock().unwrap().read(&[id; 4]).unwrap()
        }
    }

    struct Asked {
        answer: SyncAnswer,
        record: Option<serde_json::Value>,
    }

    fn put(service: &SyncService, store: &str, passkey: &Credential) -> SyncAction {
        put_at(unix_seconds(), service, store, passkey)
    }

    /// Sealed at `time`.
    fn put_at(time: u64, service: &SyncService, store: &str, passkey: &Credential) -> SyncAction {
        let key = service.public_key().unwrap();
        let binding = Binding {
            store,
            rp: &passkey.rp.id,
            id: &passkey.id,
        };
        let sealed = seal(key, binding, &SyncRecordV1::new(passkey, time).unwrap()).unwrap();
        SyncAction::Put {
            id: encode_id(&passkey.id),
            body: PutBody {
                v: VERSION,
                rp: passkey.rp.id.clone(),
                key: key.id.clone(),
                sealed: encode_id(&sealed),
            },
        }
    }

    fn delete(id: u8, rp: &str) -> SyncAction {
        SyncAction::Delete {
            id: encode_id(&[id; 4]),
            body: DeleteBody {
                v: VERSION,
                rp: rp.into(),
            },
        }
    }

    const fn refused(error: SyncError) -> SyncAnswer {
        SyncAnswer::Refused(error)
    }

    #[test]
    fn a_passkey_is_created_updated_and_never_goes_back() {
        let (service, profile) = (service(None), Profile::local());
        let mut passkey = credential(1);
        passkey.sign_count = 10;
        let send = |passkey: &Credential| {
            profile
                .ask(&service, "", put(&service, LOCAL, passkey))
                .answer
        };
        assert_eq!(send(&passkey), SyncAnswer::Put(PutResult::Created));
        assert!(profile.stored(1) == passkey);
        assert_eq!(send(&passkey), SyncAnswer::Put(PutResult::Unchanged));

        // An agent signed in with it, and the user's copy does not know.
        passkey.sign_count = 5;
        assert_eq!(send(&passkey), SyncAnswer::Put(PutResult::Unchanged));
        assert_eq!(profile.stored(1).sign_count, 10);
        passkey.user.name = Some("alice@new".into());
        assert_eq!(send(&passkey), SyncAnswer::Put(PutResult::Updated));
        assert_eq!(profile.stored(1).sign_count, 10);
        assert_eq!(profile.stored(1).user.name, passkey.user.name);
        passkey.sign_count = 11;
        assert_eq!(send(&passkey), SyncAnswer::Put(PutResult::Updated));
        assert_eq!(profile.stored(1).sign_count, 11);
    }

    #[test]
    fn another_passkey_under_a_known_id_is_refused() {
        let (_fake, vault_config) = FakeVault::start();
        let service = service(Some(&vault_config));
        type Change = fn(&mut Credential);
        let changes: [Change; 3] = [
            |new| {
                new.key =
                    soft_fido2::CredentialKey::software(soft_fido2_ctap::SecBytes::new(vec![8; 32]))
            },
            |new| new.user.id = vec![8; 16],
            |new| new.rp.id = "other.example".into(),
        ];
        let stores = [
            (Profile::local(), LOCAL),
            (Profile::vault(&vault_config), VAULT),
        ];
        for (profile, store) in stores {
            let send = |passkey: &Credential| {
                let action = put(&service, store, passkey);
                profile.ask(&service, &sync_jwt("alice"), action)
            };
            assert_eq!(
                send(&credential(1)).answer,
                SyncAnswer::Put(PutResult::Created)
            );
            for change in changes {
                let mut other = credential(1);
                other.sign_count = 99;
                change(&mut other);
                let asked = send(&other);
                assert_eq!(asked.answer, refused(SyncError::DifferentKey));
                assert_eq!(asked.record.unwrap()["result"], "different_key");
            }
            assert_eq!(
                send(&credential(1)).answer,
                SyncAnswer::Put(PutResult::Unchanged)
            );
        }
    }

    #[test]
    fn what_was_sealed_for_something_else_is_refused() {
        let (service, profile) = (service(None), Profile::local());
        let passkey = credential(1);
        let refuses = |action, error| {
            assert_eq!(profile.ask(&service, "", action).answer, refused(error));
        };
        refuses(
            put(&service, "profile:bob", &passkey),
            SyncError::CannotOpen,
        );
        type Change = fn(&mut String, &mut PutBody);
        let changes: [(Change, SyncError); 8] = [
            (|id, _| *id = encode_id(&[2; 4]), SyncError::CannotOpen),
            (
                |_, body| body.rp = "other.example".into(),
                SyncError::CannotOpen,
            ),
            (|_, body| body.key = "0".repeat(32), SyncError::UnknownKey),
            (|_, body| body.v = 2, SyncError::Version),
            (|id, _| *id = "=".into(), SyncError::Malformed),
            (|_, body| body.rp = "a/../b".into(), SyncError::Malformed),
            (|_, body| body.sealed = "AAAA".into(), SyncError::CannotOpen),
            (
                |_, body| body.sealed = encode_id(&[0; MAX_SEALED_LEN + 1]),
                SyncError::TooLarge,
            ),
        ];
        for (change, error) in changes {
            let SyncAction::Put { mut id, mut body } = put(&service, LOCAL, &passkey) else {
                unreachable!()
            };
            change(&mut id, &mut body);
            refuses(SyncAction::Put { id, body }, error);
        }
        let mut bad_key = passkey.clone();
        bad_key.key = soft_fido2::CredentialKey::software(soft_fido2_ctap::SecBytes::new(vec![7]));
        refuses(put(&service, LOCAL, &bad_key), SyncError::Malformed);
        assert_eq!(profile.storage.lock().unwrap().count_credentials(), 0);
    }

    /// The client takes "missing" and "not in the list" for deleted.
    #[test]
    fn a_site_that_cannot_be_listed_is_not_one_without_passkeys() {
        let (service, mut profile) = (service(None), Profile::local());
        let passkey = credential(1);
        let site = passkey.rp.id.as_str();
        let sent = profile.ask(&service, "", put(&service, LOCAL, &passkey));
        assert_eq!(sent.answer, SyncAnswer::Put(PutResult::Created));

        // A link to itself does not open, for root neither.
        let store = profile._dir.path().join("store");
        let (dir, aside) = (store.join(site), profile._dir.path().join("aside"));
        std::fs::rename(&dir, &aside).unwrap();
        std::os::unix::fs::symlink(&dir, &dir).unwrap();
        let cipher = StoreCipher::new(keyring(1, None), profile_store_name(&profile.id));
        let reopened = LocalStorageAdapter::new_with_options(store, true, Some(cipher)).unwrap();
        profile.storage = Mutex::new(Box::new(reopened));

        let list = || {
            let list = SyncAction::List { after: None };
            profile.ask(&service, "", list).answer
        };
        let remove = |site: &str| profile.ask(&service, "", delete(1, site)).answer;
        assert_eq!(list(), refused(SyncError::Unavailable));
        assert_eq!(remove(site), refused(SyncError::Unavailable));
        assert_eq!(remove("other.example"), SyncAnswer::Deleted);

        // Without a restart.
        std::fs::remove_file(&dir).unwrap();
        std::fs::rename(&aside, &dir).unwrap();
        let SyncAnswer::List(found) = list() else {
            panic!("no list");
        };
        assert_eq!(found.items.len(), 1);
        assert_eq!(remove(site), SyncAnswer::Deleted);
        assert_eq!(profile.storage.lock().unwrap().count_credentials(), 0);
    }

    #[test]
    fn only_an_encrypted_store_of_the_profile_takes_passkeys() {
        let service = service(None);
        let passkey = credential(1);
        let actions = || {
            [
                SyncAction::Info,
                SyncAction::List { after: None },
                put(&service, LOCAL, &passkey),
                delete(1, "example.com"),
            ]
        };
        let mut profile = Profile::local();
        let dir = profile._dir.path().to_path_buf();
        let unencrypted = Service::new(None, None, &SecurityConfig::default());
        for action in actions() {
            let answer = profile.ask(&unencrypted, "", action).answer;
            assert_eq!(answer, refused(SyncError::NoOwnStore));
        }
        let mut refusing = vec![
            None,
            Some(AgentStorageConfig::Pass {
                store_path: dir.clone(),
                path: "fido2".into(),
                gpg_backend: "gnupg-bin".into(),
                pin_path: dir.clone(),
                git_sync: false,
                git_auto_push: false,
            }),
        ];
        #[cfg(feature = "tpm")]
        refusing.push(Some(AgentStorageConfig::Tpm {
            path: dir.clone(),
            tcti: String::new(),
            pin_path: dir,
            portable: true,
            device_bound: false,
        }));
        for config in refusing.drain(..) {
            profile.config = config;
            for action in actions() {
                let answer = profile.ask(&service, "", action).answer;
                assert_eq!(answer, refused(SyncError::NoOwnStore));
            }
        }
        assert_eq!(profile.storage.lock().unwrap().count_credentials(), 0);
    }

    #[test]
    fn passkeys_need_the_clock_counter() {
        let modes = [
            (SignatureCounter::Increment, false, "increment"),
            (SignatureCounter::Constant, false, "constant"),
            (SignatureCounter::Clock, true, "constant"),
        ];
        for (signature_counter, constant_signature_counter, name) in modes {
            let config = SecurityConfig {
                signature_counter: Some(signature_counter),
                constant_signature_counter,
                ..SecurityConfig::default()
            };
            let service = Service::new(Some(keyring(1, None)), None, &config);
            let profile = Profile::local();
            let action = put(&service, LOCAL, &credential(1));
            assert_eq!(
                profile.ask(&service, "", action).answer,
                refused(SyncError::CounterMode)
            );
            let SyncAnswer::Info(info) = profile.ask(&service, "", SyncAction::Info).answer else {
                panic!("no info");
            };
            assert_eq!((info.counter.as_str(), info.store.as_str()), (name, LOCAL));
        }
    }

    #[test]
    fn a_passkey_from_the_future_counts_from_when_it_arrived() {
        const NOW: i64 = 1_800_000_000;
        let clock = Clock::at(NOW as u64);
        let (service, profile) = (service(None), Profile::local());
        let mut passkey = credential(1);
        let mut send = |created| {
            passkey.created = created;
            let answer = profile
                .ask(&service, "", put(&service, LOCAL, &passkey))
                .answer;
            (answer, profile.stored(1).created)
        };
        assert_eq!(
            send(i64::MAX),
            (SyncAnswer::Put(PutResult::Created), NOW),
            "or a rule that prefers the newest passkey always takes it"
        );
        clock.set(NOW as u64 + 60);
        assert_eq!(send(i64::MAX), (SyncAnswer::Put(PutResult::Unchanged), NOW));
        assert_eq!(
            send(1_700_000_000_123),
            (SyncAnswer::Put(PutResult::Updated), 1_700_000_000),
            "in milliseconds"
        );
    }

    #[test]
    fn a_store_takes_no_more_than_the_limit() {
        let sent = credential(1);
        assert!(merge(None, MAX_PASSKEYS - 1, &sent).is_ok());
        assert_eq!(
            merge(None, MAX_PASSKEYS, &sent).err(),
            Some(SyncError::TooMany)
        );
        assert!(merge(Some((&sent, false)), MAX_PASSKEYS, &sent).is_ok());
    }

    #[test]
    fn a_profile_has_one_request_at_a_time_and_leaves_room_for_others() {
        let (service, profile) = (service(None), Profile::local());
        let busy = || {
            let asked = profile.ask(&service, "", SyncAction::Info);
            assert!(asked.record.is_none());
            asked.answer == refused(SyncError::Busy)
        };
        let turn = |name: String| service.turn(&name.parse().unwrap(), None);
        let own = turn("alice".into());
        assert!(busy());
        let others: Vec<_> = (1..MAX_ACTIVE).map(|n| turn(format!("p{n}"))).collect();
        assert!(others.iter().all(Result::is_ok));
        drop(own);
        assert!(!busy());
        let last = turn("last".into());
        assert!(last.is_ok() && busy());
        drop(others);
        assert!(!busy());
    }

    #[test]
    fn a_delete_does_not_overtake_a_put() {
        let (vault, config) = FakeVault::start();
        let (service, profile) = (service(Some(&config)), Profile::vault(&config));
        let (writes, wait) = std::sync::mpsc::channel();
        let (go_on, going) = std::sync::mpsc::channel::<()>();
        vault.lock().unwrap().before_write = Some(Box::new(move |_| {
            writes.send(()).unwrap();
            going.recv().unwrap();
        }));
        let sent = put(&service, VAULT, &credential(1));
        let ask = |action| profile.ask(&service, &sync_jwt("alice"), action).answer;
        std::thread::scope(|scope| {
            let sending = scope.spawn(|| ask(sent));
            wait.recv().unwrap();
            let early = ask(delete(1, "example.com"));
            go_on.send(()).unwrap();
            assert_eq!(early, refused(SyncError::Busy));
            assert_eq!(sending.join().unwrap(), SyncAnswer::Put(PutResult::Created));
        });
        assert_eq!(ask(delete(1, "example.com")), SyncAnswer::Deleted);
        assert!(vault.lock().unwrap().secrets.is_empty());
    }

    #[test]
    fn a_burst_of_refusals_is_recorded_once() {
        let (service, profile) = (service(None), Profile::local());
        let store = SyncStore {
            profile_id: &profile.id,
            config: None,
            operation_lock: &profile.operation,
            storage: &profile.storage,
            outdated: None,
        };
        let id = |id: &str| SyncAction::Put {
            id: id.into(),
            body: match put(&service, LOCAL, &credential(1)) {
                SyncAction::Put { body, .. } => body,
                _ => unreachable!(),
            },
        };
        for _ in 0..3 {
            service.answer(&store, "", None, &SyncAction::Info);
            service.answer(&store, "", None, &id("AQ"));
            service.answer(&store, "", None, &id("="));
        }
        let results = |records: &[serde_json::Value]| -> Vec<_> {
            let result = |record: &serde_json::Value| {
                (record["result"].to_string(), record["suppressed"].as_u64())
            };
            records.iter().map(result).collect()
        };
        let (no_own_store, malformed) = ("\"no_own_store\"", "\"malformed\"");
        let first = [(no_own_store.into(), None), (malformed.into(), None)];
        assert_eq!(results(&service.records()), first);

        for refused in service.requests.lock().unwrap().refused.values_mut() {
            refused.recorded -= BURST;
        }
        service.answer(&store, "", None, &SyncAction::Info);
        assert_eq!(
            results(&service.records()[2..]),
            [(no_own_store.into(), Some(5))]
        );
    }

    #[test]
    fn a_passkey_is_deleted_only_if_it_came_through_the_sync() {
        let (_fake, vault_config) = FakeVault::start();
        let service = service(Some(&vault_config));
        let stores = [
            (Profile::local(), LOCAL),
            (Profile::vault(&vault_config), VAULT),
        ];
        for (profile, store) in stores {
            let ask = |action| profile.ask(&service, &sync_jwt("alice"), action);
            let listed = || {
                let SyncAnswer::List(list) = ask(SyncAction::List { after: None }).answer else {
                    panic!("no list");
                };
                assert_eq!(list.items.len(), 1);
                list.items[0].synced
            };
            if store == VAULT {
                profile.unlock();
            }
            // As an agent registers it.
            let mut passkey = credential(1);
            let stored = credential_ref(&passkey);
            profile.storage.lock().unwrap().write(stored).unwrap();
            assert!(!listed());
            let asked = ask(delete(1, "example.com"));
            assert_eq!(asked.answer, refused(SyncError::NotSynced));
            assert_eq!(asked.record.unwrap()["result"], "not_synced");
            assert!(profile.stored(1) == passkey);

            // The user has it too.
            let sent = || put(&service, store, &credential(1));
            assert_eq!(ask(sent()).answer, SyncAnswer::Put(PutResult::Updated));
            assert_eq!(ask(sent()).answer, SyncAnswer::Put(PutResult::Unchanged));
            assert!(listed());

            // An agent signs in with it, and renames the account.
            let mut storage = profile.storage.lock().unwrap();
            storage.next_counter(&passkey, 9).unwrap();
            passkey = storage.read(&[1; 4]).unwrap();
            passkey.user.name = Some("alice@new".into());
            storage.write(credential_ref(&passkey)).unwrap();
            drop(storage);
            assert!(listed());
            assert_eq!(ask(delete(1, "example.com")).answer, SyncAnswer::Deleted);
            assert!(profile.storage.lock().unwrap().read(&[1; 4]).is_err());
        }
    }

    #[test]
    fn a_list_from_a_slow_vault_comes_in_more_pages() {
        let (vault, config) = FakeVault::start();
        let (service, profile) = (service(Some(&config)), Profile::vault(&config));
        let ask = |action| profile.ask(&service, &sync_jwt("alice"), action).answer;
        let mut expected: Vec<_> = (1..=6).map(|id| encode_id(&[id; 4])).collect();
        for id in 1..=6 {
            let created = ask(put(&service, VAULT, &credential(id)));
            assert_eq!(created, SyncAnswer::Put(PutResult::Created));
        }
        expected.sort();
        vault.lock().unwrap().delay = Duration::from_millis(600);
        let (mut listed, mut pages, mut after) = (Vec::new(), 0, None);
        loop {
            let SyncAnswer::List(list) = ask(SyncAction::List { after }) else {
                panic!("no list");
            };
            assert!(list.items.iter().all(|passkey| passkey.synced));
            listed.extend(list.items.into_iter().map(|passkey| passkey.id));
            pages += 1;
            after = list.next;
            if after.is_none() {
                break;
            }
        }
        assert_eq!(listed, expected);
        assert!(pages > 1);
    }

    #[test]
    fn what_was_sealed_long_ago_is_refused_and_tells_nothing() {
        const NOW: u64 = 1_800_000_000;
        let _clock = Clock::at(NOW);
        let (_fake, vault_config) = FakeVault::start();
        let service = service(Some(&vault_config));
        let stores = [
            (Profile::local(), LOCAL),
            (Profile::vault(&vault_config), VAULT),
        ];
        for (profile, store) in stores {
            let send = |time, passkey: &Credential| {
                let action = put_at(time, &service, store, passkey);
                profile.ask(&service, &sync_jwt("alice"), action)
            };
            let created = SyncAnswer::Put(PutResult::Created);
            assert_eq!(send(NOW - CLOCK_TOLERANCE, &credential(1)).answer, created);
            assert_eq!(send(NOW + CLOCK_TOLERANCE, &credential(2)).answer, created);
            let mut other = credential(1);
            other.user.id = vec![8; 16];
            let mut bad_key = credential(1);
            let one_byte = soft_fido2_ctap::SecBytes::new(vec![7]);
            bad_key.key = soft_fido2::CredentialKey::software(one_byte);
            for time in [
                NOW - CLOCK_TOLERANCE - 1,
                NOW + CLOCK_TOLERANCE + 1,
                0,
                u64::MAX,
            ] {
                for passkey in [&credential(1), &credential(3), &other, &bad_key] {
                    let asked = send(time, passkey);
                    assert_eq!(asked.answer, refused(SyncError::Clock));
                    assert_eq!(asked.record.unwrap()["result"], "clock");
                }
            }
            let list = SyncAction::List { after: None };
            let SyncAnswer::List(list) = profile.ask(&service, &sync_jwt("alice"), list).answer
            else {
                panic!("no list");
            };
            assert_eq!(list.items.len(), 2);
        }
    }

    #[test]
    fn a_passkey_that_cannot_be_read_is_not_replaced() {
        let (service, profile) = (service(None), Profile::local());
        let Some(AgentStorageConfig::Local { path, .. }) = &profile.config else {
            unreachable!()
        };
        let action = put(&service, LOCAL, &credential(1));
        profile.ask(&service, "", action.clone());
        // Encrypted with another key.
        let elsewhere = TempDir::new().unwrap();
        let other = elsewhere.path().join("store");
        let cipher = StoreCipher::new(keyring(2, None), LOCAL);
        LocalStorageAdapter::new_with_options(other.clone(), true, Some(cipher))
            .unwrap()
            .write(credential_ref(&credential(1)))
            .unwrap();
        let file = "example.com/01010101.bin";
        std::fs::copy(other.join(file), path.join(file)).unwrap();
        assert_eq!(
            profile.ask(&service, "", action.clone()).answer,
            refused(SyncError::CannotOpen)
        );

        // A disk that does not work now can work later.
        std::fs::remove_file(path.join(file)).unwrap();
        std::fs::create_dir(path.join(file)).unwrap();
        let asked = profile.ask(&service, "", action);
        assert_eq!(asked.answer, refused(SyncError::Unavailable));
        assert!(asked.record.is_none());
    }

    #[test]
    fn list_and_delete_tell_only_ids_and_sites_and_the_audit_no_id() {
        let (_fake, vault_config) = FakeVault::start();
        let service = service(Some(&vault_config));
        let stores = [
            (Profile::local(), LOCAL),
            (Profile::vault(&vault_config), VAULT),
        ];
        for (profile, store) in stores {
            let ask = |action| profile.ask(&service, &sync_jwt("alice"), action);
            let id = encode_id(&[1; 4]);
            let created = ask(put(&service, store, &credential(1))).record.unwrap();
            assert_eq!(created["kind"], "sync.put");
            assert_eq!(created["result"], "created");
            assert_eq!(created["rp_id"], "example.com");
            let text = created.to_string();
            assert!(!text.contains(&id) && !text.contains("01010101"));

            let SyncAnswer::List(list) = ask(SyncAction::List { after: None }).answer else {
                panic!("no list");
            };
            assert_eq!(
                serde_json::to_value(&list).unwrap(),
                json!({
                    "items": [{ "id": id, "rp": "example.com", "synced": true }],
                    "next": null
                })
            );
            let after = Some(id);
            let SyncAnswer::List(list) = ask(SyncAction::List { after }).answer else {
                panic!("no list");
            };
            assert!(list.items.is_empty());

            let wrong_site = ask(delete(1, "other.example"));
            assert_eq!(wrong_site.answer, refused(SyncError::DifferentKey));
            let mut wrong_version = delete(1, "example.com");
            if let SyncAction::Delete { body, .. } = &mut wrong_version {
                body.v = 2;
            }
            assert_eq!(ask(wrong_version).answer, refused(SyncError::Version));
            for result in ["deleted", "missing"] {
                let asked = ask(delete(1, "example.com"));
                assert_eq!(asked.answer, SyncAnswer::Deleted);
                let record = asked.record.unwrap();
                assert_eq!(record["kind"], "sync.delete");
                assert_eq!(record["result"], result);
            }
        }
    }

    #[test]
    fn a_sync_leaves_the_store_of_the_agents_as_it_is() {
        let (vault, config) = FakeVault::start();
        let (service, profile) = (service(Some(&config)), Profile::vault(&config));
        profile.unlock();
        let agents = vault.lock().unwrap().tokens.clone();
        assert_eq!(agents.len(), 1);
        // Held as by an agent that signs in, or by a login that waits for Vault.
        let operation = profile.operation.lock().unwrap();
        let storage = profile.storage.lock().unwrap();
        let ask = |action| profile.ask(&service, &sync_jwt("alice"), action).answer;
        let SyncAnswer::Info(info) = ask(SyncAction::Info) else {
            panic!("no info");
        };
        assert_eq!(
            (info.store.as_str(), info.counter.as_str()),
            (VAULT, "clock")
        );
        assert_eq!(Some(&info.key), service.public_key());
        let created = ask(put(&service, VAULT, &credential(1)));
        assert_eq!(created, SyncAnswer::Put(PutResult::Created));
        assert_eq!(
            vault.lock().unwrap().tokens,
            agents,
            "only the sessions of sync ended"
        );
        drop((operation, storage));
        assert!(
            profile.stored(1) == credential(1),
            "there at once, in the session that was open"
        );
    }

    #[test]
    fn an_open_store_does_not_use_a_copy_from_before_a_sync() {
        let (_vault, config) = FakeVault::start();
        let (service, profile) = (service(Some(&config)), Profile::vault(&config));
        profile.unlock();
        let send = |passkey: &Credential| {
            let action = put(&service, VAULT, passkey);
            profile.ask(&service, &sync_jwt("alice"), action).answer
        };
        send(&credential(1));
        let old = profile.stored(1);
        profile.ask(&service, &sync_jwt("alice"), delete(1, "example.com"));
        assert!(profile.storage.lock().unwrap().read(&[1; 4]).is_err());

        // The versions of the new one start at 1 again.
        send(&credential(1));
        assert!(profile.stored(1) == old);
        profile.ask(&service, &sync_jwt("alice"), delete(1, "example.com"));
        let mut new = credential(1);
        new.user.name = Some("alice@new".into());
        send(&new);
        let mut storage = profile.storage.lock().unwrap();
        let read = storage.read(&[1; 4]).unwrap();
        assert_eq!(read.user.name, new.user.name);
        storage.next_counter(&read, 9).unwrap();
        drop(storage);
        assert_eq!(profile.stored(1).user.name, new.user.name);
    }

    #[test]
    fn the_token_of_an_agent_or_of_nobody_opens_nothing() {
        let (vault, config) = FakeVault::start();
        let profile = Profile::vault(&config);
        let with_sync = service(Some(&config));
        let over = signed(json!({ "sub": "alice", "scope": "passless_sync", "exp": 1 }));
        for (token, error) in [
            (jwt("alice"), SyncError::Unauthorized),
            (String::new(), SyncError::Unauthorized),
            (over, SyncError::Expired),
        ] {
            let action = put(&with_sync, VAULT, &credential(1));
            let answer = profile.ask(&with_sync, &token, action).answer;
            assert_eq!(answer, refused(error));
        }
        // Without its own role it does not fall back to the one of the agents.
        let config = VaultConfig {
            sync: None,
            ..config
        };
        let without = service(Some(&config));
        vault.lock().unwrap().requests.clear();
        for token in [jwt("alice"), sync_jwt("alice")] {
            let answer = profile.ask(&without, &token, SyncAction::Info).answer;
            assert_eq!(answer, refused(SyncError::Off));
        }
        let vault = vault.lock().unwrap();
        assert!(vault.requests.is_empty() && vault.secrets.is_empty());
    }

    #[test]
    fn what_another_daemon_writes_meanwhile_is_not_lost() {
        let (vault, config) = FakeVault::start();
        let (service, profile) = (service(Some(&config)), Profile::vault(&config));
        let send = |passkey: &Credential| {
            let action = put(&service, VAULT, passkey);
            profile.ask(&service, &sync_jwt("alice"), action).answer
        };
        // What another daemon with the same key would store.
        let written = |passkey: &Credential| {
            let (other, config) = FakeVault::start();
            let mut store = VaultStorage::new(config, keyring(1, None), Arc::default()).unwrap();
            store.unlock(&jwt("alice")).unwrap();
            store.write(credential_ref(passkey)).unwrap();
            let secrets = std::mem::take(&mut other.lock().unwrap().secrets);
            secrets.into_iter().next().unwrap()
        };
        let interfere = |passkey: &Credential, version| {
            let (name, (_, secret)) = written(passkey);
            vault.lock().unwrap().before_write = Some(Box::new(move |secrets| {
                secrets.insert(name, (version, secret));
            }));
        };

        let mut other = credential(1);
        other.user.id = vec![8; 16];
        interfere(&other, 1);
        assert_eq!(send(&credential(1)), refused(SyncError::DifferentKey));
        vault.lock().unwrap().secrets.clear();

        assert_eq!(send(&credential(1)), SyncAnswer::Put(PutResult::Created));
        let mut signed_in = credential(1);
        signed_in.sign_count = 50;
        interfere(&signed_in, 2);
        let mut renamed = credential(1);
        renamed.sign_count = 7;
        renamed.user.name = Some("alice@new".into());
        assert_eq!(send(&renamed), SyncAnswer::Put(PutResult::Updated));

        profile.unlock();
        assert_eq!(profile.stored(1).sign_count, 50);
        assert_eq!(profile.stored(1).user.name, renamed.user.name);
    }

    #[test]
    fn a_passkey_created_against_the_rules_meanwhile_is_taken_back() {
        type Others = fn() -> Vec<String>;
        let cases: [(Others, SyncError); 2] = [
            (
                || vec!["alice/other.example:01010101".into()],
                SyncError::DifferentKey,
            ),
            (
                || {
                    (0..MAX_PASSKEYS)
                        .map(|n| format!("alice/example.com:ff{n:06x}"))
                        .collect()
                },
                SyncError::TooMany,
            ),
        ];
        for (others, error) in cases {
            let (vault, config) = FakeVault::start();
            let (service, profile) = (service(Some(&config)), Profile::vault(&config));
            vault.lock().unwrap().before_write = Some(Box::new(move |secrets| {
                secrets.extend(others().into_iter().map(|name| (name, (1, json!({})))));
            }));
            let action = put(&service, VAULT, &credential(1));
            let asked = profile.ask(&service, &sync_jwt("alice"), action);
            assert_eq!(asked.answer, refused(error));
            assert_eq!(asked.record.unwrap()["kind"], "sync.refused");
            let vault = vault.lock().unwrap();
            assert_eq!(vault.secrets.len(), others().len());
            assert!(!vault.secrets.contains_key("alice/example.com:01010101"));
        }
    }

    #[test]
    fn a_passkey_that_only_its_metadata_is_left_of_needs_the_admin() {
        let (vault, config) = FakeVault::start();
        let (service, profile) = (service(Some(&config)), Profile::vault(&config));
        let ask = |action| profile.ask(&service, &sync_jwt("alice"), action);
        let sent = || put(&service, VAULT, &credential(1));
        ask(sent());
        let deleted = "alice/example.com:01010101".to_string();
        vault.lock().unwrap().deleted.insert(deleted);
        let asked = ask(sent());
        assert_eq!(asked.answer, refused(SyncError::DeletedInVault));
        assert_eq!(asked.record.unwrap()["result"], "deleted_in_vault");
        profile.unlock();
        assert_eq!(
            profile.storage.lock().unwrap().read(&[1; 4]).err(),
            Some(soft_fido2::Error::DoesNotExist)
        );

        // As `vault kv metadata delete`.
        vault.lock().unwrap().secrets.clear();
        vault.lock().unwrap().deleted.clear();
        assert_eq!(ask(sent()).answer, SyncAnswer::Put(PutResult::Created));
    }

    #[test]
    fn a_change_without_an_answer_from_vault_is_recorded_as_unknown() {
        let (vault, config) = FakeVault::start();
        let (service, profile) = (service(Some(&config)), Profile::vault(&config));
        let ask = |action, result: &str| {
            let asked = profile.ask(&service, &sync_jwt("alice"), action);
            assert_eq!(asked.record.unwrap()["result"], result);
            asked.answer
        };
        let sent = put(&service, VAULT, &credential(1));
        for (action, again) in [(sent, "unchanged"), (delete(1, "example.com"), "missing")] {
            vault.lock().unwrap().lose_answer = true;
            let answer = ask(action.clone(), "unknown");
            assert_eq!(answer, refused(SyncError::Unavailable));
            ask(action, again);
        }
    }

    #[test]
    fn nothing_changes_while_the_audit_is_broken() {
        let mut service = service(None);
        let faults = Box::new(FailAt(FaultPoint::WriteRecord));
        let broken = TempDir::new().unwrap();
        let gate =
            AuditGate::open_with_faults(broken.path().join("audit"), 1 << 20, faults).unwrap();
        let profile = Profile::local();
        let event = SyncRecorder::new(profile.id.clone(), None).refused(SyncError::Off, 0);
        assert!(gate.record(event).is_err());
        let working = std::mem::replace(&mut service.sync.audit, Arc::new(gate));
        let sent = put(&service, LOCAL, &credential(1));
        let answer = profile.ask(&service, "", sent.clone()).answer;
        assert_eq!(answer, refused(SyncError::Unavailable));
        assert_eq!(profile.storage.lock().unwrap().count_credentials(), 0);

        let broken = std::mem::replace(&mut service.sync.audit, working);
        profile.ask(&service, "", sent);
        service.sync.audit = broken;
        let answer = profile.ask(&service, "", delete(1, "example.com")).answer;
        assert_eq!(answer, refused(SyncError::Unavailable));
        assert_eq!(profile.storage.lock().unwrap().count_credentials(), 1);
    }

    #[test]
    fn a_daemon_that_stops_ends_a_sync_and_records_it() {
        let (vault, config) = FakeVault::start();
        let (service, profile) = (service(Some(&config)), Profile::vault(&config));
        let sent = put(&service, VAULT, &credential(1));
        let stop = service.stop.clone();
        vault.lock().unwrap().before_write =
            Some(Box::new(move |_| stop.store(true, Ordering::Release)));
        let asked = profile.ask(&service, &sync_jwt("alice"), sent.clone());
        assert_eq!(asked.answer, refused(SyncError::Unavailable));
        assert_eq!(asked.record.unwrap()["result"], "unknown");
        let mut requests = std::mem::take(&mut vault.lock().unwrap().requests);
        let last = requests.pop().unwrap();
        assert!(last.contains("revoke-self"), "{last}");
        assert!(requests.pop().unwrap().starts_with("POST"), "the last one");

        let asked = profile.ask(&service, &sync_jwt("alice"), sent);
        assert_eq!(asked.answer, refused(SyncError::Unavailable));
        assert!(asked.record.is_none());
        assert!(vault.lock().unwrap().requests.is_empty());

        let local = Profile::local();
        let sent = put(&service, LOCAL, &credential(1));
        let asked = local.ask(&service, "", sent);
        assert_eq!(asked.answer, refused(SyncError::Unavailable));
        assert_eq!(local.storage.lock().unwrap().count_credentials(), 0);
    }

    #[test]
    fn a_change_that_outlives_the_daemon_is_recorded_once() {
        let service = service(None);
        let recorder = SyncRecorder::new("alice".parse().unwrap(), Some(("example.com", &[1; 4])));
        let unknown = recorder.clone().put(SyncPutResult::Unknown);
        let profile_id = "alice".parse().unwrap();
        let mut turn = service.turn(&profile_id, Some(unknown.clone())).unwrap();
        service.close();
        assert_eq!(service.records().len(), 1);
        assert_eq!(service.records()[0]["result"], "unknown");
        turn.record = Some(recorder.put(SyncPutResult::Created));
        drop(turn);
        assert_eq!(service.records().len(), 1);
        assert!(service.turn(&profile_id, Some(unknown)).is_err());
    }

    #[test]
    fn a_session_that_vault_ends_is_opened_once_more() {
        let (vault, config) = FakeVault::start();
        let (service, profile) = (service(Some(&config)), Profile::vault(&config));
        let action = put(&service, VAULT, &credential(1));
        // A role that may log in but not write.
        vault.lock().unwrap().refuse_writes = 2;
        let asked = profile.ask(&service, &sync_jwt("alice"), action.clone());
        assert_eq!(asked.answer, refused(SyncError::Unauthorized));
        assert_eq!(asked.record.unwrap()["result"], "unauthorized");

        vault.lock().unwrap().refuse_writes = 1;
        let asked = profile.ask(&service, &sync_jwt("alice"), action.clone());
        assert_eq!(asked.answer, SyncAnswer::Put(PutResult::Created));

        vault.lock().unwrap().down = true;
        let asked = profile.ask(&service, &sync_jwt("alice"), action);
        assert_eq!(asked.answer, refused(SyncError::Unavailable));
        assert!(asked.record.is_none());
    }
}
