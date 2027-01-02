//! Storage implementations for credentials
//!
//! This module provides storage backends for FIDO2 credentials.

pub mod credential;
pub mod envelope;
pub mod index;
pub mod local;
#[cfg(feature = "agent")]
mod lookup;
pub mod pass;
mod pass_refresh;
pub mod rp_id;
#[cfg(feature = "tpm")]
pub mod tpm;
#[cfg(feature = "agent")]
pub mod vault;

// Internal credential type with controlled serialization
#[allow(unused_imports)]
pub(crate) use credential::Credential;
pub use local::LocalStorageAdapter;
pub use pass_refresh::PassStorageAdapter;
pub use rp_id::ValidatedRpId;
#[cfg(feature = "tpm")]
pub use tpm::TpmStorageAdapter;

use passless_core::config::SignatureCounter;

use soft_fido2::{Result, StatusCode};

use std::collections::HashSet;
use std::ops::ControlFlow;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::time::{SystemTime, UNIX_EPOCH};

use log::warn;

/// Lock the credential storage of the human authenticator, recovering a poisoned lock.
///
/// Same-user agent ceremonies share this mutex (ADR 0014 invariant 3), so a panic in one of them
/// must not disable the human path for the rest of the daemon's life (invariant 23). Release
/// builds abort on panic, so this matters for debug and test builds and for any future unwind
/// build; agent code under this lock is kept panic-free as well.
///
/// Recovering is sound because the guarded adapter is never left half-updated in a way that
/// matters:
/// - Agent ceremonies touch the adapter only through `CredentialStorage` methods. A panic in agent
///   code (selection, audit reservation, re-check) leaves it between two complete calls, a state
///   the human path itself produces; an iteration cursor left mid-way is reset by the next
///   `read_first`.
/// - Inside an adapter method (code the human path runs too), a credential file is written
///   atomically before the in-memory index is updated: `local` and `tpm` write a temporary file
///   and rename it (`util::atomic_write_in_dir`), and `pass` has GnuPG encrypt to a temporary file
///   in the same directory that is fsynced and renamed over the target
///   (`pass::encrypt_with_gnupg_binary`; GnuPG's own `--output <target>` truncates in place and is
///   not used on the target). The index is memory built from the files, never the other way round.
///   A panic before the rename changes nothing; after it, at worst the index lacks the new
///   credential until the next start. The `pass` and `tpm` backends also cache decrypted
///   credentials (`local` opens a file in microseconds, encrypted or not, and has no cache): a panic after the rename can leave a cached
///   copy of the previous contents until `CREDENTIAL_CACHE_TTL` expires. None of these corrupts
///   a credential or a key, or grants anything.
/// - The `pass` Git-sync coordinator ends a one-call (implicit) operation from a drop guard, so a
///   panic cannot leave its depth counter raised, and it recovers its own poisoned lock. A panic
///   inside the human path's explicit operation bracket (`main.rs`, `handle_command`) is not
///   unwound that way; it only matters for unwind builds, since release builds abort.
pub fn lock_shared_storage<S: ?Sized>(storage: &Mutex<S>) -> MutexGuard<'_, S> {
    storage.lock().unwrap_or_else(|poisoned| {
        warn!("credential storage lock was poisoned by a panicked thread; recovering");
        storage.clear_poison();
        poisoned.into_inner()
    })
}

/// Like [`lock_shared_storage`], but `None` when the storage is in use.
pub fn try_lock_shared_storage<S: ?Sized>(storage: &Mutex<S>) -> Option<MutexGuard<'_, S>> {
    match storage.try_lock() {
        Ok(guard) => Some(guard),
        Err(TryLockError::WouldBlock) => None,
        Err(TryLockError::Poisoned(poisoned)) => {
            warn!("credential storage lock was poisoned by a panicked thread; recovering");
            storage.clear_poison();
            Some(poisoned.into_inner())
        }
    }
}

/// Filter criteria for reading credentials
#[derive(Debug, Clone)]
pub enum CredentialFilter {
    /// No filter - return all credentials
    None,
    /// Filter by credential ID
    #[allow(dead_code)]
    ById(Vec<u8>),
    /// Filter by relying party ID
    ByRp(String),
    /// Filter by relying party ID hash
    #[allow(dead_code)]
    ByHash([u8; 32]),
}

/// Relying-party metadata that can be discovered without loading secret credential data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelyingPartyMetadata {
    pub id: String,
    pub name: Option<String>,
    pub credential_count: usize,
}

/// Borrow every field of a stored credential for a storage write.
pub(crate) fn credential_ref(credential: &soft_fido2::Credential) -> soft_fido2::CredentialRef<'_> {
    soft_fido2::CredentialRef {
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
    }
}

/// Whether two copies are the same passkey: the key, the site and the user. The rest can change.
#[cfg(feature = "agent")]
pub fn is_same_passkey(a: &soft_fido2::Credential, b: &soft_fido2::Credential) -> bool {
    a.id == b.id && a.alg == b.alg && a.key == b.key && a.rp.id == b.rp.id && a.user.id == b.user.id
}

/// The signature counter that follows `counter`: the one rule for every backend. `at_least` comes
/// from [`lowest_counter`].
fn following_counter(counter: u32, at_least: u32) -> u32 {
    counter.saturating_add(1).max(at_least)
}

/// The lowest signature counter that a sign-in may use now. With the clock, two copies of a passkey
/// that do not know of each other both count upwards. A clock beyond the range of the counter is not
/// used: a passkey that has signed `u32::MAX` can never count again.
pub fn lowest_counter(mode: SignatureCounter) -> u32 {
    match mode {
        SignatureCounter::Clock => u32::try_from(unix_seconds()).unwrap_or(0),
        SignatureCounter::Increment | SignatureCounter::Constant => 0,
    }
}

/// `counter` for soft-fido2, which signs and stores one more than it reads: that is then
/// [`following_counter`].
pub fn counter_to_increment(counter: u32, at_least: u32) -> u32 {
    counter.max(at_least.saturating_sub(1))
}

pub(crate) fn unix_seconds() -> u64 {
    #[cfg(test)]
    if let Some(seconds) = test_clock::now() {
        return seconds;
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// A clock for the signature counters of the current test thread.
#[cfg(test)]
pub(crate) mod test_clock {
    use std::cell::Cell;

    thread_local! {
        static NOW: Cell<Option<u64>> = const { Cell::new(None) };
    }

    /// Replaces the clock on this thread while alive.
    pub(crate) struct Clock(());

    impl Clock {
        pub(crate) fn at(seconds: u64) -> Self {
            set(seconds);
            Self(())
        }

        pub(crate) fn set(&self, seconds: u64) {
            set(seconds);
        }
    }

    pub(crate) fn set(seconds: u64) {
        NOW.set(Some(seconds));
    }

    impl Drop for Clock {
        fn drop(&mut self) {
            NOW.set(None);
        }
    }

    pub(super) fn now() -> Option<u64> {
        NOW.get()
    }
}

/// The stored credential is damaged, or encrypted with another key: reading it again does not help.
///
/// A store returns it only for what is wrong with that one credential. All that can be wrong with the
/// store itself (closed, no answer, no permission) is another error.
pub const CANNOT_OPEN: soft_fido2::Error = soft_fido2::Error::InvalidCallbackResult;

/// A store that gives this many unreadable credentials does not go on to the next one.
const MAX_UNREADABLE: usize = 10_000;

/// Give every credential that `filter` matches to `each`, until it breaks, and return how many cannot be
/// opened: those are passed over, and the store has written to the log why.
///
/// Any other error ends it at once: a store that does not answer is not one without credentials, and is
/// not asked again for each of them. It is also an error, at the end, if there can be more that the store
/// cannot list ([`CredentialStorage::unlisted_sites`]).
pub fn for_each_readable<S: CredentialStorage + ?Sized>(
    storage: &mut S,
    filter: CredentialFilter,
    each: impl FnMut(soft_fido2::Credential) -> ControlFlow<()>,
) -> Result<usize> {
    let concerned: Box<dyn Fn(&String) -> bool> = match &filter {
        CredentialFilter::None => Box::new(|_| true),
        CredentialFilter::ByRp(rp_id) => {
            let rp_id = rp_id.clone();
            Box::new(move |site| site.eq_ignore_ascii_case(&rp_id))
        }
        CredentialFilter::ById(_) | CredentialFilter::ByHash(_) => Box::new(|_| false),
    };
    // What can be listed again belongs to the walk. Afterwards too: a store can refresh its index in it.
    storage.unlisted_sites();
    let (unreadable, ended) = walk(storage, filter, each)?;
    if !ended && storage.unlisted_sites().iter().any(concerned) {
        return Err(soft_fido2::Error::Other);
    }
    Ok(unreadable)
}

/// Whether [`CredentialStorage::unlisted_sites`] has `rp_id`.
pub fn is_unlisted<S: CredentialStorage + ?Sized>(storage: &mut S, rp_id: &str) -> bool {
    let unlisted = storage.unlisted_sites();
    unlisted.iter().any(|site| site.eq_ignore_ascii_case(rp_id))
}

/// [`for_each_readable`] for what the store can list. Also returns whether `each` ended it.
fn walk<S: CredentialStorage + ?Sized>(
    storage: &mut S,
    filter: CredentialFilter,
    mut each: impl FnMut(soft_fido2::Credential) -> ControlFlow<()>,
) -> Result<(usize, bool)> {
    let mut unreadable = 0;
    let mut next = storage.read_first(filter);
    loop {
        match next {
            Ok(credential) => {
                if each(credential).is_break() {
                    return Ok((unreadable, true));
                }
            }
            Err(soft_fido2::Error::DoesNotExist) => return Ok((unreadable, false)),
            Err(CANNOT_OPEN) if unreadable < MAX_UNREADABLE => unreadable += 1,
            Err(e) => return Err(e),
        }
        next = storage.read_next();
    }
}

/// `(RP ID, credential ID)` of what [`for_each_readable`] passed over: all that the store has, without the
/// credentials it could read. `None` if the store cannot tell.
pub fn passed_over<S: CredentialStorage + ?Sized>(
    storage: &S,
    read: &HashSet<Vec<u8>>,
) -> Option<Vec<(String, Vec<u8>)>> {
    let mut stored = storage.indexed_credentials()?;
    stored.retain(|(_, id)| !read.contains(id));
    Some(stored)
}

/// How a request is answered that needs the credential `id`, which the store has, but did not give.
pub fn unreadable_status<S: CredentialStorage + ?Sized>(
    storage: &S,
    id: &[u8],
    error: &soft_fido2::Error,
) -> StatusCode {
    match *error {
        CANNOT_OPEN if storage.reason_to_keep(id).is_some() => MADE_FOR_ANOTHER_SETUP,
        CANNOT_OPEN => StatusCode::IntegrityFailure,
        _ => StatusCode::Other,
    }
}

/// The answer about a credential with a [`CredentialStorage::reason_to_keep`].
pub const MADE_FOR_ANOTHER_SETUP: StatusCode = StatusCode::UnsupportedOption;

/// Why the file of a credential did not open. Only a file that is gone is a credential that does not
/// exist: one that this process may not read, for example, is a store that does not work.
fn open_error(error: &std::io::Error) -> soft_fido2::Error {
    match error.kind() {
        std::io::ErrorKind::NotFound => soft_fido2::Error::DoesNotExist,
        _ => soft_fido2::Error::Other,
    }
}

/// What tells a credential file from the one that replaces it, without opening either.
#[cfg(feature = "sync")]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Stamp(String);

#[cfg(feature = "sync")]
impl Stamp {
    pub fn of(file: &std::path::Path) -> std::io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let file = std::fs::metadata(file)?;
        Ok(Self(format!(
            "{}.{:09}-{}-{}",
            file.mtime(),
            file.mtime_nsec(),
            file.size(),
            file.ino()
        )))
    }
}

/// A credential file that [`SyncReader::scan`] found.
#[cfg(feature = "sync")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredFile {
    pub rp_id: String,
    pub id: Vec<u8>,
    pub stamp: Stamp,
}

/// Why [`SyncReader::scan`] cannot tell what the store holds.
#[cfg(feature = "sync")]
#[derive(Debug)]
pub enum ScanError {
    /// The user closed the store, or has not opened it yet.
    Closed(String),
    Failed(String),
}

/// Why [`SyncReader::read`] has no credential.
#[cfg(feature = "sync")]
#[derive(Debug)]
pub enum ReadError {
    /// Its key is on a smartcard, which may ask for a touch.
    OnCard,
    Failed(String),
}

#[cfg(feature = "sync")]
impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OnCard => f.write_str("its key is on a smartcard"),
            Self::Failed(why) => f.write_str(why),
        }
    }
}

#[cfg(feature = "sync")]
impl From<String> for ReadError {
    fn from(why: String) -> Self {
        Self::Failed(why)
    }
}

/// Reads the files of a store for the sync of the user's passkeys, on a thread of its own and without
/// the storage lock. It changes nothing, and asks the user for a touch of the smartcard at most.
#[cfg(feature = "sync")]
pub trait SyncReader: Send {
    /// Every credential file, or an error if any part of the store cannot be read. `None`: the store
    /// has no directory.
    fn scan(&self) -> std::result::Result<Option<Vec<StoredFile>>, ScanError>;

    /// A credential, and the stamp of a file that is not newer than it. `card`: the smartcard may ask for
    /// a touch, for a minute.
    fn read(
        &self,
        rp_id: &str,
        id: &[u8],
        card: bool,
    ) -> std::result::Result<(soft_fido2::Credential, Stamp), ReadError>;

    /// The file of a credential, if GnuPG may have to ask the user before it opens it.
    fn locked_file(&self, _rp_id: &str, _id: &[u8]) -> Option<std::path::PathBuf> {
        None
    }
}

/// See [`CredentialStorage::other_copies`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OtherCopies {
    /// The sync sends the credentials of the site to a server.
    pub is_synced: bool,
    pub git: GitCopies,
}

/// What Git does with a credential that is deleted.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum GitCopies {
    #[default]
    None,
    /// The deletion is committed on this computer.
    History,
    /// It is also pushed, and the other clones delete the file.
    Pushed,
}

/// Trait defining the storage interface for credentials
///
/// Any storage backend must implement this trait.
pub trait CredentialStorage: Send + Sync {
    /// Start a new iteration and return the first matching credential. [`Error::DoesNotExist`]: there is
    /// none (left). After [`CANNOT_OPEN`] the iteration goes on with the next one; see
    /// [`for_each_readable`].
    ///
    /// [`Error::DoesNotExist`]: soft_fido2::Error::DoesNotExist
    fn read_first(&mut self, filter: CredentialFilter) -> Result<soft_fido2::Credential>;

    /// Continue the current iteration and return the next credential
    fn read_next(&mut self) -> Result<soft_fido2::Credential>;

    /// Read a specific credential by ID and RP
    fn read(&mut self, id: &[u8]) -> Result<soft_fido2::Credential>;

    /// Store a new credential
    fn write(&mut self, cred: soft_fido2::CredentialRef) -> Result<()>;

    /// Store the next signature counter of `credential`, which was read from this store, and return
    /// it: the counter to sign with. It is not below `at_least`, see [`lowest_counter`].
    ///
    /// A backend that others write to at the same time overrides this. The counter it returns can be
    /// more than one above the counter of `credential`. It must fail if the key, the site or the
    /// user changed since, or if it cannot tell whether the counter was stored. The names, the
    /// credential protection and the backup flags may have changed: the new ones stay stored, and
    /// this one sign-in still uses those of `credential`.
    // Agent sign-ins only: soft-fido2 counts for the human path and calls `write`.
    #[cfg_attr(not(feature = "agent"), allow(dead_code))]
    fn next_counter(&mut self, credential: &soft_fido2::Credential, at_least: u32) -> Result<u32> {
        let mut updated = credential.clone();
        updated.sign_count = following_counter(credential.sign_count, at_least);
        self.write(credential_ref(&updated))?;
        Ok(updated.sign_count)
    }

    /// Delete a credential by ID
    fn delete(&mut self, id: &[u8]) -> Result<()>;

    /// Return relying-party metadata for credential management.
    ///
    /// Backends that can list credential paths should override this method so
    /// enumerating relying parties does not decrypt every credential. The default
    /// reads every credential, and counts those that cannot be opened from the index. A site of
    /// [`Self::unlisted_sites`] is there without a credential.
    fn list_relying_parties(&mut self) -> Result<Vec<RelyingPartyMetadata>> {
        self.unlisted_sites();
        let mut by_rp: std::collections::HashMap<String, (Option<String>, usize)> =
            std::collections::HashMap::new();
        let mut read = HashSet::new();
        let (unreadable, _) = walk(self, CredentialFilter::None, |credential| {
            let soft_fido2::Credential { id, rp, .. } = credential;
            by_rp.entry(rp.id).or_insert((rp.name, 0)).1 += 1;
            read.insert(id);
            ControlFlow::Continue(())
        })?;
        if unreadable > 0 {
            for (rp_id, _) in passed_over(self, &read).into_iter().flatten() {
                by_rp.entry(rp_id).or_default().1 += 1;
            }
        }
        for site in self.unlisted_sites() {
            by_rp.entry(site).or_default();
        }

        let mut result: Vec<_> = by_rp
            .into_iter()
            .map(|(id, (name, credential_count))| RelyingPartyMetadata {
                id,
                name,
                credential_count,
            })
            .collect();
        result.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(result)
    }

    /// Count total number of stored credentials
    fn count_credentials(&self) -> usize;

    /// [`Self::count_credentials`] as it is now, with what others have written to the same store meanwhile.
    #[cfg(feature = "agent")]
    fn count_now(&mut self) -> Result<usize> {
        Ok(self.count_credentials())
    }

    /// How many credentials the store holds for exactly `rp_id`, when the backend can tell
    /// without decrypting or unsealing anything (ADR 0014 amendment section 5.2).
    ///
    /// The count is shown to the human in a registration prompt only. It must come from metadata
    /// such as the path index, never from [`Self::list_relying_parties`]'s default (which reads
    /// every credential) or any other decrypting read. A backend that cannot count that way keeps
    /// the default `None`, and the prompt then omits the count instead of showing 0.
    // Read by the agent registration path only.
    #[cfg_attr(not(feature = "agent"), allow(dead_code))]
    fn count_for_rp(&self, _rp_id: &str) -> Option<usize> {
        None
    }

    /// Every credential the store holds as `(RP ID, credential ID)`, when the backend can tell
    /// without decrypting or unsealing anything. The agent doctor checks locate profile pins
    /// (`credential_refs`) with it. Like [`Self::count_for_rp`] it must come from the path index
    /// only; a backend that cannot list that way keeps the default `None`.
    // Read by the agent doctor checks only.
    #[cfg_attr(not(feature = "agent"), allow(dead_code))]
    fn indexed_credentials(&self) -> Option<Vec<(String, Vec<u8>)>> {
        None
    }

    /// Delete a credential that cannot be opened, only here. The sync sees a file that is missing, and asks
    /// before it deletes the copy at the server, which may be the only good one.
    fn delete_unopened(&mut self, id: &[u8]) -> Result<()> {
        self.delete(id)
    }

    /// Why the credential `id`, which cannot be opened, must not be deleted: it was made for another setup
    /// of this store, and can be good there. Goes on after "it ".
    fn reason_to_keep(&self, _id: &[u8]) -> Option<&'static str> {
        None
    }

    /// What happens to the other copies of a credential of this site when it is deleted here.
    fn other_copies(&self, _rp_id: &str) -> OtherCopies {
        OtherCopies::default()
    }

    /// The sites whose credentials the store cannot list now, because it may not open their directory for
    /// example. None of them is in the other answers, and [`Self::read`] does not find them either. A store
    /// that keeps an index of its directory tries to list them again first.
    fn unlisted_sites(&mut self) -> Vec<String> {
        Vec::new()
    }

    /// Relying-party directories that grant group or other access, with their modes.
    ///
    /// New credentials for those relying parties cannot be saved (see
    /// [`index::insecure_rp_dirs`]). Must not decrypt or unseal anything. Backends that do not
    /// keep one directory per relying party keep the default empty list.
    fn insecure_credential_dirs(&self) -> Vec<(PathBuf, u32)> {
        Vec::new()
    }

    /// Why this storage does not write for `rp_id` (`None`: for any site), with the fix, when that
    /// is a directory other users can write to. For stores that accept directories they can read.
    fn write_blocked(&self, _rp_id: Option<&str>) -> Option<String> {
        None
    }

    /// Check if user verification should be disabled for this backend
    ///
    /// Some backends (like pass) don't support user verification.
    /// The default implementation returns false (UV enabled).
    ///
    /// # Returns
    ///
    /// true if UV should be disabled, false otherwise
    fn disable_user_verification(&self) -> bool {
        false
    }

    /// Begin a logical authenticator operation.
    ///
    /// Backends may use this boundary to batch persistence/synchronization work.
    fn begin_operation(&mut self) -> Result<()> {
        Ok(())
    }

    /// End a logical authenticator operation.
    fn end_operation(&mut self) -> Result<()> {
        Ok(())
    }

    /// Cleanup expired cache entries (if caching is supported)
    ///
    /// This method should be called periodically to ensure cached credentials
    /// don't remain in memory beyond their TTL, even when idle.
    ///
    /// Default implementation does nothing (for backends without caching).
    ///
    /// # Security
    ///
    /// Important for security: ensures sensitive data is removed promptly.
    fn cleanup_expired_cache(&mut self) {
        // Default: no-op for backends that don't cache
    }

    /// Open the store with the user's own access token; returns how many credentials it holds. Only
    /// a backend that belongs to a remote user (`vault`) has something to unlock.
    #[cfg_attr(not(feature = "agent"), allow(dead_code))]
    fn unlock(&mut self, _user_token: &str) -> std::result::Result<usize, String> {
        Err("this profile's storage is not unlocked by a user token".to_string())
    }

    /// End what [`Self::unlock`] started and forget everything read since.
    #[cfg_attr(not(feature = "agent"), allow(dead_code))]
    fn lock(&mut self) {}

    /// The flag for whoever writes to the same store in another way, if this one caches.
    #[cfg(feature = "agent")]
    fn outdated(&self) -> Option<vault::Outdated> {
        None
    }

    /// Store a credential that the user's own passless sent, and mark it as such. [`Self::write`] and
    /// [`Self::next_counter`] keep the mark.
    #[cfg(feature = "agent")]
    fn write_synced(&mut self, _credential: soft_fido2::CredentialRef) -> Result<()> {
        Err(soft_fido2::Error::Other)
    }

    /// Whether the credential `id` has the mark of [`Self::write_synced`].
    #[cfg(feature = "agent")]
    fn is_synced(&mut self, _id: &[u8]) -> Result<bool> {
        Ok(false)
    }

    /// What the sync reads the store with. `None` if the credentials cannot leave it.
    #[cfg(feature = "sync")]
    fn sync_reader(&self) -> Option<Box<dyn SyncReader>> {
        None
    }

    /// Keep the credential that was just written for [`Self::take_written`]. Only a store that may have
    /// to ask the user before it can read needs this.
    #[cfg(feature = "sync")]
    fn keep_written(&mut self, _credential: &soft_fido2::CredentialRef) {}

    /// Take what [`Self::keep_written`] keeps out of memory, with the stamp of its file.
    #[cfg(feature = "sync")]
    fn take_written(&mut self, _id: &[u8]) -> Option<(soft_fido2::Credential, Stamp)> {
        None
    }
}

// A default method that is not forwarded would be lost silently.
#[deny(clippy::missing_trait_methods)]
impl CredentialStorage for Box<dyn CredentialStorage> {
    fn read_first(&mut self, filter: CredentialFilter) -> Result<soft_fido2::Credential> {
        (**self).read_first(filter)
    }

    fn read_next(&mut self) -> Result<soft_fido2::Credential> {
        (**self).read_next()
    }

    fn read(&mut self, id: &[u8]) -> Result<soft_fido2::Credential> {
        (**self).read(id)
    }

    fn write(&mut self, cred: soft_fido2::CredentialRef) -> Result<()> {
        (**self).write(cred)
    }

    fn next_counter(&mut self, credential: &soft_fido2::Credential, at_least: u32) -> Result<u32> {
        (**self).next_counter(credential, at_least)
    }

    fn delete(&mut self, id: &[u8]) -> Result<()> {
        (**self).delete(id)
    }

    fn list_relying_parties(&mut self) -> Result<Vec<RelyingPartyMetadata>> {
        (**self).list_relying_parties()
    }

    fn count_credentials(&self) -> usize {
        (**self).count_credentials()
    }

    #[cfg(feature = "agent")]
    fn count_now(&mut self) -> Result<usize> {
        (**self).count_now()
    }

    fn count_for_rp(&self, rp_id: &str) -> Option<usize> {
        (**self).count_for_rp(rp_id)
    }

    fn indexed_credentials(&self) -> Option<Vec<(String, Vec<u8>)>> {
        (**self).indexed_credentials()
    }

    fn delete_unopened(&mut self, id: &[u8]) -> Result<()> {
        (**self).delete_unopened(id)
    }

    fn reason_to_keep(&self, id: &[u8]) -> Option<&'static str> {
        (**self).reason_to_keep(id)
    }

    fn other_copies(&self, rp_id: &str) -> OtherCopies {
        (**self).other_copies(rp_id)
    }

    fn unlisted_sites(&mut self) -> Vec<String> {
        (**self).unlisted_sites()
    }

    fn insecure_credential_dirs(&self) -> Vec<(PathBuf, u32)> {
        (**self).insecure_credential_dirs()
    }

    fn write_blocked(&self, rp_id: Option<&str>) -> Option<String> {
        (**self).write_blocked(rp_id)
    }

    fn disable_user_verification(&self) -> bool {
        (**self).disable_user_verification()
    }

    fn begin_operation(&mut self) -> Result<()> {
        (**self).begin_operation()
    }

    fn end_operation(&mut self) -> Result<()> {
        (**self).end_operation()
    }

    fn cleanup_expired_cache(&mut self) {
        (**self).cleanup_expired_cache()
    }

    fn unlock(&mut self, user_token: &str) -> std::result::Result<usize, String> {
        (**self).unlock(user_token)
    }

    fn lock(&mut self) {
        (**self).lock()
    }

    #[cfg(feature = "agent")]
    fn outdated(&self) -> Option<vault::Outdated> {
        (**self).outdated()
    }

    #[cfg(feature = "agent")]
    fn write_synced(&mut self, credential: soft_fido2::CredentialRef) -> Result<()> {
        (**self).write_synced(credential)
    }

    #[cfg(feature = "agent")]
    fn is_synced(&mut self, id: &[u8]) -> Result<bool> {
        (**self).is_synced(id)
    }

    #[cfg(feature = "sync")]
    fn sync_reader(&self) -> Option<Box<dyn SyncReader>> {
        (**self).sync_reader()
    }

    #[cfg(feature = "sync")]
    fn keep_written(&mut self, credential: &soft_fido2::CredentialRef) {
        (**self).keep_written(credential)
    }

    #[cfg(feature = "sync")]
    fn take_written(&mut self, id: &[u8]) -> Option<(soft_fido2::Credential, Stamp)> {
        (**self).take_written(id)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use std::collections::VecDeque;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A store with credentials that cannot be opened, and that can stop to answer.
    pub(crate) struct Damaged {
        /// In the order in which they are read.
        pub(crate) stored: Vec<soft_fido2::Credential>,
        pub(crate) unreadable: HashSet<Vec<u8>>,
        /// How many reads it answers before it is down.
        pub(crate) answers: usize,
        pub(crate) reads: Arc<AtomicUsize>,
        pub(crate) unlisted: Vec<String>,
        pub(crate) copies: OtherCopies,
        /// Why those that cannot be opened are good.
        pub(crate) keep: Option<&'static str>,
        /// Cannot be listed from the next read on, as after a refresh of the index.
        pub(crate) closing: Vec<String>,
        left: VecDeque<soft_fido2::Credential>,
    }

    impl Damaged {
        pub(crate) fn new(stored: Vec<soft_fido2::Credential>, unreadable: &[u8]) -> Self {
            Self {
                stored,
                unreadable: unreadable.iter().map(|id| vec![*id; 4]).collect(),
                answers: usize::MAX,
                reads: Arc::default(),
                unlisted: Vec::new(),
                closing: Vec::new(),
                copies: OtherCopies::default(),
                keep: None,
                left: VecDeque::new(),
            }
        }

        /// With the credentials `ids` of `example.com`.
        pub(crate) fn with(ids: &[u8], unreadable: &[u8]) -> Self {
            let stored = ids.iter().map(|id| local::tests::credential(*id));
            Self::new(stored.collect(), unreadable)
        }

        fn open(
            &mut self,
            credential: Option<soft_fido2::Credential>,
        ) -> Result<soft_fido2::Credential> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            if self.answers == 0 {
                return Err(soft_fido2::Error::Other);
            }
            self.answers -= 1;
            match credential.ok_or(soft_fido2::Error::DoesNotExist)? {
                credential if self.unreadable.contains(&credential.id) => Err(CANNOT_OPEN),
                credential => Ok(credential),
            }
        }
    }

    impl CredentialStorage for Damaged {
        fn read_first(&mut self, filter: CredentialFilter) -> Result<soft_fido2::Credential> {
            let mut left = self.stored.clone();
            left.retain(|credential| match &filter {
                CredentialFilter::None => true,
                CredentialFilter::ByRp(rp_id) => credential.rp.id == *rp_id,
                CredentialFilter::ById(id) => credential.id == *id,
                CredentialFilter::ByHash(_) => unimplemented!(),
            });
            self.left = left.into();
            self.read_next()
        }
        fn read_next(&mut self) -> Result<soft_fido2::Credential> {
            let next = self.left.pop_front();
            self.open(next)
        }
        fn read(&mut self, id: &[u8]) -> Result<soft_fido2::Credential> {
            self.unlisted.append(&mut self.closing);
            let found = self.stored.iter().find(|stored| stored.id == id).cloned();
            self.open(found)
        }
        fn write(&mut self, cred: soft_fido2::CredentialRef) -> Result<()> {
            self.stored.retain(|stored| stored.id != cred.id);
            self.stored.push(cred.to_owned());
            Ok(())
        }
        fn delete(&mut self, id: &[u8]) -> Result<()> {
            self.stored.retain(|stored| stored.id != id);
            Ok(())
        }
        fn count_credentials(&self) -> usize {
            self.stored.len()
        }
        fn indexed_credentials(&self) -> Option<Vec<(String, Vec<u8>)>> {
            let stored = self.stored.iter();
            Some(stored.map(|c| (c.rp.id.clone(), c.id.clone())).collect())
        }
        fn unlisted_sites(&mut self) -> Vec<String> {
            self.unlisted.clone()
        }
        fn reason_to_keep(&self, id: &[u8]) -> Option<&'static str> {
            self.keep.filter(|_| self.unreadable.contains(id))
        }

        fn other_copies(&self, rp_id: &str) -> OtherCopies {
            match self.stored.iter().any(|stored| stored.rp.id == rp_id) {
                true => self.copies,
                false => OtherCopies::default(),
            }
        }
    }

    /// Two credentials: the one that cannot be opened is read first, or last.
    pub(crate) const BOTH_ORDERS: [&[u8]; 2] = [&[1, 2], &[2, 1]];

    #[test]
    fn credentials_that_cannot_be_opened_are_passed_over() {
        for (ids, unreadable) in [
            (&[1, 2, 3][..], &[1][..]),
            (&[1, 2, 3], &[3]),
            (&[1, 2, 3], &[1, 2]),
            (&[1, 2, 3], &[1, 2, 3]),
            (&[], &[]),
        ] {
            let mut store = Damaged::with(ids, unreadable);
            let mut read = HashSet::new();
            let count = for_each_readable(&mut store, CredentialFilter::None, |credential| {
                read.insert(credential.id);
                ControlFlow::Continue(())
            });
            assert_eq!(count.unwrap(), unreadable.len());
            assert_eq!(read.len(), ids.len() - unreadable.len());
            let mut expected: Vec<_> = unreadable.iter().map(|id| vec![*id; 4]).collect();
            expected.sort();
            let left = passed_over(&store, &read).unwrap();
            assert_eq!(
                left.into_iter().map(|(_, id)| id).collect::<Vec<_>>(),
                expected
            );
        }
    }

    /// Each question to a store that is down can take until its timeout.
    #[test]
    fn a_store_that_is_down_is_asked_once() {
        for answers in [0, 1, 2] {
            let mut store = Damaged::with(&[1, 2, 3, 4], &[1]);
            store.answers = answers;
            let walked = for_each_readable(&mut store, CredentialFilter::None, |_| {
                ControlFlow::Continue(())
            });
            assert!(matches!(walked, Err(soft_fido2::Error::Other)));
            assert_eq!(store.reads.load(Ordering::Relaxed), answers + 1);
        }
    }

    /// Its `read_next` never gets to the next credential.
    #[test]
    fn a_store_that_does_not_move_on_ends() {
        let mut store = Damaged::with(&[1; MAX_UNREADABLE + 10], &[1]);
        let walked = for_each_readable(&mut store, CredentialFilter::None, |_| {
            ControlFlow::Continue(())
        });
        assert!(walked.is_err());
        assert_eq!(store.reads.load(Ordering::Relaxed), MAX_UNREADABLE + 1);
    }

    #[test]
    fn sites_are_listed_with_what_cannot_be_opened() {
        for ids in BOTH_ORDERS {
            let mut store = Damaged::with(ids, &[1]);
            let mut other = local::tests::credential(3);
            other.rp.id = "only-unreadable.example".into();
            store.stored.push(other);
            store.unreadable.insert(vec![3; 4]);
            let sites = store.list_relying_parties().unwrap();
            let sites: Vec<_> = sites
                .iter()
                .map(|site| (site.id.as_str(), site.credential_count))
                .collect();
            assert_eq!(sites, [("example.com", 2), ("only-unreadable.example", 1)]);
        }
        let mut store = Damaged::with(&[1, 2], &[]);
        store.answers = 1;
        assert!(store.list_relying_parties().is_err());
    }

    #[test]
    fn a_site_that_cannot_be_listed_is_not_one_without_credentials() {
        let mut store = Damaged::with(&[1, 2], &[]);
        store.unlisted = vec!["closed.example".into()];
        let mut walked = |filter| {
            let mut found = 0;
            let result = for_each_readable(&mut store, filter, |_| {
                found += 1;
                ControlFlow::Continue(())
            });
            (found, result)
        };
        let of = |site: &str| CredentialFilter::ByRp(site.into());
        assert!(matches!(walked(of("example.com")), (2, Ok(0))));
        assert!(matches!(walked(of("closed.example")), (0, Err(_))));
        assert!(matches!(walked(CredentialFilter::None), (2, Err(_))));
        // The one that was looked for is there.
        for_each_readable(&mut store, CredentialFilter::None, |_| {
            ControlFlow::Break(())
        })
        .unwrap();
        let sites = store.list_relying_parties().unwrap();
        let sites: Vec<_> = sites.iter().map(|site| site.id.as_str()).collect();
        assert_eq!(sites, ["closed.example", "example.com"]);
    }

    #[test]
    fn the_default_next_counter_writes_one_more_and_keeps_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStorageAdapter::new(dir.path().to_path_buf()).unwrap();
        let mut store: Box<dyn CredentialStorage> = Box::new(store);
        let mut original = local::tests::credential(1);
        original.sign_count = 6;
        store.write(credential_ref(&original)).unwrap();
        for expected in [7, 8] {
            let read = store.read(&original.id).unwrap();
            assert_eq!(
                CredentialStorage::next_counter(&mut store, &read, 0).unwrap(),
                expected
            );
        }
        let stored = store.read(&original.id).unwrap();
        original.sign_count = 8;
        assert!(Credential::from_soft_fido2(&stored) == Credential::from_soft_fido2(&original));
    }

    #[test]
    fn a_counter_follows_the_clock_and_never_goes_down() {
        let clock = test_clock::Clock::at(1_000);
        assert_eq!(lowest_counter(SignatureCounter::Clock), 1_000);
        assert_eq!(lowest_counter(SignatureCounter::Increment), 0);
        for seconds in [0, 1 << 32, (1 << 32) + 5, u64::MAX] {
            clock.set(seconds);
            assert_eq!(lowest_counter(SignatureCounter::Clock), 0);
        }
        drop(clock);
        assert!(lowest_counter(SignatureCounter::Clock) > 1_700_000_000);

        let edges = [0, 1, 999, 1_000, 1_001, u32::MAX - 1, u32::MAX];
        for counter in edges {
            for at_least in edges {
                let next = following_counter(counter, at_least);
                assert!(next > counter || next == u32::MAX, "{counter}, {at_least}");
                assert!(next >= at_least);
                // soft-fido2 adds one to what it reads: the same rule.
                let read = counter_to_increment(counter, at_least);
                assert_eq!(read.saturating_add(1), next.max(1), "{counter}, {at_least}");
            }
        }
    }

    #[test]
    fn a_boxed_store_counts_from_the_clock() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStorageAdapter::new(dir.path().to_path_buf()).unwrap();
        let mut store: Box<dyn CredentialStorage> = Box::new(store);
        let original = local::tests::credential(1);
        store.write(credential_ref(&original)).unwrap();
        for (now, expected) in [(1_000, 1_000), (1_000, 1_001), (400, 1_002), (2_000, 2_000)] {
            let read = store.read(&original.id).unwrap();
            assert_eq!(
                CredentialStorage::next_counter(&mut store, &read, now).unwrap(),
                expected
            );
            assert_eq!(store.read(&original.id).unwrap().sign_count, expected);
        }
    }
}
