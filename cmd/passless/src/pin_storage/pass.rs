//! Pass (password-store) PIN storage

use crate::pin_storage::{
    PinStamp, PinStorage, SerializablePinConfig, SerializablePinRetries, SerializablePinState,
    read_stored,
};
use crate::storage::pass::sync::PassGitSync;
use crate::storage::pass::{Entries, GpgBackend, encrypt_pin_state, gpg_id, write_blocked};
use crate::util::create_dir_all_for_encrypted;

use passless_core::error::{Error, Result};

use soft_fido2::StatusCode;

use std::path::{Path, PathBuf};
use std::sync::{RwLock, RwLockWriteGuard};

use log::{debug, error, info, warn};
use prs_lib::Ciphertext;
use prs_lib::crypto::IsContext;
use zeroize::{Zeroize, Zeroizing};

const PIN_CONFIG_ENTRY: &str = "pin_state";
const PIN_RETRIES_ENTRY: &str = "pin_retries.local";
const LEGACY_PIN_RETRIES_ENTRY: &str = "pin_retries";

/// What a file held when it was last read or written, so that it is decrypted once and not on every
/// request.
type Cached<T> = RwLock<Option<(PinStamp, T)>>;

fn write_cache<T>(cache: &Cached<T>) -> RwLockWriteGuard<'_, Option<(PinStamp, T)>> {
    // A cache is replaced as a whole, so a panicked writer leaves nothing half-written.
    cache
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn cached<T: Clone>(cache: &Cached<T>, stamp: &PinStamp) -> Option<T> {
    write_cache(cache)
        .as_ref()
        .filter(|(of, _)| of.is_same(stamp))
        .map(|(_, value)| value.clone())
}

/// Pass (password-store) PIN storage
///
/// Stores PIN state as two GPG-encrypted entries in the password store:
/// - `pin_state.gpg`: PIN config (hash, min length, version) - synced to git
/// - `pin_retries.local.gpg`: Retry counters (retries, uv_retries, locked_until) - local only
pub struct PassPinStorage {
    store_path: PathBuf,
    fido2_path: PathBuf,
    gpg_backend: GpgBackend,
    /// Encrypts, like the one of the passkeys. Another program only in tests.
    gpg_binary: PathBuf,
    sync: PassGitSync,
    config: Cached<SerializablePinConfig>,
    /// `None`: they could not be read, and nobody needed them.
    retries: Cached<Option<SerializablePinRetries>>,
    availability_epoch: RwLock<Option<u64>>,
}

impl PassPinStorage {
    /// Create PIN storage sharing the credential backend's operation coordinator.
    pub fn new_with_sync(
        store_path: PathBuf,
        fido2_path: PathBuf,
        gpg_backend: GpgBackend,
        sync: PassGitSync,
    ) -> Self {
        debug!(
            "Pass PIN storage: store={}, path={}",
            store_path.display(),
            fido2_path.display()
        );
        let storage = Self {
            store_path,
            fido2_path,
            gpg_backend,
            gpg_binary: PathBuf::from("gpg"),
            sync,
            config: RwLock::new(None),
            retries: RwLock::new(None),
            availability_epoch: RwLock::new(None),
        };
        storage
            .sync
            .ensure_local_only_path(&storage.get_retries_path());
        storage
    }

    /// Reject access before consulting a cached PIN configuration. The
    /// coordinator also observes changes from credential and Git operations.
    fn check_availability(&self) -> std::result::Result<(), StatusCode> {
        if !self.sync.is_managed() {
            return Ok(());
        }
        let epoch = self.sync.availability_epoch();
        let mut previous = self
            .availability_epoch
            .write()
            .map_err(|_| StatusCode::Other)?;
        if epoch.as_ref().ok().copied() != *previous || epoch.is_err() {
            if let Some((_, mut config)) = write_cache(&self.config).take() {
                config.pin_hash.zeroize();
            }
            *write_cache(&self.retries) = None;
            *previous = None;
            let current = epoch.map_err(|_| StatusCode::Other)?;
            // A missing recipient policy must not look like a fresh PIN store.
            gpg_id::find_nearest_gpg_id_for_dir(
                &self.store_path,
                &self.store_path.join(&self.fido2_path),
            )
            .map_err(|_| StatusCode::Other)?
            .ok_or(StatusCode::Other)?;
            *previous = Some(current);
        }
        Ok(())
    }

    fn get_config_path(&self) -> PathBuf {
        self.store_path
            .join(&self.fido2_path)
            .join(format!("{}.gpg", PIN_CONFIG_ENTRY))
    }

    fn get_retries_path(&self) -> PathBuf {
        self.store_path
            .join(&self.fido2_path)
            .join(format!("{}.gpg", PIN_RETRIES_ENTRY))
    }

    fn get_legacy_retries_path(&self) -> PathBuf {
        self.store_path
            .join(&self.fido2_path)
            .join(format!("{}.gpg", LEGACY_PIN_RETRIES_ENTRY))
    }

    fn create_crypto_context(&self) -> Result<prs_lib::crypto::Context> {
        let proto = match self.gpg_backend {
            GpgBackend::Gpgme | GpgBackend::GnupgBin => prs_lib::crypto::Proto::Gpg,
        };

        let config = prs_lib::crypto::Config::from(proto);
        prs_lib::crypto::context(&config).map_err(|e| {
            warn!("Failed to create crypto context: {:?}", e);
            Error::Storage(format!("Failed to create crypto context: {:?}", e))
        })
    }

    fn decrypt(&self, encrypted: &[u8]) -> std::result::Result<Zeroizing<Vec<u8>>, String> {
        #[cfg(test)]
        if self.gpg_binary != Path::new("gpg") {
            return tests::decrypt_with(&self.gpg_binary, encrypted);
        }
        let mut context = self.create_crypto_context().map_err(|e| e.to_string())?;
        let plaintext = context
            .decrypt(Ciphertext::from(encrypted.to_vec()))
            .map_err(|e| format!("{e:?}"))?;
        Ok(Zeroizing::new(plaintext.unsecure_ref().to_vec()))
    }

    /// Read, decrypt and parse an entry. `None` when there is none.
    fn load_entry<T>(
        &self,
        path: &Path,
        parse: fn(&[u8]) -> std::result::Result<T, StatusCode>,
    ) -> std::result::Result<Option<T>, StatusCode> {
        let Some(encrypted) = read_stored(path)? else {
            return Ok(None);
        };
        let bytes = self.decrypt(&encrypted).map_err(|e| {
            error!("Failed to decrypt the PIN state {}: {e}", path.display());
            StatusCode::Other
        })?;
        parse(&bytes).map(Some).inspect_err(|e| {
            error!("The PIN state {} is damaged: {e:?}", path.display());
        })
    }

    fn load_config(&self) -> std::result::Result<SerializablePinConfig, StatusCode> {
        self.check_availability()?;
        let path = self.get_config_path();
        // Before reading: a change in between is then seen as one next time.
        let stamp = PinStamp::of(&path)?;
        if let Some(config) = cached(&self.config, &stamp) {
            return Ok(config);
        }
        let config = self
            .load_entry(&path, SerializablePinConfig::from_json_bytes)?
            .unwrap_or_default();
        *write_cache(&self.config) = Some((stamp, config.clone()));
        Ok(config)
    }

    /// The counters. Without a PIN they protect nothing, so then defaults do when they cannot be
    /// read: nobody is kept out by them.
    fn load_retries(
        &self,
        pin_set: bool,
    ) -> std::result::Result<SerializablePinRetries, StatusCode> {
        self.check_availability()?;
        let mut path = self.get_retries_path();
        let mut stamp = PinStamp::of(&path);
        if stamp == Ok(PinStamp::Missing) {
            // Of an older version. The next save goes to the local-only entry.
            path = self.get_legacy_retries_path();
            stamp = PinStamp::of(&path);
        }
        if let Ok(stamp) = &stamp
            && let Some(retries) = cached(&self.retries, stamp)
            && (retries.is_some() || !pin_set)
        {
            return Ok(retries.unwrap_or_default());
        }
        let retries = match self.load_entry(&path, SerializablePinRetries::from_json_bytes) {
            Ok(retries) => Some(retries.unwrap_or_default()),
            Err(_) if !pin_set => {
                warn!(
                    "Using new counters instead of {}, because no PIN is set",
                    path.display()
                );
                None
            }
            Err(e) => return Err(e),
        };
        if let Ok(stamp) = stamp {
            *write_cache(&self.retries) = Some((stamp, retries.clone()));
        }
        Ok(retries.unwrap_or_default())
    }

    /// Encrypt an entry and replace its file as a whole, as passkeys are.
    fn write_entry(&self, path: &Path, bytes: Vec<u8>) -> std::result::Result<(), StatusCode> {
        let bytes = Zeroizing::new(bytes);
        let recipients =
            gpg_id::resolve_recipients_for_target(&self.store_path, path).map_err(|e| {
                warn!("Failed to load GPG recipients: {:?}", e);
                StatusCode::Other
            })?;

        if let Some(parent) = path.parent() {
            create_dir_all_for_encrypted(parent).map_err(|e| {
                warn!("Failed to create directory: {}", e);
                StatusCode::Other
            })?;
        }

        encrypt_pin_state(&self.gpg_binary, &recipients, &bytes, path).map_err(|e| {
            warn!("Failed to write {}: {e}", path.display());
            StatusCode::Other
        })
    }

    fn save_config(&self, config: &SerializablePinConfig) -> std::result::Result<(), StatusCode> {
        self.check_availability()?;
        let path = self.get_config_path();
        self.write_entry(&path, config.to_json_bytes()?)?;
        self.sync.mark_dirty("Update Passless PIN configuration.");
        *write_cache(&self.config) = PinStamp::of(&path)
            .ok()
            .map(|stamp| (stamp, config.clone()));
        debug!("PIN config saved successfully; Git finalization deferred to operation end");
        Ok(())
    }

    /// Local only: the counters are never synced.
    fn save_retries(
        &self,
        retries: &SerializablePinRetries,
    ) -> std::result::Result<(), StatusCode> {
        self.check_availability()?;
        let path = self.get_retries_path();
        self.write_entry(&path, retries.to_json_bytes()?)?;
        *write_cache(&self.retries) = PinStamp::of(&path)
            .ok()
            .map(|stamp| (stamp, Some(retries.clone())));
        debug!("PIN retries saved successfully (no git sync)");
        Ok(())
    }

    /// Whether saving `new` has to replace the synced entry, and not only the counters.
    fn config_changed(&self, new: &SerializablePinConfig) -> bool {
        self.load_config().ok().is_none_or(|old| {
            old.pin_hash != new.pin_hash
                || old.min_pin_length != new.min_pin_length
                || old.force_pin_change != new.force_pin_change
                || old.credential_wrapping_generation != new.credential_wrapping_generation
        })
    }
}

impl PinStorage for PassPinStorage {
    fn write_blocked(&self) -> Option<String> {
        write_blocked(&self.store_path, &self.fido2_path, Entries::Pin)
    }

    fn cleanup_cache(&self) {
        let _ = self.check_availability();
    }

    fn stamp(&self) -> std::result::Result<PinStamp, StatusCode> {
        self.check_availability()?;
        PinStamp::of(&self.get_config_path())
    }

    /// Pull when the synced entry would be replaced, so that a PIN set on another machine is seen
    /// before that and not overwritten.
    fn before_save(&self, state: &soft_fido2::PinState) -> std::result::Result<(), StatusCode> {
        self.check_availability()?;
        // The counters of older versions, which were synced, once this machine has its own.
        let legacy = self.get_legacy_retries_path();
        let replaced = legacy.exists() && self.get_retries_path().exists();
        if replaced || self.config_changed(&SerializablePinConfig::from(state)) {
            self.sync.prepare_if_needed();
            self.check_availability()?;
        }
        if replaced {
            match std::fs::remove_file(&legacy) {
                Ok(()) => {
                    info!("Removed the old PIN counters {}", legacy.display());
                    self.sync
                        .mark_dirty("Remove the old PIN counters of Passless.");
                }
                // Already pulled.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => warn!(
                    "Cannot remove the old PIN counters {}: {e}",
                    legacy.display()
                ),
            }
        }
        Ok(())
    }

    fn load_pin_state(&self) -> std::result::Result<soft_fido2::PinState, StatusCode> {
        self.check_availability()?;
        self.sync.prepare_if_needed();

        let config = self.load_config()?;
        let retries = self.load_retries(config.is_pin_set())?;
        SerializablePinState::from_parts(&config, &retries)
            .try_into()
            .inspect_err(|_| {
                error!(
                    "The PIN state {} is damaged",
                    self.get_config_path().display()
                );
            })
    }

    fn save_pin_state(&self, state: &soft_fido2::PinState) -> std::result::Result<(), StatusCode> {
        self.check_availability()?;
        if state.is_pin_set() {
            info!(
                "Saving PIN state (PIN is set, {} retries remaining)",
                state.retries
            );
        } else {
            info!("Saving PIN state (no PIN set)");
        }

        let config = SerializablePinConfig::from(state);
        let retries = SerializablePinRetries::from(state);
        if !self.config_changed(&config) {
            return self.save_retries(&retries);
        }

        // Two files, and either may fail. Counters go down before the PIN changes and up after it,
        // so that no attempts are given back for the old PIN. An error means it is still the old.
        let stored = self.load_retries(true).ok();
        let lowest = stored.as_ref().map_or(retries.clone(), |stored| {
            let mut lowest = retries.clone();
            lowest.retries = lowest.retries.min(stored.retries);
            lowest.uv_retries = lowest.uv_retries.min(stored.uv_retries);
            lowest.locked_until = lowest.locked_until.max(stored.locked_until);
            lowest
        });
        let counters = |of: &SerializablePinRetries| (of.retries, of.uv_retries, of.locked_until);
        if stored.as_ref().map(counters) != Some(counters(&lowest)) {
            self.save_retries(&lowest)?;
        }
        self.save_config(&config)?;
        if counters(&lowest) != counters(&retries)
            && let Err(e) = self.save_retries(&retries)
        {
            warn!("The PIN state is saved, but its counters stay lower than they could be: {e:?}");
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use crate::storage::pass::tests::{FAKE_GPG_WRITES_OUTPUT, write_fake_gpg};
    use crate::util::create_secure_dir_all;

    /// Decrypt with a fake `gpg`, as [`PassPinStorage::decrypt`] does with the real one.
    pub(super) fn decrypt_with(
        gpg: &Path,
        encrypted: &[u8],
    ) -> std::result::Result<Zeroizing<Vec<u8>>, String> {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let mut child = Command::new(gpg)
            .arg("--decrypt")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        // It may fail without reading.
        let _ = child.stdin.take().unwrap().write_all(encrypted);
        let output = child.wait_with_output().map_err(|e| e.to_string())?;
        if output.status.success() {
            Ok(Zeroizing::new(output.stdout))
        } else {
            Err(output.status.to_string())
        }
    }

    /// The PIN storage of `store/fido2` with a `gpg` that copies. It refuses to decrypt while
    /// `store/locked` exists, and to encrypt an entry whose name contains what is in `store/refuse`.
    pub(crate) fn gpg_that_copies(store: &Path, sync: PassGitSync) -> PassPinStorage {
        let mut storage = PassPinStorage::new_with_sync(
            store.to_path_buf(),
            PathBuf::from("fido2"),
            GpgBackend::GnupgBin,
            sync,
        );
        storage.gpg_binary = store.with_extension("gpg");
        write_fake_gpg(
            &storage.gpg_binary,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = --decrypt ]; then\necho >> '{1}'\n[ -e '{2}' ] && exit \
                 2\nexec /bin/cat\nfi\nif [ -e '{0}' ]; then case \"$*\" in *\"$(/bin/cat '{0}')\"*) \
                 exit 2;; esac; fi\n{FAKE_GPG_WRITES_OUTPUT}",
                store.join("refuse").display(),
                store.with_extension("prompts").display(),
                store.join("locked").display()
            ),
        );
        storage
    }

    #[test]
    fn half_a_save_gives_no_attempts_back_and_an_error_means_the_old_pin() {
        let state = |pin: Option<u8>, retries, uv_retries| {
            let mut state = soft_fido2::PinState::new();
            state.pin_hash = pin.map(|byte| soft_fido2_ctap::SecPinHash::new([byte; 32]));
            (state.retries, state.uv_retries) = (retries, uv_retries);
            state
        };
        for (refused, before, after, saved, expected) in [
            // The PIN is not written: the old one, with the lower counters of both.
            (
                PIN_CONFIG_ENTRY,
                (Some(1), 3, 8),
                (Some(2), 8, 2),
                false,
                (3, 2),
            ),
            (
                PIN_CONFIG_ENTRY,
                (Some(1), 3, 8),
                (None, 8, 8),
                false,
                (3, 8),
            ),
            // The counters are not written: nothing changes, unless they may stay lower.
            (
                PIN_RETRIES_ENTRY,
                (Some(1), 3, 8),
                (Some(2), 8, 2),
                false,
                (3, 8),
            ),
            (
                PIN_RETRIES_ENTRY,
                (Some(1), 3, 8),
                (Some(2), 8, 8),
                true,
                (3, 8),
            ),
            (
                PIN_RETRIES_ENTRY,
                (Some(1), 3, 8),
                (None, 8, 8),
                true,
                (3, 8),
            ),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let store = temp.path().join("store");
            create_secure_dir_all(store.join("fido2")).unwrap();
            std::fs::write(store.join(".gpg-id"), "test@example.invalid").unwrap();
            let storage = || gpg_that_copies(&store, PassGitSync::new(store.clone(), false, false));
            let before = state(before.0, before.1, before.2);
            let after = state(after.0, after.1, after.2);
            storage().save_pin_state(&before).unwrap();
            std::fs::write(store.join("refuse"), refused).unwrap();

            assert_eq!(storage().save_pin_state(&after).is_ok(), saved, "{refused}");
            let stored = storage().load_pin_state().unwrap();
            let pin = if saved { &after } else { &before };
            let hash = |of: &soft_fido2::PinState| of.pin_hash.as_ref().map(|hash| hash.as_array());
            assert_eq!(hash(&stored), hash(pin), "{refused}");
            assert_eq!((stored.retries, stored.uv_retries), expected, "{refused}");
        }
    }

    /// How often the `gpg` of [`gpg_that_copies`] was asked to decrypt.
    #[allow(dead_code)] // The library is built without the authenticator, whose tests use it.
    pub(crate) fn passphrase_prompts(store: &Path) -> usize {
        std::fs::read_to_string(store.with_extension("prompts")).map_or(0, |s| s.lines().count())
    }

    /// Never given ownertrust, as a key that was only imported.
    const PUBLIC_KEY: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEayzjohYJKwYBBAHaRw8BAQdAN5csHx74GlVN9TX2QFkM5LiAi3R4VlsaGWc1
HriGCwe0JFBhc3NsZXNzIFRlc3QgPHRlc3RAZXhhbXBsZS5pbnZhbGlkPoiQBBMW
CgA4FiEEbTWXpA4rMwFvuKDN2Fe2AGmMULQFAmss46ICGwMFCwkIBwIGFQoJCAsC
BBYCAwECHgECF4AACgkQ2Fe2AGmMULQrOwEAsb6XG8W+V70Ec3TosQjWxWMOjfD1
xHNx3u1QWfa0miwBALgjRwjhiGS5wdzy3Z7hw/AJA4YS2WEL0Rz3KSkyNNUCuDgE
ayzjohIKKwYBBAGXVQEFAQEHQGMAlN0SA6IbLdnCCJWrL0VDI8ZDKym5+6gfsPhG
nGpuAwEIB4h4BBgWCgAgFiEEbTWXpA4rMwFvuKDN2Fe2AGmMULQFAmss46ICGwwA
CgkQ2Fe2AGmMULRQ8QD/aq28ZKfV0rq6B9SuR9Ay+7D8jmJTlpwz+ICdxK9uV7AA
/12YnJwRkP4C7/TBHtoouQKR/UOdmxZ7/KGYQxciwfIF
=UKo5
-----END PGP PUBLIC KEY BLOCK-----
";

    #[test]
    fn a_state_is_saved_for_a_key_without_ownertrust() {
        const GPG: &str = "/usr/bin/gpg";
        if !Path::new(GPG).exists() {
            eprintln!("skipped: no {GPG}");
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("gnupg");
        create_secure_dir_all(&home).unwrap();
        std::fs::write(temp.path().join("key.asc"), PUBLIC_KEY).unwrap();
        let imported = std::process::Command::new(GPG)
            .args(["--batch", "--quiet", "--homedir"])
            .arg(&home)
            .arg("--import")
            .arg(temp.path().join("key.asc"))
            .status()
            .unwrap();
        assert!(imported.success());

        let store = temp.path().join("store");
        create_secure_dir_all(store.join("fido2")).unwrap();
        std::fs::write(store.join(".gpg-id"), "test@example.invalid").unwrap();
        let sync = PassGitSync::new(store.clone(), false, false);
        let storage = gpg_that_copies(&store, sync);
        write_fake_gpg(
            &storage.gpg_binary,
            &format!(
                "#!/bin/sh\nexec {GPG} --homedir '{}' \"$@\"\n",
                home.display()
            ),
        );
        let mut state = soft_fido2::PinState::new();
        state.retries = 7;
        state.force_pin_change = true;
        storage.save_pin_state(&state).unwrap();
        assert!(storage.get_config_path().exists());
        assert!(storage.get_retries_path().exists());
    }

    fn config() -> SerializablePinConfig {
        SerializablePinConfig {
            pin_hash: Some(vec![1; 32]),
            min_pin_length: 4,
            version: 1,
            force_pin_change: false,
            credential_wrapping_generation: 0,
            modified_at: Some(1),
        }
    }

    #[test]
    fn locked_coffin_rejects_cached_pin_configuration() {
        use crate::storage::pass::availability::AvailabilityPolicy;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::write(root.join(".gpg-id"), "recipient").unwrap();
        let marker = root.join(".coffin/coffin.tar.gpg");
        let sync = PassGitSync::new_with_availability(
            root.to_path_buf(),
            false,
            false,
            AvailabilityPolicy::Coffin,
        );
        let storage = PassPinStorage::new_with_sync(
            root.to_path_buf(),
            PathBuf::from("fido2"),
            GpgBackend::GnupgBin,
            sync,
        );
        storage.check_availability().unwrap();
        *write_cache(&storage.config) = Some((PinStamp::Missing, config()));
        assert!(storage.load_config().unwrap().is_pin_set());

        std::fs::create_dir(root.join(".coffin")).unwrap();
        std::fs::write(&marker, "archive").unwrap();
        storage.cleanup_cache();
        assert!(write_cache(&storage.config).is_none());
        assert!(storage.stamp().is_err());
        assert!(storage.load_pin_state().is_err());
        assert!(
            storage
                .save_pin_state(&soft_fido2::PinState::new())
                .is_err()
        );
        assert!(!root.join("fido2").exists());

        std::fs::remove_file(marker).unwrap();
        std::fs::remove_dir(root.join(".coffin")).unwrap();
        assert!(!storage.load_pin_state().unwrap().is_pin_set());
    }

    #[test]
    fn retry_state_version_and_timestamp_churn_do_not_change_synced_config() {
        let temp = tempfile::tempdir().unwrap();
        let sync = PassGitSync::new(temp.path().to_path_buf(), false, false);
        let storage = PassPinStorage::new_with_sync(
            temp.path().to_path_buf(),
            PathBuf::from("fido2"),
            GpgBackend::GnupgBin,
            sync,
        );

        *write_cache(&storage.config) = Some((PinStamp::Missing, config()));
        let mut retry_only = config();
        retry_only.version = 2;
        retry_only.modified_at = Some(2);

        assert!(!storage.config_changed(&retry_only));

        retry_only.force_pin_change = true;
        assert!(storage.config_changed(&retry_only));
    }

    /// A store with `gpg` in place of GnuPG for writing, and an old file for each entry.
    #[cfg(unix)]
    fn storage_with_gpg(root: &Path, script: &str) -> PassPinStorage {
        std::fs::write(root.join(".gpg-id"), "recipient").unwrap();
        create_secure_dir_all(root.join("fido2")).unwrap();
        let mut storage = PassPinStorage::new_with_sync(
            root.to_path_buf(),
            PathBuf::from("fido2"),
            GpgBackend::GnupgBin,
            PassGitSync::new(root.to_path_buf(), false, false),
        );
        storage.gpg_binary = root.join("gpg");
        write_fake_gpg(
            &storage.gpg_binary,
            &format!("#!/bin/sh\n{FAKE_GPG_WRITES_OUTPUT}{script}\n"),
        );
        for (path, link) in [
            (storage.get_config_path(), "old-config"),
            (storage.get_retries_path(), "old-retries"),
        ] {
            std::fs::write(&path, b"previous").unwrap();
            std::fs::hard_link(&path, root.join(link)).unwrap();
        }
        storage
    }

    #[cfg(unix)]
    #[test]
    fn a_save_replaces_the_entries_as_a_whole() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let storage = storage_with_gpg(temp.path(), "exit 0");

        storage
            .save_pin_state(&soft_fido2::PinState::new())
            .unwrap();

        for (path, link) in [
            (storage.get_config_path(), "old-config"),
            (storage.get_retries_path(), "old-retries"),
        ] {
            assert_eq!(std::fs::read(temp.path().join(link)).unwrap(), b"previous");
            assert_ne!(std::fs::read(&path).unwrap(), b"previous");
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let entries = std::fs::read_dir(temp.path().join("fido2")).unwrap();
        assert_eq!(entries.count(), 2, "no temporary file stays");
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_save_keeps_the_entries() {
        let temp = tempfile::tempdir().unwrap();
        let storage = storage_with_gpg(temp.path(), "exit 2");

        assert!(
            storage
                .save_pin_state(&soft_fido2::PinState::new())
                .is_err()
        );

        assert_eq!(
            std::fs::read(storage.get_config_path()).unwrap(),
            b"previous"
        );
        let entries = std::fs::read_dir(temp.path().join("fido2")).unwrap();
        assert_eq!(entries.count(), 2, "no temporary file stays");
    }

    #[test]
    fn an_entry_that_cannot_be_read_is_not_a_missing_one() {
        for (entry, needed) in [
            (PIN_CONFIG_ENTRY, true),
            // Only with a PIN.
            (PIN_RETRIES_ENTRY, false),
            (LEGACY_PIN_RETRIES_ENTRY, false),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let storage = PassPinStorage::new_with_sync(
                temp.path().to_path_buf(),
                PathBuf::from("fido2"),
                GpgBackend::GnupgBin,
                PassGitSync::new(temp.path().to_path_buf(), false, false),
            );
            assert!(
                !storage.load_pin_state().unwrap().is_pin_set(),
                "first start"
            );

            create_secure_dir_all(temp.path().join("fido2")).unwrap();
            let path = temp.path().join(format!("fido2/{entry}.gpg"));
            std::os::unix::fs::symlink(temp.path().join("not-mounted"), &path).unwrap();
            assert_eq!(storage.load_pin_state().is_err(), needed, "{entry}");
            assert!(storage.load_retries(true).is_err() || needed, "{entry}");
        }
    }
}
