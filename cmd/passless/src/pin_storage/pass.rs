//! Pass (password-store) PIN storage

use crate::pin_storage::{
    PinStorage, SerializablePinConfig, SerializablePinRetries, SerializablePinState, read_stored,
};
use crate::storage::pass::sync::PassGitSync;
use crate::storage::pass::{GpgBackend, encrypt_with_gnupg_binary, gpg_id};
use crate::util::create_secure_dir_all;

use passless_core::error::{Error, Result};

use std::path::{Path, PathBuf};
use std::sync::RwLock;

use log::{debug, error, info, warn};
use prs_lib::Ciphertext;
use prs_lib::crypto::IsContext;
use zeroize::{Zeroize, Zeroizing};

const PIN_CONFIG_ENTRY: &str = "pin_state";
const PIN_RETRIES_ENTRY: &str = "pin_retries.local";
const LEGACY_PIN_RETRIES_ENTRY: &str = "pin_retries";

/// Tracked state for conflict detection
#[derive(Debug, Clone)]
struct SyncedConfig {
    version: u64,
    #[allow(dead_code)]
    modified_at: Option<u64>,
    pin_hash: Option<Vec<u8>>,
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
    /// Last known config state for change detection (for git sync optimization)
    last_config: RwLock<Option<SerializablePinConfig>>,
    /// Last synced config state for conflict detection
    last_synced: RwLock<Option<SyncedConfig>>,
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
            last_config: RwLock::new(None),
            last_synced: RwLock::new(None),
            availability_epoch: RwLock::new(None),
        };
        storage
            .sync
            .ensure_local_only_path(&storage.get_retries_path());
        storage
    }

    /// Reject access before consulting a cached PIN configuration. The
    /// coordinator also observes changes from credential and Git operations.
    fn check_availability(&self) -> std::result::Result<(), soft_fido2::StatusCode> {
        if !self.sync.is_managed() {
            return Ok(());
        }
        let epoch = self.sync.availability_epoch();
        let mut previous = self
            .availability_epoch
            .write()
            .map_err(|_| soft_fido2::StatusCode::Other)?;
        if epoch.as_ref().ok().copied() != *previous || epoch.is_err() {
            if let Some(mut config) = self
                .last_config
                .write()
                .map_err(|_| soft_fido2::StatusCode::Other)?
                .take()
            {
                config.pin_hash.zeroize();
            }
            if let Some(mut config) = self
                .last_synced
                .write()
                .map_err(|_| soft_fido2::StatusCode::Other)?
                .take()
            {
                config.pin_hash.zeroize();
            }
            *previous = None;
            let current = epoch.map_err(|_| soft_fido2::StatusCode::Other)?;
            // A missing recipient policy must not look like a fresh PIN store.
            gpg_id::find_nearest_gpg_id_for_dir(
                &self.store_path,
                &self.store_path.join(&self.fido2_path),
            )
            .map_err(|_| soft_fido2::StatusCode::Other)?
            .ok_or(soft_fido2::StatusCode::Other)?;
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

    fn load_config(&self) -> std::result::Result<SerializablePinConfig, soft_fido2::StatusCode> {
        self.check_availability()?;
        debug!("Loading PIN config from pass store");

        let path = self.get_config_path();

        let Some(encrypted_data) = read_stored(&path)? else {
            debug!("PIN config entry does not exist, returning default state");
            return Ok(SerializablePinConfig::default());
        };

        let mut context = self.create_crypto_context().map_err(|e| {
            warn!("Failed to create crypto context: {:?}", e);
            soft_fido2::StatusCode::Other
        })?;

        let ciphertext = Ciphertext::from(encrypted_data.to_vec());
        let plaintext = context.decrypt(ciphertext).map_err(|e| {
            error!("Failed to decrypt PIN config: {:?}", e);
            soft_fido2::StatusCode::Other
        })?;

        SerializablePinConfig::from_json_bytes(plaintext.unsecure_ref()).map_err(|e| {
            error!("Failed to parse PIN config: {:?}", e);
            soft_fido2::StatusCode::InvalidParameter
        })
    }

    fn load_retries(&self) -> std::result::Result<SerializablePinRetries, soft_fido2::StatusCode> {
        self.check_availability()?;
        debug!("Loading PIN retries from pass store");

        let encrypted_data = if let Some(data) = read_stored(&self.get_retries_path())? {
            data
        } else if let Some(data) = read_stored(&self.get_legacy_retries_path())? {
            debug!("Loading legacy PIN retries; next save will migrate them to local-only storage");
            data
        } else {
            debug!("PIN retries entry does not exist, returning default state");
            return Ok(SerializablePinRetries::default());
        };

        let mut context = self.create_crypto_context().map_err(|e| {
            warn!("Failed to create crypto context: {:?}", e);
            soft_fido2::StatusCode::Other
        })?;

        let ciphertext = Ciphertext::from(encrypted_data.to_vec());
        let plaintext = context.decrypt(ciphertext).map_err(|e| {
            error!("Failed to decrypt PIN retries: {:?}", e);
            soft_fido2::StatusCode::Other
        })?;

        SerializablePinRetries::from_json_bytes(plaintext.unsecure_ref()).map_err(|e| {
            error!("Failed to parse PIN retries: {:?}", e);
            soft_fido2::StatusCode::InvalidParameter
        })
    }

    /// Encrypt an entry and replace its file as a whole, as passkeys are.
    fn write_entry(
        &self,
        path: &Path,
        bytes: Vec<u8>,
    ) -> std::result::Result<(), soft_fido2::StatusCode> {
        let bytes = Zeroizing::new(bytes);
        let recipients =
            gpg_id::resolve_recipients_for_target(&self.store_path, path).map_err(|e| {
                warn!("Failed to load GPG recipients: {:?}", e);
                soft_fido2::StatusCode::Other
            })?;

        if let Some(parent) = path.parent() {
            create_secure_dir_all(parent).map_err(|e| {
                warn!("Failed to create directory: {}", e);
                soft_fido2::StatusCode::Other
            })?;
        }

        encrypt_with_gnupg_binary(&self.gpg_binary, &recipients, &bytes, path).map_err(|e| {
            warn!("Failed to write {}: {e}", path.display());
            soft_fido2::StatusCode::Other
        })
    }

    fn save_config(
        &self,
        config: &SerializablePinConfig,
    ) -> std::result::Result<(), soft_fido2::StatusCode> {
        self.check_availability()?;
        debug!("Saving PIN config to pass store");
        self.sync.prepare_if_needed();
        self.check_availability()?;

        self.write_entry(&self.get_config_path(), config.to_json_bytes()?)?;

        self.sync.mark_dirty("Update Passless PIN configuration.");

        *self.last_config.write().map_err(|e| {
            warn!("Failed to acquire config lock: {:?}", e);
            soft_fido2::StatusCode::Other
        })? = Some(config.clone());
        debug!("PIN config saved successfully; Git finalization deferred to operation end");
        Ok(())
    }

    fn save_retries(
        &self,
        retries: &SerializablePinRetries,
    ) -> std::result::Result<(), soft_fido2::StatusCode> {
        self.check_availability()?;
        debug!("Saving PIN retries to pass store (local only, no sync)");

        self.write_entry(&self.get_retries_path(), retries.to_json_bytes()?)?;

        debug!("PIN retries saved successfully (no git sync)");
        Ok(())
    }

    fn config_changed(&self, new_config: &SerializablePinConfig) -> bool {
        let last = match self.last_config.read() {
            Ok(l) => l,
            Err(_) => return true,
        };
        match last.as_ref() {
            Some(old) => {
                old.pin_hash != new_config.pin_hash
                    || old.min_pin_length != new_config.min_pin_length
                    || old.force_pin_change != new_config.force_pin_change
                    || old.credential_wrapping_generation
                        != new_config.credential_wrapping_generation
            }
            None => true,
        }
    }

    /// Check for conflict between local changes and remote config
    /// Returns Some(resolved_config) if conflict was resolved, None if no conflict
    fn check_and_resolve_conflict(
        &self,
        local_config: &SerializablePinConfig,
    ) -> std::result::Result<Option<SerializablePinConfig>, soft_fido2::StatusCode> {
        let last_synced = match self.last_synced.read() {
            Ok(l) => l.clone(),
            Err(_) => return Ok(None),
        };

        let Some(synced) = last_synced else {
            debug!("No previous synced state, no conflict check needed");
            return Ok(None);
        };

        self.sync.prepare_if_needed();

        // Load remote config after pull
        let remote_config = self.load_config()?;

        // Check if remote changed since we last synced
        let remote_changed =
            remote_config.version != synced.version || remote_config.pin_hash != synced.pin_hash;

        if !remote_changed {
            debug!("Remote config unchanged since last sync, no conflict");
            return Ok(None);
        }

        // Check if local changed since we last synced
        let local_changed =
            local_config.version != synced.version || local_config.pin_hash != synced.pin_hash;

        if !local_changed {
            debug!("Remote changed but local unchanged, using remote config");
            return Ok(Some(remote_config));
        }

        // Both changed - conflict detected
        warn!("PIN config conflict detected: both local and remote changed since last sync");
        warn!(
            "Local: version={}, modified_at={:?}",
            local_config.version, local_config.modified_at
        );
        warn!(
            "Remote: version={}, modified_at={:?}",
            remote_config.version, remote_config.modified_at
        );

        // Timestamp-based resolution: newer wins
        let local_time = local_config.modified_at.unwrap_or(0);
        let remote_time = remote_config.modified_at.unwrap_or(0);

        if remote_time > local_time {
            info!(
                "Conflict resolved: remote config is newer ({} > {}), using remote",
                remote_time, local_time
            );
            return Ok(Some(remote_config));
        } else if local_time > remote_time {
            info!(
                "Conflict resolved: local config is newer ({} > {}), keeping local",
                local_time, remote_time
            );
            return Ok(None);
        }

        // Same timestamp or both missing - use version as tie-breaker
        if remote_config.version > local_config.version {
            info!(
                "Conflict resolved: remote has higher version ({} > {})",
                remote_config.version, local_config.version
            );
            return Ok(Some(remote_config));
        }

        info!(
            "Conflict resolved: local has higher or equal version ({} >= {})",
            local_config.version, remote_config.version
        );
        Ok(None)
    }
}

impl PinStorage for PassPinStorage {
    fn cleanup_cache(&self) {
        let _ = self.check_availability();
    }

    fn is_pin_configured(&self) -> std::result::Result<bool, soft_fido2::StatusCode> {
        self.check_availability()?;
        let cached = self.last_config.read().map_err(|e| {
            warn!("Failed to acquire config lock: {:?}", e);
            soft_fido2::StatusCode::Other
        })?;

        if let Some(config) = cached.as_ref() {
            return Ok(config.is_pin_set());
        }
        drop(cached);

        Ok(self.load_pin_state()?.pin_hash.is_some())
    }

    fn load_pin_state(&self) -> std::result::Result<soft_fido2::PinState, soft_fido2::StatusCode> {
        self.check_availability()?;
        self.sync.prepare_if_needed();

        let config = self.load_config()?;
        let retries = self.load_retries()?;

        // Track synced state for conflict detection
        *self.last_synced.write().map_err(|e| {
            warn!("Failed to acquire synced lock: {:?}", e);
            soft_fido2::StatusCode::Other
        })? = Some(SyncedConfig {
            version: config.version,
            modified_at: config.modified_at,
            pin_hash: config.pin_hash.clone(),
        });

        *self.last_config.write().map_err(|e| {
            warn!("Failed to acquire config lock: {:?}", e);
            soft_fido2::StatusCode::Other
        })? = Some(config.clone());

        let state = SerializablePinState::from_parts(&config, &retries);
        Ok(state.into())
    }

    fn save_pin_state(
        &self,
        state: &soft_fido2::PinState,
    ) -> std::result::Result<(), soft_fido2::StatusCode> {
        self.check_availability()?;
        let new_config = SerializablePinConfig::from(state);
        let new_retries = SerializablePinRetries::from(state);

        if state.is_pin_set() {
            info!(
                "Saving PIN state (PIN is set, {} retries remaining)",
                state.retries
            );
        } else {
            info!("Saving PIN state (no PIN set)");
        }

        if self.config_changed(&new_config) {
            debug!("PIN config changed, checking for conflicts...");

            // Check for conflicts with remote
            match self.check_and_resolve_conflict(&new_config)? {
                Some(resolved_config) => {
                    warn!("Conflict resolved by using remote config, updating local state");
                    // Use resolved config from remote, but update retries locally
                    let resolved_state =
                        SerializablePinState::from_parts(&resolved_config, &new_retries);
                    let _resolved_pin_state: soft_fido2::PinState = resolved_state.into();

                    // Update our tracked state
                    *self.last_synced.write().map_err(|e| {
                        warn!("Failed to acquire synced lock: {:?}", e);
                        soft_fido2::StatusCode::Other
                    })? = Some(SyncedConfig {
                        version: resolved_config.version,
                        modified_at: resolved_config.modified_at,
                        pin_hash: resolved_config.pin_hash.clone(),
                    });

                    *self.last_config.write().map_err(|e| {
                        warn!("Failed to acquire config lock: {:?}", e);
                        soft_fido2::StatusCode::Other
                    })? = Some(resolved_config);

                    // Save retries locally (no sync)
                    self.save_retries(&new_retries)?;

                    // Return error to indicate the operation should be retried with updated state
                    return Err(soft_fido2::StatusCode::Other);
                }
                None => {
                    debug!("No conflict, proceeding with save");
                }
            }

            debug!("Saving PIN config and syncing");
            self.save_config(&new_config)?;

            // Update synced state after successful save
            *self.last_synced.write().map_err(|e| {
                warn!("Failed to acquire synced lock: {:?}", e);
                soft_fido2::StatusCode::Other
            })? = Some(SyncedConfig {
                version: new_config.version,
                modified_at: new_config.modified_at,
                pin_hash: new_config.pin_hash.clone(),
            });
        } else {
            debug!("PIN config unchanged, skipping save");
        }

        self.save_retries(&new_retries)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        *storage.last_config.write().unwrap() = Some(config());
        assert!(storage.is_pin_configured().unwrap());

        std::fs::create_dir(root.join(".coffin")).unwrap();
        std::fs::write(&marker, "archive").unwrap();
        storage.cleanup_cache();
        assert!(storage.last_config.read().unwrap().is_none());
        assert!(storage.is_pin_configured().is_err());
        assert!(storage.load_pin_state().is_err());
        assert!(
            storage
                .save_pin_state(&soft_fido2::PinState::new())
                .is_err()
        );
        assert!(!root.join("fido2").exists());

        std::fs::remove_file(marker).unwrap();
        std::fs::remove_dir(root.join(".coffin")).unwrap();
        assert!(!storage.is_pin_configured().unwrap());
    }

    #[test]
    fn cached_pin_configuration_avoids_storage_load() {
        let temp = tempfile::tempdir().unwrap();
        let sync = PassGitSync::new(temp.path().to_path_buf(), false, false);
        let storage = PassPinStorage::new_with_sync(
            temp.path().to_path_buf(),
            PathBuf::from("fido2"),
            GpgBackend::GnupgBin,
            sync,
        );

        *storage.last_config.write().unwrap() = Some(config());

        assert!(storage.is_pin_configured().unwrap());

        storage
            .last_config
            .write()
            .unwrap()
            .as_mut()
            .unwrap()
            .pin_hash = None;

        assert!(!storage.is_pin_configured().unwrap());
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

        *storage.last_config.write().unwrap() = Some(config());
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
        use crate::storage::pass::tests::{FAKE_GPG_WRITES_OUTPUT, write_fake_gpg};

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
        for entry in [
            PIN_CONFIG_ENTRY,
            PIN_RETRIES_ENTRY,
            LEGACY_PIN_RETRIES_ENTRY,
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
            assert!(storage.load_pin_state().is_err(), "{entry}");
        }
    }
}
