use crate::notification::{interaction_mode_is_automatic, show_info_notification};
use crate::storage::index::load_credential_paths;
use crate::storage::pass::availability::AvailabilityPolicy;
use crate::storage::pass::sync::PassGitSync;
use crate::storage::pass::{
    GpgBackend, PassStorageAdapter as InnerPassStorageAdapter, TEMP_FILE_EXCLUDE_PATTERN,
};
use crate::storage::{CredentialFilter, CredentialStorage, OtherCopies, RelyingPartyMetadata};
#[cfg(feature = "sync")]
use crate::storage::{Stamp, SyncReader, pass::reader::PassReader};
use git2::{Oid, Repository};
use log::{debug, warn};
use passless_core::error::Result;
use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RepositoryGeneration {
    head: Option<Oid>,
    credential_tree_stamp: u64,
}

/// Pass storage wrapper that keeps the in-memory credential index coherent with
/// repository changes performed by another process while Passless is running.
///
/// The underlying pass adapter builds its index once during construction and
/// updates it for writes performed through that adapter. External `git pull`,
/// checkout, or direct credential-file changes bypass those update hooks. This
/// wrapper tracks the Git HEAD plus a cheap metadata fingerprint of `fido2/*.gpg`
/// files and recreates the underlying adapter whenever either changes.
/// Recreating the adapter rescans credential paths without decrypting them and
/// clears the decrypted credential cache, preventing stale file contents from
/// surviving an external update.
pub struct PassStorageAdapter {
    inner: InnerPassStorageAdapter,
    store_path: PathBuf,
    path: PathBuf,
    gpg_backend: GpgBackend,
    /// The repository state that the index was built from, or `None` while no index is loaded.
    indexed_generation: Option<RepositoryGeneration>,
    sync: PassGitSync,
    availability_epoch: Option<u64>,
    /// Set after the user was told the store is unavailable, until it is usable again.
    unavailable_notified: bool,
    /// Set after a failed index refresh was logged at warn level, until one succeeds.
    refresh_failure_logged: bool,
    /// Avoid repeating the human-mode notification while the same conflict persists.
    conflict_notified: bool,
}

impl PassStorageAdapter {
    #[allow(dead_code)]
    pub fn new_with_options(
        store_path: PathBuf,
        path: PathBuf,
        gpg_backend: GpgBackend,
        allow_create_without_prompt: bool,
    ) -> Result<Self> {
        Self::new_with_options_and_git_sync(
            store_path,
            path,
            gpg_backend,
            allow_create_without_prompt,
            true,
            true,
        )
    }

    pub fn new_with_options_and_git_sync(
        store_path: PathBuf,
        path: PathBuf,
        gpg_backend: GpgBackend,
        allow_create_without_prompt: bool,
        git_sync: bool,
        git_auto_push: bool,
    ) -> Result<Self> {
        Self::new_with_availability(
            store_path,
            path,
            gpg_backend,
            allow_create_without_prompt,
            git_sync,
            git_auto_push,
            AvailabilityPolicy::Standard,
        )
    }

    pub fn new_with_availability(
        store_path: PathBuf,
        path: PathBuf,
        gpg_backend: GpgBackend,
        allow_create_without_prompt: bool,
        git_sync: bool,
        git_auto_push: bool,
        policy: AvailabilityPolicy,
    ) -> Result<Self> {
        if policy != AvailabilityPolicy::Standard {
            let sync = PassGitSync::new_with_availability(
                store_path.clone(),
                git_sync,
                git_auto_push,
                policy,
            );
            let inner =
                InnerPassStorageAdapter::empty(store_path.clone(), path.clone(), gpg_backend);
            let mut adapter = Self {
                inner,
                store_path,
                path,
                gpg_backend,
                indexed_generation: None,
                sync,
                availability_epoch: None,
                unavailable_notified: false,
                refresh_failure_logged: false,
                conflict_notified: false,
            };
            adapter
                .sync
                .ensure_local_exclude_pattern(TEMP_FILE_EXCLUDE_PATTERN);
            if policy == AvailabilityPolicy::Coffin {
                // Even if an external close races with a Git operation, never
                // stage the encrypted archive into the credential repository.
                adapter.sync.ensure_local_exclude_pattern(".coffin/");
            }
            // Locked or unavailable stores must not prevent daemon startup.
            // Reopening is retried at the next operation or maintenance tick.
            if let Err(error) = adapter.refresh_availability() {
                debug!("Managed password store not ready at startup: {error}");
            }
            return Ok(adapter);
        }

        let inner = InnerPassStorageAdapter::new_with_options(
            store_path.clone(),
            path.clone(),
            gpg_backend,
            allow_create_without_prompt,
        )?;
        let indexed_generation = Some(repository_generation(&store_path, &path));
        let sync = PassGitSync::new(store_path.clone(), git_sync, git_auto_push);

        let mut adapter = Self {
            inner,
            store_path,
            path,
            gpg_backend,
            indexed_generation,
            sync,
            availability_epoch: Some(0),
            unavailable_notified: false,
            refresh_failure_logged: false,
            conflict_notified: false,
        };

        // Never let a Git-sync `git add .` stage a temporary file a crash left behind.
        adapter
            .sync
            .ensure_local_exclude_pattern(TEMP_FILE_EXCLUDE_PATTERN);
        adapter.sync.prepare_startup();
        let generation = repository_generation(&adapter.store_path, &adapter.path);
        if adapter.indexed_generation != Some(generation) {
            adapter.reload_from_repository(generation)?;
        }

        Ok(adapter)
    }

    pub fn sync_handle(&self) -> PassGitSync {
        self.sync.clone()
    }

    /// Drop the credential index, iteration state and decrypted cache.
    fn drop_loaded_state(&mut self) {
        self.indexed_generation = None;
        self.inner = InnerPassStorageAdapter::empty(
            self.store_path.clone(),
            self.path.clone(),
            self.gpg_backend,
        );
    }

    fn invalidate_managed_state(&mut self) {
        if self.availability_epoch.take().is_some() {
            self.drop_loaded_state();
        }
    }

    /// Availability check for operations a user is waiting on. Unlike the
    /// maintenance path, tell the user once per closed period why it failed.
    fn require_available(&mut self) -> soft_fido2::Result<()> {
        match self.refresh_availability() {
            Ok(()) => {
                self.unavailable_notified = false;
                Ok(())
            }
            Err(error) => {
                if !self.unavailable_notified {
                    self.unavailable_notified = true;
                    warn!("Refusing credential access: {error}");
                    notify_store_unavailable(&self.store_path);
                }
                Err(soft_fido2::Error::from(error))
            }
        }
    }

    fn refresh_availability(&mut self) -> Result<()> {
        if !self.sync.is_managed() {
            return Ok(());
        }
        let epoch = match self.sync.availability_epoch() {
            Ok(epoch) => epoch,
            Err(error) => {
                self.invalidate_managed_state();
                return Err(error);
            }
        };
        if self.availability_epoch == Some(epoch) {
            return Ok(());
        }

        self.invalidate_managed_state();
        // Pull before indexing a reopened store. Never run the initialization
        // flow for an externally managed store.
        self.sync.prepare_startup();
        let inner = InnerPassStorageAdapter::open_existing(
            self.store_path.clone(),
            self.path.clone(),
            self.gpg_backend,
        )?;
        let generation = repository_generation(&self.store_path, &self.path);
        if self.sync.availability_epoch()? != epoch {
            return Err(passless_core::error::Error::Storage(
                "Password store changed while reopening".into(),
            ));
        }
        self.inner = inner;
        self.indexed_generation = Some(generation);
        self.availability_epoch = Some(epoch);
        Ok(())
    }

    fn metadata_available(&self) -> bool {
        !self.sync.is_managed()
            || self
                .sync
                .availability_epoch()
                .is_ok_and(|epoch| self.availability_epoch == Some(epoch))
    }

    fn reload_from_repository(&mut self, generation: RepositoryGeneration) -> Result<()> {
        debug!(
            "Reloading pass credential index after repository change: {:?} -> {:?}",
            self.indexed_generation, generation
        );

        // Initialization only runs at startup. A store that loses its recipient
        // policy later (for example a closed pass-tomb) must not prompt again on
        // every maintenance tick.
        self.inner = InnerPassStorageAdapter::open_existing(
            self.store_path.clone(),
            self.path.clone(),
            self.gpg_backend,
        )?;
        // The constructor may pull newer remote state, so sample again after it returns.
        self.indexed_generation = Some(repository_generation(&self.store_path, &self.path));
        Ok(())
    }

    /// Notify once while an unresolved Git merge conflict is present. This is informational:
    /// authentication continues against the local working copy and no side is selected.
    fn notify_sync_conflict(&mut self) {
        if !self.sync.has_conflicts() {
            self.conflict_notified = false;
            return;
        }
        if self.conflict_notified {
            return;
        }
        self.conflict_notified = true;

        // Automatic mode has no human to notify. Invalid configuration is also left to the
        // existing interaction-mode error handling rather than opening an unexpected prompt.
        if interaction_mode_is_automatic() != Ok(false) {
            return;
        }
        let body = "Changes to the same password-store file were made on multiple devices. Resolve the Git conflict in your password store; Passless will keep using the local copy and will retry synchronization after the conflict is resolved.";
        if let Err(error) = show_info_notification("Password store sync conflict", body) {
            warn!("Failed to show password-store conflict notification: {error}");
        }
    }

    /// Before a read: pull (see [`PassGitSync::prepare_for_read`]), then reload the index when
    /// the repository changed.
    fn prepare_for_read(&mut self) -> Result<()> {
        self.refresh_availability()?;
        self.sync.prepare_for_read();
        self.notify_sync_conflict();
        self.refresh_if_repository_changed()
    }

    fn refresh_if_repository_changed(&mut self) -> Result<()> {
        self.refresh_availability()?;
        let generation = repository_generation(&self.store_path, &self.path);
        if self.indexed_generation != Some(generation)
            && let Err(error) = self.reload_from_repository(generation)
        {
            // Never keep serving cached credentials from a store that vanished.
            if self.sync.is_managed() {
                self.invalidate_managed_state();
            } else {
                self.drop_loaded_state();
            }
            return Err(error);
        }
        Ok(())
    }

    fn prepare_for_access(&mut self) -> Result<()> {
        self.refresh_availability()?;
        self.sync.prepare_if_needed();
        self.notify_sync_conflict();
        self.refresh_if_repository_changed()
    }

    fn record_current_generation(&mut self) {
        if !self.metadata_available() {
            self.invalidate_managed_state();
            return;
        }
        self.indexed_generation = Some(repository_generation(&self.store_path, &self.path));
    }

    /// After an operation: its own commit only moved HEAD, so the index is still current. Changed
    /// credential files are different: this operation pulled them without reading a credential (for
    /// the PIN state, say). They stay unrecorded, so that the next access reloads the index.
    fn record_finished_operation(&mut self) {
        if !self.metadata_available() {
            self.invalidate_managed_state();
            return;
        }
        let generation = repository_generation(&self.store_path, &self.path);
        if self.indexed_generation.is_some_and(|indexed| {
            indexed.credential_tree_stamp == generation.credential_tree_stamp
        }) {
            self.indexed_generation = Some(generation);
        }
    }

    fn finish_read<T>(&mut self, result: soft_fido2::Result<T>) -> soft_fido2::Result<T> {
        if self.sync.is_managed() && !self.metadata_available() {
            self.invalidate_managed_state();
            return Err(soft_fido2::Error::Other);
        }
        result
    }

    fn current_credential_count(&self) -> usize {
        if !self.metadata_available() {
            return 0;
        }
        self.sync.prepare_if_needed();
        let generation = repository_generation(&self.store_path, &self.path);
        if !self.metadata_available() {
            return 0;
        }
        if self.indexed_generation == Some(generation) {
            return self.inner.count_credentials();
        }

        load_credential_paths(&self.store_path.join(&self.path), "gpg")
            .map(|indexes| indexes.id.len())
            .unwrap_or_else(|error| {
                warn!(
                    "Failed to count credentials from changed repository state: {}",
                    error
                );
                if self.sync.is_managed() {
                    0
                } else {
                    self.inner.count_credentials()
                }
            })
    }

    /// The RP's credential count after the cheap refresh check (Git HEAD and a metadata
    /// fingerprint): from the inner index when the repository is unchanged, else from a rescan of
    /// the paths. Neither decrypts anything. `None` when the changed tree cannot be scanned, so
    /// the prompt omits the count rather than showing a stale one.
    // Read by the agent registration path only.
    #[cfg_attr(not(feature = "agent"), allow(dead_code))]
    fn current_count_for_rp(&self, rp_id: &str) -> Option<usize> {
        if !self.metadata_available() {
            return None;
        }
        let generation = repository_generation(&self.store_path, &self.path);
        if self.indexed_generation == Some(generation) {
            return self.inner.count_for_rp(rp_id);
        }
        match load_credential_paths(&self.store_path.join(&self.path), "gpg") {
            Ok(indexes) => indexes.known_count_for_rp(rp_id),
            Err(error) => {
                warn!(
                    "Failed to count credentials from changed repository state: {}",
                    error
                );
                None
            }
        }
    }
}

impl CredentialStorage for PassStorageAdapter {
    fn read_first(
        &mut self,
        filter: CredentialFilter,
    ) -> soft_fido2::Result<soft_fido2::Credential> {
        self.require_available()?;
        self.prepare_for_read().map_err(soft_fido2::Error::from)?;
        let result = self.inner.read_first(filter);
        self.finish_read(result)
    }

    fn read_next(&mut self) -> soft_fido2::Result<soft_fido2::Credential> {
        // Keep an in-progress iteration stable. The next read_first call will
        // reconcile any repository change that happened during this iteration.
        self.require_available()?;
        let result = self.inner.read_next();
        self.finish_read(result)
    }

    fn read(&mut self, id: &[u8]) -> soft_fido2::Result<soft_fido2::Credential> {
        self.require_available()?;
        self.prepare_for_read().map_err(soft_fido2::Error::from)?;
        let result = self.inner.read(id);
        self.finish_read(result)
    }

    fn write(&mut self, cred: soft_fido2::CredentialRef) -> soft_fido2::Result<()> {
        self.require_available()?;
        // The guard ends the implicit operation on every exit, a panic included.
        let implicit = self.sync.implicit_operation();
        if let Err(error) = self.prepare_for_access() {
            return Err(soft_fido2::Error::from(error));
        }

        let result = self.inner.write(cred);
        if result.is_ok() {
            self.sync.mark_dirty("Update Passless credential state.");
            self.record_current_generation();
        }
        if implicit.is_some() {
            drop(implicit);
            self.record_current_generation();
        }
        result
    }

    fn delete(&mut self, id: &[u8]) -> soft_fido2::Result<()> {
        self.require_available()?;
        let implicit = self.sync.implicit_operation();
        if let Err(error) = self.prepare_for_access() {
            return Err(soft_fido2::Error::from(error));
        }

        let result = self.inner.delete(id);
        if result.is_ok() {
            self.sync.mark_dirty("Update Passless credential state.");
            self.record_current_generation();
        }
        if implicit.is_some() {
            drop(implicit);
            self.record_current_generation();
        }
        result
    }

    fn begin_operation(&mut self) -> soft_fido2::Result<()> {
        self.require_available()?;
        self.sync.begin_operation();
        Ok(())
    }

    fn end_operation(&mut self) -> soft_fido2::Result<()> {
        self.sync.end_operation();
        self.record_finished_operation();
        Ok(())
    }

    fn list_relying_parties(&mut self) -> soft_fido2::Result<Vec<RelyingPartyMetadata>> {
        self.require_available()?;
        self.prepare_for_read().map_err(soft_fido2::Error::from)?;
        let result = self.inner.list_relying_parties();
        self.finish_read(result)
    }

    fn count_credentials(&self) -> usize {
        self.current_credential_count()
    }

    fn count_for_rp(&self, rp_id: &str) -> Option<usize> {
        self.current_count_for_rp(rp_id)
    }

    fn write_blocked(&self, rp_id: Option<&str>) -> Option<String> {
        self.inner.write_blocked(rp_id)
    }

    fn indexed_credentials(&self) -> Option<Vec<(String, Vec<u8>)>> {
        if !self.metadata_available() {
            return None;
        }
        let generation = repository_generation(&self.store_path, &self.path);
        if self.indexed_generation == Some(generation) {
            return self.inner.indexed_credentials();
        }
        match load_credential_paths(&self.store_path.join(&self.path), "gpg") {
            Ok(indexes) => Some(indexes.credentials()),
            Err(error) => {
                warn!(
                    "Failed to list credentials from changed repository state: {}",
                    error
                );
                None
            }
        }
    }

    fn other_copies(&self, _rp_id: &str) -> OtherCopies {
        OtherCopies {
            git: self.sync.copies(),
            ..OtherCopies::default()
        }
    }

    fn unlisted_sites(&mut self) -> Vec<String> {
        self.inner.unlisted_sites()
    }

    fn disable_user_verification(&self) -> bool {
        self.inner.disable_user_verification()
    }

    #[cfg(feature = "sync")]
    fn sync_reader(&self) -> Option<Box<dyn SyncReader>> {
        Some(Box::new(PassReader::new(
            self.store_path.clone(),
            &self.path,
            self.sync.policy(),
        )))
    }

    #[cfg(feature = "sync")]
    fn keep_written(&mut self, credential: &soft_fido2::CredentialRef) {
        // Not in a store that was closed right after the write.
        if self.availability_epoch.is_some() {
            self.inner.keep_written(credential);
        }
    }

    #[cfg(feature = "sync")]
    fn take_written(&mut self, id: &[u8]) -> Option<(soft_fido2::Credential, Stamp)> {
        self.inner.take_written(id)
    }

    fn cleanup_expired_cache(&mut self) {
        match self.refresh_if_repository_changed() {
            Ok(()) => self.refresh_failure_logged = false,
            Err(error) => {
                if self.sync.is_managed() && self.availability_epoch.is_none() {
                    debug!("Managed password store not ready during maintenance: {error}");
                    return;
                }
                // Maintenance retries every few seconds: warn once per failure period.
                if self.refresh_failure_logged {
                    debug!("Failed to refresh pass credential index: {error}");
                } else {
                    self.refresh_failure_logged = true;
                    warn!(
                        "Failed to refresh pass credential index after repository change: {}",
                        error
                    );
                }
            }
        }
        self.inner.cleanup_expired_cache();
    }
}

fn notify_store_unavailable(store_path: &Path) {
    // Unit tests exercise closed stores without a desktop session.
    if cfg!(test) {
        return;
    }
    let message = format!(
        "Passless cannot use the password store at:\n{}\n\nIt is closed or unavailable. \
         Open it (for example with `pass open`) and try again.",
        store_path.display()
    );
    if let Err(error) = show_info_notification("Password Store Unavailable", &message) {
        debug!("{error}");
    }
}

fn repository_generation(store_path: &Path, credential_path: &Path) -> RepositoryGeneration {
    RepositoryGeneration {
        head: repository_head(store_path),
        credential_tree_stamp: credential_tree_stamp(&store_path.join(credential_path)),
    }
}

fn repository_head(store_path: &Path) -> Option<Oid> {
    let repository = Repository::open(store_path)
        .or_else(|_| Repository::discover(store_path))
        .ok()?;
    repository.head().ok()?.target()
}

fn credential_tree_stamp(root: &Path) -> u64 {
    let mut files = Vec::new();
    let Ok(rp_entries) = fs::read_dir(root) else {
        return 0;
    };

    for rp_entry in rp_entries.flatten() {
        let rp_path = rp_entry.path();
        if !rp_path.is_dir() {
            continue;
        }

        let Ok(credentials) = fs::read_dir(&rp_path) else {
            continue;
        };
        for credential in credentials.flatten() {
            let path = credential.path();
            if path.extension().and_then(|value| value.to_str()) == Some("gpg") {
                files.push(path);
            }
        }
    }

    files.sort();
    let mut hasher = DefaultHasher::new();
    for path in files {
        path.strip_prefix(root).unwrap_or(&path).hash(&mut hasher);
        if let Ok(metadata) = fs::metadata(&path) {
            metadata.len().hash(&mut hasher);
            if let Ok(modified) = metadata.modified()
                && let Ok(duration) = modified.duration_since(UNIX_EPOCH)
            {
                duration.as_nanos().hash(&mut hasher);
            }
        }
    }
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use git2::Signature;
    use std::fs;

    // This module is compiled in both the library and daemon test targets.
    // Keep the fixture local rather than depending on a daemon-only module.
    fn cached_test_credential() -> soft_fido2::Credential {
        use soft_fido2_ctap::{CredentialKey, SecBytes};

        soft_fido2::Credential {
            id: vec![0xaa; 32],
            rp: soft_fido2::RelyingParty {
                id: "example.com".to_string(),
                name: None,
            },
            user: soft_fido2::User {
                id: vec![1],
                name: None,
                display_name: None,
            },
            sign_count: 0,
            alg: -7,
            key: CredentialKey::software(SecBytes::from_slice(&[0x42; 32])),
            created: 1_700_000_000,
            discoverable: true,
            backup_state: soft_fido2::CredentialBackupState::NotEligible,
            extensions: soft_fido2::Extensions::default(),
        }
    }

    fn commit_file(repository: &Repository, relative_path: &Path, contents: &[u8]) -> Oid {
        let workdir = repository.workdir().unwrap();
        let path = workdir.join(relative_path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, contents).unwrap();

        let mut index = repository.index().unwrap();
        index.add_path(relative_path).unwrap();
        index.write().unwrap();
        let tree_id = index.write_tree().unwrap();
        let tree = repository.find_tree(tree_id).unwrap();
        let signature = Signature::now("Passless Test", "passless@example.invalid").unwrap();

        let parents = repository
            .head()
            .ok()
            .and_then(|head| head.target())
            .and_then(|oid| repository.find_commit(oid).ok())
            .into_iter()
            .collect::<Vec<_>>();
        let parent_refs = parents.iter().collect::<Vec<_>>();

        repository
            .commit(
                Some("HEAD"),
                &signature,
                &signature,
                "test commit",
                &tree,
                &parent_refs,
            )
            .unwrap()
    }

    #[test]
    fn coffin_starts_locked_and_recovers_without_git_or_initialization() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::create_dir(root.join(".coffin")).unwrap();
        let marker = root.join(".coffin/coffin.tar.gpg");
        fs::write(&marker, "archive").unwrap();

        let mut adapter = PassStorageAdapter::new_with_availability(
            root.to_path_buf(),
            PathBuf::from("fido2"),
            GpgBackend::GnupgBin,
            false,
            false,
            false,
            AvailabilityPolicy::Coffin,
        )
        .unwrap();
        assert!(adapter.availability_epoch.is_none());
        assert!(adapter.read(&[0xaa]).is_err());
        assert!(!root.join("fido2").exists());

        fs::write(root.join(".gpg-id"), "recipient").unwrap();
        fs::create_dir_all(root.join("fido2/example.com")).unwrap();
        let credential = cached_test_credential();
        let file = root
            .join("fido2/example.com")
            .join(format!("{}.gpg", hex::encode(&credential.id)));
        fs::write(file, "not gpg").unwrap();
        fs::remove_file(&marker).unwrap();
        fs::remove_dir(root.join(".coffin")).unwrap();
        adapter.cleanup_expired_cache();
        assert_eq!(adapter.count_for_rp("example.com"), Some(1));
        adapter.inner.seed_test_cache(credential.clone());
        assert_eq!(adapter.read(&credential.id).unwrap().id, credential.id);
        assert!(!adapter.inner.test_cache_is_empty());

        fs::create_dir(root.join(".coffin")).unwrap();
        fs::write(&marker, "archive").unwrap();
        assert!(adapter.read(&credential.id).is_err());
        assert!(adapter.read_next().is_err());
        assert!(adapter.inner.test_cache_is_empty());
        assert!(adapter.availability_epoch.is_none());
        assert_eq!(adapter.indexed_credentials(), None);

        fs::remove_file(&marker).unwrap();
        fs::remove_dir(root.join(".coffin")).unwrap();
        adapter.cleanup_expired_cache();
        assert_eq!(adapter.count_for_rp("example.com"), Some(1));
        assert!(adapter.inner.test_cache_is_empty());
    }

    // Exercise the real kernel mount table, not a mocked availability probe.
    // CI runs this separately with passwordless sudo on an ephemeral runner.
    #[test]
    #[ignore = "requires sudo mount/umount in an isolated CI runner"]
    fn mounted_bind_mount_lifecycle() {
        use std::process::Command;

        struct MountGuard(PathBuf);
        impl Drop for MountGuard {
            fn drop(&mut self) {
                let _ = Command::new("sudo")
                    .args(["-n", "umount"])
                    .arg(&self.0)
                    .status();
            }
        }
        let mount = |source: &Path, target: &Path| {
            assert!(
                Command::new("sudo")
                    .args(["-n", "mount", "--bind"])
                    .arg(source)
                    .arg(target)
                    .status()
                    .unwrap()
                    .success()
            );
            MountGuard(target.to_path_buf())
        };

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vault");
        let source = temp.path().join("backing");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&source).unwrap();
        // An underlying recipient policy must not make an unmounted tomb ready.
        fs::write(root.join(".gpg-id"), "underlying").unwrap();
        fs::write(source.join(".gpg-id"), "recipient").unwrap();
        let credential = cached_test_credential();
        let rp = source.join("fido2/example.com");
        fs::create_dir_all(&rp).unwrap();
        fs::write(
            rp.join(format!("{}.gpg", hex::encode(&credential.id))),
            "not gpg",
        )
        .unwrap();

        let mut adapter = PassStorageAdapter::new_with_availability(
            root.clone(),
            PathBuf::from("fido2"),
            GpgBackend::GnupgBin,
            false,
            false,
            false,
            AvailabilityPolicy::Mounted,
        )
        .unwrap();
        assert!(adapter.availability_epoch.is_none());
        assert!(adapter.read(&credential.id).is_err());
        assert!(!root.join("fido2").exists());

        let guard = mount(&source, &root);
        assert_eq!(
            AvailabilityPolicy::Tomb.probe(&root).unwrap(),
            crate::storage::pass::availability::Availability::Locked
        );
        adapter.cleanup_expired_cache();
        assert_eq!(adapter.count_for_rp("example.com"), Some(1));
        adapter.inner.seed_test_cache(credential.clone());
        assert_eq!(adapter.read(&credential.id).unwrap().id, credential.id);

        drop(guard);
        assert!(adapter.read(&credential.id).is_err());
        assert!(adapter.inner.test_cache_is_empty());
        assert!(adapter.availability_epoch.is_none());

        let _guard = mount(&source, &root);
        adapter.cleanup_expired_cache();
        assert_eq!(adapter.count_for_rp("example.com"), Some(1));
        assert!(adapter.inner.test_cache_is_empty());
    }

    #[test]
    fn standard_store_drops_cache_without_prompting_when_store_disappears() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::write(root.join(".gpg-id"), "recipient").unwrap();
        let credential = cached_test_credential();
        let rp = root.join("fido2/example.com");
        fs::create_dir_all(&rp).unwrap();
        fs::write(
            rp.join(format!("{}.gpg", hex::encode(&credential.id))),
            "not gpg",
        )
        .unwrap();
        let mut adapter = PassStorageAdapter::new_with_options_and_git_sync(
            root.to_path_buf(),
            PathBuf::from("fido2"),
            GpgBackend::GnupgBin,
            false,
            false,
            false,
        )
        .unwrap();
        adapter.inner.seed_test_cache(credential.clone());

        // A closed pass-tomb leaves an empty mount point behind.
        fs::remove_dir_all(root.join("fido2")).unwrap();
        fs::remove_file(root.join(".gpg-id")).unwrap();
        adapter.cleanup_expired_cache();
        adapter.cleanup_expired_cache();

        assert!(adapter.inner.test_cache_is_empty());
        assert!(adapter.read(&credential.id).is_err());
        assert!(!root.join(".gpg-id").exists());
        assert!(!root.join("fido2").exists());
    }

    #[test]
    fn standard_store_preserves_cache_hits_without_git() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::write(root.join(".gpg-id"), "recipient").unwrap();
        let credential = cached_test_credential();
        let rp = root.join("fido2/example.com");
        fs::create_dir_all(&rp).unwrap();
        fs::write(
            rp.join(format!("{}.gpg", hex::encode(&credential.id))),
            "not gpg",
        )
        .unwrap();
        // An unrelated .coffin directory must not affect ordinary stores.
        fs::create_dir(root.join(".coffin")).unwrap();
        let mut adapter = PassStorageAdapter::new_with_options_and_git_sync(
            root.to_path_buf(),
            PathBuf::from("fido2"),
            GpgBackend::GnupgBin,
            false,
            false,
            false,
        )
        .unwrap();
        adapter.inner.seed_test_cache(credential.clone());
        assert_eq!(adapter.read(&credential.id).unwrap().id, credential.id);
        assert_eq!(adapter.read(&credential.id).unwrap().id, credential.id);
        assert!(!adapter.inner.test_cache_is_empty());
        assert!(!root.join(".git").exists());
    }

    #[test]
    fn generation_changes_when_git_head_moves() {
        let temp = tempfile::tempdir().unwrap();
        let repository = Repository::init(temp.path()).unwrap();
        commit_file(&repository, Path::new("fido2/example.com/01.gpg"), b"first");
        let first = repository_generation(temp.path(), Path::new("fido2"));

        commit_file(
            &repository,
            Path::new("fido2/example.com/02.gpg"),
            b"second",
        );
        let second = repository_generation(temp.path(), Path::new("fido2"));

        assert_ne!(first.head, second.head);
        assert_ne!(first, second);
    }

    #[test]
    fn count_for_rp_refreshes_after_an_external_change_without_gpg() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        fs::write(
            temp.path().join(".gpg-id"),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
        )
        .unwrap();
        let unreadable = |path: &Path| {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"not gpg").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
        };
        unreadable(&temp.path().join("fido2/example.com/aa.gpg"));

        let adapter = PassStorageAdapter::new_with_options_and_git_sync(
            temp.path().to_path_buf(),
            PathBuf::from("fido2"),
            GpgBackend::GnupgBin,
            true,
            false,
            false,
        )
        .unwrap();
        assert_eq!(adapter.count_for_rp("example.com"), Some(1));

        // Another process adds a credential file: the refresh check sees it, still without GPG
        // (the files cannot even be read).
        unreadable(&temp.path().join("fido2/example.com/bb.gpg"));
        unreadable(&temp.path().join("fido2/example.org/cc.gpg"));
        assert_eq!(adapter.count_for_rp("example.com"), Some(2));
        assert_eq!(adapter.count_for_rp("example.org"), Some(1));
        assert_eq!(adapter.count_for_rp("example.net"), Some(0));

        let boxed: Box<dyn CredentialStorage> = Box::new(adapter);
        assert_eq!(boxed.count_for_rp("example.com"), Some(2));
    }

    /// A long-running process (the RAA container, the host daemon) must read what another clone
    /// pushed after it started: a new passkey, or a counter that its next signature must exceed.
    #[test]
    fn a_read_pulls_what_another_clone_pushed() {
        use crate::storage::GitCopies;
        use crate::storage::pass::sync::test_support;

        if !test_support::in_isolated_git_process(
            "storage::pass_refresh::tests::a_read_pulls_what_another_clone_pushed",
        ) {
            return;
        }

        let temp = tempfile::tempdir().unwrap();
        let (store_path, remote_path) = test_support::store_with_remote(temp.path());
        let other = test_support::clone_of(&remote_path, &temp.path().join("other"));
        let mut adapter = PassStorageAdapter::new_with_options_and_git_sync(
            store_path.clone(),
            PathBuf::from("fido2"),
            GpgBackend::GnupgBin,
            true,
            true,
            true,
        )
        .unwrap();
        assert_eq!(adapter.indexed_credentials(), Some(Vec::new()));
        assert_eq!(adapter.other_copies("example.com").git, GitCopies::Pushed);

        // Pushed after the adapter started (and pulled once). The file is not a real GPG
        // message, so the read itself fails; what matters is what it pulled and indexed.
        test_support::push_file(&other, "fido2/example.com/aa.gpg", b"not gpg");
        let _ = adapter.read(&[0xaa]);

        assert!(store_path.join("fido2/example.com/aa.gpg").exists());
        assert_eq!(
            adapter.indexed_credentials(),
            Some(vec![("example.com".to_string(), vec![0xaa])])
        );
    }

    /// The PIN state is read before the credentials, in an operation of its own (getPinToken). When
    /// that is what pulls, the next operation must still find a passkey that came with it.
    #[test]
    fn an_operation_that_only_pulls_does_not_hide_new_credentials() {
        use crate::storage::pass::sync::test_support;

        if !test_support::in_isolated_git_process(
            "storage::pass_refresh::tests::an_operation_that_only_pulls_does_not_hide_new_credentials",
        ) {
            return;
        }

        let temp = tempfile::tempdir().unwrap();
        let (store_path, remote_path) = test_support::store_with_remote(temp.path());
        let other = test_support::clone_of(&remote_path, &temp.path().join("other"));
        let mut adapter = PassStorageAdapter::new_with_options_and_git_sync(
            store_path.clone(),
            PathBuf::from("fido2"),
            GpgBackend::GnupgBin,
            true,
            true,
            true,
        )
        .unwrap();
        test_support::push_file(&other, "fido2/example.com/aa.gpg", b"not gpg");

        adapter.begin_operation().unwrap();
        adapter.sync_handle().prepare_if_needed();
        adapter.end_operation().unwrap();
        assert!(store_path.join("fido2/example.com/aa.gpg").exists());

        // Not a real GPG message, so the read fails; what matters is that it is indexed.
        adapter.begin_operation().unwrap();
        let _ = adapter.read(&[0xaa]);
        adapter.end_operation().unwrap();
        assert_eq!(
            adapter.inner.indexed_credentials(),
            Some(vec![("example.com".to_string(), vec![0xaa])])
        );
    }

    /// A failed reload empties the index. The store may come back exactly as it was, so the
    /// generation from before must not count as indexed any more.
    #[test]
    fn a_store_that_comes_back_after_a_failed_operation_is_indexed_again() {
        let temp = tempfile::tempdir().unwrap();
        let store = temp.path().join("store");
        fs::create_dir_all(store.join("fido2/example.com")).unwrap();
        fs::write(
            store.join(".gpg-id"),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
        )
        .unwrap();
        fs::write(store.join("fido2/example.com/aa.gpg"), b"not gpg").unwrap();
        let mut adapter = PassStorageAdapter::new_with_options_and_git_sync(
            store.clone(),
            PathBuf::from("fido2"),
            GpgBackend::GnupgBin,
            true,
            false,
            false,
        )
        .unwrap();
        assert_eq!(adapter.inner.indexed_credentials().unwrap().len(), 1);

        // The store is closed, and a sign-in is tried.
        let away = temp.path().join("away");
        fs::rename(&store, &away).unwrap();
        fs::create_dir(&store).unwrap();
        adapter.begin_operation().unwrap();
        assert!(adapter.read(&[0xaa]).is_err());
        adapter.end_operation().unwrap();

        // It comes back unchanged.
        fs::remove_dir(&store).unwrap();
        fs::rename(&away, &store).unwrap();
        let _ = adapter.read(&[0xaa]);
        assert_eq!(adapter.inner.indexed_credentials().unwrap().len(), 1);
    }

    #[test]
    fn generation_changes_for_uncommitted_credential_changes() {
        let temp = tempfile::tempdir().unwrap();
        let repository = Repository::init(temp.path()).unwrap();
        commit_file(&repository, Path::new("fido2/example.com/01.gpg"), b"first");
        let first = repository_generation(temp.path(), Path::new("fido2"));

        fs::write(
            temp.path().join("fido2/example.com/01.gpg"),
            b"changed payload with different length",
        )
        .unwrap();
        let second = repository_generation(temp.path(), Path::new("fido2"));

        assert_eq!(first.head, second.head);
        assert_ne!(first.credential_tree_stamp, second.credential_tree_stamp);
    }

    #[test]
    fn generation_changes_when_uncommitted_credential_is_added_or_removed() {
        let temp = tempfile::tempdir().unwrap();
        let repository = Repository::init(temp.path()).unwrap();
        commit_file(&repository, Path::new("fido2/example.com/01.gpg"), b"first");
        let first = repository_generation(temp.path(), Path::new("fido2"));

        let added = temp.path().join("fido2/example.com/02.gpg");
        fs::write(&added, b"second").unwrap();
        let second = repository_generation(temp.path(), Path::new("fido2"));
        assert_ne!(first.credential_tree_stamp, second.credential_tree_stamp);

        fs::remove_file(added).unwrap();
        let third = repository_generation(temp.path(), Path::new("fido2"));
        assert_eq!(first.credential_tree_stamp, third.credential_tree_stamp);
    }
}
