//! Pass (password-store) storage adapter

pub mod availability;
pub mod gpg_id;
pub mod init;
#[cfg(feature = "sync")]
pub(super) mod reader;
pub mod sync;

#[cfg(feature = "sync")]
use crate::storage::Stamp;
use crate::storage::credential::Credential;
use crate::storage::index::{
    CredentialCache, CredentialIndexes, CredentialPathInfo, get_credential_path,
    load_credential_paths, update_indexes_on_delete, update_indexes_on_write,
};
use crate::storage::rp_id::validate_rp_id_for_storage;
use crate::storage::{CredentialFilter, CredentialStorage, RelyingPartyMetadata};
use crate::util::{create_dir_all_for_encrypted, dirs_others_can_write, is_sticky, shell_quote};
use passless_core::error::{Error, Result};

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fmt::Display;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use core::fmt;
use log::{debug, error, info, warn};
use prs_lib::crypto::IsContext;
use prs_lib::{Ciphertext, Store};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Pass (password-store) storage adapter
///
/// Stores credentials as GPG-encrypted files in a password store directory.
/// Uses prs-lib for password store operations.
pub struct PassStorageAdapter {
    store_path: PathBuf,
    path: PathBuf,
    gpg_backend: GpgBackend,
    indexes: CredentialIndexes,
    cache: CredentialCache,
    iteration_index: usize,
    iteration_entries: Vec<PathBuf>,
    // Runtime-only hint telling GnuPG which secret key successfully decrypted
    // credentials under an effective .gpg-id policy. Never persisted.
    decryption_affinity: HashMap<GpgRecipientPolicyId, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct GpgRecipientPolicyId {
    path: PathBuf,
    content_digest: [u8; 32],
}

struct GpgDecryptOutput {
    plaintext: Zeroizing<Vec<u8>>,
    decryption_key: Option<String>,
}

/// GPG backend selection for encryption/decryption
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GpgBackend {
    /// Use GPGME library (if available)
    Gpgme,
    /// Use GnuPG binary
    #[default]
    GnupgBin,
}

impl std::str::FromStr for GpgBackend {
    type Err = Error;

    /// Parse from string
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "gpgme" => Ok(Self::Gpgme),
            "gnupg-bin" | "gnupg_bin" | "gnupg" => Ok(Self::GnupgBin),
            _ => Err(Error::Config(format!(
                "Invalid GPG backend: '{}'. Must be 'gpgme' or 'gnupg-bin'",
                s
            ))),
        }
    }
}

impl GpgBackend {
    #[allow(dead_code)]
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Gpgme => {
                debug!("Validating GPGME backend configuration");
                Ok(())
            }
            Self::GnupgBin => {
                debug!("Validating GnuPG binary backend configuration");
                use std::process::Command;
                let result = Command::new("gpg").arg("--version").output();

                match result {
                    Ok(output) if output.status.success() => {
                        debug!(
                            "GPG binary is available: {:?}",
                            String::from_utf8_lossy(&output.stdout)
                        );
                        Ok(())
                    }
                    _ => {
                        warn!("GPG binary not found or not executable");
                        Ok(()) // Don't fail, just warn
                    }
                }
            }
        }
    }
}

impl Display for GpgBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GpgBackend::Gpgme => write!(f, "gpgme"),
            GpgBackend::GnupgBin => write!(f, "gpg"),
        }
    }
}

impl PassStorageAdapter {
    pub fn new_with_options(
        store_path: PathBuf,
        path: PathBuf,
        gpg_backend: GpgBackend,
        allow_create_without_prompt: bool,
    ) -> Result<Self> {
        let allow_create_without_prompt = cfg!(debug_assertions) && allow_create_without_prompt;
        info!("Using pass (password-store) backend");
        info!("Store path: {}", store_path.display());
        info!("Path: {}", path.display());
        info!("GPG backend: {}", gpg_backend);

        debug!("Opening password store at: {:?}", store_path);

        // Standard stores retain their existing initialization workflow.
        self::init::ensure_initialized(
            &store_path,
            &path,
            gpg_backend,
            allow_create_without_prompt,
        )?;
        Self::load_existing(store_path, path, gpg_backend)
    }

    /// Open an existing store without ever prompting or creating a recipient policy.
    pub(super) fn open_existing(
        store_path: PathBuf,
        path: PathBuf,
        gpg_backend: GpgBackend,
    ) -> Result<Self> {
        if gpg_id::find_nearest_gpg_id_for_dir(&store_path, &store_path.join(&path))?.is_none() {
            return Err(Error::Storage(
                "Password store has no effective GPG policy".into(),
            ));
        }
        Self::load_existing(store_path, path, gpg_backend)
    }

    fn load_existing(store_path: PathBuf, path: PathBuf, gpg_backend: GpgBackend) -> Result<Self> {
        if !store_path.exists() {
            return Err(Error::Storage(format!(
                "Password store path does not exist: {:?}",
                store_path
            )));
        }

        debug!("Using GPG backend: {:?}", gpg_backend);

        let mut adapter = Self::empty(store_path, path, gpg_backend);

        // A crash between GnuPG and the rename leaves a temporary file behind.
        remove_stale_temp_files(&adapter.get_fido2_path());

        // Load indexes by scanning directory structure (no decryption!)
        adapter.indexes = load_credential_paths(&adapter.get_fido2_path(), "gpg")
            .map_err(|e| Error::Storage(format!("Failed to load credential paths: {}", e)))?;
        if let Some(blocked) = adapter.write_blocked(None) {
            warn!("Passless can't save to the password store. {blocked}");
        }

        Ok(adapter)
    }

    /// Empty in-memory state, with no filesystem access.
    pub(super) fn empty(store_path: PathBuf, path: PathBuf, gpg_backend: GpgBackend) -> Self {
        Self {
            store_path,
            path,
            gpg_backend,
            indexes: Default::default(),
            cache: Default::default(),
            iteration_index: Default::default(),
            iteration_entries: Default::default(),
            decryption_affinity: HashMap::new(),
        }
    }

    #[cfg(test)]
    pub(super) fn seed_test_cache(&mut self, credential: soft_fido2::Credential) {
        let path = get_credential_path(
            &self.get_fido2_path(),
            &validate_rp_id_for_storage(&credential.rp.id).unwrap(),
            &credential.id,
            "gpg",
        );
        self.cache.insert(path, credential);
    }

    #[cfg(test)]
    pub(super) fn test_cache_is_empty(&self) -> bool {
        self.cache.is_empty()
    }

    /// Get the FIDO path within the password store
    fn get_fido2_path(&self) -> PathBuf {
        self.store_path.join(&self.path)
    }

    /// Finalize changes to the store (commits and pushes to git remote if configured)
    fn sync_finalize(&self, message: &str) -> Result<()> {
        debug!("Finalizing password store sync");

        let store = Store::open(self.store_path.to_string_lossy().as_ref()).map_err(|e| {
            debug!("Failed to open store for sync: {:?}", e);
            Error::Storage(format!("Failed to open store for sync: {:?}", e))
        })?;

        let sync = store.sync();

        match sync.finalize(message) {
            Ok(()) => {
                debug!(
                    "Successfully finalized store sync (committed and pushed if remote configured)"
                );
                Ok(())
            }
            Err(e) => {
                debug!("Failed to finalize store sync: {:?}", e);
                // Don't fail the operation if sync fails, just log a warning
                warn!("Failed to finalize store sync: {:?}", e);
                Ok(())
            }
        }
    }

    /// Create a crypto context based on the configured backend
    fn create_crypto_context(&self) -> Result<prs_lib::crypto::Context> {
        let proto = match self.gpg_backend {
            GpgBackend::Gpgme | GpgBackend::GnupgBin => prs_lib::crypto::Proto::Gpg,
        };

        let config = prs_lib::crypto::Config::from(proto);
        debug!("Creating crypto context with protocol: {:?}", proto);

        prs_lib::crypto::context(&config).map_err(|e| {
            debug!("Failed to create crypto context: {:?}", e);
            Error::Storage(format!("Failed to create crypto context: {:?}", e))
        })
    }

    fn recipient_policy_id_for_target(&self, target: &Path) -> Result<GpgRecipientPolicyId> {
        let (path, content) = self.find_nearest_gpg_id(target)?;
        let content_digest: [u8; 32] = Sha256::digest(content.as_bytes()).into();
        Ok(GpgRecipientPolicyId {
            path,
            content_digest,
        })
    }

    fn remember_decryption_key(&mut self, policy: GpgRecipientPolicyId, key: String) {
        // Bound stale policy entries when the same .gpg-id file changes.
        self.decryption_affinity
            .retain(|existing, _| existing.path != policy.path || existing == &policy);
        self.decryption_affinity.insert(policy, key);
    }

    fn decrypt_gnupg_with_affinity_using(
        &mut self,
        target: &Path,
        ciphertext: &[u8],
        binary: &Path,
    ) -> Result<Zeroizing<Vec<u8>>> {
        // Missing .gpg-id must not make an already-encrypted credential unreadable;
        // it only disables the optimization for that read.
        let policy = self.recipient_policy_id_for_target(target).ok();
        let preferred = policy
            .as_ref()
            .and_then(|policy| self.decryption_affinity.get(policy))
            .cloned();

        let first =
            decrypt_with_gnupg_binary(binary, &try_secret_key(preferred.as_deref()), ciphertext);
        let output = match first {
            Ok(output) => output,
            Err(error) if preferred.is_some() => {
                debug!(
                    "Preferred GPG decryption key failed; retrying normal selection: {:?}",
                    error
                );
                if let Some(policy) = &policy {
                    self.decryption_affinity.remove(policy);
                }
                decrypt_with_gnupg_binary(binary, &[], ciphertext)?
            }
            Err(error) => return Err(error),
        };

        if let (Some(policy), Some(key)) = (policy, output.decryption_key.clone()) {
            self.remember_decryption_key(policy, key);
        }
        Ok(output.plaintext)
    }

    fn decrypt_gnupg_with_affinity(
        &mut self,
        target: &Path,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.decrypt_gnupg_with_affinity_using(target, ciphertext, Path::new("gpg"))
    }

    /// Read a credential from a specific file path
    /// Uses time-limited cache to avoid redundant GPG decryption
    fn read_credential_from_path(&mut self, path: &Path) -> Result<soft_fido2::Credential> {
        if let Some(cached) = self.cache.get(path) {
            if Instant::now() < cached.expires_at {
                debug!("Credential cache HIT");
                return Ok(cached.credential.clone());
            } else {
                debug!("Credential cache entry expired");
            }
        }

        debug!("Credential cache MISS - reading and decrypting");

        // Evict expired entries before adding new one
        self.cache.evict_expired();

        // If cache is full, evict oldest entry
        self.cache.evict_oldest_if_full();

        // Read the encrypted GPG file
        let encrypted_data = std::fs::read(path).map_err(|e| {
            debug!("Failed to read encrypted file: {}", e);
            Error::Storage(format!("Failed to read file: {}", e))
        })?;

        let plaintext = match self.gpg_backend {
            GpgBackend::GnupgBin => self.decrypt_gnupg_with_affinity(path, &encrypted_data)?,
            GpgBackend::Gpgme => {
                let mut context = self.create_crypto_context()?;
                let ciphertext = Ciphertext::from(encrypted_data);
                let plaintext = context.decrypt(ciphertext).map_err(|e| {
                    error!("Failed to decrypt credential: {:?}", e);
                    Error::Storage(format!("Failed to decrypt credential: {:?}", e))
                })?;
                Zeroizing::new(plaintext.unsecure_ref().to_vec())
            }
        };

        debug!("Successfully decrypted credential");

        // Parse credential from decrypted bytes
        let credential: soft_fido2::Credential = Credential::from_bytes(plaintext.as_slice())
            .map(|cred| cred.to_soft_fido2())
            .map_err(|e| {
                error!("Failed to parse credential");
                Error::Storage(format!("Failed to parse credential: {:?}", e))
            })?;

        // Cache the decrypted credential with automatic TTL
        self.cache.insert(path.to_path_buf(), credential.clone());

        Ok(credential)
    }

    /// Read a credential by its ID
    fn read_credential_by_id(&mut self, id: &[u8]) -> Result<soft_fido2::Credential> {
        let path_info = self.indexes.id.get(id).ok_or_else(|| {
            debug!("Credential not found in index");
            Error::Storage("Credential not found".to_string())
        })?;

        let path = path_info.to_path(&self.get_fido2_path());
        self.read_credential_from_path(&path)
    }

    /// Find the nearest `.gpg-id` file by walking from `target`'s parent
    /// directory up to `store_root`. Returns the path and raw content.
    fn find_nearest_gpg_id(&self, target: &Path) -> Result<(PathBuf, String)> {
        gpg_id::find_nearest_gpg_id(&self.store_path, target)
    }

    /// Write a credential to the store
    fn write_credential_bytes(
        &mut self,
        cred: &soft_fido2::Credential,
        cred_bytes: &[u8],
    ) -> Result<()> {
        self.cache.evict_expired();

        let rp_id = validate_rp_id_for_storage(cred.rp.id.as_str())
            .map_err(|e| Error::Storage(format!("Invalid RP ID: {}", e)))?;

        let path = get_credential_path(&self.get_fido2_path(), &rp_id, &cred.id, "gpg");
        debug!("Writing encrypted credential");

        // Ensure parent directory exists with secure permissions
        if let Some(parent) = path.parent() {
            create_dir_all_for_encrypted(parent).map_err(|e| {
                error!("Failed to create credential directory: {}", e);
                Error::Storage(format!("Failed to create directory: {}", e))
            })?;
        }

        // Match pass exactly at the .gpg-id boundary: pass forwards each
        // recipient selector to GnuPG as -r without requiring a hex key ID.
        let (gpg_id_path, content) = self.find_nearest_gpg_id(&path)?;
        let recipients = gpg_id::parse_gpg_id_selectors(&content, &gpg_id_path)?;
        encrypt_with_gnupg_binary(Path::new("gpg"), &recipients, cred_bytes, &path)?;

        debug!("Successfully wrote and encrypted credential");

        // Invalidate cache entry for this credential to ensure fresh reads
        self.cache.remove(&path);

        // Update all indexes using shared function
        let path_info = CredentialPathInfo::new(rp_id, cred.id.to_vec(), "gpg".to_string());
        update_indexes_on_write(&mut self.indexes, path_info);

        Ok(())
    }

    /// Delete a credential from the store
    fn delete_credential(&mut self, id: &[u8]) -> Result<()> {
        self.cache.evict_expired();

        debug!("Deleting credential");

        let path_info = self
            .indexes
            .id
            .get(id)
            .ok_or_else(|| {
                debug!("Credential not found in index");
                Error::Storage("Credential not found".to_string())
            })?
            .clone();

        // Convert to actual path
        let path = path_info.to_path(&self.get_fido2_path());

        // Delete the file
        std::fs::remove_file(&path).map_err(|e| {
            debug!("Failed to delete file: {}", e);
            Error::Storage(format!("Failed to delete file: {}", e))
        })?;

        // Remove from cache
        self.cache.remove(&path);

        // Remove from all indexes using shared function
        update_indexes_on_delete(&mut self.indexes, id);

        debug!("Successfully deleted credential");

        Ok(())
    }

    /// Find the next credential matching the current filter
    /// Uses indexes for efficient lookup
    fn find_next(&mut self) -> Result<soft_fido2::Credential> {
        debug!(
            "Finding next credential (index: {}/{})",
            self.iteration_index,
            self.iteration_entries.len()
        );

        if self.iteration_index >= self.iteration_entries.len() {
            debug!("No more credentials matching filter");
            return Err(Error::Storage("No more credentials".to_string()));
        }

        let path = self.iteration_entries[self.iteration_index].clone();
        self.iteration_index += 1;

        self.read_credential_from_path(&path)
    }

    // ── Audit / re-encrypt ──────────────────────────────────────────────────

    /// Scan all passkey files and report those whose OpenPGP packet recipients
    /// differ from the effective `.gpg-id` policy.
    ///
    /// Requires the `gpg` binary for packet inspection.
    #[allow(dead_code)]
    pub fn audit_passkey_recipients(&self) -> Result<Vec<AuditEntry>> {
        let fido2_path = self.get_fido2_path();
        let indexes = load_credential_paths(&fido2_path, "gpg")
            .map_err(|e| Error::Storage(format!("Failed to scan credentials: {}", e)))?;

        let mut entries = Vec::new();

        for path_info in indexes.id.values() {
            let path = path_info.to_path(&fido2_path);
            if !path.exists() {
                continue;
            }

            let actual = match extract_gpg_key_ids(&path) {
                Ok(ids) => ids,
                Err(e) => {
                    entries.push(AuditEntry {
                        path,
                        expected_recipients: vec![],
                        actual_recipients: vec![],
                        match_result: RecipientMatch::InspectionError(e.to_string()),
                    });
                    continue;
                }
            };

            let expected = match self.find_nearest_gpg_id(&path) {
                Ok((_, content)) => gpg_id::parse_raw_key_ids(&content),
                Err(e) => {
                    entries.push(AuditEntry {
                        path,
                        expected_recipients: vec![],
                        actual_recipients: actual.clone(),
                        match_result: RecipientMatch::ResolutionError(e.to_string()),
                    });
                    continue;
                }
            };

            let match_result = if actual == expected {
                RecipientMatch::Match
            } else {
                RecipientMatch::Mismatch
            };

            entries.push(AuditEntry {
                path,
                expected_recipients: expected,
                actual_recipients: actual,
                match_result,
            });
        }

        Ok(entries)
    }

    /// Re-encrypt a passkey file so its OpenPGP recipients match the current
    /// `.gpg-id` policy.
    ///
    /// 1. Decrypts the file using an available secret key.
    /// 2. Resolves the effective recipients via `resolve_recipients_for_target`.
    /// 3. Re-encrypts to a temporary file.
    /// 4. Atomically renames the temporary over the original.
    /// 5. Commits the change via the password-store Git integration.
    #[allow(dead_code)]
    pub fn reencrypt_passkey_file(&mut self, path: &Path) -> Result<()> {
        if !path.exists() {
            return Err(Error::Storage(format!(
                "File does not exist: {}",
                path.display()
            )));
        }

        let encrypted_data = std::fs::read(path).map_err(|e| {
            Error::Storage(format!("Failed to read file {}: {}", path.display(), e))
        })?;

        let mut context = self.create_crypto_context()?;

        let ciphertext = Ciphertext::from(encrypted_data);
        let plaintext = context.decrypt(ciphertext).map_err(|e| {
            Error::Storage(format!(
                "Failed to decrypt {} for re-encryption: {:?}",
                path.display(),
                e
            ))
        })?;

        let (gpg_id_path, content) = self.find_nearest_gpg_id(path)?;
        let recipients = gpg_id::parse_gpg_id_selectors(&content, &gpg_id_path)?;

        // Writes a temporary file next to `path` and renames it over `path`.
        encrypt_with_gnupg_binary(
            Path::new("gpg"),
            &recipients,
            plaintext.unsecure_ref(),
            path,
        )?;

        let relative_path = path
            .strip_prefix(&self.store_path)
            .unwrap_or(path)
            .display();
        let message = format!(
            "Re-encrypt {} with current .gpg-id recipient policy.",
            relative_path
        );
        self.sync_finalize(&message)?;

        info!("Re-encrypted credential");
        Ok(())
    }
}

/// What is written to a password store.
pub(crate) enum Entries<'a> {
    Pin,
    PasskeysOf(&'a str),
    All,
}

/// Why Passless does not write `entries` to `store_path/path`, with the fix, when that is a
/// directory other users can write to.
///
/// The entries are encrypted, so others may read the directories, as in a store that Git just cloned.
pub(crate) fn write_blocked(store_path: &Path, path: &Path, entries: Entries) -> Option<String> {
    let scope = store_path.join(path);
    let mut dirs = dirs_others_can_write(&match &entries {
        Entries::PasskeysOf(rp_id) => scope.join(validate_rp_id_for_storage(rp_id).ok()?.as_str()),
        Entries::Pin | Entries::All => scope.clone(),
    });
    if matches!(entries, Entries::All) {
        let sites = std::fs::read_dir(&scope).into_iter().flatten().flatten();
        dirs.extend(
            sites
                .filter(|site| !site.file_name().to_string_lossy().starts_with('.'))
                .flat_map(|site| dirs_others_can_write(&site.path())),
        );
        dirs.sort();
        dirs.dedup();
    }
    if dirs.is_empty() {
        return None;
    }
    let quoted = |dirs: &[PathBuf]| {
        let dirs: Vec<_> = dirs
            .iter()
            .map(|dir| shell_quote(&dir.to_string_lossy()))
            .collect();
        dirs.join(" ")
    };
    // One command for the whole store, which also covers files that a later pull makes writable. A
    // directory above it is only changed itself, and never one like /tmp.
    let (inside, above): (Vec<_>, Vec<_>) = dirs
        .iter()
        .cloned()
        .partition(|dir| dir.starts_with(store_path));
    let fix = if above.iter().any(|dir| is_sticky(dir)) {
        "Move the store to a folder that only you can write to.".to_string()
    } else {
        let mut commands = Vec::new();
        if !above.is_empty() {
            commands.push(format!("chmod go-w {}", quoted(&above)));
        }
        if !inside.is_empty() {
            let store = quoted(&[store_path.to_path_buf()]);
            commands.push(format!("chmod -R go-rwx {store}"));
        }
        format!("Fix it with:\n{}", commands.join("\n"))
    };
    Some(format!(
        "Other users can write to {}{}, so Passless doesn't save there.\n{fix}",
        dirs[0].display(),
        match dirs.len() - 1 {
            0 => String::new(),
            1 => " and 1 more folder".to_string(),
            more => format!(" and {more} more folders"),
        }
    ))
}

/// Encrypt `plaintext` to `output_path` atomically.
///
/// GnuPG's `--output <target>` truncates the target in place, so a crash, a kill or a panic in
/// the middle of it would leave a truncated credential. The ciphertext goes to a temporary file
/// in the same directory instead; it is fsynced, renamed over the target and the directory is
/// fsynced, so a reader (and a recovered lock after a panic, ADR 0014 section 14) sees either the
/// previous file or the complete new one. The temporary file ends in `.new`, so neither the
/// credential index nor the repository stamp (both look for `.gpg`) ever picks it up, and a
/// failure removes it.
fn encrypt_with_gnupg_binary(
    binary: &Path,
    recipients: &[String],
    plaintext: &[u8],
    output_path: &Path,
) -> Result<()> {
    encrypt_with_gnupg_options(binary, &[], recipients, plaintext, output_path)
}

/// [`encrypt_with_gnupg_binary`] for the PIN state, which is also written for recipients whose keys
/// have no ownertrust, as it always was.
pub(crate) fn encrypt_pin_state(
    binary: &Path,
    recipients: &[String],
    plaintext: &[u8],
    output_path: &Path,
) -> Result<()> {
    let options = ["--trust-model", "always"];
    encrypt_with_gnupg_options(binary, &options, recipients, plaintext, output_path)
}

fn encrypt_with_gnupg_options(
    binary: &Path,
    options: &[&str],
    recipients: &[String],
    plaintext: &[u8],
    output_path: &Path,
) -> Result<()> {
    let parent = output_path.parent().ok_or_else(|| {
        Error::Storage(format!("No parent directory for {}", output_path.display()))
    })?;
    let file_name = output_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error::Storage(format!("Invalid path {}", output_path.display())))?;
    let tmp_path = parent.join(temp_file_name(std::process::id(), file_name));

    let result = run_gnupg_encrypt(binary, options, recipients, plaintext, &tmp_path)
        .and_then(|()| publish_encrypted_file(&tmp_path, output_path, parent));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    result
}

/// Gitignore pattern of the temporary files [`encrypt_with_gnupg_binary`] writes
/// (`.tmp.<pid>.<credential>.gpg.new`). It goes into the repository's `info/exclude`, so the
/// `git add .` of a Git-sync commit can never stage one that a crash left behind.
pub(crate) const TEMP_FILE_EXCLUDE_PATTERN: &str = ".tmp.*.gpg.new";

/// Temporary files younger than this are kept by the stale-file cleanup: another process may be
/// in the middle of a write.
const STALE_TEMP_MIN_AGE: std::time::Duration = std::time::Duration::from_secs(60);

/// The files of the PIN state, next to the RP directories.
const PIN_ENTRY_FILES: [&str; 2] = ["pin_state.gpg", "pin_retries.local.gpg"];

fn temp_file_name(pid: u32, file_name: &str) -> String {
    format!(".tmp.{pid}.{file_name}.new")
}

/// Whether `name` is exactly a temporary file of [`encrypt_with_gnupg_binary`]:
/// `.tmp.<digits>.<name>.gpg.new`.
fn is_temp_file_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(".tmp.") else {
        return false;
    };
    let Some((pid, credential)) = rest.split_once('.') else {
        return false;
    };
    !pid.is_empty()
        && pid.bytes().all(|b| b.is_ascii_digit())
        && credential.len() > ".gpg.new".len()
        && credential.ends_with(".gpg.new")
}

/// Remove temporary files a crash left in the credential subtree: regular files named exactly as
/// [`temp_file_name`] makes them, directly inside an RP directory of `fido2_path`, or in
/// `fido2_path` itself for the PIN state, at least [`STALE_TEMP_MIN_AGE`] old. Nothing else is
/// touched. Returns how many were removed.
fn remove_stale_temp_files(fido2_path: &Path) -> usize {
    let Ok(rp_dirs) = std::fs::read_dir(fido2_path) else {
        return 0;
    };
    let removed: usize = rp_dirs
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|t| t.is_dir()))
        .map(|rp_dir| remove_stale_temp_files_in(&rp_dir.path(), is_temp_file_name))
        .sum();
    let is_pin_state = |name: &str| {
        is_temp_file_name(name)
            && PIN_ENTRY_FILES
                .iter()
                .any(|file| name.ends_with(&format!(".{file}.new")))
    };
    removed + remove_stale_temp_files_in(fido2_path, is_pin_state)
}

fn remove_stale_temp_files_in(dir: &Path, is_ours: impl Fn(&str) -> bool) -> usize {
    let mut removed = 0;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !is_ours(name) || !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let old_enough = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age >= STALE_TEMP_MIN_AGE);
        if old_enough && std::fs::remove_file(entry.path()).is_ok() {
            warn!(
                "Removed a stale temporary credential file: {}",
                entry.path().display()
            );
            removed += 1;
        }
    }
    removed
}

/// Flush the encrypted temporary file, rename it over `target` and flush the directory entry.
fn publish_encrypted_file(tmp_path: &Path, target: &Path, parent: &Path) -> Result<()> {
    let storage_error = |action: &str, error: std::io::Error| {
        Error::Storage(format!("Failed to {action} {}: {error}", target.display()))
    };

    let file = std::fs::File::open(tmp_path).map_err(|e| storage_error("open encrypted", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| storage_error("restrict permissions of", e))?;
    }
    file.sync_all()
        .map_err(|e| storage_error("sync encrypted", e))?;
    drop(file);

    std::fs::rename(tmp_path, target).map_err(|e| storage_error("replace", e))?;

    // Make the rename durable. A failure here leaves the new file in place, so it is only logged.
    if let Err(error) = std::fs::File::open(parent).and_then(|dir| dir.sync_all()) {
        warn!(
            "Failed to sync directory {} after writing {}: {}",
            parent.display(),
            target.display(),
            error
        );
    }
    Ok(())
}

fn run_gnupg_encrypt(
    binary: &Path,
    options: &[&str],
    recipients: &[String],
    plaintext: &[u8],
    output_path: &Path,
) -> Result<()> {
    if recipients.is_empty() {
        return Err(Error::Storage(
            "Cannot encrypt without GPG recipients".to_string(),
        ));
    }

    let mut command = Command::new(binary);
    command
        .arg("--quiet")
        .arg("--yes")
        .arg("--batch")
        .arg("--compress-algo=none")
        .arg("--no-encrypt-to")
        .args(options);

    for recipient in recipients {
        command.arg("--recipient").arg(recipient);
    }

    command
        .arg("--output")
        .arg(output_path)
        .arg("--encrypt")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let mut child = command.spawn().map_err(|error| {
        Error::Storage(format!("Failed to invoke GPG for encryption: {}", error))
    })?;
    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| Error::Storage("Failed to open GPG stdin for encryption".to_string()))?;
        stdin.write_all(plaintext).map_err(|error| {
            Error::Storage(format!("Failed to write plaintext to GPG: {}", error))
        })?;
    }

    let output = child
        .wait_with_output()
        .map_err(|error| Error::Storage(format!("Failed to wait for GPG encryption: {}", error)))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(Error::Storage(format!(
            "GPG encryption failed: {}",
            stderr.trim()
        )));
    }

    Ok(())
}

fn try_secret_key(preferred: Option<&str>) -> Vec<&str> {
    preferred
        .into_iter()
        .flat_map(|key| ["--try-secret-key", key])
        .collect()
}

fn decrypt_with_gnupg_binary(
    binary: &Path,
    options: &[&str],
    ciphertext: &[u8],
) -> Result<GpgDecryptOutput> {
    let mut command = Command::new(binary);
    command
        .args(["--quiet", "--status-fd", "2"])
        .args(options)
        .arg("--decrypt")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = command.spawn().map_err(|error| {
        Error::Storage(format!("Failed to invoke GPG for decryption: {}", error))
    })?;
    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| Error::Storage("Failed to open GPG stdin for decryption".to_string()))?;
        stdin.write_all(ciphertext).map_err(|error| {
            Error::Storage(format!("Failed to write ciphertext to GPG: {}", error))
        })?;
    }

    let output = child
        .wait_with_output()
        .map_err(|error| Error::Storage(format!("Failed to wait for GPG decryption: {}", error)))?;
    let status = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        debug!("GPG decryption failed: {}", status.trim());
        return Err(Error::Storage(format!(
            "GPG decryption failed with status {}",
            output.status
        )));
    }

    Ok(GpgDecryptOutput {
        plaintext: Zeroizing::new(output.stdout),
        decryption_key: parse_gpg_decryption_key(&status),
    })
}

fn parse_gpg_decryption_key(status: &str) -> Option<String> {
    status.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("[GNUPG:]") || fields.next() != Some("DECRYPTION_KEY") {
            return None;
        }
        fields.next().map(str::to_owned)
    })
}

/// Extract GPG public-key-encrypted session key IDs from an OpenPGP file by
/// running `gpg --list-packets --verbose`.
#[allow(dead_code)]
fn extract_gpg_key_ids(path: &Path) -> Result<Vec<String>> {
    let arguments = ["--batch", "--no-tty", "--list-packets", "--verbose"].map(OsStr::new);
    let arguments = [&arguments[..], &[path.as_os_str()]].concat();
    let packets = run_gpg(Path::new("gpg"), &arguments, &[])
        .map_err(|e| Error::Storage(format!("{}: {e}", path.display())))?;
    Ok(parse_recipient_key_ids(&packets))
}

/// The output of `gpg`, which gets `input`.
fn run_gpg(binary: &Path, arguments: &[&OsStr], input: &[u8]) -> Result<String> {
    let error = |e: std::io::Error| Error::Storage(format!("Failed to run gpg: {e}"));
    let mut child = Command::new(binary)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(error)?;
    if let Some(mut stdin) = child.stdin.take() {
        // It may not read all of it: its status tells.
        let _ = stdin.write_all(input);
    }
    let output = child.wait_with_output().map_err(error)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(Error::Storage(format!("gpg failed: {}", stderr.trim())));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn parse_recipient_key_ids(packets: &str) -> Vec<String> {
    let mut key_ids: Vec<String> = Vec::new();

    for line in packets.lines() {
        if line.contains("pubkey enc packet")
            && let Some(after_keyid) = line.split("keyid ").nth(1)
        {
            let kid = after_keyid
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            if !kid.is_empty() && !key_ids.contains(&kid) {
                key_ids.push(kid);
            }
        }
    }

    key_ids
}

/// Result of comparing expected vs actual recipients for a single credential file.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecipientMatch {
    /// The credential's OpenPGP recipients match the .gpg-id policy.
    Match,
    /// The credential's recipients differ from the .gpg-id policy.
    Mismatch,
    /// The expected recipients could not be resolved.
    ResolutionError(String),
    /// The actual recipients could not be inspected.
    InspectionError(String),
}

/// An audit entry describing the recipient match status for one credential file.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct AuditEntry {
    /// Path to the credential file.
    pub path: PathBuf,
    /// Expected recipient key IDs (16-char uppercase hex).
    pub expected_recipients: Vec<String>,
    /// Actual recipient key IDs extracted from the OpenPGP packets.
    pub actual_recipients: Vec<String>,
    /// Whether the expected and actual recipients match.
    pub match_result: RecipientMatch,
}

impl CredentialStorage for PassStorageAdapter {
    fn read_first(
        &mut self,
        filter: CredentialFilter,
    ) -> soft_fido2::Result<soft_fido2::Credential> {
        self.cache.evict_expired();

        debug!("Reading first credential matching filter");

        self.iteration_entries = self.indexes.resolve_filter(&filter, &self.get_fido2_path());
        self.iteration_index = 0;

        debug!(
            "Starting iteration with {} entries for filter: {:?}",
            self.iteration_entries.len(),
            filter
        );

        self.find_next().map_err(Into::into)
    }

    fn read_next(&mut self) -> soft_fido2::Result<soft_fido2::Credential> {
        self.cache.evict_expired();

        debug!("read_next called");
        self.find_next().map_err(Into::into)
    }

    fn read(&mut self, id: &[u8]) -> soft_fido2::Result<soft_fido2::Credential> {
        self.cache.evict_expired();

        debug!("Reading credential by ID");

        // Load and return credential directly (no re-serialization)
        self.read_credential_by_id(id).map_err(Into::into)
    }

    fn write(&mut self, cred_ref: soft_fido2::CredentialRef) -> soft_fido2::Result<()> {
        self.cache.evict_expired();

        debug!("Writing credential");

        let credential = cred_ref.to_owned();
        // Convert to our format for controlled serialization
        let our_cred = Credential::from_soft_fido2(&credential);
        // Use Zeroizing to ensure credential bytes are cleared from memory after use
        let cred_bytes = Zeroizing::new(our_cred.to_bytes().map_err(|e| {
            debug!("Failed to serialize credential: {:?}", e);
            Error::Storage(format!("Failed to serialize credential: {:?}", e))
        })?);
        self.write_credential_bytes(&credential, &cred_bytes)
            .map_err(Into::into)
    }

    fn delete(&mut self, id: &[u8]) -> soft_fido2::Result<()> {
        self.cache.evict_expired();

        debug!("Deleting credential by ID");
        self.delete_credential(id).map_err(Into::into)
    }

    fn list_relying_parties(&mut self) -> soft_fido2::Result<Vec<RelyingPartyMetadata>> {
        self.cache.evict_expired();
        let mut result: Vec<_> = self
            .indexes
            .rp
            .iter()
            .map(|(id, credential_ids)| RelyingPartyMetadata {
                id: id.clone(),
                // RP display name is encrypted credential data. Do not decrypt secrets
                // merely to provide an optional cosmetic field during discovery.
                name: None,
                credential_count: credential_ids.len(),
            })
            .collect();
        result.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(result)
    }

    fn count_credentials(&self) -> usize {
        let count = self.indexes.id.len();
        debug!("count_credentials: {}", count);
        count
    }

    /// From the path index: no GPG operation. (Every decrypting path takes `&mut self` for the
    /// cache and the decryption-key affinity; this one cannot reach them.)
    fn count_for_rp(&self, rp_id: &str) -> Option<usize> {
        Some(self.indexes.count_for_rp(rp_id))
    }

    /// From the path index: nothing is read, decrypted or unsealed.
    fn write_blocked(&self, rp_id: Option<&str>) -> Option<String> {
        write_blocked(
            &self.store_path,
            &self.path,
            rp_id.map_or(Entries::All, Entries::PasskeysOf),
        )
    }

    fn indexed_credentials(&self) -> Option<Vec<(String, Vec<u8>)>> {
        Some(self.indexes.credentials())
    }

    fn disable_user_verification(&self) -> bool {
        // Pass backend doesn't support user verification
        true
    }

    fn cleanup_expired_cache(&mut self) {
        self.cache.evict_expired();
    }

    #[cfg(feature = "sync")]
    fn keep_written(&mut self, credential: &soft_fido2::CredentialRef) {
        if let Some(named) = self.indexes.id.get(credential.id) {
            let path = named.to_path(&self.get_fido2_path());
            self.cache.evict_oldest_if_full();
            self.cache.insert(path, credential.to_owned());
        }
    }

    #[cfg(feature = "sync")]
    fn take_written(&mut self, id: &[u8]) -> Option<(soft_fido2::Credential, Stamp)> {
        let path = self.indexes.id.get(id)?.to_path(&self.get_fido2_path());
        let credential = self.cache.take(&path)?;
        Some((credential, Stamp::of(&path).ok()?))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use std::fs;

    fn write_gpg_id(dir: &Path, content: &str) {
        fs::write(dir.join(".gpg-id"), content).unwrap();
    }

    /// Install an executable fake `gpg` shell script at `path`.
    ///
    /// Tests run on parallel threads of one process. While this thread holds the
    /// script open for writing, another thread's `fork` can briefly inherit that
    /// write descriptor, and `exec` of a file with a writer fails with ETXTBSY
    /// ("Text file busy") until that child has exec'd. The script therefore
    /// answers a probe argument immediately, and this helper only returns once a
    /// probe run has been spawned successfully, so the code under test never
    /// races the fork window.
    #[cfg(unix)]
    pub(crate) fn write_fake_gpg(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;

        const PROBE_ARG: &str = "--passless-test-probe";
        const ETXTBSY: i32 = 26;

        let body = body
            .strip_prefix("#!/bin/sh\n")
            .expect("fake gpg script must start with #!/bin/sh");
        let script = format!("#!/bin/sh\n[ \"$1\" = '{PROBE_ARG}' ] && exit 0\n{body}");

        fs::write(path, script).unwrap();
        let mut permissions = fs::metadata(path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(path, permissions).unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match Command::new(path).arg(PROBE_ARG).status() {
                Ok(status) => {
                    assert!(status.success(), "fake gpg probe failed: {status}");
                    return;
                }
                Err(error)
                    if error.raw_os_error() == Some(ETXTBSY)
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(error) => panic!("failed to probe fake gpg: {error}"),
            }
        }
    }

    fn create_adapter(store_root: &Path) -> PassStorageAdapter {
        PassStorageAdapter {
            store_path: store_root.to_path_buf(),
            path: PathBuf::from("fido2"),
            gpg_backend: GpgBackend::GnupgBin,
            indexes: CredentialIndexes::default(),
            cache: CredentialCache::new(),
            iteration_index: 0,
            iteration_entries: vec![],
            decryption_affinity: HashMap::new(),
        }
    }

    // Run only in the isolated RFC 9980 CI keyring, never with a user's keys.
    #[test]
    #[ignore = "requires an isolated GnuPG RFC 9980 test keyring"]
    fn rfc9980_pass_backend_roundtrip() {
        use soft_fido2::{CredentialKeyProvider, SoftwareCredentialKeyProvider};

        let recipient = std::env::var("PASSLESS_RFC9980_TEST_RECIPIENT")
            .expect("run via the RFC 9980 interoperability script");
        let home = std::env::var("GNUPGHOME").expect("isolated GNUPGHOME");
        assert!(Path::new(&home).join("passless-rfc9980-test").is_file());
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let scope = root.join("fido2");
        fs::create_dir_all(&scope).unwrap();
        write_gpg_id(&scope, &format!("{recipient}\n"));

        let original = soft_fido2::Credential {
            id: vec![0x42; 32],
            rp: soft_fido2_ctap::types::RelyingParty {
                id: "example.com".into(),
                name: None,
            },
            user: soft_fido2_ctap::types::User {
                id: vec![1],
                name: Some("test".into()),
                display_name: None,
            },
            sign_count: 7,
            alg: -7,
            key: SoftwareCredentialKeyProvider.generate(-7).unwrap().key,
            created: 0,
            discoverable: true,
            backup_state: soft_fido2::CredentialBackupState::NotEligible,
            extensions: soft_fido2::Extensions::default(),
        };
        let bytes = Zeroizing::new(Credential::from_soft_fido2(&original).to_bytes().unwrap());
        let mut writer = create_adapter(root);
        writer.write_credential_bytes(&original, &bytes).unwrap();
        let rp_id = validate_rp_id_for_storage("example.com").unwrap();
        let target = get_credential_path(&scope, &rp_id, &original.id, "gpg");

        // Verify the actual recipient packet, not just the keyring capability.
        let output = Command::new("gpg")
            .args(["--batch", "--list-only", "--list-packets"])
            .arg(&target)
            .env("LC_ALL", "C")
            .output()
            .unwrap();
        assert!(output.status.success(), "packet inspection failed");
        let packets = String::from_utf8_lossy(&output.stdout);
        let recipients: Vec<_> = packets
            .lines()
            .filter(|line| line.starts_with(":pubkey enc packet:"))
            .collect();
        let mut failures = Vec::new();
        if recipients.len() != 1 || !recipients[0].contains("algo 35,") {
            failures.push(format!("unexpected recipient packets: {recipients:?}"));
        }
        for backend in [GpgBackend::GnupgBin, GpgBackend::Gpgme] {
            let mut reader = create_adapter(root);
            reader.gpg_backend = backend;
            reader.indexes = load_credential_paths(&scope, "gpg").unwrap();
            match reader.read(&original.id) {
                Ok(restored) => {
                    let restored_bytes =
                        Zeroizing::new(Credential::from_soft_fido2(&restored).to_bytes().unwrap());
                    if restored_bytes.as_slice() != bytes.as_slice() {
                        failures.push(format!("{backend}: credential mismatch"));
                    }
                }
                Err(error) => failures.push(format!("{backend}: {error:?}")),
            }
        }
        assert!(failures.is_empty(), "{failures:?}");
    }

    #[test]
    #[ignore = "requires an isolated GnuPG RFC 9980 test keyring and vectors"]
    fn rfc9980_pass_backend_published_vectors() {
        let home = std::env::var("GNUPGHOME").expect("isolated GNUPGHOME");
        assert!(Path::new(&home).join("passless-rfc9980-test").is_file());
        let fixtures =
            PathBuf::from(std::env::var("PASSLESS_RFC9980_TEST_FIXTURES").expect("RFC fixtures"));
        let dir = tempfile::tempdir().unwrap();
        let adapter = create_adapter(dir.path());
        let mut failures = Vec::new();
        for name in ["rfc-seipdv1.asc", "rfc-seipdv2.asc"] {
            let ciphertext = fs::read(fixtures.join(name)).unwrap();
            let expected = fs::read(fixtures.join(format!("{name}.out"))).unwrap();
            match decrypt_with_gnupg_binary(Path::new("gpg"), &ciphertext, None) {
                Ok(result) if result.plaintext.as_slice() == expected.as_slice() => {}
                Ok(_) => failures.push(format!("{name}: gnupg-bin plaintext mismatch")),
                Err(error) => failures.push(format!("{name}: gnupg-bin: {error:?}")),
            }
            let mut context = adapter.create_crypto_context().unwrap();
            match context.decrypt(Ciphertext::from(ciphertext)) {
                Ok(result) if result.unsecure_ref() == expected.as_slice() => {}
                Ok(_) => failures.push(format!("{name}: prs-lib plaintext mismatch")),
                Err(error) => failures.push(format!("{name}: prs-lib: {error:?}")),
            }
        }
        assert!(failures.is_empty(), "{failures:?}");
    }

    #[test]
    #[ignore = "requires a disposable GnuPG keyring; run via tests/crypto/p384-pass-roundtrip.sh"]
    fn p384_pass_backend_roundtrip() {
        use soft_fido2::{CredentialKeyProvider, SoftwareCredentialKeyProvider};

        let home = std::env::var("GNUPGHOME").expect("isolated GNUPGHOME");
        assert!(Path::new(&home).join("passless-p384-test").is_file());
        let recipient = std::env::var("PASSLESS_P384_TEST_RECIPIENT").expect("test recipient");
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let scope = root.join("fido2");
        fs::create_dir_all(&scope).unwrap();
        write_gpg_id(&scope, &format!("{recipient}\n"));

        let provider = SoftwareCredentialKeyProvider;
        let algorithms = if cfg!(feature = "experimental-ml-dsa") {
            vec![-35, -51, -48, -49]
        } else {
            vec![-35, -51]
        };
        for (index, algorithm) in algorithms.into_iter().enumerate() {
            let generated = provider.generate(algorithm).unwrap();
            let original = soft_fido2::Credential {
                id: vec![index as u8; 32],
                rp: soft_fido2_ctap::types::RelyingParty {
                    id: "p384.example".into(),
                    name: None,
                },
                user: soft_fido2_ctap::types::User {
                    id: vec![1],
                    name: None,
                    display_name: None,
                },
                sign_count: 7,
                alg: algorithm,
                key: generated.key,
                created: 0,
                discoverable: true,
                backup_state: soft_fido2::CredentialBackupState::Eligible,
                extensions: soft_fido2::Extensions::default(),
            };
            let bytes = Zeroizing::new(Credential::from_soft_fido2(&original).to_bytes().unwrap());
            let mut writer = create_adapter(root);
            writer.write_credential_bytes(&original, &bytes).unwrap();
            drop(writer);

            for backend in [GpgBackend::GnupgBin, GpgBackend::Gpgme] {
                let mut reader = create_adapter(root);
                reader.gpg_backend = backend;
                reader.indexes = load_credential_paths(&scope, "gpg").unwrap();
                let mut restored = reader.read(&original.id).expect("decrypt and reload");
                assert_eq!(restored, original);
                restored.sign_count += 1;
                let signature = provider.sign(&restored.key, algorithm, b"fixture").unwrap();
                match algorithm {
                    #[cfg(feature = "experimental-ml-dsa")]
                    -48 | -49 => {
                        use soft_fido2_crypto::ml_dsa::{self, ParameterSet};
                        let params = if algorithm == -48 {
                            ParameterSet::MlDsa44
                        } else {
                            ParameterSet::MlDsa65
                        };
                        ml_dsa::verify(params, &generated.cose_public_key, b"fixture", &signature)
                            .unwrap();
                    }
                    _ => soft_fido2_crypto::ecdsa_p384::verify(
                        &generated.cose_public_key,
                        b"fixture",
                        &signature,
                    )
                    .unwrap(),
                }
                let updated =
                    Zeroizing::new(Credential::from_soft_fido2(&restored).to_bytes().unwrap());
                reader.write_credential_bytes(&restored, &updated).unwrap();
                drop(reader);

                let mut reloaded = create_adapter(root);
                reloaded.gpg_backend = backend;
                reloaded.indexes = load_credential_paths(&scope, "gpg").unwrap();
                assert_eq!(reloaded.read(&original.id).unwrap(), restored);
                // Restore the original fixture for the next backend.
                reloaded.write_credential_bytes(&original, &bytes).unwrap();
            }
        }
    }

    #[test]
    fn metadata_enumeration_uses_path_index_without_decryption() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let fido2 = root.join("fido2");
        let first_rp = fido2.join("example.com");
        let second_rp = fido2.join("example.org");
        fs::create_dir_all(&first_rp).unwrap();
        fs::create_dir_all(&second_rp).unwrap();
        // Deliberately invalid ciphertext: this test can only pass if listing
        // uses path metadata and never attempts GPG decryption.
        fs::write(first_rp.join("aa.gpg"), b"not gpg").unwrap();
        fs::write(first_rp.join("bb.gpg"), b"not gpg").unwrap();
        fs::write(second_rp.join("cc.gpg"), b"not gpg").unwrap();

        let mut adapter = create_adapter(root);
        adapter.indexes = load_credential_paths(&fido2, "gpg").unwrap();
        let metadata = adapter.list_relying_parties().unwrap();

        assert_eq!(metadata.len(), 2);
        assert_eq!(metadata[0].id, "example.com");
        assert_eq!(metadata[0].name, None);
        assert_eq!(metadata[0].credential_count, 2);
        assert_eq!(metadata[1].id, "example.org");
        assert_eq!(metadata[1].credential_count, 1);
    }

    #[test]
    fn count_for_rp_uses_the_path_index_without_gpg() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let fido2 = root.join("fido2");
        for (rp, id) in [
            ("example.com", "aa"),
            ("example.com", "bb"),
            ("example.org", "cc"),
        ] {
            let rp_dir = fido2.join(rp);
            fs::create_dir_all(&rp_dir).unwrap();
            let path = rp_dir.join(format!("{id}.gpg"));
            // Not ciphertext, and unreadable: GPG could never be handed its contents.
            fs::write(&path, b"not gpg").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        }

        let mut adapter = create_adapter(root);
        adapter.indexes = load_credential_paths(&fido2, "gpg").unwrap();
        assert_eq!(adapter.count_for_rp("example.com"), Some(2));
        assert_eq!(adapter.count_for_rp("example.org"), Some(1));
        assert_eq!(adapter.count_for_rp("example.net"), Some(0));
        // Nothing was decrypted: no cached plaintext and no learned decryption key.
        assert!(adapter.cache.is_empty());
        assert!(adapter.decryption_affinity.is_empty());
    }

    #[test]
    fn parses_gnupg_decryption_key_status() {
        let fingerprint = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        let status = format!("noise\n[GNUPG:] DECRYPTION_KEY {fingerprint} {fingerprint} -\n");
        assert_eq!(
            parse_gpg_decryption_key(&status).as_deref(),
            Some(fingerprint)
        );
    }

    #[cfg(unix)]
    #[test]
    fn gnupg_affinity_reuses_successful_key_for_same_recipient_policy() {
        const KEY2: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let target_dir = root.join("fido2/example.com");
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(
            root.join(".gpg-id"),
            format!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n{KEY2}\n"),
        )
        .unwrap();

        let log = dir.path().join("gpg.log");
        let fake_gpg = dir.path().join("fake-gpg");
        let script = format!(
            r#"#!/bin/sh
preferred=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--try-secret-key" ]; then
    shift
    preferred="$1"
  fi
  shift
done
cat >/dev/null
if [ -z "$preferred" ]; then
  echo normal >> '{log}'
  echo '[GNUPG:] DECRYPTION_KEY {key} {key} -' >&2
  printf plaintext
  exit 0
fi
echo "preferred:$preferred" >> '{log}'
if [ "$preferred" = "{key}" ]; then
  echo '[GNUPG:] DECRYPTION_KEY {key} {key} -' >&2
  printf plaintext
  exit 0
fi
exit 2
"#,
            log = log.display(),
            key = KEY2,
        );
        write_fake_gpg(&fake_gpg, &script);

        let target = target_dir.join("aa.gpg");
        let mut adapter = create_adapter(root);
        assert_eq!(
            adapter
                .decrypt_gnupg_with_affinity_using(&target, b"ciphertext", &fake_gpg)
                .unwrap()
                .as_slice(),
            b"plaintext"
        );
        assert_eq!(
            adapter
                .decrypt_gnupg_with_affinity_using(&target, b"ciphertext", &fake_gpg)
                .unwrap()
                .as_slice(),
            b"plaintext"
        );

        let calls: Vec<_> = fs::read_to_string(log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            calls,
            vec!["normal".to_string(), format!("preferred:{KEY2}")]
        );
    }

    #[cfg(unix)]
    #[test]
    fn gnupg_affinity_is_invalidated_when_gpg_id_policy_changes() {
        const KEY2: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let target_dir = root.join("fido2/example.com");
        fs::create_dir_all(&target_dir).unwrap();
        let policy_path = root.join(".gpg-id");
        fs::write(&policy_path, format!("{KEY2}\n")).unwrap();

        let log = dir.path().join("gpg-policy.log");
        let fake_gpg = dir.path().join("fake-gpg-policy");
        let script = format!(
            r#"#!/bin/sh
preferred=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--try-secret-key" ]; then shift; preferred="$1"; fi
  shift
done
cat >/dev/null
if [ -z "$preferred" ]; then echo normal >> '{log}'; else echo "preferred:$preferred" >> '{log}'; fi
echo '[GNUPG:] DECRYPTION_KEY {key} {key} -' >&2
printf plaintext
"#,
            log = log.display(),
            key = KEY2,
        );
        write_fake_gpg(&fake_gpg, &script);

        let target = target_dir.join("aa.gpg");
        let mut adapter = create_adapter(root);
        adapter
            .decrypt_gnupg_with_affinity_using(&target, b"ciphertext", &fake_gpg)
            .unwrap();
        // The effective policy identity includes .gpg-id contents; changing it
        // forces normal key selection again rather than trusting stale affinity.
        fs::write(&policy_path, format!("# rotated policy\n{KEY2}\n")).unwrap();
        adapter
            .decrypt_gnupg_with_affinity_using(&target, b"ciphertext", &fake_gpg)
            .unwrap();

        let calls: Vec<_> = fs::read_to_string(log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(calls, vec!["normal".to_string(), "normal".to_string()]);
    }

    // ── parse_gpg_id_selectors ───────────────────────────────────────────

    #[test]
    fn test_parse_single_key_id() {
        let dir = Path::new("/tmp/test");
        let content = "ABCDEF0123456789ABCDEF0123456789ABCDEF01\n";
        let result = gpg_id::parse_gpg_id_selectors(content, &dir.join(".gpg-id"));
        assert!(result.is_ok());
    }

    #[test]
    fn test_parse_skips_comments_and_blanks() {
        let dir = Path::new("/tmp/test");
        let content = "# comment\n\nABCDEF0123456789ABCDEF0123456789ABCDEF01\n  \n";
        let result = gpg_id::parse_gpg_id_selectors(content, &dir.join(".gpg-id"));
        assert!(result.is_ok());
    }

    #[test]
    fn test_parse_accepts_short_key_id_like_pass() {
        let dir = Path::new("/tmp/test");
        let content = "DEADBEEF\n";
        let result = gpg_id::parse_gpg_id_selectors(content, &dir.join(".gpg-id"));
        assert!(result.is_ok(), "pass delegates short key IDs to GnuPG");
    }

    #[test]
    fn test_parse_strips_subkey_marker() {
        let dir = Path::new("/tmp/test");
        let content = "ABCDEF0123456789ABCDEF0123456789ABCDEF01!\n";
        let result = gpg_id::parse_gpg_id_selectors(content, &dir.join(".gpg-id"));
        assert!(
            result.is_ok(),
            "key ID with ! subkey marker should be accepted"
        );
    }

    #[test]
    fn test_parse_multiple_recipients() {
        let dir = Path::new("/tmp/test");
        let content =
            "ABCDEF0123456789ABCDEF0123456789ABCDEF01\n1234567890ABCDEF1234567890ABCDEF12345678\n";
        let result = gpg_id::parse_gpg_id_selectors(content, &dir.join(".gpg-id"));
        assert!(result.is_ok());
    }

    #[test]
    fn test_parse_empty_content_fails() {
        let dir = Path::new("/tmp/test");
        let result = gpg_id::parse_gpg_id_selectors("", &dir.join(".gpg-id"));
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_only_comments_fails() {
        let dir = Path::new("/tmp/test");
        let result = gpg_id::parse_gpg_id_selectors("# only a comment\n", &dir.join(".gpg-id"));
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_accepts_user_id_like_pass() {
        let dir = Path::new("/tmp/test");
        let content = "Jason@zx2c4.com\n";
        let result = gpg_id::parse_gpg_id_selectors(content, &dir.join(".gpg-id"));
        assert!(result.is_ok(), "pass accepts GnuPG user ID selectors");
    }

    #[test]
    fn test_parse_strips_inline_comments_like_pass() {
        let selectors = gpg_id::parse_gpg_id_selectors(
            "Jason@zx2c4.com# primary key\n# comment\n",
            Path::new("/tmp/test/.gpg-id"),
        )
        .unwrap();
        assert_eq!(selectors, vec!["Jason@zx2c4.com"]);
    }

    #[test]
    fn test_parse_0x_prefix_stripped() {
        let dir = Path::new("/tmp/test");
        let content = "0xABCDEF0123456789ABCDEF0123456789ABCDEF01\n";
        let result = gpg_id::parse_gpg_id_selectors(content, &dir.join(".gpg-id"));
        assert!(result.is_ok(), "0x-prefixed key ID should be accepted");
    }

    // ── resolve_recipients_for_target ─────────────────────────────────────

    #[test]
    fn test_resolve_root_gpg_id() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let target = root.join("fido2/example.com/cred.gpg");
        fs::create_dir_all(target.parent().unwrap()).unwrap();

        write_gpg_id(&root, "ABCDEF0123456789ABCDEF0123456789ABCDEF01\n");

        let result = gpg_id::resolve_recipients_for_target(&root, &target);
        assert!(
            result.is_ok(),
            "should find root .gpg-id: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_resolve_hierarchical_fido2_overrides_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let fido2_dir = root.join("fido2");
        let target = fido2_dir.join("example.com/cred.gpg");
        fs::create_dir_all(target.parent().unwrap()).unwrap();

        write_gpg_id(&root, "0000000000000000000000000000000000000001\n");
        write_gpg_id(&fido2_dir, "0000000000000000000000000000000000000002\n");

        let result = gpg_id::resolve_recipients_for_target(&root, &target);
        assert!(
            result.is_ok(),
            "should find fido2/.gpg-id: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_resolve_hierarchical_rp_dir_overrides_ancestors() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let fido2_dir = root.join("fido2");
        let rp_dir = fido2_dir.join("example.com");
        let target = rp_dir.join("cred.gpg");
        fs::create_dir_all(target.parent().unwrap()).unwrap();

        write_gpg_id(&root, "0000000000000000000000000000000000000001\n");
        write_gpg_id(&fido2_dir, "0000000000000000000000000000000000000002\n");
        write_gpg_id(&rp_dir, "0000000000000000000000000000000000000003\n");

        let result = gpg_id::resolve_recipients_for_target(&root, &target);
        assert!(
            result.is_ok(),
            "should find example.com/.gpg-id: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_resolve_target_outside_store_fails() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("store");
        fs::create_dir_all(&root).unwrap();

        let outside = dir.path().join("outside/cred.gpg");
        let result = gpg_id::resolve_recipients_for_target(&root, &outside);
        assert!(result.is_err(), "target outside store should fail");
        let err = match result {
            Err(e) => e.to_string(),
            _ => unreachable!(),
        };
        assert!(err.contains("not within store root"));
    }

    #[test]
    fn test_resolve_missing_gpg_id_fails() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let target = root.join("fido2/example.com/cred.gpg");
        fs::create_dir_all(target.parent().unwrap()).unwrap();

        let result = gpg_id::resolve_recipients_for_target(&root, &target);
        assert!(result.is_err(), "missing .gpg-id should fail");
    }

    #[test]
    fn test_resolve_empty_gpg_id_fails() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let target = root.join("fido2/example.com/cred.gpg");
        fs::create_dir_all(target.parent().unwrap()).unwrap();

        write_gpg_id(&root, "# only a comment\n");

        let result = gpg_id::resolve_recipients_for_target(&root, &target);
        assert!(result.is_err(), "empty .gpg-id (only comments) should fail");
    }

    #[test]
    fn test_resolve_short_key_id_in_root_is_delegated_to_gpg() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let target = root.join("fido2/example.com/cred.gpg");
        fs::create_dir_all(target.parent().unwrap()).unwrap();

        write_gpg_id(&root, "DEADBEEF\n");

        let result = gpg_id::resolve_recipients_for_target(&root, &target);
        assert!(
            result.is_ok(),
            "pass accepts short key IDs and lets GnuPG resolve them"
        );
    }

    #[test]
    fn test_resolve_with_subkey_marker() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let target = root.join("fido2/example.com/cred.gpg");
        fs::create_dir_all(target.parent().unwrap()).unwrap();

        write_gpg_id(&root, "ABCDEF0123456789ABCDEF0123456789ABCDEF01!\n");

        let result = gpg_id::resolve_recipients_for_target(&root, &target);
        assert!(result.is_ok(), "key IDs with ! marker should be accepted");
    }

    // ── find_nearest_gpg_id ───────────────────────────────────────────────

    #[test]
    fn test_find_nearest_gpg_id_root_only() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let target = root.join("fido2/example.com/cred.gpg");
        fs::create_dir_all(target.parent().unwrap()).unwrap();

        write_gpg_id(&root, "ABCDEF0123456789ABCDEF0123456789ABCDEF01\n");

        let adapter = create_adapter(&root);
        let (found_path, content) = adapter.find_nearest_gpg_id(&target).unwrap();
        assert_eq!(found_path, root.join(".gpg-id"));
        assert!(content.contains("ABCDEF"));
    }

    #[test]
    fn test_find_nearest_gpg_id_prefers_closest() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let fido2_dir = root.join("fido2");
        let rp_dir = fido2_dir.join("example.com");
        let target = rp_dir.join("cred.gpg");
        fs::create_dir_all(target.parent().unwrap()).unwrap();

        write_gpg_id(&root, "ROOT00000000000000000000000000000000001\n");
        write_gpg_id(&rp_dir, "RP000000000000000000000000000000000003\n");

        let adapter = create_adapter(&root);
        let (found_path, _) = adapter.find_nearest_gpg_id(&target).unwrap();
        assert_eq!(found_path, rp_dir.join(".gpg-id"));
    }

    /// Shell lines of a fake `gpg` that writes its stdin to the `--output` file.
    #[cfg(unix)]
    pub(crate) const FAKE_GPG_WRITES_OUTPUT: &str = "out=\nprev=\nfor a in \"$@\"; do [ \"$prev\" = --output ] && out=\"$a\"; prev=\"$a\"; done\ncat > \"$out\"\n";

    #[test]
    fn the_fix_for_a_shared_folder_fits_the_folder() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let above = dir.path().join("it's above");
        let store = above.join("store");
        fs::create_dir_all(store.join("fido2/example.org")).unwrap();
        let above_fix = format!("chmod go-w {}", shell_quote(&above.to_string_lossy()));
        let store_fix = format!("chmod -R go-rwx {}", shell_quote(&store.to_string_lossy()));
        let move_it = "Move the store to a folder that only you can write to.".to_string();
        let modes = [&above, &store, &store.join("fido2/example.org")];
        for (above_mode, store_mode, site_mode, fix) in [
            (0o755, 0o755, 0o755, None),
            (0o755, 0o775, 0o755, Some(store_fix.clone())),
            (0o775, 0o755, 0o755, Some(above_fix.clone())),
            (
                0o775,
                0o775,
                0o755,
                Some(format!("{above_fix}\n{store_fix}")),
            ),
            (0o1777, 0o775, 0o755, Some(move_it)),
            (0o755, 0o755, 0o775, Some(store_fix)),
        ] {
            for (folder, mode) in modes.iter().zip([above_mode, store_mode, site_mode]) {
                fs::set_permissions(folder, fs::Permissions::from_mode(mode)).unwrap();
            }
            let blocked = |entries| write_blocked(&store, Path::new("fido2"), entries);
            for (entries, applies) in [
                (Entries::All, true),
                (Entries::PasskeysOf("example.org"), true),
                (Entries::PasskeysOf("example.com"), site_mode == 0o755),
                (Entries::Pin, site_mode == 0o755),
            ] {
                match (blocked(entries), fix.as_ref().filter(|_| applies)) {
                    (None, None) => {}
                    (Some(text), Some(fix)) => {
                        assert_eq!(
                            text.split_once('\n')
                                .unwrap()
                                .1
                                .trim_start_matches("Fix it with:\n"),
                            fix
                        );
                    }
                    other => panic!("{above_mode:o} {store_mode:o} {site_mode:o}: {other:?}"),
                }
            }
        }
    }

    fn leftover_temporaries(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".tmp."))
            .collect()
    }

    fn age_file(path: &Path, age: std::time::Duration) {
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(std::time::SystemTime::now() - age)
            .unwrap();
    }

    #[test]
    fn only_the_exact_temp_file_names_are_recognized() {
        assert_eq!(temp_file_name(42, "ab12.gpg"), ".tmp.42.ab12.gpg.new");
        assert!(is_temp_file_name(&temp_file_name(42, "ab12.gpg")));
        assert!(is_temp_file_name(".tmp.1.x.gpg.new"));
        for other in [
            "ab12.gpg",
            ".tmp.42.ab12.gpg",
            ".tmp.abc.ab12.gpg.new",
            ".tmp..ab12.gpg.new",
            ".tmp.42..gpg.new",
            "tmp.42.ab12.gpg.new",
            ".reencrypt.42.ab12.gpg",
            ".tmp.42.ab12.gpg.new.bak",
        ] {
            assert!(!is_temp_file_name(other), "{other}");
        }
    }

    /// Initialisation removes stale temporary files of the exact naming, inside RP directories
    /// only, and leaves everything else alone (fresh ones, other names, credentials, files outside
    /// the credential subtree, symlinks).
    #[cfg(unix)]
    #[test]
    fn stale_temp_files_are_removed_at_initialisation_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path();
        let fido2 = store.join("fido2");
        let rp = fido2.join("example.com");
        fs::create_dir_all(&rp).unwrap();
        fs::create_dir_all(store.join("other")).unwrap();

        let stale = rp.join(".tmp.4242.aa.gpg.new");
        let fresh = rp.join(".tmp.4243.bb.gpg.new");
        let credential = rp.join("cc.gpg");
        let lookalike = rp.join(".tmp.abc.dd.gpg.new");
        let reencrypt_name = rp.join(".tmp.4242.ee.gpg");
        let outside = store.join("other/.tmp.4242.ff.gpg.new");
        let at_root = fido2.join(".tmp.4242.gg.gpg.new");
        let pin = fido2.join(".tmp.4242.pin_retries.local.gpg.new");
        for path in [
            &stale,
            &fresh,
            &credential,
            &lookalike,
            &reencrypt_name,
            &outside,
            &at_root,
            &pin,
        ] {
            fs::write(path, b"x").unwrap();
        }
        let old = std::time::Duration::from_secs(3600);
        for path in [
            &stale,
            &lookalike,
            &reencrypt_name,
            &outside,
            &at_root,
            &pin,
        ] {
            age_file(path, old);
        }
        let link = rp.join(".tmp.4244.hh.gpg.new");
        std::os::unix::fs::symlink(&credential, &link).unwrap();

        assert_eq!(remove_stale_temp_files(&fido2), 2);

        assert!(!stale.exists() && !pin.exists());
        for kept in [
            &fresh,
            &credential,
            &lookalike,
            &reencrypt_name,
            &outside,
            &at_root,
        ] {
            assert!(kept.exists(), "{}", kept.display());
        }
        assert!(link.symlink_metadata().is_ok(), "a symlink is left alone");
    }

    /// Review L3: GnuPG's `--output <target>` truncates in place. The ciphertext goes to a
    /// temporary file that is renamed over the target, so the target holds the previous bytes
    /// for as long as GnuPG runs and the complete new ones afterwards.
    #[cfg(unix)]
    #[test]
    fn gnupg_encrypt_replaces_the_target_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let fake_gpg = dir.path().join("gpg");
        let target = dir.path().join("credential.gpg");
        let seen = dir.path().join("seen-by-gpg");
        fs::write(&target, b"previous").unwrap();
        let script = format!(
            "#!/bin/sh\n{FAKE_GPG_WRITES_OUTPUT}cat '{}' > '{}'\nexit 0\n",
            target.display(),
            seen.display()
        );
        write_fake_gpg(&fake_gpg, &script);

        encrypt_with_gnupg_binary(&fake_gpg, &["alice".to_string()], b"new", &target).unwrap();

        assert_eq!(
            fs::read(&seen).unwrap(),
            b"previous",
            "target untouched while gpg ran"
        );
        assert_eq!(fs::read(&target).unwrap(), b"new");
        assert!(leftover_temporaries(dir.path()).is_empty());
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    /// A GnuPG that fails after writing part of its output must leave the previous credential
    /// intact and no temporary file behind.
    #[cfg(unix)]
    #[test]
    fn a_failed_gnupg_encrypt_keeps_the_previous_target() {
        let dir = tempfile::tempdir().unwrap();
        let fake_gpg = dir.path().join("gpg");
        let target = dir.path().join("credential.gpg");
        fs::write(&target, b"previous").unwrap();
        let script = format!("#!/bin/sh\n{FAKE_GPG_WRITES_OUTPUT}echo 'gpg: failed' >&2\nexit 2\n");
        write_fake_gpg(&fake_gpg, &script);

        let error = encrypt_with_gnupg_binary(&fake_gpg, &["alice".to_string()], b"new", &target)
            .unwrap_err();

        assert!(error.to_string().contains("GPG encryption failed"));
        assert_eq!(fs::read(&target).unwrap(), b"previous");
        assert!(leftover_temporaries(dir.path()).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn gnupg_encrypt_forwards_recipient_selectors_verbatim_and_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let fake_gpg = dir.path().join("gpg");
        let args_file = dir.path().join("args");
        let output = dir.path().join("credential.gpg");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n{FAKE_GPG_WRITES_OUTPUT}exit 0\n",
            args_file.display()
        );
        write_fake_gpg(&fake_gpg, &script);

        let recipients = vec![
            "alice@example.com".to_string(),
            "DEADBEEF".to_string(),
            "0x1234567890ABCDEF!".to_string(),
            "alice@example.com ".to_string(),
            "group-name".to_string(),
        ];

        encrypt_with_gnupg_binary(&fake_gpg, &recipients, b"secret", &output).unwrap();

        let args = fs::read_to_string(args_file).unwrap();
        let args: Vec<&str> = args.lines().collect();
        let forwarded: Vec<&str> = args
            .windows(2)
            .filter(|window| window[0] == "--recipient")
            .map(|window| window[1])
            .collect();

        assert_eq!(
            forwarded,
            vec![
                "alice@example.com",
                "DEADBEEF",
                "0x1234567890ABCDEF!",
                "alice@example.com ",
                "group-name",
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn gnupg_encrypt_propagates_recipient_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let fake_gpg = dir.path().join("gpg");
        write_fake_gpg(
            &fake_gpg,
            "#!/bin/sh\ncat >/dev/null\necho 'gpg: error reading key: No public key' >&2\nexit 2\n",
        );

        let recipients = vec!["definitely-not-a-real-recipient".to_string()];
        let error = encrypt_with_gnupg_binary(
            &fake_gpg,
            &recipients,
            b"secret",
            &dir.path().join("credential.gpg"),
        )
        .unwrap_err();

        let message = error.to_string();
        assert!(message.contains("GPG encryption failed"));
        assert!(message.contains("No public key"));
    }

    #[test]
    fn test_find_nearest_gpg_id_outside_store_fails() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("store");
        fs::create_dir_all(&root).unwrap();

        let outside = dir.path().join("outside/cred.gpg");
        let adapter = create_adapter(&root);
        let result = adapter.find_nearest_gpg_id(&outside);
        assert!(result.is_err());
    }
}
