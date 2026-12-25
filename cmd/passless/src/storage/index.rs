use crate::storage::CredentialFilter;
use crate::storage::rp_id::ValidatedRpId;
#[cfg(feature = "sync")]
use crate::storage::{Stamp, StoredFile};
use crate::util::{bytes_to_hex, shell_quote};

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use log::{debug, error, info, warn};
use sha2::{Digest, Sha256};

pub const CREDENTIAL_CACHE_TTL: Duration = Duration::from_secs(30);
pub const MAX_CACHE_SIZE: usize = 10;

#[derive(Debug, Clone)]
pub struct CredentialPathInfo {
    pub rp_id: ValidatedRpId,
    pub cred_id: Vec<u8>,
    pub extension: String,
}

impl CredentialPathInfo {
    pub fn new(rp_id: ValidatedRpId, cred_id: Vec<u8>, extension: String) -> Self {
        Self {
            rp_id,
            cred_id,
            extension,
        }
    }

    pub fn from_path(path: &Path, extension: &str) -> Option<Self> {
        let filename = path.file_name()?.to_str()?;
        let cred_id = parse_cred_id_from_filename(filename, extension)?;

        let parent = path.parent()?;
        let rp_id_str = parent.file_name()?.to_str()?;

        let rp_id = match rp_id_str.parse::<ValidatedRpId>() {
            Ok(id) => id,
            Err(e) => {
                warn!(
                    "Skipping credential at {}: invalid RP ID directory name: {}",
                    path.display(),
                    e
                );
                return None;
            }
        };

        Some(Self {
            rp_id,
            cred_id,
            extension: extension.to_string(),
        })
    }

    pub fn to_path(&self, base_dir: &Path) -> PathBuf {
        get_credential_path(base_dir, &self.rp_id, &self.cred_id, &self.extension)
    }

    pub fn rp_id_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.rp_id.as_bytes());
        hasher.finalize().into()
    }
}

#[derive(Default)]
pub struct CredentialIndexes {
    pub id: HashMap<Vec<u8>, CredentialPathInfo>,
    pub rp: HashMap<String, Vec<Vec<u8>>>,
    pub rp_hash: HashMap<[u8; 32], Vec<Vec<u8>>>,
    /// Names of the sites' directories that could not be listed: they may have credentials that are not in
    /// the index.
    pub unlisted: BTreeSet<String>,
}

impl CredentialIndexes {
    pub fn resolve_filter(&self, filter: &CredentialFilter, base_dir: &Path) -> Vec<PathBuf> {
        match filter {
            CredentialFilter::None => self
                .id
                .values()
                .map(|path_info| path_info.to_path(base_dir))
                .collect(),
            CredentialFilter::ById(id) => {
                if let Some(path_info) = self.id.get(id) {
                    vec![path_info.to_path(base_dir)]
                } else {
                    Vec::new()
                }
            }
            CredentialFilter::ByRp(rp_id) => self
                .rp
                .get(rp_id)
                .map(|cred_ids| {
                    cred_ids
                        .iter()
                        .filter_map(|cred_id| {
                            self.id
                                .get(cred_id)
                                .map(|path_info| path_info.to_path(base_dir))
                        })
                        .collect()
                })
                .unwrap_or_default(),
            CredentialFilter::ByHash(hash) => self
                .rp_hash
                .get(hash)
                .map(|cred_ids| {
                    cred_ids
                        .iter()
                        .filter_map(|cred_id| {
                            self.id
                                .get(cred_id)
                                .map(|path_info| path_info.to_path(base_dir))
                        })
                        .collect()
                })
                .unwrap_or_default(),
        }
    }

    /// How many credentials the index holds for exactly `rp_id`, counted from the path index
    /// alone: no credential file is opened, decrypted or unsealed. It counts what
    /// [`CredentialFilter::ByRp`] would iterate, so a file that would fail to decrypt is counted.
    // Read by the agent registration path only.
    #[cfg_attr(not(feature = "agent"), allow(dead_code))]
    ///
    /// The RP matches ASCII-case-insensitively, as the sign path's post-filter does
    /// (`eq_ignore_ascii_case` on the credential's RP ID): a credential stored under a
    /// differently-cased RP directory belongs to the same site and is counted (review L4).
    pub fn count_for_rp(&self, rp_id: &str) -> usize {
        let rp_id = rp_id.trim();
        self.rp
            .iter()
            .filter(|(stored, _)| stored.eq_ignore_ascii_case(rp_id))
            .flat_map(|(_, cred_ids)| cred_ids)
            .filter(|cred_id| self.id.contains_key(*cred_id))
            .count()
    }

    /// [`Self::count_for_rp`], unless the site's directory could not be listed.
    #[cfg_attr(not(feature = "agent"), allow(dead_code))]
    pub fn known_count_for_rp(&self, rp_id: &str) -> Option<usize> {
        let mut unlisted = self.unlisted.iter();
        let is_unlisted = unlisted.any(|site| site.eq_ignore_ascii_case(rp_id.trim()));
        (!is_unlisted).then(|| self.count_for_rp(rp_id))
    }

    /// A copy of a site's directory has the same credentials under another name, so each site keeps its own
    /// list.
    fn add(&mut self, path_info: CredentialPathInfo) {
        let cred_id = path_info.cred_id.clone();
        let site = self.rp.entry(path_info.rp_id.to_string()).or_default();
        site.push(cred_id.clone());
        let by_hash = self.rp_hash.entry(path_info.rp_id_hash()).or_default();
        by_hash.push(cred_id.clone());
        self.id.insert(cred_id, path_info);
    }

    /// List the directories again that could not be listed, for a store that otherwise reads its
    /// directory only at the start. Returns those that still cannot be.
    pub fn list_again(&mut self, storage_dir: &Path, extension: &str) -> Vec<String> {
        for site in std::mem::take(&mut self.unlisted) {
            match list_site(&storage_dir.join(&site), extension) {
                Ok(found) => {
                    info!("The credentials of {site} can be listed again");
                    for path_info in found {
                        // It may have been written meanwhile.
                        let known = self.id.get(&path_info.cred_id);
                        if known.is_none_or(|known| known.rp_id != path_info.rp_id) {
                            self.add(path_info);
                        }
                    }
                }
                Err(_) => {
                    self.unlisted.insert(site);
                }
            }
        }
        self.unlisted.iter().cloned().collect()
    }

    /// For a command that has to treat every credential of the store.
    pub fn all_listed(self) -> std::io::Result<Self> {
        if self.unlisted.is_empty() {
            return Ok(self);
        }
        let sites = Vec::from_iter(self.unlisted).join(", ");
        Err(std::io::Error::other(format!(
            "the credentials of {sites} cannot be listed: check the permissions of the directory"
        )))
    }

    /// Every indexed credential as `(RP ID, credential ID)`, read from the path index alone: no
    /// credential file is opened, decrypted or unsealed. Sorted for stable reports.
    // Read by the agent doctor checks only.
    #[cfg_attr(not(feature = "agent"), allow(dead_code))]
    pub fn credentials(&self) -> Vec<(String, Vec<u8>)> {
        let mut all: Vec<(String, Vec<u8>)> = self
            .id
            .values()
            .map(|info| (info.rp_id.to_string(), info.cred_id.clone()))
            .collect();
        all.sort();
        all
    }
}

pub struct CachedCredential {
    pub credential: soft_fido2::Credential,
    pub expires_at: Instant,
}

pub struct CredentialCache {
    cache: HashMap<PathBuf, CachedCredential>,
}

impl CredentialCache {
    pub fn new() -> Self {
        Self {
            cache: HashMap::new(),
        }
    }

    pub fn get(&self, path: &Path) -> Option<&CachedCredential> {
        self.cache.get(path)
    }

    /// Whether nothing is cached (tests assert that a metadata-only read decrypted nothing).
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.cache.is_empty()
    }

    pub fn insert(&mut self, path: PathBuf, credential: soft_fido2::Credential) {
        let cached = CachedCredential {
            credential,
            expires_at: Instant::now() + CREDENTIAL_CACHE_TTL,
        };
        self.cache.insert(path, cached);
        debug!(
            "Cached credential (expires in {}s)",
            CREDENTIAL_CACHE_TTL.as_secs()
        );
    }

    pub fn remove(&mut self, path: &Path) {
        if let Some(cached) = self.cache.remove(path) {
            drop(cached.credential);
        }
    }

    /// Remove an entry and return its credential, unless it expired.
    #[cfg(feature = "sync")]
    pub fn take(&mut self, path: &Path) -> Option<soft_fido2::Credential> {
        let cached = self.cache.remove(path)?;
        (Instant::now() < cached.expires_at).then_some(cached.credential)
    }

    pub fn evict_expired(&mut self) {
        let now = Instant::now();

        let expired: Vec<PathBuf> = self
            .cache
            .iter()
            .filter(|(_, cached)| now >= cached.expires_at)
            .map(|(path, _)| path.clone())
            .collect();

        for path in expired {
            debug!("Evicting expired cache entry: {:?}", path);
            if let Some(cached) = self.cache.remove(&path) {
                drop(cached.credential);
            }
        }
    }

    fn find_oldest(&self) -> Option<PathBuf> {
        self.cache
            .iter()
            .min_by_key(|(_, cached)| cached.expires_at)
            .map(|(path, _)| path.clone())
    }

    pub fn evict_oldest_if_full(&mut self) {
        if self.cache.len() >= MAX_CACHE_SIZE
            && let Some(oldest) = self.find_oldest()
        {
            debug!("Cache full - evicting oldest entry: {:?}", oldest);
            if let Some(cached) = self.cache.remove(&oldest) {
                drop(cached.credential);
            }
        }
    }
}

impl Default for CredentialCache {
    fn default() -> Self {
        Self::new()
    }
}

pub fn get_filename(cred_id: &[u8], extension: &str) -> String {
    format!("{}.{}", bytes_to_hex(cred_id), extension)
}

pub fn parse_cred_id_from_filename(filename: &str, extension: &str) -> Option<Vec<u8>> {
    let name = filename.strip_suffix(&format!(".{}", extension))?;
    if name.len() % 2 != 0 {
        return None;
    }

    let mut bytes = Vec::with_capacity(name.len() / 2);
    for i in (0..name.len()).step_by(2) {
        let byte = u8::from_str_radix(&name[i..i + 2], 16).ok()?;
        bytes.push(byte);
    }
    Some(bytes)
}

pub fn get_credential_path(
    storage_dir: &Path,
    rp_id: &ValidatedRpId,
    cred_id: &[u8],
    extension: &str,
) -> PathBuf {
    storage_dir
        .join(rp_id.as_str())
        .join(get_filename(cred_id, extension))
}

/// The credentials in the directory of one site. None if it is not a directory, or gone.
fn list_site(dir: &Path, extension: &str) -> std::io::Result<Vec<CredentialPathInfo>> {
    let gone = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    match std::fs::metadata(dir) {
        Err(e) if gone(&e) => return Ok(Vec::new()),
        Err(e) => return Err(e),
        Ok(found) if !found.is_dir() => return Ok(Vec::new()),
        Ok(_) => {}
    }
    let files = match std::fs::read_dir(dir) {
        Err(e) if gone(&e) => return Ok(Vec::new()),
        files => files?,
    };
    let mut found = Vec::new();
    for file in files {
        let path = file?.path();
        if path.extension().is_some_and(|of| of == extension) {
            found.extend(CredentialPathInfo::from_path(&path, extension));
        }
    }
    Ok(found)
}

pub fn load_credential_paths(
    storage_dir: &Path,
    extension: &str,
) -> std::io::Result<CredentialIndexes> {
    debug!("Loading credential paths (extension: {})", extension);

    let entries = match std::fs::read_dir(storage_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            debug!("There is no storage directory");
            return Ok(CredentialIndexes::default());
        }
        entries => entries?,
    };

    let mut indexes = CredentialIndexes::default();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        // The root of a volume has a `lost+found` that only root can open.
        if name.as_encoded_bytes().starts_with(b".") || name == "lost+found" {
            continue;
        }
        let found = match list_site(&entry.path(), extension) {
            Ok(found) => found,
            Err(e) => {
                let site = name.to_string_lossy();
                if site.parse::<ValidatedRpId>().is_ok() {
                    error!("Cannot list the credentials of {site}: {e}");
                    indexes.unlisted.insert(site.into_owned());
                }
                continue;
            }
        };
        for path_info in found {
            indexes.add(path_info);
        }
    }

    debug!("Loaded {} credentials into indexes", indexes.id.len());
    Ok(indexes)
}

/// Every credential file under `storage_dir`; `None` if there is no such directory. Unlike
/// [`load_credential_paths`] it fails if any part cannot be read: a caller deletes what is missing.
#[cfg(feature = "sync")]
pub fn scan_credentials(
    storage_dir: &Path,
    extension: &str,
) -> std::io::Result<Option<Vec<StoredFile>>> {
    match scan_credentials_once(storage_dir, extension) {
        // Somebody deleted a file meanwhile.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            scan_credentials_once(storage_dir, extension)
        }
        found => found,
    }
}

#[cfg(feature = "sync")]
fn scan_credentials_once(
    storage_dir: &Path,
    extension: &str,
) -> std::io::Result<Option<Vec<StoredFile>>> {
    let entries = match std::fs::read_dir(storage_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        entries => entries?,
    };
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry?;
        let hidden = entry.file_name().as_encoded_bytes().starts_with(b".");
        if hidden || !std::fs::metadata(entry.path())?.is_dir() {
            continue;
        }
        for file in std::fs::read_dir(entry.path())? {
            let path = file?.path();
            if path.extension().is_none_or(|found| found != extension) {
                continue;
            }
            if let Some(named) = CredentialPathInfo::from_path(&path, extension) {
                files.push(StoredFile {
                    rp_id: named.rp_id.to_string(),
                    id: named.cred_id,
                    stamp: Stamp::of(&path)?,
                });
            }
        }
    }
    Ok(Some(files))
}

/// Relying-party directories under `storage_dir` that the current user owns but that grant group
/// or other access, with their modes.
///
/// `create_secure_dir_all` refuses to write into such a directory, so every new credential for
/// that relying party fails to save, while existing ones still read fine. Directories created by
/// older releases, or by tools running under a permissive umask, end up like this.
pub fn insecure_rp_dirs(storage_dir: &Path) -> Vec<(PathBuf, u32)> {
    use std::os::unix::fs::MetadataExt;

    let Ok(entries) = std::fs::read_dir(storage_dir) else {
        return Vec::new();
    };
    let uid = unsafe { libc::getuid() };

    let mut insecure: Vec<(PathBuf, u32)> = entries
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| {
            let path = entry.path();
            if path
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.starts_with('.'))
            {
                return None;
            }
            let meta = std::fs::symlink_metadata(&path).ok()?;
            let mode = meta.mode() & 0o7777;
            (meta.is_dir() && meta.uid() == uid && mode & 0o077 != 0).then_some((path, mode))
        })
        .collect();
    insecure.sort();
    insecure
}

/// Warn at startup about each relying-party directory that new credentials cannot be saved in.
pub fn warn_insecure_rp_dirs(storage_dir: &Path) {
    let insecure = insecure_rp_dirs(storage_dir);
    if insecure.is_empty() {
        return;
    }
    for (path, mode) in &insecure {
        warn!(
            "Credential directory {} has insecure permissions {:o}: new credentials for this site \
             will fail to save",
            path.display(),
            mode
        );
    }
    let paths: Vec<String> = insecure
        .iter()
        .map(|(path, _)| shell_quote(&path.to_string_lossy()))
        .collect();
    warn!(
        "Fix {} credential director{} with: chmod 700 {}",
        insecure.len(),
        if insecure.len() == 1 { "y" } else { "ies" },
        paths.join(" ")
    );
}

pub fn update_indexes_on_write(indexes: &mut CredentialIndexes, path_info: CredentialPathInfo) {
    let cred_id = path_info.cred_id.clone();
    let rp_id = path_info.rp_id.clone();
    let rp_hash = path_info.rp_id_hash();

    let is_new = !indexes.id.contains_key(&cred_id);

    indexes.id.insert(cred_id.clone(), path_info);

    if is_new {
        indexes
            .rp
            .entry(rp_id.to_string())
            .or_default()
            .push(cred_id.clone());
        indexes.rp_hash.entry(rp_hash).or_default().push(cred_id);
    }
}

pub fn update_indexes_on_delete(indexes: &mut CredentialIndexes, cred_id: &[u8]) {
    if let Some(path_info) = indexes.id.remove(cred_id) {
        let rp_id_str = path_info.rp_id.to_string();
        let rp_hash = path_info.rp_id_hash();

        if let Some(cred_ids) = indexes.rp.get_mut(&rp_id_str) {
            cred_ids.retain(|id| id != cred_id);
            if cred_ids.is_empty() {
                indexes.rp.remove(&rp_id_str);
            }
        }

        if let Some(cred_ids) = indexes.rp_hash.get_mut(&rp_hash) {
            cred_ids.retain(|id| id != cred_id);
            if cred_ids.is_empty() {
                indexes.rp_hash.remove(&rp_hash);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::fs::PermissionsExt;

    /// Credential files whose contents cannot be read: any attempt to open one for decryption or
    /// unsealing would fail, so a count that matches proves the count reads paths only.
    fn unreadable_store(extension: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (rp, ids) in [
            ("example.com", &["aa", "bb"][..]),
            ("example.org", &["cc"][..]),
            ("login.example.com", &["dd"][..]),
        ] {
            let rp_dir = dir.path().join(rp);
            std::fs::create_dir_all(&rp_dir).unwrap();
            for id in ids {
                let path = rp_dir.join(format!("{id}.{extension}"));
                std::fs::write(&path, b"not a credential").unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
            }
        }
        // Files of another backend's extension and hidden directories are not credentials.
        std::fs::write(dir.path().join("example.com").join("ee.other"), b"x").unwrap();
        std::fs::create_dir_all(dir.path().join(".git").join("example.com")).unwrap();
        dir
    }

    #[test]
    fn count_for_rp_counts_the_path_index_of_every_extension() {
        for extension in ["bin", "gpg", "tpm"] {
            let dir = unreadable_store(extension);
            let indexes = load_credential_paths(dir.path(), extension).unwrap();
            assert_eq!(indexes.count_for_rp("example.com"), 2, "{extension}");
            assert_eq!(indexes.count_for_rp("example.org"), 1, "{extension}");
            // Exact RP only: a parent or a sibling domain is another RP.
            assert_eq!(indexes.count_for_rp("login.example.com"), 1, "{extension}");
            assert_eq!(indexes.count_for_rp("unlisted.example"), 0, "{extension}");
            assert_eq!(indexes.count_for_rp(""), 0, "{extension}");
        }
    }

    /// Review L4: a credential under a differently-cased RP directory is the same site.
    #[test]
    fn count_for_rp_ignores_the_case_of_the_rp_directory() {
        let dir = unreadable_store("bin");
        let variant = dir.path().join("Example.COM");
        std::fs::create_dir_all(&variant).unwrap();
        let path = variant.join("ee.bin");
        std::fs::write(&path, b"not a credential").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let indexes = load_credential_paths(dir.path(), "bin").unwrap();
        for asked in ["example.com", "EXAMPLE.com", "Example.Com", " example.com "] {
            assert_eq!(indexes.count_for_rp(asked), 3, "{asked}");
        }
        // Still exact on the label boundaries: a parent or sibling domain is another site.
        assert_eq!(indexes.count_for_rp("login.example.com"), 1);
        assert_eq!(indexes.count_for_rp("example.co"), 0);
    }

    #[test]
    fn credentials_lists_rp_and_id_pairs_from_the_path_index() {
        let dir = unreadable_store("gpg");
        let indexes = load_credential_paths(dir.path(), "gpg").unwrap();
        assert_eq!(
            indexes.credentials(),
            vec![
                ("example.com".to_string(), vec![0xaa]),
                ("example.com".to_string(), vec![0xbb]),
                ("example.org".to_string(), vec![0xcc]),
                ("login.example.com".to_string(), vec![0xdd]),
            ]
        );
    }

    #[test]
    fn count_for_rp_follows_index_writes_and_deletes() {
        let dir = unreadable_store("bin");
        let mut indexes = load_credential_paths(dir.path(), "bin").unwrap();
        let rp = "example.org".parse::<ValidatedRpId>().unwrap();
        let path = get_credential_path(dir.path(), &rp, &[0x01, 0x02], "bin");
        update_indexes_on_write(
            &mut indexes,
            CredentialPathInfo::from_path(&path, "bin").unwrap(),
        );
        assert_eq!(indexes.count_for_rp("example.org"), 2);
        update_indexes_on_delete(&mut indexes, &[0x01, 0x02]);
        update_indexes_on_delete(&mut indexes, &[0xcc]);
        assert_eq!(indexes.count_for_rp("example.org"), 0);
    }

    #[test]
    fn insecure_rp_dirs_reports_only_group_or_other_accessible_rp_dirs() {
        let dir = tempfile::tempdir().unwrap();
        for (name, mode) in [
            ("private.example", 0o700),
            ("world.example", 0o755),
            ("group.example", 0o750),
            (".hidden", 0o755),
        ] {
            let path = dir.path().join(name);
            std::fs::create_dir(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        // A file at the RP level is not a credential directory.
        std::fs::write(dir.path().join("pin_retries.local.gpg"), b"").unwrap();

        let insecure = insecure_rp_dirs(dir.path());

        assert_eq!(
            insecure,
            vec![
                (dir.path().join("group.example"), 0o750),
                (dir.path().join("world.example"), 0o755),
            ]
        );
    }

    #[test]
    fn insecure_rp_dirs_is_empty_for_a_missing_storage_dir() {
        let dir = tempfile::tempdir().unwrap();
        assert!(insecure_rp_dirs(&dir.path().join("missing")).is_empty());
    }

    #[cfg(feature = "sync")]
    #[test]
    fn a_scan_finds_every_credential_file_and_nothing_else() {
        let dir = unreadable_store("gpg");
        std::fs::write(dir.path().join("pin.gpg"), b"x").unwrap();
        std::fs::write(dir.path().join("example.com/notes.gpg"), b"x").unwrap();
        let mut found: Vec<_> = scan_credentials(dir.path(), "gpg")
            .unwrap()
            .unwrap()
            .into_iter()
            .map(|file| (file.rp_id, file.id))
            .collect();
        found.sort();
        let indexes = load_credential_paths(dir.path(), "gpg").unwrap();
        assert_eq!(found, indexes.credentials());

        let missing = scan_credentials(&dir.path().join("missing"), "gpg");
        assert_eq!(missing.unwrap(), None);
    }

    /// A link to itself does not open, for root neither.
    #[test]
    fn a_directory_that_cannot_be_listed_is_not_an_empty_one() {
        let unreadable = |path: &Path| std::os::unix::fs::symlink(path, path).unwrap();
        let dir = unreadable_store("bin");
        std::fs::write(dir.path().join("a file"), b"").unwrap();
        for ignored in ["lost+found", ".closed"] {
            unreadable(&dir.path().join(ignored));
        }
        std::os::unix::fs::symlink("gone", dir.path().join("dangling")).unwrap();
        let count = {
            let indexes = load_credential_paths(dir.path(), "bin").unwrap();
            assert!(indexes.unlisted.is_empty(), "{:?}", indexes.unlisted);
            indexes.all_listed().unwrap().id.len()
        };

        let site = dir.path().join("closed.example");
        unreadable(&site);
        let indexes = load_credential_paths(dir.path(), "bin").unwrap();
        assert_eq!(indexes.id.len(), count, "the others are there");
        assert_eq!(Vec::from_iter(&indexes.unlisted), ["closed.example"]);
        assert_eq!(indexes.known_count_for_rp("Closed.example"), None);
        assert_eq!(indexes.known_count_for_rp("example.com"), Some(2));
        let error = indexes.all_listed().err().unwrap().to_string();
        assert!(error.contains("closed.example"), "{error}");

        let mut indexes = load_credential_paths(dir.path(), "bin").unwrap();
        assert_eq!(indexes.list_again(dir.path(), "bin"), ["closed.example"]);
        std::fs::remove_file(&site).unwrap();
        std::fs::create_dir(&site).unwrap();
        std::fs::write(site.join("ab.bin"), b"").unwrap();
        for _ in 0..2 {
            assert!(indexes.list_again(dir.path(), "bin").is_empty());
            assert_eq!(indexes.known_count_for_rp("closed.example"), Some(1));
            assert_eq!(indexes.id.len(), count + 1);
        }

        // A copy of the directory does not hide the original.
        std::fs::create_dir(dir.path().join("copy.closed.example")).unwrap();
        std::fs::create_dir(dir.path().join("a.closed.example")).unwrap();
        for copy in ["copy.closed.example", "a.closed.example"] {
            std::fs::write(dir.path().join(copy).join("ab.bin"), b"").unwrap();
        }
        let copied = load_credential_paths(dir.path(), "bin").unwrap();
        for site in ["closed.example", "copy.closed.example", "a.closed.example"] {
            assert_eq!(copied.count_for_rp(site), 1, "{site}");
        }

        // The store itself.
        let site = dir.path().join("itself");
        unreadable(&site);
        assert!(load_credential_paths(&site, "bin").is_err());
        let missing = load_credential_paths(&dir.path().join("missing"), "bin").unwrap();
        assert!(missing.id.is_empty() && missing.unlisted.is_empty());
    }

    #[cfg(feature = "sync")]
    #[test]
    fn a_scan_fails_if_any_part_of_the_store_cannot_be_read() {
        // Links to themselves: they do not open, for root neither.
        let unreadable = |path: &Path| std::os::unix::fs::symlink(path, path).unwrap();
        let dir = unreadable_store("bin");
        scan_credentials(dir.path(), "bin").unwrap();

        let file = dir.path().join("example.com/ff.bin");
        unreadable(&file);
        assert!(scan_credentials(dir.path(), "bin").is_err(), "a file");
        std::fs::remove_file(&file).unwrap();

        let site = dir.path().join("example.net");
        unreadable(&site);
        assert!(scan_credentials(dir.path(), "bin").is_err(), "a site");

        assert!(scan_credentials(&site, "bin").is_err(), "the store");
        let file = dir.path().join("example.com/aa.bin");
        assert!(scan_credentials(&file, "bin").is_err(), "not a directory");
    }

    #[cfg(feature = "sync")]
    #[test]
    fn a_stamp_tells_a_file_from_the_one_that_replaced_it() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("aa.bin");
        std::fs::write(&file, b"one").unwrap();
        let first = Stamp::of(&file).unwrap();
        assert_eq!(Stamp::of(&file).unwrap(), first);
        let next = dir.path().join("next");
        std::fs::write(&next, b"two").unwrap();
        std::fs::rename(&next, &file).unwrap();
        assert_ne!(Stamp::of(&file).unwrap(), first);
    }
}
