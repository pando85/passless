//! Local file system storage adapter

pub mod init;

use crate::storage::credential::Credential;
use crate::storage::envelope::{Record, StoreCipher, check_files, open_record, seal_record};
use crate::storage::index::{
    CredentialIndexes, CredentialPathInfo, load_credential_paths, update_indexes_on_delete,
    update_indexes_on_write, warn_insecure_rp_dirs,
};
use crate::storage::rp_id::validate_rp_id_for_storage;
use crate::storage::{CANNOT_OPEN, CredentialFilter, CredentialStorage, open_error};
#[cfg(feature = "sync")]
use crate::storage::{ReadError, ScanError, Stamp, StoredFile, SyncReader, ValidatedRpId, index};
use crate::util::{atomic_write_in_dir, create_secure_dir_all};

use soft_fido2::Result;

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use log::{debug, error, info, warn};
use zeroize::Zeroizing;

pub struct LocalStorageAdapter {
    storage_dir: PathBuf,
    /// Encrypts the files; without one they are plaintext.
    cipher: Option<StoreCipher>,
    indexes: CredentialIndexes,
    iteration_index: usize,
    iteration_files: Vec<PathBuf>,
}

impl LocalStorageAdapter {
    #[cfg(test)]
    pub fn new(storage_dir: PathBuf) -> Result<Self> {
        Self::new_with_options(storage_dir, true, None).map_err(|_| soft_fido2::Error::Other)
    }

    pub fn new_with_options(
        storage_dir: PathBuf,
        allow_create_without_prompt: bool,
        cipher: Option<StoreCipher>,
    ) -> passless_core::error::Result<Self> {
        let allow_create_without_prompt = cfg!(debug_assertions) && allow_create_without_prompt;
        info!("Using local file system backend");
        info!("Storage path: {}", storage_dir.display());

        if storage_dir.is_absolute() {
            warn!("Storage path is absolute: {}", storage_dir.display());
        } else {
            debug!("Storage path is relative: {}", storage_dir.display());
        }

        self::init::ensure_initialized(&storage_dir, allow_create_without_prompt)?;

        let indexes = load_credential_paths(&storage_dir, "bin")
            .map_err(|e| passless_core::Error::Storage(e.to_string()))?;
        let paths = indexes.resolve_filter(&CredentialFilter::None, &storage_dir);
        check_files(cipher.as_ref(), paths.iter().map(PathBuf::as_path))?;
        warn_insecure_rp_dirs(&storage_dir);

        debug!("Loaded {} credentials into indexes", indexes.id.len());

        Ok(Self {
            storage_dir,
            cipher,
            indexes,
            iteration_index: 0,
            iteration_files: Vec::new(),
        })
    }

    /// `synced`: mark it. Otherwise it keeps the mark that it has.
    fn save_credential(&mut self, cred: &soft_fido2::Credential, synced: bool) -> Result<()> {
        let mut our_cred = Credential::from_soft_fido2(cred);

        let rp_id = validate_rp_id_for_storage(cred.rp.id.as_str())
            .map_err(|_| soft_fido2::Error::Other)?;

        let path_info = CredentialPathInfo::new(rp_id, cred.id.clone(), "bin".to_string());

        let path = path_info.to_path(&self.storage_dir);
        our_cred.synced = synced
            || path.exists()
                && read_record(&path, self.cipher.as_ref()).is_ok_and(|old| old.synced);

        let parent = path.parent().ok_or(soft_fido2::Error::Other)?;
        create_secure_dir_all(parent).map_err(|e| {
            error!("Failed to create credential directory: {}", e);
            soft_fido2::Error::Other
        })?;

        let bytes = seal_record(
            self.cipher.as_ref(),
            Record::Credential {
                rp_id: path_info.rp_id.as_str(),
                id: &path_info.cred_id,
            },
            Zeroizing::new(our_cred.to_bytes()?),
        );

        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(soft_fido2::Error::Other)?;
        atomic_write_in_dir(parent, filename, &bytes).map_err(|e| {
            error!("Failed to persist credential: {}", e);
            soft_fido2::Error::Other
        })?;

        update_indexes_on_write(&mut self.indexes, path_info);

        debug!("Saved credential");
        Ok(())
    }

    fn find_next(&mut self) -> Result<soft_fido2::Credential> {
        debug!(
            "Finding next credential (index: {}/{})",
            self.iteration_index,
            self.iteration_files.len()
        );

        while let Some(path) = self.iteration_files.get(self.iteration_index) {
            self.iteration_index += 1;
            match load_credential(path, self.cipher.as_ref()) {
                // Its file is gone since the index was made. There can be others.
                Err(soft_fido2::Error::DoesNotExist) => continue,
                result => return result,
            }
        }
        debug!("No more credentials matching filter");
        Err(soft_fido2::Error::DoesNotExist)
    }
}

fn load_credential(path: &Path, cipher: Option<&StoreCipher>) -> Result<soft_fido2::Credential> {
    read_record(path, cipher).map(|record| record.to_soft_fido2())
}

fn read_record(path: &Path, cipher: Option<&StoreCipher>) -> Result<Credential<'static>> {
    debug!("Loading credential");
    // The identity the file claims by its name, which the envelope has to confirm. The name holds
    // the credential ID, so only the site is logged.
    let named = CredentialPathInfo::from_path(path, "bin").ok_or(CANNOT_OPEN)?;
    let rp_id = named.rp_id.as_str();
    let mut file = fs::File::open(path).map_err(|e| {
        error!("Failed to open a credential file of {rp_id}: {e}");
        open_error(&e)
    })?;
    let mut contents = Zeroizing::new(Vec::new());
    file.read_to_end(&mut contents).map_err(|e| {
        error!("Failed to read a credential file of {rp_id}: {e}");
        soft_fido2::Error::Other
    })?;
    let record = Record::Credential {
        rp_id,
        id: &named.cred_id,
    };
    let contents = open_record(cipher, record, contents).map_err(|e| {
        error!("Cannot open a credential of {rp_id}: {e}");
        CANNOT_OPEN
    })?;

    Credential::from_bytes(&contents).map_err(|_| {
        error!("Cannot open a credential of {rp_id}: it is malformed");
        CANNOT_OPEN
    })
}

#[cfg(feature = "sync")]
struct LocalReader {
    storage_dir: PathBuf,
    cipher: Option<StoreCipher>,
}

#[cfg(feature = "sync")]
impl SyncReader for LocalReader {
    fn scan(&self) -> std::result::Result<Option<Vec<StoredFile>>, ScanError> {
        index::scan_credentials(&self.storage_dir, "bin")
            .map_err(|e| ScanError::Failed(e.to_string()))
    }

    fn read(
        &self,
        rp_id: &str,
        id: &[u8],
        _card: bool,
    ) -> std::result::Result<(soft_fido2::Credential, Stamp), ReadError> {
        let rp_id = rp_id.parse::<ValidatedRpId>().map_err(|e| e.to_string())?;
        let path = index::get_credential_path(&self.storage_dir, &rp_id, id, "bin");
        let stamp = Stamp::of(&path).map_err(|e| e.to_string())?;
        let credential =
            load_credential(&path, self.cipher.as_ref()).map_err(|e| format!("{e:?}"))?;
        Ok((credential, stamp))
    }
}

impl CredentialStorage for LocalStorageAdapter {
    fn read_first(&mut self, filter: CredentialFilter) -> Result<soft_fido2::Credential> {
        debug!("Reading first credential matching filter");

        self.iteration_index = 0;
        self.iteration_files = self.indexes.resolve_filter(&filter, &self.storage_dir);

        debug!("Found {} matching paths", self.iteration_files.len());

        self.find_next()
    }

    fn read_next(&mut self) -> Result<soft_fido2::Credential> {
        self.find_next()
    }

    fn read(&mut self, id: &[u8]) -> Result<soft_fido2::Credential> {
        debug!("read called for credential ID");

        let path_info = self
            .indexes
            .id
            .get(id)
            .ok_or(soft_fido2::Error::DoesNotExist)?;

        let path = path_info.to_path(&self.storage_dir);
        load_credential(&path, self.cipher.as_ref())
    }

    fn write(&mut self, cred_ref: soft_fido2::CredentialRef) -> Result<()> {
        self.save_credential(&cred_ref.to_owned(), false)
    }

    #[cfg(feature = "agent")]
    fn write_synced(&mut self, credential: soft_fido2::CredentialRef) -> Result<()> {
        self.save_credential(&credential.to_owned(), true)
    }

    #[cfg(feature = "agent")]
    fn is_synced(&mut self, id: &[u8]) -> Result<bool> {
        let info = self.indexes.id.get(id);
        let path = info
            .ok_or(soft_fido2::Error::DoesNotExist)?
            .to_path(&self.storage_dir);
        read_record(&path, self.cipher.as_ref()).map(|record| record.synced)
    }

    fn delete(&mut self, id: &[u8]) -> Result<()> {
        debug!("delete called for credential ID");

        let path_info = self
            .indexes
            .id
            .get(id)
            .ok_or(soft_fido2::Error::DoesNotExist)?;

        let path = path_info.to_path(&self.storage_dir);

        fs::remove_file(&path).map_err(|_| soft_fido2::Error::Other)?;

        update_indexes_on_delete(&mut self.indexes, id);

        debug!("Deleted credential");
        Ok(())
    }

    fn count_credentials(&self) -> usize {
        let count = self.indexes.id.len();
        debug!("count_credentials: {}", count);
        count
    }

    /// From the path index: no credential file is read.
    fn count_for_rp(&self, rp_id: &str) -> Option<usize> {
        self.indexes.known_count_for_rp(rp_id)
    }

    /// From the path index: nothing is read, decrypted or unsealed.
    fn insecure_credential_dirs(&self) -> Vec<(PathBuf, u32)> {
        crate::storage::index::insecure_rp_dirs(&self.storage_dir)
    }

    fn indexed_credentials(&self) -> Option<Vec<(String, Vec<u8>)>> {
        Some(self.indexes.credentials())
    }

    fn unlisted_sites(&mut self) -> Vec<String> {
        self.indexes.list_again(&self.storage_dir, "bin")
    }

    #[cfg(feature = "sync")]
    fn sync_reader(&self) -> Option<Box<dyn SyncReader>> {
        Some(Box::new(LocalReader {
            storage_dir: self.storage_dir.clone(),
            cipher: self.cipher.clone(),
        }))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn count_for_rp_reads_the_index_without_opening_credential_files() {
        let dir = tempfile::tempdir().unwrap();
        let rp_dir = dir.path().join("example.com");
        std::fs::create_dir_all(&rp_dir).unwrap();
        for id in ["aa", "bb"] {
            let path = rp_dir.join(format!("{id}.bin"));
            std::fs::write(&path, b"not a credential").unwrap();
            // Unreadable: a count that opened the file would fail.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let adapter = LocalStorageAdapter::new(dir.path().to_path_buf()).unwrap();
        assert_eq!(adapter.count_for_rp("example.com"), Some(2));
        assert_eq!(adapter.count_for_rp("example.org"), Some(0));
        // The boxed adapter forwards the method instead of falling back to the default `None`.
        let boxed: Box<dyn CredentialStorage> = Box::new(adapter);
        assert_eq!(boxed.count_for_rp("example.com"), Some(2));
        assert_eq!(
            CredentialStorage::count_for_rp(&boxed, "example.com"),
            Some(2)
        );
    }

    /// Credential ID `[id; 4]` of alice at example.com.
    pub fn credential(id: u8) -> soft_fido2::Credential {
        soft_fido2::Credential {
            id: vec![id; 4],
            rp: soft_fido2::RelyingParty {
                id: "example.com".to_string(),
                name: None,
            },
            user: soft_fido2::User {
                id: vec![9; 16],
                name: Some("alice".to_string()),
                display_name: None,
            },
            sign_count: 0,
            alg: -7,
            key: soft_fido2_ctap::CredentialKey::software(soft_fido2_ctap::SecBytes::new(vec![
                7;
                32
            ])),
            created: 0,
            discoverable: true,
            backup_state: soft_fido2::CredentialBackupState::default(),
            extensions: soft_fido2::Extensions::default(),
        }
    }

    fn cipher(store: &str, key: u8) -> Option<StoreCipher> {
        Some(StoreCipher::new(
            crate::storage::envelope::tests::keyring(key, None),
            store,
        ))
    }

    fn open(dir: &Path, cipher: Option<StoreCipher>) -> passless_core::Result<LocalStorageAdapter> {
        LocalStorageAdapter::new_with_options(dir.to_path_buf(), true, cipher)
    }

    #[test]
    fn only_a_file_that_is_gone_is_a_credential_that_does_not_exist() {
        let dir = tempfile::tempdir().unwrap();
        let credential = credential(1);
        let mut store = open(dir.path(), None).unwrap();
        store.save_credential(&credential, false).unwrap();
        let file = dir.path().join("example.com/01010101.bin");
        fs::remove_file(&file).unwrap();
        // It does not open, for root neither.
        std::os::unix::fs::symlink(&file, &file).unwrap();
        let by_rp = || CredentialFilter::ByRp("example.com".to_string());
        assert_eq!(
            store.read(&credential.id).unwrap_err(),
            soft_fido2::Error::Other
        );
        assert_eq!(
            store.read_first(by_rp()).unwrap_err(),
            soft_fido2::Error::Other
        );
        fs::remove_file(&file).unwrap();
        assert_eq!(
            store.read(&credential.id).unwrap_err(),
            soft_fido2::Error::DoesNotExist
        );
    }

    #[test]
    fn an_encrypted_store_round_trips_and_shows_no_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let original = credential(1);
        let mut store = open(dir.path(), cipher("alice", 1)).unwrap();
        store.save_credential(&original, false).unwrap();

        let file = dir.path().join("example.com/01010101.bin");
        let on_disk = fs::read(&file).unwrap();
        assert!(crate::storage::envelope::is_envelope(&on_disk));
        assert!(!on_disk.windows(5).any(|window| window == b"alice"));

        let mut reopened = open(dir.path(), cipher("alice", 1)).unwrap();
        let read = reopened.read(&original.id).unwrap();
        assert_eq!(read.user.name, original.user.name);
        assert!(read.key.material == original.key.material);

        // Copied to another site or another person's store, it does not open.
        let moved = dir.path().join("example.org");
        fs::create_dir(&moved).unwrap();
        fs::copy(&file, moved.join("01010101.bin")).unwrap();
        fs::remove_file(&file).unwrap();
        let mut other_site = open(dir.path(), cipher("alice", 1)).unwrap();
        assert!(other_site.read(&original.id).is_err());
        fs::rename(moved.join("01010101.bin"), &file).unwrap();
        let mut bob = open(dir.path(), cipher("bob", 1)).unwrap();
        assert!(bob.read(&original.id).is_err());
    }

    /// A file under a key that is gone, or damaged, between or besides good ones.
    #[test]
    fn a_passkey_that_cannot_be_opened_does_not_hide_the_others() {
        let good = |store: &mut LocalStorageAdapter| {
            let mut found = Vec::new();
            let site = CredentialFilter::ByRp("example.com".into());
            let unreadable = crate::storage::for_each_readable(store, site, |credential| {
                found.push(credential.id[0]);
                std::ops::ControlFlow::Continue(())
            });
            found.sort();
            (found, unreadable.unwrap())
        };
        for encrypted in [false, true] {
            // The order of a directory is not known, so each of them is the bad one once.
            for bad in 1..=3 {
                let dir = tempfile::tempdir().unwrap();
                let key = || encrypted.then(|| cipher("alice", 1)).flatten();
                let mut store = open(dir.path(), key()).unwrap();
                for id in 1..=3 {
                    store.save_credential(&credential(id), false).unwrap();
                }
                let other = tempfile::tempdir().unwrap();
                let mut old = open(other.path(), cipher("alice", 9)).unwrap();
                old.save_credential(&credential(bad), false).unwrap();
                let name = format!("example.com/{}.bin", format!("{bad:02x}").repeat(4));
                let under_old_key = fs::read(other.path().join(&name)).unwrap();
                for bytes in [&under_old_key[..], b"junk", b""] {
                    fs::write(dir.path().join(&name), bytes).unwrap();
                    let expected: Vec<_> = (1..=3).filter(|id| *id != bad).collect();
                    assert_eq!(good(&mut store), (expected, 1));
                    assert_eq!(store.read(&[bad; 4]).unwrap_err(), CANNOT_OPEN);
                }
                // Its file is gone, but the index still has it.
                fs::remove_file(dir.path().join(&name)).unwrap();
                assert_eq!(good(&mut store).0.len(), 2);
            }
        }
    }

    #[test]
    fn a_store_and_its_key_must_match_at_startup() {
        let dir = tempfile::tempdir().unwrap();
        open(dir.path(), None)
            .unwrap()
            .save_credential(&credential(1), false)
            .unwrap();
        let error = open(dir.path(), cipher("alice", 1)).err().unwrap();
        assert!(error.to_string().contains("encrypt-store"), "{error}");

        let dir = tempfile::tempdir().unwrap();
        open(dir.path(), cipher("alice", 1))
            .unwrap()
            .save_credential(&credential(1), false)
            .unwrap();
        for wrong in [None, cipher("alice", 2)] {
            let error = open(dir.path(), wrong).err().unwrap();
            assert!(error.to_string().contains("not configured"), "{error}");
        }
    }

    /// `cargo test --release -- --ignored --nocapture read_latency`
    #[test]
    #[ignore = "a measurement, not a check"]
    fn read_latency() {
        for (name, cipher) in [("plaintext", None), ("encrypted", cipher("alice", 1))] {
            let dir = tempfile::tempdir().unwrap();
            let mut store = open(dir.path(), cipher).unwrap();
            store.save_credential(&credential(1), false).unwrap();
            let start = std::time::Instant::now();
            for _ in 0..10_000 {
                store.read(&[1; 4]).unwrap();
            }
            println!("{name}: {:?} per read", start.elapsed() / 10_000);
        }
    }
}
