//! `passless crypto encrypt-store`: seal the files of the configured `local` stores with the
//! current encryption key. Encrypts a plaintext store once, and re-encrypts one after a rotation.
//! Each file is replaced atomically, so an interrupted run is continued by running it again.

use crate::instance_lock::InstanceLock;
use crate::pin_storage::local::PIN_STATE_FILENAME;
use crate::storage::CredentialFilter;
use crate::storage::credential::Credential;
use crate::storage::envelope::{
    DAEMON_STORE, KeyRing, OpenError, Record, StoreCipher, is_envelope,
};
use crate::storage::index::{CredentialIndexes, CredentialPathInfo, load_credential_paths};
use crate::util::{atomic_write_in_dir, remove_interrupted_writes};

use passless_core::config::{AppConfig, Args, BackendConfig};
use passless_core::error::{Error, Result};

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use zeroize::Zeroizing;

/// One `local` store: where its credentials and its PIN state are.
struct Store {
    name: String,
    credentials: PathBuf,
    pin: PathBuf,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Outcome {
    changed: usize,
    current: usize,
    failed: Vec<String>,
}

pub fn run(args: &mut Args, dry_run: bool) -> Result<()> {
    let config = AppConfig::load(args)?;
    let keys = KeyRing::load(&config.security)?.ok_or_else(|| {
        Error::Config("set PASSLESS_ENCRYPTION_KEY or encryption_key_file first".to_string())
    })?;
    config
        .apply_security_hardening()
        .map_err(|e| Error::Other(e.to_string()))?;
    let stores = local_stores(&config)?;
    if stores.is_empty() {
        println!("No `local` store is configured: nothing to encrypt.");
        return Ok(());
    }
    let mut failed = 0;
    for store in &stores {
        // The daemon holds the same lock: it must not write while files are replaced.
        let _lock = InstanceLock::acquire(&BackendConfig::Local {
            path: store.credentials.display().to_string(),
        })?;
        let outcome = encrypt(store, &keys, dry_run)?;
        println!(
            "{}: {} {}, {} already current, {} failed",
            store.credentials.display(),
            outcome.changed,
            if dry_run { "to encrypt" } else { "encrypted" },
            outcome.current,
            outcome.failed.len()
        );
        for failure in &outcome.failed {
            eprintln!("  {failure}");
        }
        failed += outcome.failed.len();
    }
    if failed > 0 {
        return Err(Error::Storage(format!(
            "{failed} file(s) were left unchanged. Passless does not start while one of them is not \
             encrypted: restore it from a backup, or move it out of the store"
        )));
    }
    if !dry_run {
        println!(
            "Backups and old disk blocks may still hold the unencrypted or old files. Keep a copy \
             of the key apart from the store: without it the passkeys are lost."
        );
    }
    Ok(())
}

fn local_stores(config: &AppConfig) -> Result<Vec<Store>> {
    let mut stores = Vec::new();
    if let BackendConfig::Local { path } = config.backend()? {
        stores.push(Store {
            name: DAEMON_STORE.to_string(),
            credentials: path.clone().into(),
            pin: path.into(),
        });
    }
    #[cfg(feature = "agent")]
    for (name, profile) in &config.agents.profiles {
        if let Some(passless_core::agent::config::AgentStorageConfig::Local { path, pin_path }) =
            &profile.storage
        {
            let id = passless_core::agent::ProfileId::new(name.to_string())
                .map_err(|e| Error::Config(e.to_string()))?;
            stores.push(Store {
                name: crate::agent::runtime::profile_store_name(&id),
                credentials: path.clone(),
                pin: pin_path.clone(),
            });
        }
    }
    Ok(stores)
}

fn encrypt(store: &Store, keys: &Arc<KeyRing>, dry_run: bool) -> Result<Outcome> {
    let cipher = StoreCipher::new(keys.clone(), &store.name);
    let mut outcome = Outcome::default();
    let indexes = load_credential_paths(&store.credentials, "bin")
        .and_then(CredentialIndexes::all_listed)
        .map_err(|e| Error::Storage(e.to_string()))?;
    let mut paths = indexes.resolve_filter(&CredentialFilter::None, &store.credentials);
    paths.sort();
    if !dry_run {
        // They can hold unencrypted keys.
        let sites = fs::read_dir(&store.credentials)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .map(|entry| entry.path());
        for dir in sites.chain([store.credentials.clone()]) {
            if !dir.exists() {
                continue;
            }
            remove_interrupted_writes(&dir)
                .map_err(|e| Error::Storage(format!("{}: {e}", dir.display())))?;
        }
    }
    for path in paths {
        let Some(named) = CredentialPathInfo::from_path(&path, "bin") else {
            continue;
        };
        let record = Record::Credential {
            rp_id: named.rp_id.as_str(),
            id: &named.cred_id,
        };
        // A file that is not the credential its name says would be sealed as if it were.
        let valid = |bytes: &[u8]| {
            Credential::from_bytes(bytes)
                .is_ok_and(|c| c.id == named.cred_id && c.rp.id == named.rp_id.as_str())
        };
        reseal(&path, &cipher, record, valid, dry_run, &mut outcome);
    }
    let pin = store.pin.join(PIN_STATE_FILENAME);
    if pin.exists() {
        let valid = |bytes: &[u8]| serde_json::from_slice::<serde_json::Value>(bytes).is_ok();
        reseal(
            &pin,
            &cipher,
            Record::PinState,
            valid,
            dry_run,
            &mut outcome,
        );
    }
    Ok(outcome)
}

fn reseal(
    path: &Path,
    cipher: &StoreCipher,
    record: Record<'_>,
    valid: impl Fn(&[u8]) -> bool,
    dry_run: bool,
    outcome: &mut Outcome,
) {
    let result = (|| -> std::result::Result<bool, String> {
        let bytes = Zeroizing::new(fs::read(path).map_err(|e| e.to_string())?);
        let plaintext = if is_envelope(&bytes) {
            let plaintext = cipher
                .open(record, &bytes)
                .map_err(|e: OpenError| e.to_string())?;
            if cipher.is_current(&bytes) {
                return Ok(false);
            }
            plaintext
        } else {
            bytes
        };
        if !valid(&plaintext) {
            return Err("not the record its name says".to_string());
        }
        if !dry_run {
            let sealed = cipher.seal(record, &plaintext);
            // Never replace the only copy with something that does not open.
            if cipher.open(record, &sealed).as_ref() != Ok(&plaintext) {
                return Err("verification of the encrypted record failed".to_string());
            }
            let dir = path.parent().ok_or("no parent directory")?;
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or("invalid file name")?;
            atomic_write_in_dir(dir, name, &sealed).map_err(|e| e.to_string())?;
        }
        Ok(true)
    })();
    match result {
        Ok(true) => outcome.changed += 1,
        Ok(false) => outcome.current += 1,
        Err(e) => outcome.failed.push(format!("{}: {e}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::storage::envelope::tests::keyring;
    use crate::storage::{CredentialStorage, LocalStorageAdapter};

    #[test]
    fn encrypts_once_rotates_and_leaves_what_it_cannot_verify() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        // Files are only replaced in a private directory.
        fs::set_permissions(&root, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let credential = crate::storage::local::tests::credential(1);
        LocalStorageAdapter::new(root.clone())
            .unwrap()
            .write(crate::storage::credential_ref(&credential))
            .unwrap();
        fs::write(root.join(PIN_STATE_FILENAME), b"{\"retries\":8}").unwrap();
        let file = root.join("example.com/01010101.bin");
        let plaintext = fs::read(&file).unwrap();
        // A copy under another name is not the credential that name says.
        let impostor = root.join("example.com/ffff.bin");
        fs::write(&impostor, &plaintext).unwrap();

        let interrupted = root.join("example.com/.tmp.1.01010101.bin");
        fs::write(&interrupted, &plaintext).unwrap();

        let store = Store {
            name: DAEMON_STORE.to_string(),
            credentials: root.clone(),
            pin: root.clone(),
        };
        let dry = encrypt(&store, &keyring(1, None), true).unwrap();

        assert_eq!((dry.changed, dry.failed.len()), (2, 1), "{:?}", dry.failed);
        assert_eq!(
            fs::read(&file).unwrap(),
            plaintext,
            "a dry run writes nothing"
        );

        let first = encrypt(&store, &keyring(1, None), false).unwrap();
        assert_eq!((first.changed, first.failed.len()), (2, 1));
        assert!(!interrupted.exists());
        assert_eq!(fs::read(&impostor).unwrap(), plaintext);
        fs::remove_file(&impostor).unwrap();
        let again = encrypt(&store, &keyring(1, None), false).unwrap();
        assert_eq!((again.changed, again.current), (0, 2));

        let rotated = encrypt(&store, &keyring(2, Some(1)), false).unwrap();
        assert_eq!((rotated.changed, rotated.failed.len()), (2, 0));
        let cipher = StoreCipher::new(keyring(2, None), DAEMON_STORE);
        let mut opened = LocalStorageAdapter::new_with_options(root, true, Some(cipher)).unwrap();
        assert!(opened.read(&credential.id).unwrap().key.material == credential.key.material);
    }
}
