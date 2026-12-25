//! Passkeys and PIN state sealed to a TPM (swtpm): in dictionary-attack lockout, from older versions,
//! with several stores on one TPM, and on a TPM without P-256.

#![cfg(feature = "tpm")]

use passless_rs::pin_storage::PinStorage;
use passless_rs::pin_storage::tpm::TpmPinStorage;
use passless_rs::storage::{
    CANNOT_OPEN, CredentialFilter, CredentialStorage, TpmStorageAdapter, for_each_readable,
};
use passless_rs::util::{create_secure_dir_all, write_secure_file};
use soft_fido2::{Credential, CredentialBackupState, CredentialKey, Extensions, PinState};
use soft_fido2::{RelyingParty, User};
use soft_fido2_ctap::{SecBytes, SecPinHash};

use std::fs::Permissions;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::ops::ControlFlow;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::Duration;

use tss_esapi::Context;

struct Swtpm {
    child: Child,
    port: u16,
    _dir: tempfile::TempDir,
}

impl Swtpm {
    /// The swtpm TCTI expects the control port to be `port + 1`.
    fn new(port: u16) -> Self {
        Self::start(port, tempfile::tempdir().expect("create temp dir"), &[])
    }

    fn start(port: u16, dir: tempfile::TempDir, args: &[&str]) -> Self {
        let child = Command::new("swtpm")
            .args(["socket", "--tpm2", "--tpmstate"])
            .arg(format!("dir={}", dir.path().display()))
            .args(["--ctrl", &format!("type=tcp,port={}", port + 1)])
            .args(["--server", &format!("type=tcp,port={port}")])
            .args(["--flags", "not-need-init,startup-clear"])
            .args(args)
            .spawn()
            .expect("spawn swtpm");
        let swtpm = Self {
            child,
            port,
            _dir: dir,
        };
        for _ in 0..100 {
            if Context::new(swtpm.tcti().parse().expect("parse TCTI")).is_ok() {
                return swtpm;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("swtpm failed to start");
    }

    fn tcti(&self) -> String {
        format!("swtpm:host=127.0.0.1,port={}", self.port)
    }

    /// TPM2_DictionaryAttackParameters, authorized by the empty password of the lockout hierarchy.
    /// With `max_tries` 0 the TPM is in lockout, with another value it leaves it.
    fn set_max_tries(&self, max_tries: u8) {
        let command: [u8; 39] = [
            0x80, 0x02, 0, 0, 0, 39, 0, 0, 0x01, 0x3a, // TPM_ST_SESSIONS, size, command
            0x40, 0x00, 0x00, 0x0a, // TPM_RH_LOCKOUT
            0, 0, 0, 9, 0x40, 0x00, 0x00, 0x09, 0, 0, 0, 0, 0, // TPM_RS_PW, empty password
            0, 0, 0, max_tries, // newMaxTries
            0, 0, 0x03, 0xe8, // newRecoveryTime
            0, 0, 0x03, 0xe8, // lockoutRecovery
        ];
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).expect("connect to swtpm");
        stream.write_all(&command).expect("send command");
        let mut header = [0; 10];
        stream.read_exact(&mut header).expect("read response");
        assert_eq!(header[6..], [0; 4], "TPM response code");
    }

    fn storage(&self, dir: &Path) -> TpmStorageAdapter {
        TpmStorageAdapter::new_with_options(dir.to_path_buf(), Some(self.tcti()), true)
            .expect("open storage")
    }

    fn pin_storage(&self, dir: &Path) -> TpmPinStorage {
        TpmPinStorage::new(dir.to_path_buf(), Some(self.tcti()))
    }
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A directory that only its owner can open: Passless writes to no other.
fn store_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
        .expect("create temp dir")
}

fn credential() -> Credential {
    Credential {
        id: vec![0xaa, 0xbb],
        rp: RelyingParty {
            id: "example.com".to_string(),
            name: None,
        },
        user: User {
            id: vec![1],
            name: Some("alice".to_string()),
            display_name: None,
        },
        sign_count: 7,
        alg: -7,
        key: CredentialKey::software(SecBytes::from_slice(&[0x9d; 32])),
        created: 123,
        discoverable: true,
        backup_state: CredentialBackupState::NotEligible,
        extensions: Extensions::default(),
    }
}

fn pin_state() -> PinState {
    let mut state = PinState::new();
    state.pin_hash = Some(SecPinHash::new([0x42; 32]));
    state.retries = 5;
    state
}

fn credential_path(dir: &Path) -> PathBuf {
    dir.join("example.com").join("aabb.tpm")
}

/// Whether the credential and the PIN state can be read from the files.
fn readable(storage: &TpmStorageAdapter, pin_storage: &TpmPinStorage, dir: &Path) -> (bool, bool) {
    let credential_read = storage
        .read_credential_from_path_no_cache(&credential_path(dir))
        .map(|read| assert_eq!(read.key.material.as_slice(), &[0x9d; 32]))
        .is_ok();
    let pin_read = pin_storage
        .load_pin_state()
        .map(|state| assert_eq!(state.retries, 5))
        .is_ok();
    (credential_read, pin_read)
}

/// A TPM and a store that v0.33.0 wrote, except for the passkey `ccdd` of v0.13.0.
///
/// See `fixtures/tpm-v0.33.0/README.md`.
fn store_of_v0_33_0(port: u16) -> (Swtpm, tempfile::TempDir) {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tpm-v0.33.0");
    let read = |name: &str| std::fs::read(fixture.join(name)).expect("read fixture");

    let state = tempfile::tempdir().expect("create temp dir");
    std::fs::write(
        state.path().join("tpm2-00.permall"),
        read("tpm2-00.permall"),
    )
    .expect("write TPM state");
    let store = store_dir();
    create_secure_dir_all(store.path().join("example.com")).expect("create directory");
    for name in [
        "pin_state.json.tpm",
        "example.com/aabb.tpm",
        "example.com/ccdd.tpm",
    ] {
        write_secure_file(store.path().join(name), &read(name)).expect("write old file");
    }
    (Swtpm::start(port, state, &[]), store)
}

#[test]
fn passkeys_and_pin_state_work_in_lockout() {
    let swtpm = Swtpm::new(26111);
    let dir = store_dir();
    let mut storage = swtpm.storage(dir.path());
    let pin_storage = swtpm.pin_storage(dir.path());
    storage
        .write_credential(&credential())
        .expect("write passkey");
    pin_storage.save_pin_state(&pin_state()).expect("save PIN");

    swtpm.set_max_tries(0);
    assert_eq!(
        readable(&storage, &pin_storage, dir.path()),
        (true, true),
        "(passkey, PIN state)"
    );
    storage
        .write_credential(&credential())
        .expect("write passkey in lockout");
    pin_storage
        .save_pin_state(&pin_state())
        .expect("save PIN in lockout");
}

#[test]
fn stores_of_older_versions_stay_readable_and_are_sealed_again_when_written() {
    let (swtpm, dir) = store_of_v0_33_0(26121);
    let mut storage = swtpm.storage(dir.path());
    let pin_storage = swtpm.pin_storage(dir.path());
    assert_eq!(
        readable(&storage, &pin_storage, dir.path()),
        (true, true),
        "(passkey, PIN state)"
    );

    // They stay closed in lockout, and open again after it: no failed attempt keeps a TPM slot.
    swtpm.set_max_tries(0);
    for _ in 0..5 {
        assert_eq!(
            readable(&storage, &pin_storage, dir.path()),
            (false, false),
            "(passkey, PIN state) in lockout"
        );
    }
    swtpm.set_max_tries(5);
    assert_eq!(
        readable(&storage, &pin_storage, dir.path()),
        (true, true),
        "(passkey, PIN state) after the lockout"
    );

    storage
        .write_credential(&credential())
        .expect("write passkey");
    pin_storage.save_pin_state(&pin_state()).expect("save PIN");
    swtpm.set_max_tries(0);
    assert_eq!(
        readable(&storage, &pin_storage, dir.path()),
        (true, true),
        "(passkey, PIN state) in lockout, written again"
    );
}

#[test]
fn passkeys_sealed_without_aad_open_unless_they_were_changed() {
    let (swtpm, dir) = store_of_v0_33_0(26141);
    let storage = swtpm.storage(dir.path());
    let old = dir.path().join("example.com/ccdd.tpm");
    let read = storage
        .read_credential_from_path_no_cache(&old)
        .expect("read passkey of v0.13.0");
    assert_eq!(read.key.material.as_slice(), &[0x9d; 32]);

    for path in [old, credential_path(dir.path())] {
        let mut blob: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).expect("read file")).expect("parse file");
        let byte = &mut blob["encrypted_data"][0];
        *byte = (byte.as_u64().expect("byte") ^ 1).into();
        write_secure_file(&path, &serde_json::to_vec(&blob).expect("serialize"))
            .expect("write changed file");
        assert!(
            storage.read_credential_from_path_no_cache(&path).is_err(),
            "{} opens after a change",
            path.display()
        );
    }
}

/// Its file is damaged, or from another TPM.
#[test]
fn a_passkey_that_cannot_be_opened_does_not_hide_the_others() {
    let of = |id: u8| Credential {
        id: vec![id; 4],
        ..credential()
    };
    let other_tpm = Swtpm::new(26171);
    let other_dir = store_dir();
    let mut other = other_tpm.storage(other_dir.path());
    other.write_credential(&of(1)).expect("write passkey");
    let file = |dir: &Path| dir.join("example.com/01010101.tpm");
    let of_other_tpm = std::fs::read(file(other_dir.path())).expect("read file");

    let swtpm = Swtpm::new(26181);
    // The good one is read after it, or before.
    for good in [2, 0] {
        let dir = store_dir();
        let mut storage = swtpm.storage(dir.path());
        storage.write_credential(&of(good)).expect("write passkey");
        storage.write_credential(&of(1)).expect("write passkey");
        let sealed = std::fs::read(file(dir.path())).expect("read file");
        let changed = |field: &str| {
            let mut blob: serde_json::Value = serde_json::from_slice(&sealed).expect("parse");
            let byte = &mut blob[field][20];
            *byte = (byte.as_u64().expect("byte") ^ 1).into();
            serde_json::to_vec(&blob).expect("serialize")
        };
        for (case, bytes) in [
            of_other_tpm.clone(),
            changed("encrypted_data"),
            changed("tpm_private"),
            b"junk".to_vec(),
            Vec::new(),
        ]
        .into_iter()
        .enumerate()
        {
            write_secure_file(file(dir.path()), &bytes).expect("write file");
            let mut storage = swtpm.storage(dir.path());
            let mut found = Vec::new();
            let site = CredentialFilter::ByRp("example.com".to_string());
            let unreadable = for_each_readable(&mut storage, site, |credential| {
                found.push(credential.id[0]);
                ControlFlow::Continue(())
            });
            let context = format!("case {case}, good one {good}");
            assert_eq!(
                (unreadable.expect(&context), found),
                (1, vec![good]),
                "{context}"
            );
            assert_eq!(storage.read(&[1; 4]).unwrap_err(), CANNOT_OPEN, "{context}");
        }
    }

    // A TPM that does not answer is not a damaged passkey.
    let dir = store_dir();
    let mut storage = swtpm.storage(dir.path());
    storage.write_credential(&of(1)).expect("write passkey");
    let mut storage = swtpm.storage(dir.path());
    drop(swtpm);
    let site = CredentialFilter::ByRp("example.com".to_string());
    let read = for_each_readable(&mut storage, site, |_| ControlFlow::Continue(()));
    assert!(matches!(read, Err(ref e) if *e != CANNOT_OPEN), "{read:?}");
}

/// A link to itself does not open, for root neither.
#[test]
fn a_site_that_can_be_listed_again_needs_no_restart() {
    let swtpm = Swtpm::new(26191);
    let dir = store_dir();
    let mut storage = swtpm.storage(dir.path());
    storage
        .write_credential(&credential())
        .expect("write passkey");
    let (site, aside) = (dir.path().join("example.com"), dir.path().join(".aside"));
    std::fs::rename(&site, &aside).expect("move the directory");
    std::os::unix::fs::symlink(&site, &site).expect("make a link");

    let mut storage = swtpm.storage(dir.path());
    let mut read = || {
        let site = CredentialFilter::ByRp("example.com".to_string());
        let mut found = 0;
        for_each_readable(&mut storage, site, |_| {
            found += 1;
            ControlFlow::Continue(())
        })
        .map(|_| found)
    };
    assert!(read().is_err());
    std::fs::remove_file(&site).expect("remove the link");
    std::fs::rename(&aside, &site).expect("move the directory back");
    assert_eq!(read(), Ok(1));
}

/// swtpm has three slots for sessions, like a TPM without a resource manager. Each open store holds
/// one, and so does each access to PIN state.
#[test]
fn several_stores_work_on_one_tpm() {
    let swtpm = Swtpm::new(26151);
    let dirs = [store_dir(), store_dir(), store_dir()];
    let pin_storage = swtpm.pin_storage(dirs[0].path());
    let mut storages = vec![swtpm.storage(dirs[0].path()), swtpm.storage(dirs[1].path())];
    pin_storage
        .save_pin_state(&pin_state())
        .expect("save PIN with two open stores");
    assert_eq!(pin_storage.load_pin_state().expect("load PIN").retries, 5);

    storages.push(swtpm.storage(dirs[2].path()));
    for (storage, dir) in storages.iter_mut().zip(&dirs) {
        storage
            .write_credential(&credential())
            .expect("write passkey with three open stores");
        storage
            .read_credential_from_path_no_cache(&credential_path(dir.path()))
            .expect("read passkey with three open stores");
    }
}

#[test]
fn a_tpm_without_p256_seals_under_the_rsa_key() {
    let profile = r#"profile={"Name":"custom:no-p256","Algorithms":"rsa,rsa-min-size=1024,tdes,tdes-min-size=128,sha1,hmac,aes,aes-min-size=128,mgf1,keyedhash,xor,sha256,sha384,sha512,null,rsassa,rsaes,rsapss,oaep,kdf2,kdf1-sp800-108,ecdsa,ecdh,kdf1-sp800-56a,ecc,ecc-min-size=384,ecc-nist,symcipher,cmac,ctr,ofb,cbc,cfb,ecb"}"#;
    let state = tempfile::tempdir().expect("create temp dir");
    let swtpm = Swtpm::start(26161, state, &["--profile", profile]);
    let dir = store_dir();
    let mut storage = swtpm.storage(dir.path());
    let pin_storage = swtpm.pin_storage(dir.path());
    storage
        .write_credential(&credential())
        .expect("write passkey");
    pin_storage.save_pin_state(&pin_state()).expect("save PIN");
    assert_eq!(
        readable(&storage, &pin_storage, dir.path()),
        (true, true),
        "(passkey, PIN state)"
    );
}
