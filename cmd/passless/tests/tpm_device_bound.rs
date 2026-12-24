//! Integration tests for device-bound (fixedTPM) TPM credential keys using swtpm.

#![cfg(feature = "tpm")]

use passless_rs::pin_storage::PinStorage;
use passless_rs::storage::tpm::portable::{
    PortableParent, TpmCredentialKeyProvider, build_device_bound_bundle,
};
use soft_fido2::{Credential, CredentialBackupState, Extensions, PinState, RelyingParty, User};
use soft_fido2_ctap::key_provider::{
    CredentialKey, CredentialKeyError, CredentialKeyProvider, CredentialKeyProviderId,
    GeneratedCredentialKey,
};
use soft_fido2_ctap::{SecBytes, SecPinHash};

use std::fs::Permissions;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command};
use std::time::Duration;

use p256::PublicKey;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use tss_esapi::Context;
use tss_esapi::constants::CapabilityType;
use tss_esapi::structures::{CapabilityData, Public};
use tss_esapi::traits::UnMarshall;

const ES256: i32 = -7;
const PERSISTENT_FIRST: u32 = 0x8100_0000;
const TRANSIENT_FIRST: u32 = 0x8000_0000;

struct Swtpm {
    child: Child,
    port: u16,
    _dir: tempfile::TempDir,
}

impl Swtpm {
    /// The swtpm TCTI expects the control port to be `port + 1`.
    fn new(port: u16) -> Self {
        let dir = tempfile::tempdir().expect("create temp dir");
        let child = Command::new("swtpm")
            .args(["socket", "--tpm2", "--tpmstate"])
            .arg(format!("dir={}", dir.path().display()))
            .args(["--ctrl", &format!("type=tcp,port={}", port + 1)])
            .args(["--server", &format!("type=tcp,port={port}")])
            .args(["--flags", "not-need-init,startup-clear"])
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

    fn provider(&self) -> TpmCredentialKeyProvider {
        TpmCredentialKeyProvider::new_device_bound(Some(self.tcti())).expect("create provider")
    }

    /// Bring the TPM into dictionary-attack lockout: TPM2_DictionaryAttackParameters with
    /// `newMaxTries` 0, authorized by the empty password of the lockout hierarchy.
    fn lock_out(&self) {
        const COMMAND: [u8; 39] = [
            0x80, 0x02, 0, 0, 0, 39, 0, 0, 0x01, 0x3a, // TPM_ST_SESSIONS, size, command
            0x40, 0x00, 0x00, 0x0a, // TPM_RH_LOCKOUT
            0, 0, 0, 9, 0x40, 0x00, 0x00, 0x09, 0, 0, 0, 0, 0, // TPM_RS_PW, empty password
            0, 0, 0, 0, // newMaxTries
            0, 0, 0x03, 0xe8, // newRecoveryTime
            0, 0, 0x03, 0xe8, // lockoutRecovery
        ];
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).expect("connect to swtpm");
        stream.write_all(&COMMAND).expect("send command");
        let mut header = [0; 10];
        stream.read_exact(&mut header).expect("read response");
        assert_eq!(header[6..], [0; 4], "TPM response code");
    }

    fn handles(&self, first: u32) -> usize {
        let mut context =
            Context::new(self.tcti().parse().expect("parse TCTI")).expect("create context");
        let (data, _) = context
            .get_capability(CapabilityType::Handles, first, 16)
            .expect("list handles");
        match data {
            CapabilityData::Handles(list) => list.len(),
            _ => panic!("expected handles"),
        }
    }
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn assert_signs(provider: &TpmCredentialKeyProvider, generated: &GeneratedCredentialKey) {
    let message = b"test message to sign";
    let signature = provider
        .sign(&generated.key, ES256, message)
        .expect("sign message");
    let public_key =
        PublicKey::from_sec1_bytes(&generated.cose_public_key).expect("valid public key");
    VerifyingKey::from(&public_key)
        .verify(
            message,
            &Signature::from_der(&signature).expect("parse DER signature"),
        )
        .expect("verify signature");
}

#[test]
fn keys_are_fixed_to_the_tpm_and_work_without_provisioning() {
    let swtpm = Swtpm::new(26011);
    let provider = swtpm.provider();
    assert!(provider.is_ready());

    let generated = provider.generate(ES256).expect("generate key");
    assert_eq!(generated.key.provider.as_bytes(), b"tpm-device-v1");
    assert_eq!(provider.provider_id().as_bytes(), b"tpm-device-v1");

    let material: serde_json::Value =
        serde_json::from_slice(generated.key.material.as_slice()).expect("parse material");
    let public_blob: Vec<u8> =
        serde_json::from_value(material["public_blob"].clone()).expect("parse public blob");
    let attributes = Public::unmarshall(&public_blob)
        .expect("unmarshall public")
        .object_attributes();
    assert!(attributes.fixed_tpm());
    assert!(attributes.fixed_parent());
    assert!(attributes.sensitive_data_origin());
    assert!(attributes.no_da());

    assert_signs(&provider, &generated);
    // The parent is derived again, so a restarted daemon can use the key.
    drop(provider);
    assert_signs(&swtpm.provider(), &generated);
}

#[test]
fn keys_work_in_dictionary_attack_lockout() {
    let swtpm = Swtpm::new(26071);
    let provider = swtpm.provider();
    let generated = provider.generate(ES256).expect("generate key");

    swtpm.lock_out();
    assert_signs(&provider, &generated);
    let generated = provider.generate(ES256).expect("generate key in lockout");
    assert_signs(&provider, &generated);
}

#[test]
fn operations_leave_no_object_in_the_tpm() {
    let swtpm = Swtpm::new(26021);
    let provider = swtpm.provider();
    let generated = provider.generate(ES256).expect("generate key");
    // A TPM has few transient slots: a leaked handle makes a later operation fail.
    for _ in 0..10 {
        assert_signs(&provider, &generated);
    }
    assert!(
        provider
            .sign(&tampered(&generated.key), ES256, b"message")
            .is_err()
    );
    assert_eq!(swtpm.handles(TRANSIENT_FIRST), 0);
    assert_eq!(swtpm.handles(PERSISTENT_FIRST), 0);
}

#[test]
fn keys_do_not_work_on_another_tpm() {
    let swtpm_a = Swtpm::new(26031);
    let swtpm_b = Swtpm::new(26041);
    let generated = swtpm_a.provider().generate(ES256).expect("generate key");

    assert_eq!(
        swtpm_b.provider().sign(&generated.key, ES256, b"message"),
        Err(CredentialKeyError::InvalidKeyMaterial)
    );
}

#[test]
fn device_bound_and_portable_keys_are_not_mixed() {
    let swtpm = Swtpm::new(26051);
    let dir = tempfile::tempdir().expect("create temp dir");
    PortableParent::new(dir.path().to_path_buf(), Some(swtpm.tcti()))
        .expect("create parent")
        .provision(&[0x42; 32])
        .expect("provision");
    let portable = TpmCredentialKeyProvider::new(dir.path().to_path_buf(), Some(swtpm.tcti()))
        .expect("create portable provider");
    let device_bound = swtpm.provider();

    let portable_key = portable.generate(ES256).expect("generate portable key");
    let device_key = device_bound.generate(ES256).expect("generate device key");
    assert_signs(&portable, &portable_key);
    assert_signs(&device_bound, &device_key);

    assert_eq!(
        device_bound.sign(&portable_key.key, ES256, b"message"),
        Err(CredentialKeyError::UnsupportedProvider)
    );
    assert_eq!(
        portable.sign(&device_key.key, ES256, b"message"),
        Err(CredentialKeyError::UnsupportedProvider)
    );
    // A portable key relabelled as device-bound must not pass for one.
    let relabelled = CredentialKey::new(
        CredentialKeyProviderId::new(b"tpm-device-v1"),
        portable_key.key.format_version,
        portable_key.key.material.clone(),
    );
    assert_eq!(
        device_bound.sign(&relabelled, ES256, b"message"),
        Err(CredentialKeyError::InvalidKeyMaterial)
    );
}

#[test]
fn software_keys_cannot_be_imported() {
    let swtpm = Swtpm::new(26061);
    assert!(
        swtpm
            .provider()
            .import_existing_es256_key(&[0x01; 32])
            .is_err()
    );
}

/// Flip one bit of the TPM-encrypted private part.
fn tampered(key: &CredentialKey) -> CredentialKey {
    let mut material: serde_json::Value =
        serde_json::from_slice(key.material.as_slice()).expect("parse material");
    let byte = &mut material["private_blob"][40];
    *byte = (byte.as_u64().expect("byte") ^ 1).into();
    CredentialKey::new(
        key.provider.clone(),
        key.format_version,
        SecBytes::from_slice(&serde_json::to_vec(&material).expect("serialize material")),
    )
}

#[test]
fn a_whole_store_works_in_lockout() {
    let swtpm = Swtpm::new(26081);
    let dir = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
        .expect("create temp dir");
    let (provider, mut storage, pin_storage) =
        build_device_bound_bundle(dir.path().to_path_buf(), Some(swtpm.tcti()), true)
            .expect("open store");
    swtpm.lock_out();

    let mut generated = provider.generate(ES256).expect("generate key");
    storage
        .write_credential(&Credential {
            id: vec![0xaa, 0xbb],
            rp: RelyingParty {
                id: "example.com".to_string(),
                name: None,
            },
            user: User {
                id: vec![1],
                name: None,
                display_name: None,
            },
            sign_count: 0,
            alg: ES256,
            key: generated.key,
            created: 1,
            discoverable: true,
            backup_state: CredentialBackupState::NotEligible,
            extensions: Extensions::default(),
        })
        .expect("write passkey");
    let mut pin_state = PinState::new();
    pin_state.pin_hash = Some(SecPinHash::new([0x42; 32]));
    pin_state.retries = 5;
    pin_storage
        .save_pin_state(&pin_state)
        .expect("save PIN state");

    let pin_state = pin_storage.load_pin_state().expect("load PIN state");
    assert!(pin_state.is_pin_set());
    assert_eq!(pin_state.retries, 5);
    generated.key = storage
        .read_credential_from_path_no_cache(&dir.path().join("example.com/aabb.tpm"))
        .expect("read passkey")
        .key;
    assert_signs(&provider, &generated);
}
