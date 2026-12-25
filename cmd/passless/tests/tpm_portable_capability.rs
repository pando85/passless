//! Integration tests for TPM capability checks and downgrade protection.

#![cfg(feature = "tpm")]

mod swtpm;

use swtpm::Swtpm;

use passless_rs::storage::tpm::portable::parent;
use passless_rs::storage::tpm::portable::provider::validate_record_version;
use passless_rs::storage::tpm::portable::{PortableParent, TpmCredentialKeyProvider};
use soft_fido2_ctap::key_provider::{
    CredentialKey, CredentialKeyError, CredentialKeyProvider, CredentialKeyProviderId,
};

#[test]
fn test_capability_check_es256_supported() {
    let _ = env_logger::builder().is_test(true).try_init();

    let swtpm = Swtpm::new();
    let dir = tempfile::tempdir().expect("create temp dir");
    let storage_dir = dir.path().to_path_buf();

    let parent =
        PortableParent::new(storage_dir.clone(), Some(swtpm.tcti())).expect("create parent");

    let seed = [0x42u8; 32];
    parent.provision(&seed).expect("provision");

    let provider = TpmCredentialKeyProvider::new(storage_dir.clone(), Some(swtpm.tcti()))
        .expect("create provider");

    assert!(
        provider.supports_algorithm(-7),
        "swtpm must report ES256 (COSE -7) as supported via TPM2_GetCapability"
    );

    let generated = provider.generate(-7).expect("generate key on capable TPM");
    assert_eq!(generated.cose_public_key.len(), 65);
    assert_eq!(generated.cose_public_key[0], 0x04);
}

#[test]
fn test_downgrade_protection_rejects_newer_version() {
    let _ = env_logger::builder().is_test(true).try_init();

    let result = validate_record_version(parent::FORMAT_VERSION);
    assert!(result.is_ok(), "current version must be accepted");

    let newer_version = parent::FORMAT_VERSION + 1;
    let result = validate_record_version(newer_version);
    assert_eq!(
        result,
        Err(CredentialKeyError::UnsupportedFormatVersion),
        "newer version {} must be refused with UnsupportedFormatVersion",
        newer_version
    );

    let result = validate_record_version(0);
    assert_eq!(
        result,
        Err(CredentialKeyError::UnsupportedFormatVersion),
        "version 0 (unknown) must be refused with UnsupportedFormatVersion"
    );

    let far_future_version = 9999;
    let result = validate_record_version(far_future_version);
    assert_eq!(
        result,
        Err(CredentialKeyError::UnsupportedFormatVersion),
        "far-future version must be refused"
    );
}

#[test]
fn test_downgrade_protection_sign_rejects_newer_key() {
    let _ = env_logger::builder().is_test(true).try_init();

    let swtpm = Swtpm::new();
    let dir = tempfile::tempdir().expect("create temp dir");
    let storage_dir = dir.path().to_path_buf();

    let parent =
        PortableParent::new(storage_dir.clone(), Some(swtpm.tcti())).expect("create parent");

    let seed = [0x42u8; 32];
    parent.provision(&seed).expect("provision");

    let provider = TpmCredentialKeyProvider::new(storage_dir.clone(), Some(swtpm.tcti()))
        .expect("create provider");

    let generated = provider.generate(-7).expect("generate key");

    let newer_version_key = CredentialKey::new(
        CredentialKeyProviderId::new(b"tpm-portable-v1"),
        parent::FORMAT_VERSION + 1,
        generated.key.material.clone(),
    );

    let result = provider.sign(&newer_version_key, -7, b"test");
    assert_eq!(
        result,
        Err(CredentialKeyError::UnsupportedFormatVersion),
        "sign with newer-version key must return UnsupportedFormatVersion"
    );

    let zero_version_key = CredentialKey::new(
        CredentialKeyProviderId::new(b"tpm-portable-v1"),
        0,
        generated.key.material.clone(),
    );

    let result = provider.sign(&zero_version_key, -7, b"test");
    assert_eq!(
        result,
        Err(CredentialKeyError::UnsupportedFormatVersion),
        "sign with version-0 key must return UnsupportedFormatVersion"
    );
}
