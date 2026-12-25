//! Integration tests for TPM portable metadata sealing using swtpm.
//!
//! Verifies that credential records sealed in portable mode can be unsealed
//! on a different TPM provisioned from the same recovery seed.

#![cfg(feature = "tpm")]

mod swtpm;

use swtpm::Swtpm;

use passless_rs::storage::TpmStorageAdapter;
use passless_rs::storage::tpm::portable::PortableParent;

#[test]
fn test_tpm_portable_metadata_sealing() {
    let _ = env_logger::builder().is_test(true).try_init();

    let seed = [0x42u8; 32];
    let test_data = b"secret credential metadata payload";

    // TPM A: provision and seal
    let swtpm_a = Swtpm::new();
    let dir_a = tempfile::tempdir().expect("create temp dir");
    let storage_dir_a = dir_a.path().to_path_buf();

    let parent_a =
        PortableParent::new(storage_dir_a.clone(), Some(swtpm_a.tcti())).expect("create parent A");
    parent_a.provision(&seed).expect("provision A");

    // Create the portable_parent.json marker so new_portable succeeds
    // (PortableParent::provision already writes it)
    let adapter_a =
        TpmStorageAdapter::new_portable(storage_dir_a.clone(), Some(swtpm_a.tcti()), true)
            .expect("create portable adapter A");

    let sealed_blob = adapter_a.seal_data(test_data, b"").expect("seal data on A");

    // TPM B: provision with SAME seed, unseal
    let swtpm_b = Swtpm::new();
    let dir_b = tempfile::tempdir().expect("create temp dir");
    let storage_dir_b = dir_b.path().to_path_buf();

    let parent_b =
        PortableParent::new(storage_dir_b.clone(), Some(swtpm_b.tcti())).expect("create parent B");
    parent_b.provision(&seed).expect("provision B");

    let adapter_b =
        TpmStorageAdapter::new_portable(storage_dir_b.clone(), Some(swtpm_b.tcti()), true)
            .expect("create portable adapter B");

    let unsealed = adapter_b
        .unseal_data(&sealed_blob, b"")
        .expect("unseal data on B");
    assert_eq!(unsealed, test_data);

    // TPM C: provision with DIFFERENT seed, unseal must fail
    let swtpm_c = Swtpm::new();
    let dir_c = tempfile::tempdir().expect("create temp dir");
    let storage_dir_c = dir_c.path().to_path_buf();

    let parent_c =
        PortableParent::new(storage_dir_c.clone(), Some(swtpm_c.tcti())).expect("create parent C");
    let different_seed = [0x99u8; 32];
    parent_c.provision(&different_seed).expect("provision C");

    let adapter_c =
        TpmStorageAdapter::new_portable(storage_dir_c.clone(), Some(swtpm_c.tcti()), true)
            .expect("create portable adapter C");

    let result = adapter_c.unseal_data(&sealed_blob, b"");
    assert!(result.is_err(), "unseal on different-seed TPM must fail");
}
