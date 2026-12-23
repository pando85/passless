//! Test helper of `tests/agent-e2e` (`AGENT_E2E_SEED=store`): writes a new passkey into a local
//! store and prints the registration response that a test site verifies.
//!
//! `seed-passkey STORE RP_ID USER_ID_HEX USER_NAME`

use passless_rs::storage::{CredentialStorage, LocalStorageAdapter};

use soft_fido2::{
    CredentialBackupState, CredentialKeyProvider, CredentialRef, SoftwareCredentialKeyProvider,
};

use std::error::Error;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use ciborium::cbor;
use sha2::{Digest, Sha256};

const ES256: i32 = -7;
/// User present, user verified, attested credential data.
const FLAGS: u8 = 0x45;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [store, rp_id, user_id, user_name] = args.as_slice() else {
        return Err("usage: seed-passkey STORE RP_ID USER_ID_HEX USER_NAME".into());
    };

    let generated = SoftwareCredentialKeyProvider
        .generate(ES256)
        .map_err(|e| format!("cannot generate a key: {e:?}"))?;
    let id: [u8; 32] = rand::random();
    let created = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    let passkey = CredentialRef {
        id: &id,
        rp_id,
        rp_name: None,
        user_id: &hex::decode(user_id)?,
        user_name: Some(user_name),
        user_display_name: None,
        sign_count: &0,
        alg: &ES256,
        key: &generated.key,
        created: &created,
        discoverable: &true,
        cred_protect: None,
        backup_state: &CredentialBackupState::default(),
        cred_random: None,
    };
    LocalStorageAdapter::new_with_options(PathBuf::from(store), true, None)?
        .write(passkey)
        .map_err(|e| format!("cannot write the passkey: {e:?}"))?;

    // An uncompressed point: 0x04, x, y.
    let (x, y) = generated.cose_public_key[1..].split_at(32);
    let bytes = |b: &[u8]| ciborium::Value::Bytes(b.to_vec());
    let public_key = cbor!({ 1 => 2, 3 => ES256, -1 => 1, -2 => bytes(x), -3 => bytes(y) })?;

    let mut auth_data = Sha256::digest(rp_id.as_bytes()).to_vec();
    auth_data.push(FLAGS);
    auth_data.extend([0; 4]); // the counter
    auth_data.extend([0; 16]); // no AAGUID, as without attestation
    auth_data.extend((id.len() as u16).to_be_bytes());
    auth_data.extend(id);
    ciborium::into_writer(&public_key, &mut auth_data)?;

    let mut attestation = Vec::new();
    let object = cbor!({ "fmt" => "none", "attStmt" => {}, "authData" => bytes(&auth_data) })?;
    ciborium::into_writer(&object, &mut attestation)?;
    println!(
        "{}",
        serde_json::json!({ "id": hex::encode(id), "attestationObject": hex::encode(attestation) })
    );
    Ok(())
}
