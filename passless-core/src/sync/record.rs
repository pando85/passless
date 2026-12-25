//! The content of a sealed passkey: CBOR with byte strings, which keeps it small.

use super::SyncError;

use std::fmt;

use serde::{Deserialize, Serialize};
use soft_fido2::{
    Credential, CredentialBackupState, CredentialKey, CredentialKeyProviderId, Extensions,
    RelyingParty, User,
};
use soft_fido2_ctap::{SecBytes, cbor};
use zeroize::Zeroizing;

/// The longest name, as in CTAP requests.
const MAX_NAME_LEN: usize = 256;
const MAX_USER_ID_LEN: usize = 64;

/// A passkey as version 1 sends it, without its ID, which the sealing is bound to. The key is of the
/// software provider: no other can leave its machine.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncRecordV1 {
    alg: i32,
    key: SecBytes,
    key_format: u16,
    rp: String,
    rp_name: Option<String>,
    #[serde(with = "serde_bytes")]
    user: Vec<u8>,
    user_name: Option<String>,
    user_display_name: Option<String>,
    created: i64,
    sign_count: u32,
    discoverable: bool,
    /// The backup flags of WebAuthn, which are never changed.
    backup_eligible: bool,
    backed_up: bool,
    cred_protect: Option<u8>,
    cred_random: Option<SecBytes>,
    /// When it was sealed, in unix seconds.
    sealed_at: u64,
}

impl fmt::Debug for SyncRecordV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SyncRecordV1(..)")
    }
}

impl SyncRecordV1 {
    /// For sealing at `sealed_at`, which is now, in unix seconds: the server refuses another time.
    /// `None` if the key of `credential` belongs to a device.
    pub fn new(credential: &Credential, sealed_at: u64) -> Option<Self> {
        credential.key.provider.is_software().then(|| Self {
            alg: credential.alg,
            key: credential.key.material.clone(),
            key_format: credential.key.format_version,
            rp: credential.rp.id.clone(),
            rp_name: credential.rp.name.clone(),
            user: credential.user.id.clone(),
            user_name: credential.user.name.clone(),
            user_display_name: credential.user.display_name.clone(),
            created: credential.created,
            sign_count: credential.sign_count,
            discoverable: credential.discoverable,
            backup_eligible: credential.backup_state.is_eligible(),
            backed_up: credential.backup_state.is_backed_up(),
            cred_protect: credential.extensions.cred_protect,
            cred_random: credential.extensions.cred_random.clone(),
            sealed_at,
        })
    }

    pub fn rp(&self) -> &str {
        &self.rp
    }

    pub fn sealed_at(&self) -> u64 {
        self.sealed_at
    }

    pub(super) fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, SyncError> {
        // Growing would leave copies of the key behind.
        let mut bytes = Zeroizing::new(Vec::with_capacity(2 * super::MAX_SEALED_LEN));
        cbor::into_writer(self, &mut *bytes).map_err(|_| SyncError::Malformed)?;
        Ok(bytes)
    }

    /// Whoever has the public key can seal anything, so nothing here is trusted. Whether the key fits
    /// the algorithm is for the caller to check.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SyncError> {
        let record: Self = cbor::decode(bytes).map_err(|_| SyncError::Malformed)?;
        let names = [
            &record.rp_name,
            &record.user_name,
            &record.user_display_name,
        ];
        let valid = names
            .into_iter()
            .flatten()
            .all(|name| name.len() <= MAX_NAME_LEN)
            && (1..=MAX_USER_ID_LEN).contains(&record.user.len())
            && record.discoverable
            && (record.backup_eligible || !record.backed_up)
            && record
                .cred_protect
                .is_none_or(|level| (1..=3).contains(&level))
            && record
                .cred_random
                .as_ref()
                .is_none_or(|random| random.len() == 32);
        super::check_rp(&record.rp)?;
        if valid {
            Ok(record)
        } else {
            Err(SyncError::Malformed)
        }
    }

    pub fn into_credential(self, id: Vec<u8>) -> Credential {
        Credential {
            id,
            rp: RelyingParty {
                id: self.rp,
                name: self.rp_name,
            },
            user: User {
                id: self.user,
                name: self.user_name,
                display_name: self.user_display_name,
            },
            sign_count: self.sign_count,
            alg: self.alg,
            key: CredentialKey::new(
                CredentialKeyProviderId::software(),
                self.key_format,
                self.key,
            ),
            created: self.created,
            discoverable: self.discoverable,
            backup_state: match (self.backup_eligible, self.backed_up) {
                (false, _) => CredentialBackupState::NotEligible,
                (true, false) => CredentialBackupState::Eligible,
                (true, true) => CredentialBackupState::BackedUp,
            },
            extensions: Extensions {
                cred_protect: self.cred_protect,
                hmac_secret: None,
                cred_random: self.cred_random,
            },
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// A passkey with the longest fields that CTAP allows.
    pub fn longest() -> Credential {
        Credential {
            id: vec![1; 32],
            rp: RelyingParty {
                id: "r".repeat(super::super::MAX_RP_LEN),
                name: Some("n".repeat(MAX_NAME_LEN)),
            },
            user: User {
                id: vec![2; MAX_USER_ID_LEN],
                name: Some("u".repeat(MAX_NAME_LEN)),
                display_name: Some("d".repeat(MAX_NAME_LEN)),
            },
            sign_count: u32::MAX,
            alg: -35,
            key: CredentialKey::new(
                CredentialKeyProviderId::software(),
                2,
                SecBytes::new(vec![3; 48]),
            ),
            created: i64::MAX,
            discoverable: true,
            backup_state: CredentialBackupState::BackedUp,
            extensions: Extensions {
                cred_protect: Some(3),
                hmac_secret: None,
                cred_random: Some(SecBytes::new(vec![4; 32])),
            },
        }
    }

    fn round_trip(credential: &Credential) -> Result<Credential, SyncError> {
        let bytes = SyncRecordV1::new(credential, 5)
            .unwrap()
            .to_bytes()
            .unwrap();
        SyncRecordV1::from_bytes(&bytes).map(|record| record.into_credential(credential.id.clone()))
    }

    #[test]
    fn a_passkey_comes_back_as_it_was() {
        let mut credential = longest();
        assert!(round_trip(&credential).unwrap() == credential);
        for state in [
            CredentialBackupState::NotEligible,
            CredentialBackupState::Eligible,
        ] {
            credential.backup_state = state;
            credential.extensions = Extensions::default();
            credential.rp.name = None;
            credential.user.name = None;
            credential.user.display_name = None;
            assert!(round_trip(&credential).unwrap() == credential);
        }
        credential.key.provider = CredentialKeyProviderId::new(b"tpm");
        assert!(SyncRecordV1::new(&credential, 5).is_none());
    }

    #[test]
    fn a_record_that_no_passless_sends_is_refused() {
        type Change = fn(&mut Credential);
        let changes: [Change; 8] = [
            |c| c.discoverable = false,
            |c| c.rp.id = "../other".into(),
            |c| c.rp.name = Some("n".repeat(MAX_NAME_LEN + 1)),
            |c| c.user.name = Some("n".repeat(MAX_NAME_LEN + 1)),
            |c| c.user.id = Vec::new(),
            |c| c.user.id = vec![1; MAX_USER_ID_LEN + 1],
            |c| c.extensions.cred_protect = Some(4),
            |c| c.extensions.cred_random = Some(SecBytes::new(vec![1; 31])),
        ];
        for (n, change) in changes.into_iter().enumerate() {
            let mut credential = longest();
            change(&mut credential);
            let answer = round_trip(&credential).err();
            assert_eq!(answer, Some(SyncError::Malformed), "change {n}");
        }
        let mut record = SyncRecordV1::new(&longest(), 5).unwrap();
        record.backup_eligible = false;
        let bytes = record.to_bytes().unwrap();
        assert!(SyncRecordV1::from_bytes(&bytes).is_err(), "BE=0, BS=1");
        for bytes in [&b""[..], b"\xa0", b"\xff", &bytes[..bytes.len() - 1]] {
            assert!(SyncRecordV1::from_bytes(bytes).is_err());
        }
    }
}
