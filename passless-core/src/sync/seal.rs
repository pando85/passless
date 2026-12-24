//! Sealing a passkey to the server: HPKE (RFC 9180) in base mode with DHKEM(P-256, HKDF-SHA256),
//! HKDF-SHA256 and AES-256-GCM.
//!
//! ```text
//! encapsulated key (65) | ciphertext and tag
//! ```
//!
//! It hides passkeys from whoever ends TLS in front of the server, and from what listens behind it. It
//! does not authenticate the sender: that is for the user's token. There is no forward secrecy: who
//! recorded what was sent and later gets the secret of the server, a retired one too, opens it.

use super::record::SyncRecordV1;
use super::{MAX_SEALED_LEN, PublicKey, SyncError, VERSION};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::DhP256HkdfSha256;
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, single_shot_open, single_shot_seal,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

type Private = <DhP256HkdfSha256 as Kem>::PrivateKey;
type Public = <DhP256HkdfSha256 as Kem>::PublicKey;
type Encapsulated = <DhP256HkdfSha256 as Kem>::EncappedKey;

const INFO: &[u8] = b"passless/sync/v1";
const ENCAPSULATED_LEN: usize = 65;

/// What a sealed passkey is bound to. It opens only with the same.
#[derive(Clone, Copy)]
pub struct Binding<'a> {
    /// [`super::Info::store`]
    pub store: &'a str,
    pub rp: &'a str,
    pub id: &'a [u8],
}

impl Binding<'_> {
    /// Each field has its length in front, so two bindings never give the same bytes.
    fn associated_data(&self) -> Vec<u8> {
        let mut data = VERSION.to_be_bytes().to_vec();
        for field in [self.store.as_bytes(), self.rp.as_bytes(), self.id] {
            data.extend_from_slice(&(field.len() as u64).to_be_bytes());
            data.extend_from_slice(field);
        }
        data
    }
}

/// The key pair of the server.
pub struct ServerKey {
    private: Private,
    public: PublicKey,
}

impl ServerKey {
    /// Always the same pair for the same `secret`, which needs 32 random bytes at least.
    pub fn derive(secret: &[u8]) -> Self {
        let (private, public) = DhP256HkdfSha256::derive_keypair(secret);
        let public = public.to_bytes();
        Self {
            private,
            public: PublicKey {
                id: key_id(&public),
                public: URL_SAFE_NO_PAD.encode(public),
            },
        }
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// Open a passkey that was sealed for `binding`.
    pub fn open(&self, binding: Binding<'_>, sealed: &[u8]) -> Result<SyncRecordV1, SyncError> {
        let (encapsulated, ciphertext) = sealed
            .split_at_checked(ENCAPSULATED_LEN)
            .ok_or(SyncError::CannotOpen)?;
        let encapsulated =
            Encapsulated::from_bytes(encapsulated).map_err(|_| SyncError::CannotOpen)?;
        let bytes = single_shot_open::<AesGcm256, HkdfSha256, DhP256HkdfSha256>(
            &OpModeR::Base,
            &self.private,
            &encapsulated,
            INFO,
            ciphertext,
            &binding.associated_data(),
        )
        .map(Zeroizing::new)
        .map_err(|_| SyncError::CannotOpen)?;
        let record = SyncRecordV1::from_bytes(&bytes)?;
        if record.rp() != binding.rp {
            return Err(SyncError::Malformed);
        }
        Ok(record)
    }
}

/// The fingerprint of an encoded public key.
fn key_id(public: &[u8]) -> String {
    hex::encode(&Sha256::digest(public)[..16])
}

fn recipient(key: &PublicKey) -> Result<Public, SyncError> {
    let public = URL_SAFE_NO_PAD
        .decode(&key.public)
        .map_err(|_| SyncError::UnknownKey)?;
    if key.id != key_id(&public) {
        return Err(SyncError::UnknownKey);
    }
    Public::from_bytes(&public).map_err(|_| SyncError::UnknownKey)
}

/// Whether passkeys can be sealed to `key`, and its fingerprint is its own.
pub fn check_key(key: &PublicKey) -> Result<(), SyncError> {
    recipient(key).map(drop)
}

/// Seal `record` to `key`.
pub fn seal(
    key: &PublicKey,
    binding: Binding<'_>,
    record: &SyncRecordV1,
) -> Result<Vec<u8>, SyncError> {
    let recipient = recipient(key)?;
    let (encapsulated, ciphertext) = single_shot_seal::<AesGcm256, HkdfSha256, DhP256HkdfSha256>(
        &OpModeS::Base,
        &recipient,
        INFO,
        &record.to_bytes()?,
        &binding.associated_data(),
    )
    .map_err(|_| SyncError::UnknownKey)?;
    let mut sealed = encapsulated.to_bytes().to_vec();
    sealed.extend_from_slice(&ciphertext);
    if sealed.len() > MAX_SEALED_LEN {
        return Err(SyncError::TooLarge);
    }
    Ok(sealed)
}

#[cfg(test)]
mod tests {
    use super::super::record::tests::longest;
    use super::*;

    const ID: &[u8] = &[1; 32];

    fn sealed(key: &ServerKey, store: &str, id: &[u8]) -> Vec<u8> {
        let credential = longest();
        let binding = Binding {
            store,
            rp: &credential.rp.id,
            id,
        };
        seal(
            key.public(),
            binding,
            &SyncRecordV1::new(&credential, 5).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn only_the_server_opens_it_and_only_as_what_it_was_sealed_for() {
        let key = ServerKey::derive(&[1; 32]);
        let credential = longest();
        let rp = credential.rp.id.as_str();
        let bytes = sealed(&key, "vault:alice", ID);
        assert!(bytes.len() < 1536, "{}", bytes.len());
        let binding = Binding {
            store: "vault:alice",
            rp,
            id: ID,
        };
        let open = |key: &ServerKey, binding: Binding<'_>, bytes: &[u8]| {
            key.open(binding, bytes)
                .map(|record| record.into_credential(ID.to_vec()))
        };
        assert!(open(&key, binding, &bytes).unwrap() == credential);

        let refused = |answer: Result<_, SyncError>| {
            assert_eq!(answer.err(), Some(SyncError::CannotOpen));
        };
        refused(open(&ServerKey::derive(&[2; 32]), binding, &bytes));
        for wrong in [
            Binding {
                store: "vault:bob",
                ..binding
            },
            Binding {
                rp: "example.com",
                ..binding
            },
            Binding {
                id: &[2; 32],
                ..binding
            },
        ] {
            refused(open(&key, wrong, &bytes));
        }
        for at in [
            0,
            1,
            ENCAPSULATED_LEN - 1,
            ENCAPSULATED_LEN,
            bytes.len() - 1,
        ] {
            let mut damaged = bytes.clone();
            damaged[at] ^= 1;
            refused(open(&key, binding, &damaged));
        }
        for len in [0, ENCAPSULATED_LEN - 1, ENCAPSULATED_LEN, bytes.len() - 1] {
            refused(open(&key, binding, &bytes[..len]));
        }
    }

    #[test]
    fn a_record_of_another_site_than_the_one_it_was_sealed_for_is_refused() {
        let key = ServerKey::derive(&[1; 32]);
        let binding = Binding {
            store: "vault:alice",
            rp: "example.com",
            id: ID,
        };
        let record = SyncRecordV1::new(&longest(), 5).unwrap();
        let bytes = seal(key.public(), binding, &record).unwrap();
        assert_eq!(key.open(binding, &bytes).err(), Some(SyncError::Malformed));
    }

    /// Pinned, because clients pin the key and what they sealed must open after an update. The sealed
    /// passkey was made by another implementation of RFC 9180.
    #[test]
    fn the_key_and_the_format_never_change() {
        let key = ServerKey::derive(&[1; 32]);
        assert_eq!(key.public().id, "9209276d1c30a628baa0ae2bf4b64dcb");
        let sealed = hex::decode(include_str!("sealed_v1.hex").trim()).unwrap();
        let credential = longest();
        let binding = Binding {
            store: "vault:alice",
            rp: &credential.rp.id,
            id: ID,
        };
        let opened = key.open(binding, &sealed).unwrap();
        assert_eq!(opened.sealed_at(), 1_800_000_000);
        assert!(opened.into_credential(ID.to_vec()) == credential);
    }

    #[test]
    fn a_public_key_that_does_not_match_its_id_is_not_used() {
        let mut public = ServerKey::derive(&[1; 32]).public().clone();
        public.id = ServerKey::derive(&[2; 32]).public().id.clone();
        let credential = longest();
        let binding = Binding {
            store: "vault:alice",
            rp: &credential.rp.id,
            id: ID,
        };
        let record = SyncRecordV1::new(&credential, 5).unwrap();
        let answer = seal(&public, binding, &record);
        assert_eq!(answer.err(), Some(SyncError::UnknownKey));
    }
}
