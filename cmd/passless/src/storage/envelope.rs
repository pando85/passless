//! Encryption at rest for stores whose medium does not encrypt (`local`): one self-contained
//! envelope per record, under a master key the operator provides in a file.
//!
//! ```text
//! magic "PLENV" | version 1 | key ID (8) | salt (32) | AES-256-GCM ciphertext and tag
//! ```
//!
//! - Every write derives its own AES key and nonce with HKDF-SHA256 from the master key and a new
//!   random salt, so no nonce can repeat under a key however often a record is rewritten.
//! - The header and the record's identity (store, kind, RP ID, credential ID) are authenticated: a
//!   record copied to another person's store, another site or another file name does not open.
//! - Opening costs microseconds, so nothing decrypted is cached. A backend with a slow medium may
//!   cache envelopes: they are as safe in memory as on the medium.
//!
//! Not covered: whoever can write to the store can delete a record or put back an older one.

use passless_core::config::SecurityConfig;
use passless_core::error::{Error, Result};

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use hkdf::Hkdf;
use log::warn;
use rand::RngCore;
use sha2::Sha256;
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 5] = b"PLENV";
const VERSION: u8 = 1;
const KEY_ID_LEN: usize = 8;
const SALT_LEN: usize = 32;
const PREFIX_LEN: usize = MAGIC.len() + 1 + KEY_ID_LEN;
const HEADER_LEN: usize = PREFIX_LEN + SALT_LEN;
const TAG_LEN: usize = 16;
pub const MASTER_KEY_LEN: usize = 32;

const RECORD_INFO: &[u8] = b"passless/envelope/v1/record";
const KEY_ID_INFO: &[u8] = b"passless/envelope/v1/key-id";
/// Not for envelopes: see [`KeyRing::sync_secret`].
#[cfg(feature = "agent")]
const SYNC_KEM_INFO: &[u8] = b"passless/sync/v1/kem";

/// The master key as 64 hexadecimal digits or base64, for containers. It wins over
/// `encryption_key_file`.
pub const KEY_ENV: &str = "PASSLESS_ENCRYPTION_KEY";
/// The same for the key before a rotation.
pub const PREVIOUS_KEY_ENV: &str = "PASSLESS_ENCRYPTION_PREVIOUS_KEY";

static ENV_KEYS: OnceLock<[Option<Zeroizing<String>>; 2]> = OnceLock::new();

/// Move a secret out of the environment, so that no process started later (a browser, an MCP server)
/// inherits it and `/proc/<pid>/environ` no longer shows it.
///
/// # Safety
/// No other thread may be running: call it first in `main`.
pub unsafe fn take_env_secret(name: &str) -> Option<Zeroizing<String>> {
    let value =
        std::env::var_os(name).map(|value| Zeroizing::new(value.to_string_lossy().into_owned()));
    let c_name = std::ffi::CString::new(name).expect("no NUL in the name");
    // SAFETY: single-threaded (the caller's contract), and `getenv` points at the NUL-terminated
    // value in this process's own environment block.
    unsafe {
        let raw = libc::getenv(c_name.as_ptr());
        if !raw.is_null() {
            for i in 0..libc::strlen(raw) {
                raw.add(i).write_volatile(0);
            }
        }
        std::env::remove_var(name);
    }
    value
}

/// Move the encryption keys out of the environment ([`take_env_secret`]).
///
/// # Safety
/// No other thread may be running: call it first in `main`.
pub unsafe fn take_env_keys() {
    // SAFETY: the caller's contract is the same.
    let take = |name| unsafe { take_env_secret(name) };
    // A blank previous key only means that no rotation is going on. A blank key is kept, and is then
    // an error: a secret that did not reach the variable must not mean storing passkeys unencrypted.
    let previous = take(PREVIOUS_KEY_ENV).filter(|value| !value.trim().is_empty());
    let _ = ENV_KEYS.set([take(KEY_ENV), previous]);
}

/// Store name of the daemon's own backend; an agent profile's own store is `profile:<name>`.
pub const DAEMON_STORE: &str = "daemon";

/// What a record is, authenticated with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Record<'a> {
    Credential { rp_id: &'a str, id: &'a [u8] },
    PinState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    Plaintext,
    UnknownKey,
    Rejected,
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Plaintext => "the record is not encrypted, but an encryption key is configured",
            Self::UnknownKey => "the record is encrypted with a key that is not configured",
            Self::Rejected => {
                "the record was damaged, or moved from another store, site or file name"
            }
        })
    }
}

struct MasterKey {
    id: [u8; KEY_ID_LEN],
    bytes: Zeroizing<[u8; MASTER_KEY_LEN]>,
}

impl MasterKey {
    fn new(bytes: Zeroizing<[u8; MASTER_KEY_LEN]>) -> Self {
        let mut id = [0u8; KEY_ID_LEN];
        Hkdf::<Sha256>::new(None, bytes.as_slice())
            .expand(KEY_ID_INFO, &mut id)
            .expect("8 bytes is a valid HKDF length");
        Self { id, bytes }
    }

    /// Exactly 32 bytes in hexadecimal or base64, so that a password is not taken for a key.
    fn decode(name: &str, text: &str) -> Result<Self> {
        let text = text.trim();
        let decoded = if text.len() == 2 * MASTER_KEY_LEN {
            hex::decode(text).ok()
        } else {
            base64::engine::general_purpose::STANDARD.decode(text).ok()
        };
        let decoded = Zeroizing::new(decoded.unwrap_or_default());
        let mut bytes = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        if decoded.len() != MASTER_KEY_LEN {
            return Err(Error::Config(format!(
                "{name} must be {MASTER_KEY_LEN} random bytes in base64 or hexadecimal; create one \
                 with `openssl rand -base64 {MASTER_KEY_LEN}`"
            )));
        }
        bytes.copy_from_slice(&decoded);
        Ok(Self::new(bytes))
    }

    /// Exactly 32 raw bytes: a text password or an encoded key would be weaker than it looks.
    fn read(path: &Path) -> Result<Self> {
        let error = |message: String| {
            Error::Config(format!("encryption key file {}: {message}", path.display()))
        };
        let file = File::open(path).map_err(|e| error(e.to_string()))?;
        let metadata = file.metadata().map_err(|e| error(e.to_string()))?;
        if !metadata.is_file() {
            return Err(error("not a regular file".to_string()));
        }
        if metadata.mode() & 0o007 != 0 {
            warn!(
                "encryption key file {} is accessible by every user (mode {:o})",
                path.display(),
                metadata.mode() & 0o777
            );
        }
        let mut contents = Zeroizing::new(Vec::with_capacity(MASTER_KEY_LEN + 1));
        file.take(MASTER_KEY_LEN as u64 + 1)
            .read_to_end(&mut contents)
            .map_err(|e| error(e.to_string()))?;
        let mut bytes = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        if contents.len() != MASTER_KEY_LEN {
            return Err(error(format!(
                "must hold exactly {MASTER_KEY_LEN} random bytes; create one with `openssl rand \
                 -out {} {MASTER_KEY_LEN}`",
                path.display()
            )));
        }
        bytes.copy_from_slice(&contents);
        Ok(Self::new(bytes))
    }
}

/// The configured master keys: the current one writes, both read.
pub struct KeyRing {
    current: MasterKey,
    previous: Option<MasterKey>,
}

impl KeyRing {
    /// The keys of the environment ([`take_env_keys`]), else of the configured files. `None` when no
    /// key is configured.
    pub fn load(security: &SecurityConfig) -> Result<Option<Arc<Self>>> {
        let none = [None, None];
        Self::from_sources(security, ENV_KEYS.get().unwrap_or(&none))
    }

    fn from_sources(
        security: &SecurityConfig,
        env: &[Option<Zeroizing<String>>; 2],
    ) -> Result<Option<Arc<Self>>> {
        let key = |name: &str, value: &Option<Zeroizing<String>>, file: &str| match value {
            Some(text) => MasterKey::decode(name, text).map(Some),
            None if file.is_empty() => Ok(None),
            None => MasterKey::read(Path::new(file)).map(Some),
        };
        let current = key(KEY_ENV, &env[0], &security.encryption_key_file)?;
        let previous = key(
            PREVIOUS_KEY_ENV,
            &env[1],
            &security.encryption_previous_key_file,
        )?;
        match (current, previous) {
            (Some(current), previous) => Ok(Some(Arc::new(Self { current, previous }))),
            (None, None) => Ok(None),
            (None, Some(_)) => Err(Error::Config(
                "a previous encryption key is set without a current one".to_string(),
            )),
        }
    }

    /// The secret of the key that passkeys are sealed to when they are synced to this daemon. The same
    /// in every daemon with the same current key.
    #[cfg(feature = "agent")]
    pub fn sync_secret(&self) -> Zeroizing<[u8; 32]> {
        let mut secret = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(None, self.current.bytes.as_slice())
            .expand(SYNC_KEM_INFO, secret.as_mut_slice())
            .expect("32 bytes is a valid HKDF length");
        secret
    }
}

/// Seals and opens the records of one store.
#[derive(Clone)]
pub struct StoreCipher {
    keys: Arc<KeyRing>,
    store: String,
}

impl StoreCipher {
    pub fn new(keys: Arc<KeyRing>, store: impl Into<String>) -> Self {
        Self {
            keys,
            store: store.into(),
        }
    }

    pub fn seal(&self, record: Record<'_>, plaintext: &[u8]) -> Vec<u8> {
        let key = &self.keys.current;
        let mut envelope = Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN);
        envelope.extend_from_slice(MAGIC);
        envelope.push(VERSION);
        envelope.extend_from_slice(&key.id);
        let mut salt = [0u8; SALT_LEN];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        envelope.extend_from_slice(&salt);
        let (cipher, nonce) = record_key(key, &salt);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &self.associated_data(&envelope, record),
                },
            )
            .expect("a credential is far below the AES-GCM length limit");
        envelope.extend_from_slice(&ciphertext);
        envelope
    }

    pub fn open(
        &self,
        record: Record<'_>,
        envelope: &[u8],
    ) -> std::result::Result<Zeroizing<Vec<u8>>, OpenError> {
        let key = self.key_of(envelope)?;
        if envelope.len() < HEADER_LEN + TAG_LEN {
            return Err(OpenError::Rejected);
        }
        let (header, ciphertext) = envelope.split_at(HEADER_LEN);
        let (cipher, nonce) = record_key(key, &header[PREFIX_LEN..]);
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: &self.associated_data(header, record),
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| OpenError::Rejected)
    }

    /// Whether `bytes` (the start of a record suffices) is sealed with a configured key.
    fn key_of(&self, bytes: &[u8]) -> std::result::Result<&MasterKey, OpenError> {
        if !is_envelope(bytes) {
            return Err(OpenError::Plaintext);
        }
        if bytes.len() < PREFIX_LEN || bytes[MAGIC.len()] != VERSION {
            return Err(OpenError::Rejected);
        }
        let id = &bytes[MAGIC.len() + 1..PREFIX_LEN];
        std::iter::once(&self.keys.current)
            .chain(&self.keys.previous)
            .find(|key| key.id == id)
            .ok_or(OpenError::UnknownKey)
    }

    /// Whether a record is already sealed with the current key.
    pub fn is_current(&self, envelope: &[u8]) -> bool {
        self.key_of(envelope)
            .is_ok_and(|key| key.id == self.keys.current.id)
    }

    /// Every field is length-prefixed, so two different records never give the same bytes.
    fn associated_data(&self, header: &[u8], record: Record<'_>) -> Vec<u8> {
        let (kind, rp_id, id): (&[u8], &[u8], &[u8]) = match record {
            Record::Credential { rp_id, id } => (b"credential", rp_id.as_bytes(), id),
            Record::PinState => (b"pin-state", b"", b""),
        };
        let mut data = header.to_vec();
        for field in [self.store.as_bytes(), kind, rp_id, id] {
            data.extend_from_slice(&(field.len() as u64).to_be_bytes());
            data.extend_from_slice(field);
        }
        data
    }
}

fn record_key(key: &MasterKey, salt: &[u8]) -> (Aes256Gcm, Nonce<aes_gcm::aead::consts::U12>) {
    let mut okm = Zeroizing::new([0u8; 32 + 12]);
    Hkdf::<Sha256>::new(Some(salt), key.bytes.as_slice())
        .expand(RECORD_INFO, okm.as_mut_slice())
        .expect("44 bytes is a valid HKDF length");
    let cipher = Aes256Gcm::new_from_slice(&okm[..32]).expect("a 32-byte key");
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&okm[32..]);
    (cipher, Nonce::from(nonce))
}

/// Neither a stored credential (a CBOR map) nor PIN state (JSON) starts like this.
pub fn is_envelope(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

/// Unwrap what a store read: an envelope with a cipher, plaintext without one, never a mix.
pub fn open_record(
    cipher: Option<&StoreCipher>,
    record: Record<'_>,
    bytes: Zeroizing<Vec<u8>>,
) -> std::result::Result<Zeroizing<Vec<u8>>, OpenError> {
    match cipher {
        Some(cipher) => cipher.open(record, &bytes),
        None if is_envelope(&bytes) => Err(OpenError::UnknownKey),
        None => Ok(bytes),
    }
}

/// Wrap what a store is about to write.
pub fn seal_record(
    cipher: Option<&StoreCipher>,
    record: Record<'_>,
    bytes: Zeroizing<Vec<u8>>,
) -> Zeroizing<Vec<u8>> {
    match cipher {
        Some(cipher) => Zeroizing::new(cipher.seal(record, &bytes)),
        None => bytes,
    }
}

/// Check at startup that a store's files match the configured key, from their first bytes: better
/// one clear message than passkeys that silently do not sign in. Unreadable files are skipped.
pub fn check_files<'a>(
    cipher: Option<&StoreCipher>,
    paths: impl IntoIterator<Item = &'a Path>,
) -> Result<()> {
    let (mut plaintext, mut unknown) = (0usize, 0usize);
    let mut example = None;
    for path in paths {
        let mut prefix = Vec::with_capacity(PREFIX_LEN);
        let Ok(file) = File::open(path) else { continue };
        if file
            .take(PREFIX_LEN as u64)
            .read_to_end(&mut prefix)
            .is_err()
        {
            continue;
        }
        // An interrupted write of an old version, or a full disk: nothing to encrypt or open.
        if prefix.is_empty() {
            log::warn!("{} is empty: restore it from a backup", path.display());
            continue;
        }
        let counter = match cipher {
            Some(cipher) => match cipher.key_of(&prefix) {
                Err(OpenError::Plaintext) => &mut plaintext,
                Err(OpenError::UnknownKey) => &mut unknown,
                // Damaged: that record fails on its own when it is used.
                Ok(_) | Err(OpenError::Rejected) => continue,
            },
            None if is_envelope(&prefix) => &mut unknown,
            None => continue,
        };
        *counter += 1;
        example.get_or_insert_with(|| path.display().to_string());
    }
    let example = example.unwrap_or_default();
    if unknown > 0 {
        return Err(Error::Config(format!(
            "{unknown} file(s) are encrypted with a key that is not configured, such as {example}: \
             set PASSLESS_ENCRYPTION_KEY or encryption_key_file (or their previous-key variants) to that key"
        )));
    }
    if plaintext > 0 {
        return Err(Error::Config(format!(
            "{plaintext} file(s) are not encrypted, such as {example}, but an encryption key is \
             set: stop Passless and run `passless crypto encrypt-store` once"
        )));
    }
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn keyring(current: u8, previous: Option<u8>) -> Arc<KeyRing> {
        let key = |byte| MasterKey::new(Zeroizing::new([byte; MASTER_KEY_LEN]));
        Arc::new(KeyRing {
            current: key(current),
            previous: previous.map(key),
        })
    }

    const RECORD: Record<'static> = Record::Credential {
        rp_id: "example.com",
        id: &[1, 2, 3],
    };

    #[test]
    fn opens_only_as_the_record_it_was_sealed_as() {
        let alice = StoreCipher::new(keyring(1, None), "profile:alice");
        let sealed = alice.seal(RECORD, b"secret");
        assert_eq!(alice.open(RECORD, &sealed).unwrap().as_slice(), b"secret");
        assert!(!sealed.windows(6).any(|window| window == b"secret"));

        let bob = StoreCipher::new(keyring(1, None), "profile:bob");
        assert_eq!(bob.open(RECORD, &sealed), Err(OpenError::Rejected));
        for moved in [
            Record::Credential {
                rp_id: "example.org",
                id: &[1, 2, 3],
            },
            Record::Credential {
                rp_id: "example.com",
                id: &[1, 2, 4],
            },
            // The same bytes, split differently between the fields.
            Record::Credential {
                rp_id: "example.com\u{1}",
                id: &[2, 3],
            },
            Record::PinState,
        ] {
            assert_eq!(alice.open(moved, &sealed), Err(OpenError::Rejected));
        }
    }

    #[test]
    fn any_changed_or_missing_byte_is_refused() {
        let cipher = StoreCipher::new(keyring(1, None), "s");
        let sealed = cipher.seal(RECORD, b"secret");
        for i in 0..sealed.len() {
            let mut changed = sealed.clone();
            changed[i] ^= 1;
            assert!(cipher.open(RECORD, &changed).is_err(), "byte {i}");
            assert!(cipher.open(RECORD, &sealed[..i]).is_err(), "length {i}");
        }
    }

    #[test]
    fn every_write_uses_a_new_key() {
        let cipher = StoreCipher::new(keyring(1, None), "s");
        let (a, b) = (cipher.seal(RECORD, b"same"), cipher.seal(RECORD, b"same"));
        assert_ne!(a[PREFIX_LEN..HEADER_LEN], b[PREFIX_LEN..HEADER_LEN]);
        assert_ne!(a[HEADER_LEN..], b[HEADER_LEN..]);
    }

    #[test]
    fn a_previous_key_reads_but_does_not_write() {
        let old = StoreCipher::new(keyring(1, None), "s");
        let rotated = StoreCipher::new(keyring(2, Some(1)), "s");
        let new = StoreCipher::new(keyring(2, None), "s");
        let sealed = old.seal(RECORD, b"secret");
        assert!(rotated.open(RECORD, &sealed).is_ok());
        assert!(!rotated.is_current(&sealed));
        assert_eq!(new.open(RECORD, &sealed), Err(OpenError::UnknownKey));
        let resealed = rotated.seal(RECORD, b"secret");
        assert!(rotated.is_current(&resealed));
        assert!(new.open(RECORD, &resealed).is_ok());
    }

    #[test]
    fn plaintext_and_envelopes_never_mix() {
        let cipher = StoreCipher::new(keyring(1, None), "s");
        let plain = || Zeroizing::new(b"{\"json\":1}".to_vec());
        assert_eq!(
            open_record(Some(&cipher), RECORD, plain()),
            Err(OpenError::Plaintext)
        );
        let sealed = seal_record(Some(&cipher), RECORD, plain());
        assert_eq!(
            open_record(None, RECORD, sealed),
            Err(OpenError::UnknownKey)
        );
        assert_eq!(open_record(None, RECORD, plain()).unwrap(), plain());
    }

    #[test]
    fn a_key_file_holds_exactly_32_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        let load = |bytes: &[u8]| {
            std::fs::write(&path, bytes).unwrap();
            KeyRing::load(&SecurityConfig {
                encryption_key_file: path.display().to_string(),
                ..SecurityConfig::default()
            })
        };
        assert!(load(&[7; 32]).unwrap().is_some());
        for wrong in [&[7u8; 31][..], &[7; 33], b"", b"password\n"] {
            assert!(
                load(wrong)
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("openssl rand")
            );
        }
        let empty = dir.path().join("empty");
        std::fs::write(&empty, b"").unwrap();
        let cipher = StoreCipher::new(keyring(1, None), DAEMON_STORE);
        check_files(Some(&cipher), [empty.as_path()]).expect("a damaged file blocks nothing else");
        assert!(
            KeyRing::load(&SecurityConfig::default()).unwrap().is_none(),
            "no key: stores stay as they were"
        );
    }

    #[test]
    fn an_environment_key_wins_over_the_file_and_must_be_32_encoded_bytes() {
        let load = |current: Option<&str>, previous: Option<&str>, file: &str| {
            let security = SecurityConfig {
                encryption_key_file: file.to_string(),
                ..SecurityConfig::default()
            };
            let value = |text: Option<&str>| text.map(|text| Zeroizing::new(text.to_string()));
            KeyRing::from_sources(&security, &[value(current), value(previous)])
        };
        let base64 = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
        for text in ["01".repeat(32), base64.clone(), format!("{base64}\n")] {
            let keys = load(Some(&text), None, "/nonexistent").unwrap().unwrap();
            assert_eq!(keys.current.id, keyring(1, None).current.id);
        }
        for wrong in ["password", "01", " ", &"01".repeat(33), &"zz".repeat(32)] {
            let error = load(Some(wrong), None, "").err().unwrap().to_string();
            assert!(error.contains("openssl rand"), "{error}");
            assert!(
                wrong.trim().is_empty() || !error.contains(wrong),
                "a wrong key is not repeated: {error}"
            );
        }
        assert!(load(None, Some(&base64), "").is_err());
    }

    /// The format is on people's disks: this envelope must open in every later version.
    /// Made by an independent implementation of the documented format.
    #[test]
    fn opens_a_stored_version_1_envelope() {
        let cipher = StoreCipher::new(keyring(1, None), "profile:alice");
        let sealed = hex::decode(FIXTURE).unwrap();
        assert_eq!(cipher.open(RECORD, &sealed).unwrap().as_slice(), b"secret");
    }

    const FIXTURE: &str = "504c454e56010a5aa281277b6b1f000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f877e0622a4bf670a8407a5ab342276a13aad05232f33";
}
