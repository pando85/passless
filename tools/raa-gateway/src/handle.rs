//! Session handles: the one opaque string by which a client names its session, whatever the MCP
//! revision.
//!
//! ```text
//! one gateway          random (16)                                          22 characters
//! gateways with peers  owner's address (4 or 16) | random (16) | MAC (16)   48 or 64 characters
//! ```
//!
//! in URL-safe base64 without padding; short, because a model may have to copy it.
//!
//! - A handle is a name, not a credential: every request needs the user's token too, and finds a
//!   session only by user and handle.
//! - The MAC covers the address, the random part and the user, under a key that all peers share. So a
//!   client cannot make a gateway connect to an address of its choice, nor use another user's handle.
//! - Only the random part is written to logs and to the audit.

use crate::token::Principal;

use std::fmt;
use std::net::IpAddr;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::Sha256;
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

/// The key of the MAC: 32 random bytes in base64 or hexadecimal. Only from the environment.
pub const KEY_ENV: &str = "RAA_GATEWAY_HANDLE_KEY";
/// The same for a key that is accepted but not used for new handles, for a rotation.
pub const PREVIOUS_KEY_ENV: &str = "RAA_GATEWAY_HANDLE_PREVIOUS_KEY";

const KEY_LEN: usize = 32;
/// Fewer different bytes than any 32 random ones have (one key in 10^15).
const MIN_DISTINCT_BYTES: usize = 16;
const RANDOM_LEN: usize = 16;
const MAC_LEN: usize = 16;
/// The longest handle: an IPv6 owner.
const MAX_TEXT_LEN: usize = 64;
const MAC_CONTEXT: &[u8] = b"raa-gateway/session-handle/v1";

/// A new session's handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handle {
    /// What the client gets.
    pub text: String,
    /// The random part, which names the session in this gateway, its logs and its audit.
    pub id: String,
}

/// Where the session of a handle lives, if it still does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// On this gateway, under this [`Handle::id`].
    Here { id: String },
    /// On the peer with this address.
    Peer { address: IpAddr, id: String },
}

/// The keys as [`take_env_keys`] found them: the current and the previous one.
pub type EnvKeys = [Option<Zeroizing<String>>; 2];

/// Issues and reads handles; the default is one gateway without peers.
#[derive(Debug, Clone, Default)]
pub struct Handles {
    peers: Option<Shared>,
}

/// What a gateway with peers needs.
#[derive(Debug, Clone)]
struct Shared {
    /// This gateway's own address, as its peers reach it.
    address: IpAddr,
    current: Key,
    previous: Option<Key>,
}

#[derive(Clone)]
struct Key(Hmac<Sha256>);

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key")
    }
}

impl Handles {
    /// With `address`, handles name it as the owner, signed with the current key; without, there are no
    /// peers and must be no keys. A blank key counts as missing.
    pub fn new(address: Option<IpAddr>, keys: &EnvKeys) -> Result<Self, String> {
        let key = |name: &str, value: &Option<Zeroizing<String>>| {
            value
                .as_ref()
                .filter(|text| !text.trim().is_empty())
                .map(|text| Key::decode(name, text))
                .transpose()
        };
        let current = key(KEY_ENV, &keys[0])?;
        let previous = key(PREVIOUS_KEY_ENV, &keys[1])?;
        let peers = match (address, current) {
            (Some(address), Some(current)) => Some(Shared {
                address: address.to_canonical(),
                current,
                previous,
            }),
            (Some(_), None) => {
                return Err(format!(
                    "peer_address needs {KEY_ENV}, the same on all peers: {}",
                    Key::EXPECTED
                ));
            }
            (None, Some(_)) => return Err(format!("{KEY_ENV} is set without peer_address")),
            (None, None) if previous.is_some() => {
                return Err(format!("{PREVIOUS_KEY_ENV} is set without {KEY_ENV}"));
            }
            (None, None) => None,
        };
        Ok(Self { peers })
    }

    /// This gateway's own address, if it has peers.
    pub fn address(&self) -> Option<IpAddr> {
        self.peers.as_ref().map(|peers| peers.address)
    }

    /// A handle for a new session of `user` on this gateway.
    pub fn issue(&self, user: &Principal) -> Handle {
        let mut random = [0u8; RANDOM_LEN];
        OsRng.fill_bytes(&mut random);
        let id = URL_SAFE_NO_PAD.encode(random);
        let text = match &self.peers {
            None => id.clone(),
            Some(peers) => {
                let mut bytes = octets(peers.address);
                bytes.extend_from_slice(&random);
                let mac = peers.current.mac(&bytes, &user.external());
                bytes.extend_from_slice(&mac);
                URL_SAFE_NO_PAD.encode(bytes)
            }
        };
        Handle { text, id }
    }

    /// Where the session that `text` names lives, or `None` if this is no handle of `user`.
    ///
    /// The time taken does not depend on how much of a MAC is right, nor on which key made it.
    pub fn locate(&self, user: &Principal, text: &str) -> Option<Place> {
        self.locate_for(&user.external(), text)
    }

    /// The same for a user of whom this gateway only knows the external principal.
    pub fn locate_for(&self, user: &str, text: &str) -> Option<Place> {
        if text.len() > MAX_TEXT_LEN {
            return None;
        }
        let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
        let Some(peers) = &self.peers else {
            return (bytes.len() == RANDOM_LEN).then(|| Place::Here { id: text.into() });
        };
        let (signed, mac) = bytes.split_at_checked(bytes.len().checked_sub(MAC_LEN)?)?;
        let (address, random) = signed.split_at_checked(signed.len().checked_sub(RANDOM_LEN)?)?;
        let address = if let Ok(v4) = <[u8; 4]>::try_from(address) {
            IpAddr::from(v4)
        } else {
            IpAddr::from(<[u8; 16]>::try_from(address).ok()?)
        };
        let genuine = [Some(&peers.current), peers.previous.as_ref()]
            .into_iter()
            .flatten()
            .fold(Choice::from(0), |genuine, key| {
                genuine | key.mac(signed, user).ct_eq(mac)
            });
        if !bool::from(genuine) {
            return None;
        }
        let id = URL_SAFE_NO_PAD.encode(random);
        Some(if address == peers.address {
            Place::Here { id }
        } else {
            Place::Peer { address, id }
        })
    }
}

impl Key {
    const EXPECTED: &str = "32 random bytes in base64 or hexadecimal; create it with \
                            `openssl rand -base64 32`";

    /// Exactly 32 bytes, so that a password is not taken for a key, and not a placeholder such as zeros.
    fn decode(name: &str, text: &str) -> Result<Self, String> {
        let text = text.trim();
        let decoded = if text.len() == 2 * KEY_LEN {
            hex::decode(text).ok()
        } else {
            STANDARD.decode(text).ok()
        };
        let bytes = Zeroizing::new(decoded.unwrap_or_default());
        if bytes.len() != KEY_LEN {
            return Err(format!("{name} must be {}", Self::EXPECTED));
        }
        let mut distinct = bytes.clone();
        distinct.sort_unstable();
        distinct.dedup();
        if distinct.len() < MIN_DISTINCT_BYTES {
            return Err(format!(
                "{name} is not random: it must be {}",
                Self::EXPECTED
            ));
        }
        Ok(Self(
            Hmac::new_from_slice(&bytes).expect("HMAC accepts any key size"),
        ))
    }

    /// The MAC of `signed`, which is an owner's address and a random part, and `user`.
    fn mac(&self, signed: &[u8], user: &str) -> [u8; MAC_LEN] {
        let mut mac = self.0.clone();
        mac.update(MAC_CONTEXT);
        // 20 or 32: it tells the two address families apart, and where the user begins.
        mac.update(&[signed.len() as u8]);
        mac.update(signed);
        mac.update(user.as_bytes());
        let full = mac.finalize().into_bytes();
        let mut short = [0u8; MAC_LEN];
        short.copy_from_slice(&full[..MAC_LEN]);
        short
    }
}

fn octets(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    }
}

/// Keep this process's memory and environment from the other processes of its user: no core dump, no
/// `ptrace`, no `/proc/<pid>/environ`. A wrapper that it starts is as usual again, but for core dumps.
pub fn forbid_dumps() -> std::io::Result<()> {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: setrlimit(2) only reads the struct it is given, and prctl(2) gets integers.
    let failed = unsafe {
        libc::setrlimit(libc::RLIMIT_CORE, &none) != 0
            || libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0
    };
    if failed {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Move the keys out of the environment, so that no process started later inherits them and
/// `/proc/<pid>/environ` no longer shows them.
///
/// # Safety
/// No other thread may be running: call it first in `main`.
pub unsafe fn take_env_keys() -> EnvKeys {
    [KEY_ENV, PREVIOUS_KEY_ENV].map(|name| {
        let value = std::env::var_os(name).map(|value| {
            let bytes = Zeroizing::new(value.into_encoded_bytes());
            Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned())
        });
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::token::{Credential, TokenClaims};

    const HERE: &str = "10.0.0.7";
    const THERE: &str = "10.0.0.8";

    fn user(subject: &str) -> Principal {
        Principal {
            token_id: format!("oidc:idp:{subject}"),
            profile: subject.to_string(),
            server: None,
            credential: Credential::Oidc { unlock_store: true },
            rule: None,
            max_sessions: None,
            claims: TokenClaims::default(),
        }
    }

    fn secret(seed: u8) -> Option<Zeroizing<String>> {
        let bytes: Vec<u8> = (0..32).map(|i| seed.wrapping_add(i * 7)).collect();
        Some(STANDARD.encode(bytes).into())
    }

    fn handles(address: &str, current: u8, previous: Option<u8>) -> Handles {
        let keys = [secret(current), previous.and_then(secret)];
        Handles::new(Some(address.parse().unwrap()), &keys).unwrap()
    }

    #[test]
    fn without_peers_a_handle_is_only_its_random_part() {
        let handles = Handles::new(None, &[None, None]).unwrap();
        let handle = handles.issue(&user("alice"));
        assert_eq!(handle.text.len(), 22);
        assert_eq!(handle.text, handle.id);
        assert_ne!(handle, handles.issue(&user("alice")));
        assert_eq!(
            handles.locate(&user("alice"), &handle.text),
            Some(Place::Here { id: handle.id })
        );
        // Such a gateway knows no owners.
        let foreign = self::handles(HERE, 1, None).issue(&user("alice"));
        assert_eq!(handles.locate(&user("alice"), &foreign.text), None);
    }

    #[test]
    fn with_peers_a_handle_names_its_owner() {
        for (address, len) in [(HERE, 48), ("fd00::7", 64), ("::ffff:10.0.0.7", 48)] {
            let here = handles(address, 1, None);
            let there = handles(THERE, 1, None);
            let handle = here.issue(&user("alice"));
            assert_eq!(handle.text.len(), len, "{address}");
            assert_eq!(handle.id.len(), 22);
            let owner: IpAddr = address.parse().unwrap();
            assert_eq!(
                here.locate(&user("alice"), &handle.text),
                Some(Place::Here {
                    id: handle.id.clone()
                })
            );
            assert_eq!(
                there.locate(&user("alice"), &handle.text),
                Some(Place::Peer {
                    address: owner.to_canonical(),
                    id: handle.id.clone(),
                })
            );
            // Another user's, and one without an owner.
            assert_eq!(here.locate(&user("bob"), &handle.text), None);
            assert_eq!(here.locate(&user("alice"), &handle.id), None);
        }
    }

    #[test]
    fn any_changed_bit_is_refused() {
        for address in [HERE, "fd00::7"] {
            let handles = handles(address, 1, Some(2));
            let bytes = URL_SAFE_NO_PAD
                .decode(handles.issue(&user("alice")).text)
                .unwrap();
            for bit in 0..bytes.len() * 8 {
                let mut forged = bytes.clone();
                forged[bit / 8] ^= 1 << (bit % 8);
                let forged = URL_SAFE_NO_PAD.encode(forged);
                assert_eq!(handles.locate(&user("alice"), &forged), None, "bit {bit}");
            }
            for len in 0..bytes.len() {
                let cut = URL_SAFE_NO_PAD.encode(&bytes[..len]);
                assert_eq!(handles.locate(&user("alice"), &cut), None, "{len} bytes");
            }
        }
    }

    #[test]
    fn a_key_is_rotated_in_two_steps() {
        let alice = user("alice");
        let (old, both, swapped, new) = (
            handles(HERE, 1, None),
            handles(HERE, 1, Some(2)),
            handles(HERE, 2, Some(1)),
            handles(HERE, 2, None),
        );
        let knows = |a: &Handles, b: &Handles| a.locate(&alice, &b.issue(&alice).text).is_some();
        for (a, b) in [(&old, &both), (&both, &swapped), (&swapped, &new)] {
            assert!(knows(a, b) && knows(b, a), "gateways of two steps in a row");
        }
        assert!(!knows(&old, &new) && !knows(&new, &old));
    }

    #[test]
    fn the_mac_is_as_all_versions_compute_it() {
        // Peers of two versions run side by side during an upgrade.
        let text = "CgAABwAAAAAAAAAAAAAAAAAAAAA";
        let mut bytes = URL_SAFE_NO_PAD.decode(text).unwrap();
        assert_eq!(bytes.len(), 20);
        let key = Key::decode(KEY_ENV, &secret(1).unwrap()).unwrap();
        let mac = key.mac(&bytes, &user("alice").external());
        assert_eq!(hex::encode(mac), "75769681582737a4c247c61c2052022a");
        bytes.extend_from_slice(&mac);
        assert!(
            handles(HERE, 1, None)
                .locate(&user("alice"), &URL_SAFE_NO_PAD.encode(bytes))
                .is_some()
        );
    }

    #[test]
    fn refuses_missing_and_weak_keys() {
        let address = Some(HERE.parse().unwrap());
        let key = |text: &str| Some(Zeroizing::new(text.to_string()));
        for bad in [
            "correct horse battery staple",
            "0123456789abcdef0123456789abcdef",
            &STANDARD.encode([7u8; 31]),
            &STANDARD.encode([7u8; 33]),
            &STANDARD.encode([0u8; 32]),
            &"ab".repeat(32),
            &STANDARD.encode(b"passwordpasswordpasswordpassword"),
        ] {
            for keys in [[key(bad), None], [secret(1), key(bad)]] {
                let error = Handles::new(address, &keys).unwrap_err();
                assert!(error.contains("32 random bytes"), "{error}");
                assert!(!error.contains(bad), "the key is not printed");
            }
        }
        for (address, keys, expected) in [
            (address, [None, None], "peer_address needs"),
            (address, [key(" "), None], "peer_address needs"),
            (address, [None, secret(1)], "peer_address needs"),
            (None, [secret(1), None], "without peer_address"),
            (
                None,
                [None, secret(1)],
                "is set without RAA_GATEWAY_HANDLE_KEY",
            ),
        ] {
            let error = Handles::new(address, &keys).unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
        // Compose passes unset variables as blank ones.
        assert!(Handles::new(None, &[key(""), key("")]).is_ok());
        assert!(Handles::new(address, &[secret(1), key("")]).is_ok());
        let hex = hex::encode(STANDARD.decode(secret(1).unwrap().as_str()).unwrap());
        assert!(Handles::new(address, &[key(&hex), None]).is_ok());
        // Not in a debug line either.
        let shown = format!("{:?}", handles(HERE, 1, Some(2)));
        assert!(shown.contains("current: Key,"), "{shown}");
    }
}
