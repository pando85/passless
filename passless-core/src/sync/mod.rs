//! The one-way sync of a user's passkeys to a remote daemon: what the two sides exchange.
//!
//! The user's passless seals each passkey to the key of the daemon ([`seal`]) and sends it. The daemon
//! answers what it did, and which passkeys it holds. It never returns a passkey.

pub mod record;
pub mod seal;

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

/// Version of the requests and of the sealed record.
pub const VERSION: u32 = 1;
/// The most passkeys a user can have on the server.
pub const MAX_PASSKEYS: usize = 512;
/// The longest sealed passkey, in bytes. One with the longest names that CTAP allows is below 1.5 KiB.
pub const MAX_SEALED_LEN: usize = 2048;
/// The longest [`PutBody`] or [`DeleteBody`], in bytes.
pub const MAX_BODY_LEN: usize = 4096;
/// The longest credential ID, in bytes. Those of passless have 32.
pub const MAX_ID_LEN: usize = 64;
/// The longest RP ID: that of a domain.
pub const MAX_RP_LEN: usize = 253;
/// How far apart the clock of the client, which seals, and that of the server can be, in seconds. What
/// was sealed earlier is refused, so that a recorded request cannot be sent again later.
pub const CLOCK_TOLERANCE: u64 = 600;
/// The longest JSON of one [`PasskeyList`].
const MAX_PAGE_LEN: usize = 12 * 1024;
/// The most passkeys of one [`PasskeyList`]. The server opens each to see whether it was synced.
const MAX_PAGE_ITEMS: usize = 64;

/// Send one passkey.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutBody {
    pub v: u32,
    pub rp: String,
    /// [`PublicKey::id`] of the key that it is sealed to.
    pub key: String,
    /// Base64url, see [`seal::seal`].
    pub sealed: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteBody {
    pub v: u32,
    pub rp: String,
}

/// What a client needs to know before it sends anything.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Info {
    pub version: u32,
    /// The name of the user's store. Each sealed passkey is bound to it.
    pub store: String,
    pub key: PublicKey,
    /// How the signature counters of the server go up. Copies can only work with `clock`.
    pub counter: String,
}

/// The key of the server that passkeys are sealed to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKey {
    /// The fingerprint: 32 hexadecimal digits.
    pub id: String,
    /// Base64url of the uncompressed P-256 point.
    pub public: String,
}

/// A passkey that the server holds. Its name, counter and content are never told.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Passkey {
    /// Base64url.
    pub id: String,
    pub rp: String,
    /// Whether it came through the sync. Only then a [`DeleteBody`] deletes it: any other, such as one
    /// that an agent registered, may have no second copy.
    pub synced: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyList {
    /// Ordered by ID.
    pub items: Vec<Passkey>,
    /// Ask again with this as `after` for the next page.
    pub next: Option<String>,
}

impl PasskeyList {
    /// The page of `passkeys` that follows the ID `after`.
    pub fn page(mut passkeys: Vec<Passkey>, after: Option<&str>) -> Self {
        passkeys.sort_by(|a, b| a.id.cmp(&b.id));
        if let Some(after) = after {
            passkeys.retain(|passkey| passkey.id.as_str() > after);
        }
        // Room for the rest of the JSON, `next` included.
        let mut size = 256;
        let fitting = passkeys
            .iter()
            .take(MAX_PAGE_ITEMS)
            .take_while(|passkey| {
                size += serde_json::to_vec(passkey).map_or(MAX_PAGE_LEN, |json| json.len() + 1);
                size <= MAX_PAGE_LEN
            })
            .count();
        let more = fitting < passkeys.len();
        passkeys.truncate(fitting);
        let next = passkeys.last().filter(|_| more).map(|last| last.id.clone());
        Self {
            items: passkeys,
            next,
        }
    }

    /// Leave all but the first `len` passkeys to the next page.
    pub fn shorten(&mut self, len: usize) {
        if len < self.items.len() {
            self.items.truncate(len);
            self.next = self.items.last().map(|last| last.id.clone());
        }
    }
}

/// What a [`PutBody`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PutResult {
    Created,
    Updated,
    Unchanged,
}

/// Why the server refused a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncError {
    Malformed,
    /// Another [`VERSION`].
    Version,
    /// Longer than allowed.
    TooLarge,
    /// The user has [`MAX_PASSKEYS`].
    TooMany,
    /// The user's token is over.
    Expired,
    /// The user's token is refused.
    Unauthorized,
    /// The profile has no store of its own that is encrypted.
    NoOwnStore,
    /// Sync is not set up for the profile's store.
    Off,
    /// The passkey does not open, or the one the server has under its ID does not.
    CannotOpen,
    /// The ID belongs to another passkey.
    DifferentKey,
    /// Vault lists the passkey, but somebody deleted its content (`vault kv delete`). Whoever runs
    /// Vault must delete its metadata too, or undelete it.
    DeletedInVault,
    /// The passkey did not come through the sync, so the sync does not delete it.
    NotSynced,
    /// Sealed more than [`CLOCK_TOLERANCE`] away from the server's time: a wrong clock, or a request
    /// that was recorded and sent again.
    Clock,
    /// Sealed to another key than the server's.
    UnknownKey,
    /// The server does not count signatures with the clock, so a copy would not work.
    CounterMode,
    /// Too many requests at once.
    Busy,
    Unavailable,
}

impl SyncError {
    /// As it is serialized.
    pub fn name(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Version => "version",
            Self::TooLarge => "too_large",
            Self::TooMany => "too_many",
            Self::Expired => "expired",
            Self::Unauthorized => "unauthorized",
            Self::NoOwnStore => "no_own_store",
            Self::Off => "off",
            Self::CannotOpen => "cannot_open",
            Self::DifferentKey => "different_key",
            Self::DeletedInVault => "deleted_in_vault",
            Self::NotSynced => "not_synced",
            Self::Clock => "clock",
            Self::UnknownKey => "unknown_key",
            Self::CounterMode => "counter_mode",
            Self::Busy => "busy",
            Self::Unavailable => "unavailable",
        }
    }
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl std::error::Error for SyncError {}

pub fn encode_id(id: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(id)
}

/// A credential ID in base64url. Each has only one spelling.
pub fn decode_id(text: &str) -> Result<Vec<u8>, SyncError> {
    URL_SAFE_NO_PAD
        .decode(text)
        .ok()
        .filter(|id| (1..=MAX_ID_LEN).contains(&id.len()))
        .ok_or(SyncError::Malformed)
}

/// The sealed passkey of `body`, after the checks that need no key.
pub fn decode_sealed(body: &PutBody) -> Result<Vec<u8>, SyncError> {
    if body.v != VERSION {
        return Err(SyncError::Version);
    }
    if body.sealed.len() > MAX_SEALED_LEN.div_ceil(3) * 4 {
        return Err(SyncError::TooLarge);
    }
    let sealed = URL_SAFE_NO_PAD
        .decode(&body.sealed)
        .map_err(|_| SyncError::Malformed)?;
    match sealed.len() {
        0..=MAX_SEALED_LEN => Ok(sealed),
        _ => Err(SyncError::TooLarge),
    }
}

/// An RP ID as stores and policies spell it: printable ASCII without upper case, a slash or a
/// leading dot.
pub fn check_rp(rp: &str) -> Result<(), SyncError> {
    let valid = (1..=MAX_RP_LEN).contains(&rp.len())
        && !rp.starts_with('.')
        && rp
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_uppercase() && !matches!(b, b'/' | b'\\'));
    if valid {
        Ok(())
    } else {
        Err(SyncError::Malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passkeys(count: u16) -> Vec<Passkey> {
        (0..count)
            .map(|n| Passkey {
                id: encode_id(&[&n.to_be_bytes()[..], &[7; MAX_ID_LEN - 2]].concat()),
                rp: "r".repeat(MAX_RP_LEN),
                synced: false,
            })
            .rev()
            .collect()
    }

    #[test]
    fn pages_hold_every_passkey_once_and_fit() {
        let all = passkeys(MAX_PASSKEYS as u16);
        let mut seen = Vec::new();
        let mut after = None;
        loop {
            let page = PasskeyList::page(all.clone(), after.as_deref());
            assert!(serde_json::to_vec(&page).unwrap().len() <= MAX_PAGE_LEN);
            assert!(!page.items.is_empty());
            seen.extend(page.items.into_iter().map(|passkey| passkey.id));
            after = page.next;
            if after.is_none() {
                break;
            }
        }
        let mut ids: Vec<_> = all.into_iter().map(|passkey| passkey.id).collect();
        ids.sort();
        assert_eq!(seen, ids);
        assert!(PasskeyList::page(Vec::new(), None).next.is_none());

        let mut short = passkeys(MAX_PAGE_ITEMS as u16 + 1);
        for passkey in &mut short {
            passkey.rp = "a".into();
        }
        let page = PasskeyList::page(short, None);
        assert_eq!(page.items.len(), MAX_PAGE_ITEMS);
        assert!(page.next.is_some());
    }

    #[test]
    fn ids_and_sites_have_one_spelling() {
        assert_eq!(decode_id(&encode_id(&[251; 32])), Ok(vec![251; 32]));
        let too_long = encode_id(&[1; MAX_ID_LEN + 1]);
        // `AQF` has bits that are not used.
        for bad in ["", "AQE=", "AQF", "+w", "a b", "é", &too_long] {
            assert_eq!(decode_id(bad), Err(SyncError::Malformed), "{bad}");
        }
        for good in ["example.com", "localhost", "ssh:", "xn--bcher-kva.example"] {
            assert_eq!(check_rp(good), Ok(()), "{good}");
        }
        let too_long = "a".repeat(MAX_RP_LEN + 1);
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "Example.com",
            "a/b",
            "a\\b",
            "a b",
            "a\n",
            "bücher.example",
            &too_long,
        ] {
            assert_eq!(check_rp(bad), Err(SyncError::Malformed), "{bad}");
        }
    }

    #[test]
    fn a_sealed_passkey_is_measured_before_it_is_used() {
        let body = |v, sealed: String| PutBody {
            v,
            rp: "example.com".into(),
            key: "key".into(),
            sealed,
        };
        let sealed = |len| URL_SAFE_NO_PAD.encode(vec![1; len]);
        let longest = body(VERSION, sealed(MAX_SEALED_LEN));
        assert_eq!(decode_sealed(&longest).unwrap().len(), MAX_SEALED_LEN);
        assert!(serde_json::to_vec(&longest).unwrap().len() <= MAX_BODY_LEN);
        for len in [MAX_SEALED_LEN + 1, 100_000] {
            let answer = decode_sealed(&body(VERSION, sealed(len)));
            assert_eq!(answer, Err(SyncError::TooLarge));
        }
        assert_eq!(decode_sealed(&body(2, sealed(1))), Err(SyncError::Version));
        assert_eq!(
            decode_sealed(&body(VERSION, "=".into())),
            Err(SyncError::Malformed)
        );
    }

    #[test]
    fn the_error_names_are_the_ones_on_the_wire() {
        for error in [
            SyncError::Malformed,
            SyncError::Version,
            SyncError::TooLarge,
            SyncError::TooMany,
            SyncError::Expired,
            SyncError::Unauthorized,
            SyncError::NoOwnStore,
            SyncError::Off,
            SyncError::CannotOpen,
            SyncError::DifferentKey,
            SyncError::DeletedInVault,
            SyncError::NotSynced,
            SyncError::Clock,
            SyncError::UnknownKey,
            SyncError::CounterMode,
            SyncError::Busy,
            SyncError::Unavailable,
        ] {
            assert_eq!(serde_json::to_value(error).unwrap(), error.to_string());
        }
    }
}
