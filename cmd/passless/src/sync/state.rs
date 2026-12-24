//! What this machine knows about the copies of its passkeys: `items.json`. It holds no key, no name of
//! an account and no counter.

use super::remote::Stop;

use crate::storage::{Credential, Stamp};
use crate::util::{atomic_write_in_dir, create_secure_dir_all, remove_interrupted_writes};

use passless_core::sync::SyncError;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const VERSION: u32 = 1;
const ITEMS: &str = "items.json";
/// Deletions are remembered for half a year, in seconds: a backup of the server is hardly older.
const KEEP_DELETIONS: u64 = 180 * 24 * 3600;
const MAX_DELETIONS: usize = 512;

/// Where the copy of a passkey stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// To be read, and sent if the server does not have it like this.
    Waiting,
    Sent,
    /// The server does not take it as it is.
    Refused(SyncError),
    /// Sent once, and deleted at the server by somebody else. It is not sent again by itself.
    Gone,
    /// Its site is off the list, so its copy is deleted.
    Withdrawn,
    /// Missing here, deleted here before, or most sites are off the list: to be deleted if the user
    /// confirms it.
    Held,
}

/// Something that has to be done, whatever a comparison finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mark {
    /// Changed through passless: send it, unless the server has it like this.
    Changed,
    /// The server may have it, in a state that is not known: send it in any case.
    Resend,
    /// Deleted through passless, or the user confirmed it: delete the copy.
    Deleted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Item {
    pub rp: String,
    pub status: Status,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mark: Option<Mark>,
    /// The server can have a copy from this machine, also one that it never confirmed.
    #[serde(default)]
    pub copy: bool,
    /// [`digest`] of what the server confirmed last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// The file whose content [`Self::digest`] or a refusal is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stamp: Option<Stamp>,
}

impl Item {
    /// A passkey that was never sent.
    pub fn new(rp: String) -> Self {
        Self {
            rp,
            status: Status::Waiting,
            mark: None,
            copy: false,
            digest: None,
            stamp: None,
        }
    }

    /// The server does not have it from here any more.
    pub fn forget_copy(&mut self) {
        self.mark = None;
        self.copy = false;
        self.digest = None;
        self.stamp = None;
    }
}

/// A passkey that was deleted here, and at the server too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Deletion {
    pub rp: String,
    /// In unix seconds.
    pub at: u64,
}

/// The records by credential ID in base64url.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    v: u32,
    /// The copies that a server without most of them lacks. While there are any, nothing is sent or
    /// deleted: it may be the wrong server, or one that lost its data.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub lost: BTreeSet<String>,
    /// The user logs out: the copies are deleted, and nothing is sent any more.
    #[serde(default)]
    pub leaving: bool,
    pub items: BTreeMap<String, Item>,
    /// The server that answered may have been one without its data, and the copies come back with it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub deleted: BTreeMap<String, Deletion>,

    // For `passless sync status`.
    #[serde(default)]
    pub destination: Option<Destination>,
    #[serde(default)]
    pub stopped: Option<Stop>,
    /// When the server answered last, in unix seconds.
    #[serde(default)]
    pub last_success: Option<u64>,
    /// How far our clock is ahead of the server's, in seconds.
    #[serde(default)]
    pub ahead: Option<i64>,
    /// So many copies at the server are not known here, and so many did not come through the sync.
    #[serde(default)]
    pub unknown: usize,
    #[serde(default)]
    pub not_synced: usize,
}

/// Where the passkeys go. The user is told when it changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Destination {
    pub server: String,
    /// The fingerprint of the server's key.
    pub key: String,
    pub sites: Vec<String>,
    pub exclude: Vec<String>,
}

impl Destination {
    /// Whether passkeys can go where they did not go `before`.
    pub fn is_more_than(&self, before: Option<&Self>) -> bool {
        before.is_none_or(|before| {
            self.server != before.server
                || self.key != before.key
                || self.sites.iter().any(|site| !before.sites.contains(site))
                || before
                    .exclude
                    .iter()
                    .any(|site| !self.exclude.contains(site))
        })
    }
}

impl State {
    /// Remember the deletion of `id`, and forget the oldest one if there are too many.
    pub fn remember_deletion(&mut self, id: &str, rp: String, now: u64) {
        self.deleted
            .insert(id.to_string(), Deletion { rp, at: now });
        let oldest = self.deleted.iter().min_by_key(|(_, deletion)| deletion.at);
        if self.deleted.len() > MAX_DELETIONS
            && let Some(oldest) = oldest.map(|(id, _)| id.clone())
        {
            self.deleted.remove(&oldest);
        }
    }

    pub fn forget_old_deletions(&mut self, now: u64) {
        self.deleted
            .retain(|_, deletion| now.saturating_sub(deletion.at) < KEEP_DELETIONS);
    }
}

impl Default for State {
    fn default() -> Self {
        Self {
            v: VERSION,
            lost: BTreeSet::new(),
            leaving: false,
            items: BTreeMap::new(),
            deleted: BTreeMap::new(),
            destination: None,
            stopped: None,
            last_success: None,
            ahead: None,
            unknown: 0,
            not_synced: 0,
        }
    }
}

/// SHA-256 over all of a passkey but its signature counter. A sign-in does not change it.
pub fn digest(credential: soft_fido2::CredentialRef) -> Option<String> {
    let mut content = Credential::from_soft_fido2_ref(credential);
    content.sign_count = 0;
    let bytes = Zeroizing::new(content.to_bytes().ok()?);
    Some(hex::encode(Sha256::digest(bytes.as_slice())))
}

/// The state of one store on disk. The instance lock of the store guards it.
pub struct StateFile(PathBuf);

impl StateFile {
    /// Open the state in `dir`. A state that cannot be read is an error: with an empty one, passkeys
    /// that were deleted elsewhere would come back.
    pub fn open(dir: PathBuf) -> Result<(Self, State), String> {
        let error = |e: std::io::Error| format!("{}: {e}", dir.display());
        create_secure_dir_all(&dir).map_err(error)?;
        remove_interrupted_writes(&dir).map_err(error)?;
        let mut state = Self::read(&dir)?;
        // The server or the configuration may be another one now.
        for item in state.items.values_mut() {
            if matches!(item.status, Status::Refused(_)) {
                item.status = Status::Waiting;
            }
        }
        Ok((Self(dir), state))
    }

    /// The state in `dir` as it is.
    pub fn read(dir: &Path) -> Result<State, String> {
        let error = |e: &dyn std::fmt::Display| format!("{}: {e}", dir.join(ITEMS).display());
        let state = match std::fs::read(dir.join(ITEMS)) {
            Ok(bytes) => serde_json::from_slice::<State>(&bytes).map_err(|e| error(&e))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::default(),
            Err(e) => return Err(error(&e)),
        };
        if state.v != VERSION {
            return Err(error(&format!("version {} is not known", state.v)));
        }
        Ok(state)
    }

    pub fn remove(&self) -> Result<(), String> {
        let path = self.0.join(ITEMS);
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(format!("{}: {e}", path.display()))
            }
            _ => Ok(()),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.0
    }

    /// After a crash the file is the old or the new one.
    pub fn save(&self, state: &State) -> std::io::Result<()> {
        #[cfg(test)]
        super::tests::crash_point();
        atomic_write_in_dir(&self.0, ITEMS, &serde_json::to_vec_pretty(state)?)?;
        #[cfg(test)]
        super::tests::crash_point();
        Ok(())
    }
}
