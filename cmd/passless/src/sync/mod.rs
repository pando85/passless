//! The user's side of the one-way sync of passkeys to a remote daemon ([`passless_core::sync`]).
//!
//! [`observe::Observed`] wraps the user's store and tells a thread of its own what changed. The thread
//! marks it on disk ([`state`]), reads the passkey and hands it to a [`engine::Remote`]
//! ([`engine::Engine`]). Now and then it compares the store with the server, for what others changed
//! ([`compare`]).
//!
//! The user's registrations, sign-ins, renames and deletions only put an event into a channel. They
//! never wait for the thread, and it holds the storage lock only to take a passkey that was just
//! written out of memory.

// Until the thread and the commands use it.
#[allow(dead_code)]
mod client;
mod compare;
mod engine;
// Until the thread and the commands use it.
#[allow(dead_code)]
mod files;
// Until the thread and the commands use it.
#[allow(dead_code)]
mod login;
mod observe;
// Until the thread and the commands use it.
#[allow(dead_code)]
mod page;
// Until the thread and the commands use it.
#[allow(dead_code)]
mod remote;
// Until the thread and the commands use it.
#[allow(dead_code)]
mod state;

use crate::storage::{CredentialStorage, lock_shared_storage};

use passless_core::BackendConfig;
use passless_core::config::SyncConfig;
use passless_core::sync::SyncError;
use passless_core::sync::record::SyncRecordV1;

use engine::{Engine, Remote};
use observe::Observed;
use state::StateFile;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};

use log::{info, warn};
use sha2::{Digest, Sha256};
use url::Url;

type SharedStorage = Arc<Mutex<Box<dyn CredentialStorage>>>;

/// Which sites are synced.
pub struct Sites {
    all: bool,
    named: BTreeSet<String>,
    exclude: BTreeSet<String>,
    /// The host of the login provider: an agent that can sign in there could get any token of the user.
    login: Option<String>,
}

impl Sites {
    pub fn new(config: &SyncConfig) -> Self {
        Self {
            all: config
                .sites
                .iter()
                .any(|site| site == SyncConfig::ALL_SITES),
            named: config.sites.iter().cloned().collect(),
            exclude: config.exclude.iter().cloned().collect(),
            login: Url::parse(&config.issuer)
                .ok()
                .and_then(|url| url.host_str().map(str::to_string)),
        }
    }

    pub fn contains(&self, rp_id: &str) -> bool {
        let rp_id = rp_id.to_ascii_lowercase();
        if self.exclude.contains(&rp_id) {
            return false;
        }
        self.named.contains(&rp_id) || (self.all && !self.is_login(&rp_id))
    }

    /// Whether a passkey of `rp_id` can sign in at the login provider.
    fn is_login(&self, rp_id: &str) -> bool {
        self.login.as_deref().is_some_and(|host| {
            host.strip_suffix(rp_id)
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        })
    }
}

/// The directory of the sync's files for one store. Another store has none of its records, so nothing
/// is sent or deleted because of it.
fn state_dir(state_home: &Path, backend: &BackendConfig) -> PathBuf {
    let kind = match backend {
        BackendConfig::Local { .. } => "local",
        BackendConfig::Pass { .. } => "pass",
        #[cfg(feature = "tpm")]
        BackendConfig::Tpm { .. } => "tpm",
    };
    let mut hasher = Sha256::new();
    hasher.update(kind);
    hasher.update([0]);
    hasher.update(backend.state_path().as_os_str().as_encoded_bytes());
    let store = hex::encode(&hasher.finalize()[..8]);
    // The files are not written through symbolic links, but the home directory may be behind one.
    BackendConfig::canonicalize_path(state_home)
        .join("passless/sync")
        .join(store)
}

/// Share the user's store, and start to sync it. Returns the directory of the sync's files too. If the
/// sync cannot start, the store works as without it.
pub fn share(
    storage: Box<dyn CredentialStorage>,
    config: &SyncConfig,
    backend: &BackendConfig,
    state_home: Option<&Path>,
) -> (SharedStorage, Option<PathBuf>) {
    share_with(storage, config, backend, state_home, Box::new(NoLogin))
}

fn share_with(
    storage: Box<dyn CredentialStorage>,
    config: &SyncConfig,
    backend: &BackendConfig,
    state_home: Option<&Path>,
    remote: Box<dyn Remote>,
) -> (SharedStorage, Option<PathBuf>) {
    let opened = state_home
        .ok_or_else(|| "there is no directory for its state".to_string())
        .and_then(|home| StateFile::open(state_dir(home, backend)))
        .and_then(|(file, state)| match storage.sync_reader() {
            Some(reader) => Ok((file, state, reader)),
            None => Err("the passkeys cannot leave this store".to_string()),
        });
    let (file, state, reader) = match opened {
        Ok(opened) => opened,
        Err(e) => {
            warn!("Passkeys are not synced: {e}");
            return (Arc::new(Mutex::new(storage)), None);
        }
    };
    let dir = file.dir().to_path_buf();
    let sites = Arc::new(Sites::new(config));
    let (events, received) = channel();
    let observed = Observed::new(storage, sites.clone(), events);
    let shared: SharedStorage = Arc::new(Mutex::new(Box::new(observed)));
    // The thread ends with the store.
    let store = Arc::downgrade(&shared);
    let take = Box::new(move |id: &[u8]| lock_shared_storage(&*store.upgrade()?).take_written(id));
    let engine = Engine::new(sites, reader, take, remote, file, state);
    match std::thread::Builder::new()
        .name("sync".to_string())
        .spawn(move || engine.run(received))
    {
        Ok(_) => info!("Passkeys are synced; state in {}", dir.display()),
        Err(e) => warn!("Passkeys are not synced: {e}"),
    }
    (shared, Some(dir))
}

/// The server before the user has logged in at it.
struct NoLogin;

impl Remote for NoLogin {
    fn list(&mut self) -> Result<BTreeMap<String, bool>, SyncError> {
        Err(SyncError::Unavailable)
    }

    fn put(&mut self, _id: &str, _record: SyncRecordV1) -> Result<(), SyncError> {
        Err(SyncError::Unavailable)
    }

    fn delete(&mut self, _id: &str, _rp_id: &str) -> Result<(), SyncError> {
        Err(SyncError::Unavailable)
    }
}

#[cfg(test)]
mod http_tests;
#[cfg(test)]
mod tests;
