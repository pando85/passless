//! The user's side of the one-way sync of passkeys to a remote daemon ([`passless_core::sync`]).
//!
//! [`observe::Observed`] wraps the user's store and tells a thread of its own what changed. The thread
//! marks it on disk ([`state`]), reads the passkey ([`engine::Engine`]), seals it and sends it with the
//! user's login ([`client`], [`remote`]). Now and then it compares the store with the server, for what
//! others changed ([`compare`]).
//!
//! `passless sync login` gets the login ([`login`]). When it is lost, the login page opens once by itself
//! ([`page`]). The commands talk to the thread through files ([`files`]).
//!
//! The user's registrations, sign-ins, renames and deletions only put an event into a channel. They
//! never wait for the thread, and it holds the storage lock only to take a passkey that was just
//! written out of memory.

pub mod client;
mod compare;
pub mod engine;
pub mod files;
pub mod login;
mod observe;
pub mod page;
pub mod remote;
pub mod state;

use crate::storage::{CredentialStorage, lock_shared_storage};

use passless_core::BackendConfig;
use passless_core::config::SyncConfig;

use client::Client;
use engine::Engine;
use files::Files;
use observe::Observed;
use page::{Desk, UserDesktop};
use remote::{Notice, Remote};
use state::StateFile;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use log::{info, warn};
use sha2::{Digest, Sha256};
use url::Url;

type SharedStorage = Arc<Mutex<Box<dyn CredentialStorage>>>;

/// Which sites are synced.
pub struct Sites {
    all: bool,
    named: BTreeSet<String>,
    exclude: BTreeSet<String>,
    /// The hosts of the login provider: an agent that can sign in there could get any token of the user.
    login: RwLock<BTreeSet<String>>,
}

impl Sites {
    pub fn new(config: &SyncConfig) -> Self {
        Self::from_lists(&config.sites, &config.exclude, &config.issuer)
    }

    pub fn from_lists(sites: &[String], exclude: &[String], issuer: &str) -> Self {
        Self {
            all: sites.iter().any(|site| site == SyncConfig::ALL_SITES),
            named: sites.iter().cloned().collect(),
            exclude: exclude.iter().cloned().collect(),
            login: RwLock::new(host(issuer).into_iter().collect()),
        }
    }

    /// The login page can be at another host than the issuer.
    pub fn pin_login(&self, page: &str) {
        let mut login = self.login.write().unwrap_or_else(PoisonError::into_inner);
        login.extend(host(page));
    }

    pub fn login_hosts(&self) -> Vec<String> {
        let login = self.login.read().unwrap_or_else(PoisonError::into_inner);
        login.iter().cloned().collect()
    }

    /// The hosts of the login provider that `*` leaves out.
    pub fn left_out(&self) -> Vec<String> {
        let login = self.login.read().unwrap_or_else(PoisonError::into_inner);
        let left_out = login.iter().filter(|_| self.all);
        left_out
            .filter(|host| !self.named.contains(*host))
            .cloned()
            .collect()
    }

    pub fn contains(&self, rp_id: &str) -> bool {
        let rp_id = rp_id.to_ascii_lowercase();
        if self.exclude.contains(&rp_id) {
            return false;
        }
        self.named.contains(&rp_id) || (self.all && !self.is_login(&rp_id))
    }

    /// Whether a passkey of `rp_id` can sign in at the login provider.
    pub fn is_login(&self, rp_id: &str) -> bool {
        let login = self.login.read().unwrap_or_else(PoisonError::into_inner);
        is_site_of(rp_id, &*login)
    }
}

/// Whether a passkey of `rp_id` can be used at one of the hosts.
fn is_site_of<'a>(rp_id: &str, hosts: impl IntoIterator<Item = &'a String>) -> bool {
    hosts.into_iter().any(|host| {
        host.strip_suffix(rp_id)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    })
}

fn host(url: &str) -> Option<String> {
    Url::parse(url).ok()?.host_str().map(str::to_string)
}

/// The directories of the stores that are or were synced.
pub fn all_dirs(state_home: &Path) -> Vec<PathBuf> {
    let home = BackendConfig::canonicalize_path(state_home).join("passless/sync");
    let entries = std::fs::read_dir(home).into_iter().flatten().flatten();
    entries.map(|entry| entry.path()).collect()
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
    share_with(storage, config, backend, state_home, |files| {
        let desk = Desk::new(Box::new(UserDesktop), config.clone(), files.clone());
        (Box::new(Client::new(config.clone(), files)), desk)
    })
}

fn share_with(
    storage: Box<dyn CredentialStorage>,
    config: &SyncConfig,
    backend: &BackendConfig,
    state_home: Option<&Path>,
    connect: impl FnOnce(Files) -> (Box<dyn Remote>, Desk),
) -> (SharedStorage, Option<PathBuf>) {
    let Some(home) = state_home else {
        warn!("Passkeys are not synced: there is no directory for the state of the sync");
        return (Arc::new(Mutex::new(storage)), None);
    };
    let dir = state_dir(home, backend);
    let files = Files::new(dir.clone());
    let (remote, desk) = connect(files.clone());
    let desk = Arc::new(desk);
    let opened = StateFile::open(dir.clone()).and_then(|(file, state)| {
        let reader = storage.sync_reader();
        let reader = reader.ok_or("the passkeys cannot leave this store")?;
        Ok((file, state, reader))
    });
    let (file, state, reader) = match opened {
        Ok(opened) => opened,
        Err(e) => {
            desk.tell(Notice::NotStarted(e));
            return (Arc::new(Mutex::new(storage)), None);
        }
    };
    let sites = Arc::new(Sites::new(config));
    let (events, received) = channel();
    let observed = Observed::new(storage, sites.clone(), events);
    let shared: SharedStorage = Arc::new(Mutex::new(Box::new(observed)));
    // The thread ends with the store.
    let store = Arc::downgrade(&shared);
    let take = Box::new(move |id: &[u8]| lock_shared_storage(&*store.upgrade()?).take_written(id));
    // Of a command that was interrupted.
    let _ = files.take_request();
    let engine = Engine::new(config.clone(), sites, reader, take, remote, file, state);
    match std::thread::Builder::new()
        .name("sync".to_string())
        .spawn(move || engine.run(received, files, desk))
    {
        Ok(_) => info!("Passkeys are synced; state in {}", dir.display()),
        Err(e) => warn!("Passkeys are not synced: {e}"),
    }
    (shared, Some(dir))
}

#[cfg(test)]
mod http_tests;
#[cfg(test)]
mod tests;
