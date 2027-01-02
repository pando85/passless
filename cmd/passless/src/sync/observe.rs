//! The wrapper around the user's store.

use super::Sites;
use super::state::digest;

use crate::storage::{
    CredentialFilter, CredentialStorage, OtherCopies, RelyingPartyMetadata, Stamp, SyncReader,
};

use soft_fido2::Result;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::Sender;

use log::debug;

/// What happened in the store, after it happened.
pub enum Event {
    /// A passkey of a synced site was stored.
    Written {
        id: Vec<u8>,
        rp_id: String,
        /// See [`digest`].
        digest: String,
        counter: u32,
    },
    Deleted {
        id: Vec<u8>,
    },
    /// A passkey that could not be opened was deleted here. The user is asked about its copy.
    Missing,
    /// A passkey was read, so the store is open and its key unlocked.
    Readable,
}

/// The user's store, for everybody who writes to it. It adds events to a channel, and nothing that
/// could wait or fail.
pub struct Observed {
    inner: Box<dyn CredentialStorage>,
    sites: Arc<Sites>,
    events: Sender<Event>,
}

impl Observed {
    pub fn new(
        inner: Box<dyn CredentialStorage>,
        sites: Arc<Sites>,
        events: Sender<Event>,
    ) -> Self {
        Self {
            inner,
            sites,
            events,
        }
    }

    fn send(&self, event: Event) {
        if self.events.send(event).is_err() {
            debug!("the sync has stopped");
        }
    }

    fn noted<T>(&self, result: Result<T>) -> Result<T> {
        if result.is_ok() {
            self.send(Event::Readable);
        }
        result
    }
}

// A default method that is not forwarded would be lost silently.
#[deny(clippy::missing_trait_methods)]
impl CredentialStorage for Observed {
    fn read_first(&mut self, filter: CredentialFilter) -> Result<soft_fido2::Credential> {
        let result = self.inner.read_first(filter);
        self.noted(result)
    }

    fn read_next(&mut self) -> Result<soft_fido2::Credential> {
        let result = self.inner.read_next();
        self.noted(result)
    }

    fn read(&mut self, id: &[u8]) -> Result<soft_fido2::Credential> {
        let result = self.inner.read(id);
        self.noted(result)
    }

    fn write(&mut self, cred: soft_fido2::CredentialRef) -> Result<()> {
        self.inner.write(cred)?;
        if self.sites.contains(cred.rp_id) {
            self.inner.keep_written(&cred);
            match digest(cred) {
                Some(digest) => self.send(Event::Written {
                    id: cred.id.to_vec(),
                    rp_id: cred.rp_id.to_string(),
                    digest,
                    counter: *cred.sign_count,
                }),
                None => debug!("a passkey has no digest: the next comparison finds it"),
            }
        }
        Ok(())
    }

    fn next_counter(&mut self, credential: &soft_fido2::Credential, at_least: u32) -> Result<u32> {
        self.inner.next_counter(credential, at_least)
    }

    fn delete(&mut self, id: &[u8]) -> Result<()> {
        self.inner.delete(id)?;
        self.send(Event::Deleted { id: id.to_vec() });
        Ok(())
    }

    fn delete_unopened(&mut self, id: &[u8]) -> Result<()> {
        self.inner.delete_unopened(id)?;
        self.send(Event::Missing);
        Ok(())
    }

    fn other_copies(&self, rp_id: &str) -> OtherCopies {
        OtherCopies {
            is_synced: self.sites.contains(rp_id),
            ..self.inner.other_copies(rp_id)
        }
    }

    fn list_relying_parties(&mut self) -> Result<Vec<RelyingPartyMetadata>> {
        self.inner.list_relying_parties()
    }

    fn count_credentials(&self) -> usize {
        self.inner.count_credentials()
    }

    #[cfg(feature = "agent")]
    fn count_now(&mut self) -> Result<usize> {
        self.inner.count_now()
    }

    fn count_for_rp(&self, rp_id: &str) -> Option<usize> {
        self.inner.count_for_rp(rp_id)
    }

    fn indexed_credentials(&self) -> Option<Vec<(String, Vec<u8>)>> {
        self.inner.indexed_credentials()
    }

    fn reason_to_keep(&self, id: &[u8]) -> Option<&'static str> {
        self.inner.reason_to_keep(id)
    }

    fn unlisted_sites(&mut self) -> Vec<String> {
        self.inner.unlisted_sites()
    }

    fn insecure_credential_dirs(&self) -> Vec<(PathBuf, u32)> {
        self.inner.insecure_credential_dirs()
    }

    fn write_blocked(&self, rp_id: Option<&str>) -> Option<String> {
        self.inner.write_blocked(rp_id)
    }

    fn disable_user_verification(&self) -> bool {
        self.inner.disable_user_verification()
    }

    fn begin_operation(&mut self) -> Result<()> {
        self.inner.begin_operation()
    }

    fn end_operation(&mut self) -> Result<()> {
        self.inner.end_operation()
    }

    fn cleanup_expired_cache(&mut self) {
        self.inner.cleanup_expired_cache()
    }

    fn unlock(&mut self, user_token: &str) -> std::result::Result<usize, String> {
        self.inner.unlock(user_token)
    }

    fn lock(&mut self) {
        self.inner.lock()
    }

    #[cfg(feature = "agent")]
    fn outdated(&self) -> Option<crate::storage::vault::Outdated> {
        self.inner.outdated()
    }

    #[cfg(feature = "agent")]
    fn write_synced(&mut self, credential: soft_fido2::CredentialRef) -> Result<()> {
        self.inner.write_synced(credential)
    }

    #[cfg(feature = "agent")]
    fn is_synced(&mut self, id: &[u8]) -> Result<bool> {
        self.inner.is_synced(id)
    }

    fn sync_reader(&self) -> Option<Box<dyn SyncReader>> {
        self.inner.sync_reader()
    }

    fn keep_written(&mut self, credential: &soft_fido2::CredentialRef) {
        self.inner.keep_written(credential)
    }

    fn take_written(&mut self, id: &[u8]) -> Option<(soft_fido2::Credential, Stamp)> {
        self.inner.take_written(id)
    }
}
