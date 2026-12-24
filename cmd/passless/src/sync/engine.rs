//! The thread that sends what changed. It does one thing at a time, and nobody waits for it.

use super::Sites;
use super::compare::{LOOK_AGAIN, LocalFile, LocalFiles, compare};
use super::observe::Event;
use super::state::{Item, Mark, State, StateFile, Status, digest};

use crate::storage::{ReadError, ScanError, Stamp, SyncReader, credential_ref, unix_seconds};

use passless_core::sync::record::SyncRecordV1;
use passless_core::sync::{SyncError, decode_id, encode_id};

use soft_fido2::Credential;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use log::{debug, info, warn};

/// A change waits for so long, so that a deletion and a write after it (a restore) are one change.
pub const SETTLE: Duration = Duration::from_secs(2);
/// Between two requests.
const REQUEST_GAP: Duration = Duration::from_secs(1);
/// The first comparison after the start.
pub const FIRST_COMPARISON: Duration = Duration::from_secs(30);
pub const COMPARISON_INTERVAL: Duration = Duration::from_secs(6 * 3600);
/// After the store could not be read.
const SCAN_RETRY: Duration = Duration::from_secs(300);
const FIRST_RETRY: Duration = Duration::from_secs(5);
const LONGEST_RETRY: Duration = Duration::from_secs(15 * 60);
/// How long a passkey that was just written stays in memory, at most.
const KEEP_WRITTEN: Duration = Duration::from_secs(30);
const COUNTER_CHECK: Duration = Duration::from_secs(60);
/// A counter that is further ahead of the clock was made with a wrong clock.
const COUNTER_AHEAD: u64 = 60;

/// The server. Only the sync thread waits for an answer. Without one that says what happened, the error is
/// [`SyncError::Unavailable`].
pub trait Remote: Send {
    /// All copies by credential ID in base64url, and whether each came through the sync.
    fn list(&mut self) -> Result<BTreeMap<String, bool>, SyncError>;
    fn put(&mut self, id: &str, record: SyncRecordV1) -> Result<(), SyncError>;
    /// Also succeeds if there was no copy.
    fn delete(&mut self, id: &str, rp_id: &str) -> Result<(), SyncError>;
}

/// Whether the same request can work later without a change here or at the server.
fn is_outage(error: SyncError) -> bool {
    matches!(
        error,
        SyncError::Unavailable
            | SyncError::Busy
            | SyncError::Expired
            | SyncError::Unauthorized
            // Until one of the two clocks is right.
            | SyncError::Clock
    )
}

/// What the user is told once, until it is solved.
#[derive(Debug, PartialEq, Eq)]
pub enum Notice {
    StoreUnreadable,
    /// So many deletions wait for the user.
    Held(usize),
    /// So many copies are missing at the server: the sync stopped.
    Lost(usize),
}

/// Takes a passkey that was just written out of the memory of the store.
type TakeWritten = Box<dyn FnMut(&[u8]) -> Option<(Credential, Stamp)> + Send>;

/// A passkey that was just written.
pub struct Written {
    credential: Credential,
    stamp: Stamp,
    until: Instant,
}

#[derive(PartialEq, Eq)]
enum Until {
    /// The user read a passkey, so the key of the store may be unlocked. Or [`Until::Compared`].
    Readable,
    Compared,
}

/// Decides and does what is due. The time comes from the caller.
pub struct Engine {
    sites: Arc<Sites>,
    reader: Box<dyn SyncReader>,
    take_written: TakeWritten,
    remote: Box<dyn Remote>,
    file: StateFile,
    pub(super) state: State,
    /// [`Self::state`] is not on disk yet. Nothing is requested before it is.
    unsaved: bool,
    pub(super) notices: Vec<Notice>,

    /// The site of every passkey seen since the start: a deletion does not tell it.
    seen: HashMap<String, String>,
    settled_at: HashMap<String, Instant>,
    pub(super) written: HashMap<String, Written>,
    /// The counters written since the start and not found right yet.
    counters: HashMap<String, u32>,
    missing: BTreeMap<String, Instant>,
    /// What did not work, and is not tried again before that.
    blocked: BTreeMap<String, Until>,
    scan_failed: bool,
    told_unreadable: bool,
    failures: u32,
    /// How often a passkey found no answer since the last one, so that it does not hold up the others.
    tries: HashMap<String, u32>,
    compare_at: Instant,
    next_request: Instant,
    counters_at: Instant,
}

impl Engine {
    pub fn new(
        sites: Arc<Sites>,
        reader: Box<dyn SyncReader>,
        take_written: TakeWritten,
        remote: Box<dyn Remote>,
        file: StateFile,
        state: State,
    ) -> Self {
        let now = Instant::now();
        Self {
            sites,
            reader,
            take_written,
            remote,
            file,
            state,
            unsaved: false,
            notices: Vec::new(),
            seen: HashMap::new(),
            settled_at: HashMap::new(),
            written: HashMap::new(),
            counters: HashMap::new(),
            missing: BTreeMap::new(),
            blocked: BTreeMap::new(),
            scan_failed: false,
            told_unreadable: false,
            failures: 0,
            tries: HashMap::new(),
            compare_at: now + FIRST_COMPARISON,
            next_request: now,
            counters_at: now + COUNTER_CHECK,
        }
    }

    /// Until the store is dropped.
    pub fn run(mut self, events: Receiver<Event>) {
        // For `seen`.
        let _ = self.scan();
        loop {
            let now = Instant::now();
            match events.recv_timeout(self.due(now).saturating_duration_since(now)) {
                Ok(first) => {
                    let batch = std::iter::once(first).chain(events.try_iter()).collect();
                    self.take_events(batch, Instant::now());
                }
                Err(RecvTimeoutError::Timeout) => self.work(Instant::now(), unix_seconds()),
                Err(RecvTimeoutError::Disconnected) => return,
            }
            for notice in self.notices.drain(..) {
                match notice {
                    Notice::StoreUnreadable => {
                        warn!("Sync: the passkey store cannot be read; nothing is compared")
                    }
                    Notice::Held(count) => {
                        warn!("Sync: {count} deletions at the server need a confirmation")
                    }
                    Notice::Lost(count) => warn!(
                        "Sync: stopped, as {count} copies are missing at the server, more than half"
                    ),
                }
            }
        }
    }

    /// Mark what happened in the store. The marks are on disk before anything else is done.
    pub fn take_events(&mut self, events: Vec<Event>, now: Instant) {
        let mut written = Vec::new();
        for event in events {
            match event {
                Event::Readable => {
                    self.blocked.retain(|_, until| *until != Until::Readable);
                    if std::mem::take(&mut self.scan_failed) {
                        self.compare_at = self.compare_at.min(now + SETTLE);
                    }
                }
                Event::Deleted { id } => self.mark_deleted(encode_id(&id), now),
                Event::Written {
                    id,
                    rp_id,
                    digest,
                    counter,
                } => {
                    let key = encode_id(&id);
                    self.counters.insert(key.clone(), counter);
                    self.mark_written(key.clone(), rp_id, digest, now);
                    written.push((key, id));
                }
            }
        }
        self.save();
        for (key, id) in written {
            // What was kept before is out of date.
            self.written.remove(&key);
            // In any case, so that it does not stay in the memory of the store.
            if let Some((credential, stamp)) = (self.take_written)(&id) {
                self.keep(key, credential, stamp, now);
            }
        }
    }

    fn mark_written(&mut self, key: String, rp_id: String, digest: String, now: Instant) {
        self.seen.insert(key.clone(), rp_id.clone());
        if !self.sites.contains(&rp_id) {
            return;
        }
        let item = self
            .state
            .items
            .entry(key.clone())
            .or_insert_with(|| Item::new(rp_id));
        let before = item.clone();
        match item.mark {
            // The server may have it still, or not any more.
            Some(Mark::Deleted | Mark::Resend) => item.mark = Some(Mark::Resend),
            Some(Mark::Changed) => {}
            None if item.digest.as_ref() == Some(&digest) => {
                if item.status != Status::Gone {
                    item.status = Status::Sent;
                }
            }
            None => item.mark = Some(Mark::Changed),
        }
        if item.mark.is_some() {
            item.status = Status::Waiting;
            self.settled_at.insert(key.clone(), now + SETTLE);
            self.blocked.remove(&key);
        }
        self.unsaved |= *item != before;
    }

    fn mark_deleted(&mut self, key: String, now: Instant) {
        self.written.remove(&key);
        self.counters.remove(&key);
        if !self.state.items.contains_key(&key) {
            // The state was lost, or another machine sent it.
            match self.seen.get(&key) {
                Some(rp_id) if self.sites.contains(rp_id) => {
                    let item = Item::new(rp_id.clone());
                    self.state.items.insert(key.clone(), item);
                }
                _ => return,
            }
        }
        if let Some(item) = self.state.items.get_mut(&key) {
            item.mark = Some(Mark::Deleted);
            item.status = Status::Waiting;
            self.unsaved = true;
        }
        self.settled_at.insert(key.clone(), now + SETTLE);
        self.blocked.remove(&key);
    }

    /// Keep what was just written for the request, if it needs one.
    fn keep(&mut self, key: String, credential: Credential, stamp: Stamp, now: Instant) {
        let Some(item) = self.state.items.get_mut(&key) else {
            return;
        };
        if item.mark.is_none() {
            // Nothing to send. The next comparison need not decrypt the new file to find that out.
            if item.digest.is_some() && item.digest == digest(credential_ref(&credential)) {
                self.unsaved |= item.stamp.as_ref() != Some(&stamp);
                item.stamp = Some(stamp);
            }
            return;
        }
        let written = Written {
            credential,
            stamp,
            until: now + KEEP_WRITTEN,
        };
        self.written.insert(key, written);
    }

    /// When [`Self::work`] has something to do.
    pub fn due(&self, now: Instant) -> Instant {
        let mut due = if self.unsaved { now } else { self.compare_at };
        if self.state.lost.is_empty() {
            for (id, _) in self
                .state
                .items
                .iter()
                .filter(|(id, i)| self.is_pending(id, i))
            {
                due = due.min(self.settled_at.get(id).copied().unwrap_or(now));
            }
        }
        let mut due = due.max(self.next_request);
        for written in self.written.values() {
            due = due.min(written.until);
        }
        if !self.counters.is_empty() {
            due = due.min(self.counters_at);
        }
        due
    }

    /// Do the next thing that is due, with one request at most.
    pub fn work(&mut self, now: Instant, unix_seconds: u64) {
        self.written.retain(|_, written| now < written.until);
        if now >= self.counters_at {
            self.counters_at = now + COUNTER_CHECK;
            self.check_counters(unix_seconds);
        }
        if now < self.next_request {
            return;
        }
        if !self.save() {
            return self.back_off(now);
        }
        if now >= self.compare_at {
            return self.compare(now);
        }
        if !self.state.lost.is_empty() {
            return;
        }
        self.settled_at.retain(|_, at| now < *at);
        match self.next_item() {
            Some((id, Some(Mark::Deleted))) => self.delete(&id, now),
            Some((id, _)) => self.send(&id, now, unix_seconds),
            None => {}
        }
    }

    /// Deletions first, then what must not stay in memory.
    fn next_item(&self) -> Option<(String, Option<Mark>)> {
        let order = |id: &str, item: &Item| {
            (
                self.tries.get(id).copied().unwrap_or_default(),
                item.mark != Some(Mark::Deleted),
                !self.written.contains_key(id),
            )
        };
        self.state
            .items
            .iter()
            .filter(|(id, item)| self.is_pending(id, item) && !self.settled_at.contains_key(*id))
            .min_by_key(|(id, item)| order(id, item))
            .map(|(id, item)| (id.clone(), item.mark))
    }

    /// Whether there is something to do for `item`.
    fn is_pending(&self, id: &str, item: &Item) -> bool {
        let wanted = match item.mark {
            Some(Mark::Deleted) => true,
            _ if item.status == Status::Held => false,
            Some(Mark::Changed | Mark::Resend) => self.sites.contains(&item.rp),
            None => item.status == Status::Waiting && self.sites.contains(&item.rp),
        };
        wanted && !self.blocked.contains_key(id)
    }

    fn delete(&mut self, id: &str, now: Instant) {
        let Some(item) = self.state.items.get(id) else {
            return;
        };
        let (rp_id, withdrawn) = (item.rp.clone(), item.status == Status::Withdrawn);
        if withdrawn && self.sites.contains(&rp_id) {
            // On the list again: the comparison decides what to do.
            self.blocked.insert(id.to_string(), Until::Compared);
            return;
        }
        if !withdrawn {
            // It may have been put back since: by a restore before a crash, or by Git.
            match self.scan() {
                Ok(local) if !local.contains_key(id) => {}
                Ok(_) => {
                    if let Some(item) = self.state.items.get_mut(id) {
                        item.mark = Some(Mark::Resend);
                        item.status = Status::Waiting;
                    }
                    self.unsaved = true;
                    return;
                }
                Err(()) => {
                    self.blocked.insert(id.to_string(), Until::Readable);
                    self.compare_at = self.compare_at.min(now + SCAN_RETRY);
                    return;
                }
            }
        }
        match self.remote.delete(id, &rp_id) {
            Ok(()) => {
                self.succeeded(now);
                info!("Sync: deleted the copy of a passkey for {rp_id}");
                match self.state.items.get_mut(id) {
                    Some(item) if withdrawn => item.forget_copy(),
                    _ => {
                        self.state.items.remove(id);
                    }
                }
                self.unsaved = true;
                self.save();
            }
            Err(why) if is_outage(why) => self.no_answer(id, now),
            Err(SyncError::NotSynced) => {
                self.succeeded(now);
                warn!("Sync: the server keeps a passkey for {rp_id} that is not from the sync");
                self.state.items.remove(id);
                self.unsaved = true;
                self.save();
            }
            Err(why) => {
                self.succeeded(now);
                warn!("Sync: the server does not delete a passkey for {rp_id}: {why}");
                self.blocked.insert(id.to_string(), Until::Compared);
            }
        }
    }

    fn send(&mut self, id: &str, now: Instant, unix_seconds: u64) {
        let Some(item) = self.state.items.get_mut(id) else {
            return;
        };
        let read = match self.written.remove(id) {
            Some(written) => Ok((written.credential, written.stamp)),
            None => {
                // Reading can start several processes.
                self.next_request = now + REQUEST_GAP;
                let raw = decode_id(id).map_err(|e| ReadError::from(e.to_string()));
                raw.and_then(|raw| self.reader.read(&item.rp, &raw, false))
            }
        };
        // A file that was copied to another name is another passkey than it says.
        let read = read.and_then(|(credential, stamp)| {
            if encode_id(&credential.id) != id || credential.rp.id != item.rp {
                return Err("the file holds another passkey".to_string().into());
            }
            match digest(credential_ref(&credential)) {
                Some(digest) => Ok((credential, digest, stamp)),
                None => Err("it has no digest".to_string().into()),
            }
        });
        let (credential, digest, stamp) = match read {
            Ok(read) => read,
            Err(e) => {
                debug!("Sync: a passkey for {} waits: {e}", item.rp);
                let until = match e {
                    ReadError::OnCard => Until::Compared,
                    ReadError::Failed(_) => Until::Readable,
                };
                self.blocked.insert(id.to_string(), until);
                return;
            }
        };
        self.unsaved = true;
        if item.mark != Some(Mark::Resend) && item.digest.as_ref() == Some(&digest) {
            item.mark = None;
            item.status = Status::Sent;
            item.stamp = Some(stamp);
            return;
        }
        let record = match SyncRecordV1::new(&credential, unix_seconds) {
            Some(record) if credential.discoverable => record,
            _ => {
                item.mark = None;
                item.status = Status::Refused(SyncError::Malformed);
                item.stamp = Some(stamp);
                return;
            }
        };
        drop(credential);
        let rp_id = item.rp.clone();
        let (had_copy, was_unknown) = (item.copy, item.mark == Some(Mark::Resend));
        // From here on the server may have it, also if no answer comes or passless stops.
        item.copy = true;
        item.mark = Some(Mark::Resend);
        item.status = Status::Waiting;
        if !self.save() {
            return self.back_off(now);
        }
        let result = self.remote.put(id, record);
        let Some(item) = self.state.items.get_mut(id) else {
            return;
        };
        match result {
            Ok(()) => {
                info!("Sync: sent a passkey for {rp_id}");
                item.status = Status::Sent;
                item.digest = Some(digest);
            }
            Err(why) if is_outage(why) => return self.no_answer(id, now),
            Err(why) => {
                warn!("Sync: the server refuses a passkey for {rp_id}: {why}");
                item.status = Status::Refused(why);
                item.copy = had_copy;
                if was_unknown {
                    // An earlier request may have worked: the server need not have what it confirmed.
                    item.digest = None;
                }
            }
        }
        item.mark = None;
        item.stamp = Some(stamp);
        self.unsaved = true;
        self.succeeded(now);
        self.save();
    }

    fn compare(&mut self, now: Instant) {
        let Ok(local) = self.scan() else {
            self.compare_at = now + SCAN_RETRY;
            return;
        };
        let Ok(server) = self.remote.list() else {
            return self.back_off(now);
        };
        self.succeeded(now);
        let before = self.state.clone();
        let outcome = compare(
            &mut self.state,
            &local,
            &server,
            &self.sites,
            &mut self.missing,
            now,
        );
        self.unsaved |= self.state != before;
        self.blocked.clear();
        self.compare_at = now
            + if outcome.look_again {
                LOOK_AGAIN
            } else {
                COMPARISON_INTERVAL
            };
        if outcome.held > 0 {
            self.notices.push(Notice::Held(outcome.held));
        }
        if outcome.lost > 0 {
            self.notices.push(Notice::Lost(outcome.lost));
        }
        info!(
            "Sync: compared {} passkeys here with {} at the server",
            local.len(),
            server.len()
        );
        self.save();
    }

    /// Every file of the store, by ID.
    pub(super) fn scan(&mut self) -> Result<LocalFiles, ()> {
        let result = self.reader.scan().and_then(|files| {
            let has_copies = self.state.items.values().any(|item| {
                item.copy
                    && item.mark != Some(Mark::Deleted)
                    && !matches!(item.status, Status::Gone | Status::Withdrawn)
            });
            match files {
                Some(files) => Ok(files),
                None if has_copies => Err(ScanError::Failed("it is not there".to_string())),
                // A new user.
                None => Ok(Vec::new()),
            }
        });
        self.scan_failed = result.is_err();
        match result {
            Ok(files) => {
                self.told_unreadable = false;
                let local: LocalFiles = files
                    .into_iter()
                    .map(|file| {
                        let (rp, stamp) = (file.rp_id, file.stamp);
                        (encode_id(&file.id), LocalFile { rp, stamp })
                    })
                    .collect();
                for (id, file) in &local {
                    self.seen.insert(id.clone(), file.rp.clone());
                }
                Ok(local)
            }
            Err(ScanError::Closed(why)) => {
                debug!("Sync: the passkey store is closed: {why}");
                Err(())
            }
            Err(ScanError::Failed(why)) => {
                debug!("Sync: the passkey store cannot be read: {why}");
                if !std::mem::replace(&mut self.told_unreadable, true) {
                    self.notices.push(Notice::StoreUnreadable);
                }
                Err(())
            }
        }
    }

    /// A counter made with a clock that was ahead is higher than the ones of the server: send it.
    fn check_counters(&mut self, unix_seconds: u64) {
        let limit = unix_seconds.saturating_add(COUNTER_AHEAD);
        let ahead: Vec<String> = self
            .counters
            .extract_if(|_, counter| u64::from(*counter) > limit)
            .map(|(id, _)| id)
            .collect();
        for id in ahead {
            if let Some(item) = self.state.items.get_mut(&id)
                && item.mark.is_none()
                && matches!(item.status, Status::Sent | Status::Waiting)
            {
                item.mark = Some(Mark::Resend);
                item.status = Status::Waiting;
                self.unsaved = true;
            }
        }
    }

    /// Whether the state is on disk.
    fn save(&mut self) -> bool {
        if self.unsaved {
            match self.file.save(&self.state) {
                Ok(()) => self.unsaved = false,
                Err(e) => warn!("Sync: cannot save its state: {e}"),
            }
        }
        !self.unsaved
    }

    fn succeeded(&mut self, now: Instant) {
        self.failures = 0;
        self.tries.clear();
        self.next_request = now + REQUEST_GAP;
    }

    fn no_answer(&mut self, id: &str, now: Instant) {
        *self.tries.entry(id.to_string()).or_default() += 1;
        self.back_off(now);
    }

    fn back_off(&mut self, now: Instant) {
        let delay = FIRST_RETRY * 2u32.saturating_pow(self.failures);
        self.failures = self.failures.saturating_add(1).min(10);
        self.next_request = now + delay.min(LONGEST_RETRY);
        // Keys do not stay in memory for an outage.
        self.written.clear();
    }
}
