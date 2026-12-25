//! The thread that sends what changed. It does one thing at a time, and nobody waits for it.

use super::Sites;
use super::compare::{LOOK_AGAIN, LocalFile, LocalFiles, compare};
use super::files::{Action, Answer, Confirmed, Files, Hello, Request};
use super::observe::Event;
use super::page::Desk;
use super::remote::{CLOCK_WARNING, Failure, Notice, Page, Remote, Stop, clock_difference};
use super::state::{Destination, Item, Mark, State, StateFile, Status, digest};

use crate::storage::{ReadError, ScanError, Stamp, SyncReader, credential_ref, unix_seconds};

use passless_core::config::SyncConfig;
use passless_core::sync::record::SyncRecordV1;
use passless_core::sync::{SyncError, decode_id, encode_id};

use soft_fido2::Credential;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use log::{debug, info, warn};
use nix::time::{ClockId, clock_gettime};
use rand::Rng;

/// A change waits for so long, so that a deletion and a write after it (a restore) are one change.
pub const SETTLE: Duration = Duration::from_secs(2);
/// Between two requests.
const REQUEST_GAP: Duration = Duration::from_secs(1);
/// After the first page of a list, which takes two requests.
const FIRST_PAGE_GAP: Duration = Duration::from_secs(2);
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

/// After a sending without an answer the server can store the copy for so long: the gateway takes 10 seconds
/// for the body and 12 for the daemon, and a proxy can send the request again, mostly within 60.
pub const LATE_COPY: Duration = Duration::from_secs(90);

/// How often a request of a command and a new login are looked for.
const POLL: Duration = Duration::from_secs(2);
/// After a refusal that only somebody else can solve.
const STOP_RETRY: Duration = COMPARISON_INTERVAL;
/// The user is told about an outage that lasts so long.
const LONG_OUTAGE: Duration = Duration::from_secs(24 * 3600);
/// Deletions that wait for a login are told again, as agents can still use these passkeys.
const REMIND: Duration = Duration::from_secs(24 * 3600);
/// After so many passkeys in a row that the card did not open, it is not asked for the others: each can
/// take a minute.
const CARD_FAILURES: u32 = 3;
/// How long the passkeys are read for [`Hello`].
const HELLO_READ: Duration = Duration::from_secs(5);
/// A list that takes longer is started again: too much can have changed at the server meanwhile. A
/// server whose store is slow can need this long for all of them, one on each page.
const LONGEST_LIST: Duration = Duration::from_secs(30 * 60);
/// No server has more copies than this, and none is asked for more pages until a list is complete.
/// The sync sends 512 at most, but agents can register more.
const LARGEST_LIST: usize = 4096;

/// The pages so far. Nothing is concluded from them before the last one.
struct Listing {
    since: Instant,
    page: Page,
}

/// How long this machine has been asleep since it started.
fn time_asleep() -> Duration {
    let since_start = |clock| clock_gettime(clock).map_or(Duration::ZERO, Duration::from);
    let awake = since_start(ClockId::CLOCK_MONOTONIC);
    since_start(ClockId::CLOCK_BOOTTIME).saturating_sub(awake)
}

impl Stop {
    /// When to try again without a new login.
    fn retry(&self) -> Option<Duration> {
        match self {
            Self::NotLoggedIn
            | Self::WaitsForYes { .. }
            | Self::LoginLost
            | Self::OtherServer
            | Self::Provider { .. } => None,
            Self::Off | Self::Clock { .. } | Self::Unauthorized => Some(LONGEST_RETRY),
            _ => Some(STOP_RETRY),
        }
    }
}

/// What a command asked for, until it is done.
struct Asked {
    answer: Answer,
    /// The user waits, so the smartcard may ask for a touch.
    card: bool,
    card_failures: u32,
    compared: bool,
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
    config: SyncConfig,
    sites: Arc<Sites>,
    reader: Box<dyn SyncReader>,
    take_written: TakeWritten,
    remote: Box<dyn Remote>,
    file: StateFile,
    pub(super) state: State,
    /// [`Self::state`] is not on disk yet. Nothing is requested before it is.
    unsaved: bool,
    pub(super) notices: Vec<Notice>,
    /// Nothing is requested, until that time if there is one.
    stopped: Option<(Stop, Option<Instant>)>,
    /// What was told last of [`Notice::Stopped`], and when it is told again.
    told_stop: Option<(Stop, Instant)>,
    failing_since: Option<Instant>,
    told_outage: bool,
    asked: Option<Asked>,
    listing: Option<Listing>,
    /// Since the last list that was complete.
    pages: usize,
    /// Why the login that ended here did not end at the provider.
    not_ended: Option<String>,
    /// The server is the one that the user agreed to, so the copies can be deleted before the logout.
    checked: bool,

    /// The site of every passkey seen since the start: a deletion does not tell it.
    seen: HashMap<String, String>,
    settled_at: HashMap<String, Instant>,
    /// Until when a copy can still arrive after a sending without an answer. With several gateways, that can
    /// be after its deletion, which is then sent once more.
    /// It is not on disk: after a restart, a sending that worked meanwhile hides the one before it.
    pub(super) late: HashMap<String, Instant>,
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
        config: SyncConfig,
        sites: Arc<Sites>,
        reader: Box<dyn SyncReader>,
        take_written: TakeWritten,
        remote: Box<dyn Remote>,
        file: StateFile,
        state: State,
    ) -> Self {
        let now = Instant::now();
        let mut engine = Self {
            config,
            sites,
            reader,
            take_written,
            remote,
            file,
            state,
            unsaved: false,
            notices: Vec::new(),
            stopped: None,
            told_stop: None,
            failing_since: None,
            told_outage: false,
            asked: None,
            listing: None,
            pages: 0,
            not_ended: None,
            checked: false,
            seen: HashMap::new(),
            settled_at: HashMap::new(),
            late: HashMap::new(),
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
        };
        // What was sent before the start is not known.
        let items = engine.state.items.iter();
        let may_be_late =
            items.filter(|(_, item)| matches!(item.mark, Some(Mark::Resend | Mark::Deleted)));
        engine.late = may_be_late
            .map(|(id, _)| (id.clone(), now + LATE_COPY))
            .collect();
        engine.take_login(now);
        engine.compare_at = now + FIRST_COMPARISON;
        engine
    }

    /// Until the store is dropped.
    pub fn run(mut self, events: Receiver<Event>, files: Files, desk: Arc<Desk>) {
        // For `seen`.
        let _ = self.scan();
        let mut slept = time_asleep();
        loop {
            let asleep = time_asleep();
            self.wake(asleep.saturating_sub(slept), Instant::now());
            slept = asleep;
            desk.set_question(self.question());
            for notice in self.notices.drain(..) {
                desk.tell(notice);
            }
            if let Some(to) = desk.take_yes() {
                self.allow(to, Instant::now());
            }
            let now = Instant::now();
            let wait = self.due(now).saturating_duration_since(now).min(POLL);
            match events.recv_timeout(wait) {
                Ok(first) => {
                    let batch = std::iter::once(first).chain(events.try_iter()).collect();
                    self.take_events(batch, Instant::now());
                }
                Err(RecvTimeoutError::Timeout) => {
                    let now = Instant::now();
                    if self.remote.reload() {
                        self.take_login(now);
                    }
                    let request = files.take_request();
                    if let Some(request) = request {
                        self.take_request(request, now);
                    }
                    if self.due(now) <= now {
                        self.work(now, unix_seconds());
                    }
                }
                Err(RecvTimeoutError::Disconnected) => return desk.set_question(None),
            }
            if let Some(answer) = self.progress(Instant::now())
                && files.answer().as_ref() != Some(&answer)
                && let Err(e) = files.save_answer(&answer)
            {
                warn!("Sync: {e}");
            }
        }
    }

    #[cfg(test)]
    pub(super) fn failures(&self) -> u32 {
        self.failures
    }

    #[cfg(test)]
    pub(super) fn reload(&mut self) -> bool {
        self.remote.reload()
    }

    /// There is another login than before, or none.
    pub fn take_login(&mut self, now: Instant) {
        self.stopped = None;
        self.told_stop = None;
        self.not_ended = None;
        self.try_now(now);
        let Some(pins) = self.remote.pinned() else {
            return self.stop(Stop::NotLoggedIn, now);
        };
        self.sites.pin_login(&pins.endpoints.authorization);
        let destination = Destination {
            server: pins.server.clone(),
            key: pins.key.id.clone(),
            sites: self.config.sites.clone(),
            exclude: self.config.exclude.clone(),
            login: Some(self.sites.login_hosts()),
        };
        if destination.is_more_than(self.state.destination.as_ref()) {
            // A logout only deletes.
            if !self.state.leaving {
                self.stop(Stop::WaitsForYes { to: destination }, now);
            }
            return;
        }
        self.use_destination(destination);
    }

    /// The journal tells at each start where the passkeys go.
    fn use_destination(&mut self, destination: Destination) {
        info!("Sync: sends passkeys of {destination}");
        if self.state.destination.as_ref() != Some(&destination) {
            self.state.destination = Some(destination);
            self.unsaved = true;
        }
    }

    /// What the user is asked, until they say yes.
    pub(super) fn question(&self) -> Option<&Destination> {
        match &self.stopped {
            Some((Stop::WaitsForYes { to }, _)) => Some(to),
            _ => None,
        }
    }

    /// The user said yes to `to`. It counts only if that is still the question.
    pub(super) fn allow(&mut self, to: Destination, now: Instant) {
        if self.question() != Some(&to) {
            return;
        }
        self.stopped = None;
        self.told_stop = None;
        self.state.stopped = None;
        self.unsaved = true;
        self.use_destination(to);
        self.try_now(now);
        self.save();
    }

    /// The machine was asleep for so long, which [`Instant`] does not count.
    pub(super) fn wake(&mut self, asleep: Duration, now: Instant) {
        if asleep < Duration::from_secs(1) {
            return;
        }
        let earlier = |at: Instant| at.checked_sub(asleep).unwrap_or(now);
        self.compare_at = earlier(self.compare_at);
        if let Some((_, Some(retry))) = &mut self.stopped {
            *retry = earlier(*retry);
        }
    }

    /// Forget the waits of an outage.
    fn try_now(&mut self, now: Instant) {
        self.failures = 0;
        self.tries.clear();
        self.pages = 0;
        self.next_request = now;
        self.listing = None;
        self.compare_at = self.compare_at.min(now + SETTLE);
    }

    /// Nothing is requested until there is a new login, or it is time to look again.
    fn stop(&mut self, why: Stop, now: Instant) {
        self.written.clear();
        self.listing = None;
        self.pages = 0;
        self.checked = false;
        self.stopped = Some((why.clone(), why.retry().map(|delay| now + delay)));
        self.unsaved |= self.state.stopped.as_ref() != Some(&why);
        self.state.stopped = Some(why);
        self.save();
        self.remind(now);
    }

    /// Tell why nothing is sent: once, and again each day while a deletion waits for the login.
    fn remind(&mut self, now: Instant) {
        let Some((why, _)) = &self.stopped else {
            return;
        };
        let same = |told: &Stop| match (told, why) {
            // It goes on by itself, with another number each time.
            (Stop::Clock { .. }, Stop::Clock { .. }) => true,
            (told, why) => told == why,
        };
        let deletions = self.waiting_deletions();
        match &self.told_stop {
            Some((told, again)) if same(told) && (deletions == 0 || now < *again) => return,
            _ => {}
        }
        self.told_stop = Some((why.clone(), now + REMIND));
        self.notices.push(match why {
            Stop::WaitsForYes { to } => Notice::Question {
                to: to.clone(),
                before: self.state.destination.clone(),
                deletions,
            },
            why => Notice::Stopped {
                why: why.clone(),
                deletions,
            },
        });
    }

    fn waiting_deletions(&self) -> usize {
        let deleted = |item: &&Item| item.mark == Some(Mark::Deleted);
        self.state.items.values().filter(deleted).count()
    }

    pub fn take_request(&mut self, request: Request, now: Instant) {
        let mut answer = Answer {
            id: request.id,
            ..Answer::default()
        };
        let mut card = false;
        // Only a login or a yes helps against these.
        let needs_user = match &self.stopped {
            Some((why @ (Stop::NotLoggedIn | Stop::LoginLost | Stop::OtherServer), _)) => {
                Some(why.to_string())
            }
            Some((why @ Stop::WaitsForYes { .. }, _)) => Some(why.to_string()),
            _ => None,
        };
        let result = match (request.action, needs_user) {
            (Action::Hello { read }, _) => {
                answer.hello = Some(self.hello(read, now));
                answer.done = true;
                Ok(())
            }
            (Action::Logout { delete_copies }, _) => self.log_out(delete_copies, now),
            (Action::Now { .. } | Action::Resend { .. }, Some(why)) => {
                if self.question().is_some() {
                    self.told_stop = None;
                    self.remind(now);
                }
                Err(why)
            }
            (Action::Now { confirmed }, None) => {
                card = true;
                self.confirm(&confirmed, now);
                self.retry(now);
                Ok(())
            }
            (Action::Resend { site }, None) => self.resend(site.as_deref(), now),
        };
        if let Err(e) = result {
            answer.error = Some(e);
            answer.done = true;
        }
        self.asked = Some(Asked {
            answer,
            card,
            card_failures: 0,
            compared: false,
        });
    }

    fn hello(&mut self, read: bool, now: Instant) -> Hello {
        let files = self.scan().unwrap_or_default();
        let listed = files
            .iter()
            .filter(|(_, file)| self.sites.contains(&file.rp));
        let listed: Vec<_> = listed.collect();
        let (mut single_device, mut unread) = (0, 0);
        for (id, file) in listed.iter().filter(|_| read) {
            let read = if now.elapsed() < HELLO_READ {
                decode_id(id)
                    .ok()
                    .and_then(|id| self.reader.read(&file.rp, &id, false).ok())
            } else {
                None
            };
            match read {
                Some((credential, _)) if credential.backup_state.is_eligible() => {}
                Some(_) => single_device += 1,
                None => unread += 1,
            }
        }
        let locked = listed.iter().find_map(|(id, file)| {
            let item = self.state.items.get(*id);
            // Only what is sent needs the key.
            let waits = item.is_none_or(|item| {
                matches!(item.status, Status::Waiting | Status::Refused(_))
                    && item.mark != Some(Mark::Deleted)
            });
            waits
                .then(|| self.reader.locked_file(&file.rp, &decode_id(id).ok()?))
                .flatten()
        });
        Hello {
            config: self.config.clone(),
            passkeys: listed.len(),
            single_device,
            unread,
            locked,
            stopped: self.stopped.as_ref().map(|(why, _)| why.clone()),
        }
    }

    /// What the user agreed to. It can have changed since they were shown it: a "yes" to one question is
    /// none to the other.
    pub fn confirm(&mut self, confirmed: &Confirmed, now: Instant) {
        for id in &confirmed.lost {
            if let Some(item) = self.state.items.get_mut(id)
                && self.state.lost.remove(id)
            {
                item.status = Status::Gone;
                item.mark = None;
            }
        }
        for id in &confirmed.held {
            if let Some(item) = self.state.items.get_mut(id)
                && item.status == Status::Held
                && !self.state.lost.contains(id)
            {
                item.mark = Some(Mark::Deleted);
                item.status = match self.sites.contains(&item.rp) {
                    true => Status::Waiting,
                    false => Status::Withdrawn,
                };
            }
        }
        self.unsaved = true;
        self.compare_at = now;
        self.save();
    }

    /// Send copies again that are gone from the server, for one site or for all.
    pub fn resend(&mut self, site: Option<&str>, now: Instant) -> Result<(), String> {
        let local = self
            .scan()
            .map_err(|()| "the passkey store cannot be read".to_string())?;
        for (id, item) in &mut self.state.items {
            // Without its file there is nothing to send, and the record says that it was deleted.
            if site.is_some_and(|site| site != item.rp) || !local.contains_key(id) {
                continue;
            }
            if self.state.lost.remove(id) || item.status == Status::Gone {
                item.digest = None;
                item.mark = Some(Mark::Resend);
                item.status = Status::Waiting;
                self.unsaved = true;
            }
        }
        self.retry(now);
        Ok(())
    }

    /// The user wants it now, also what was refused.
    fn retry(&mut self, now: Instant) {
        for item in self.state.items.values_mut() {
            if matches!(item.status, Status::Refused(_)) {
                item.status = Status::Waiting;
                self.unsaved = true;
            }
        }
        self.stopped = None;
        self.blocked.clear();
        self.try_now(now);
        self.compare_at = now;
        self.save();
    }

    fn log_out(&mut self, delete_copies: bool, now: Instant) -> Result<(), String> {
        if !delete_copies {
            return self.finish_logout(now);
        }
        // The copies are where they were allowed to go.
        let is_known = |to: &Destination| to.is_at(self.state.destination.as_ref());
        if let Some((why, retry)) = &self.stopped
            && (retry.is_none() || matches!(why, Stop::OtherStore | Stop::KeyChanged))
            && !self.question().is_some_and(is_known)
        {
            return Err(format!("the copies cannot be deleted: {why}"));
        }
        // On disk, so that it goes on after a restart.
        self.state.leaving = true;
        self.checked = false;
        self.state.lost.clear();
        self.state.items.retain(|_, item| item.copy);
        for item in self.state.items.values_mut() {
            item.mark = Some(Mark::Deleted);
            item.status = Status::Withdrawn;
        }
        self.unsaved = true;
        self.written.clear();
        self.settled_at.clear();
        self.retry(now);
        Ok(())
    }

    fn finish_logout(&mut self, now: Instant) -> Result<(), String> {
        self.not_ended = self.remote.log_out()?;
        self.written.clear();
        self.state = State::default();
        self.unsaved = false;
        self.file.remove()?;
        self.stopped = Some((Stop::NotLoggedIn, None));
        // The user knows it.
        self.told_stop = Some((Stop::NotLoggedIn, now + REMIND));
        info!("Sync: logged out");
        Ok(())
    }

    /// How far the request of a command is, until it is done.
    pub(super) fn progress(&mut self, now: Instant) -> Option<Answer> {
        let mut asked = self.asked.take()?;
        let items = &self.state.items;
        asked.answer.left = items
            .iter()
            .filter(|(id, i)| self.is_pending(id, i))
            .count();
        if !asked.answer.done {
            let stopped = self.stopped.as_ref().map(|(why, _)| why.to_string());
            let waits = (self.failures > 0 && self.next_request > now)
                .then(|| "no answer: it goes on later by itself".to_string());
            let out_of_order = stopped.or(waits).filter(|_| self.remote.pinned().is_some());
            // While copies are lost, nothing is sent.
            let at_rest = asked.answer.left == 0 || !self.state.lost.is_empty();
            asked.answer.done =
                out_of_order.is_some() || (asked.compared && at_rest && !self.state.leaving);
            asked.answer.error = out_of_order;
            // Logged out.
            asked.answer.done |= self.remote.pinned().is_none();
            asked.answer.not_ended = self.not_ended.take();
        }
        let answer = asked.answer.clone();
        if !answer.done {
            self.asked = Some(asked);
        }
        Some(answer)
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
                Event::Missing => self.compare_at = self.compare_at.min(now + SETTLE),
                Event::Deleted { id } => {
                    if self.is_syncing() {
                        self.mark_deleted(encode_id(&id), now);
                    }
                }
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

    /// Before the first login and after a logout, nothing is remembered.
    fn is_syncing(&self) -> bool {
        self.remote.pinned().is_some() && !self.state.leaving
    }

    fn mark_written(&mut self, key: String, rp_id: String, digest: String, now: Instant) {
        self.seen.insert(key.clone(), rp_id.clone());
        if !self.is_syncing() || !self.sites.contains(&rp_id) {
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
        if self.state.leaving {
            due = now;
        }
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
        match &self.stopped {
            None => {}
            Some((_, Some(retry))) => due = *retry,
            Some((_, None)) => due = now + COMPARISON_INTERVAL,
        }
        if self.stopped.is_some()
            && let Some((_, again)) = &self.told_stop
            && self.waiting_deletions() > 0
        {
            due = due.min(*again);
        }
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
        let started = Instant::now();
        self.do_next(now, unix_seconds);
        // A request can take long, and what waits after it counts from its end.
        self.next_request += started.elapsed();
    }

    fn do_next(&mut self, now: Instant, unix_seconds: u64) {
        self.written.retain(|_, written| now < written.until);
        if now >= self.counters_at {
            self.counters_at = now + COUNTER_CHECK;
            self.check_counters(unix_seconds);
        }
        self.remind(now);
        match &self.stopped {
            Some((_, Some(retry))) if now >= *retry => {
                self.stopped = None;
                // It asks for the information about the server first.
                self.compare_at = now;
            }
            Some(_) => return,
            None => {}
        }
        if now < self.next_request {
            return;
        }
        if !self.save() {
            return self.back_off(None, now);
        }
        self.settled_at.retain(|_, at| now < *at);
        self.late.retain(|_, until| now < *until);
        if self.state.leaving {
            return self.leave(now);
        }
        let next = match self.state.lost.is_empty() {
            true => self.next_item(),
            false => None,
        };
        if now >= self.compare_at {
            // A long list does not hold up a change, and a change without an answer not the list.
            let first = |(id, _): &(String, _)| !self.tries.contains_key(id);
            if self.listing.is_none() || !next.as_ref().is_some_and(first) {
                return self.compare(now);
            }
        }
        match next {
            Some((id, Some(Mark::Deleted))) => self.delete(&id, now),
            Some((id, _)) => self.send(&id, now, unix_seconds),
            None => {}
        }
    }

    /// Delete the next copy before the logout.
    fn leave(&mut self, now: Instant) {
        let settled = |id: &&String| !self.settled_at.contains_key(*id);
        let next = self.state.items.keys().find(settled).cloned();
        if next.is_none()
            && let Some(at) = self.settled_at.values().min()
        {
            // The copies that can still arrive.
            self.next_request = *at;
            return;
        }
        if let Some(id) = next {
            if self.checked {
                return self.request_deletion(&id, now);
            }
            // Another store for the user has other copies. The first page comes with that check.
            return match self.remote.list(None) {
                Ok(_) => {
                    self.checked = true;
                    self.answered(FIRST_PAGE_GAP, now);
                }
                Err(Failure::Stopped(why)) => self.stop(why, now),
                Err(Failure::Later(after)) => self.back_off(after, now),
                Err(Failure::Refused(_)) => self.back_off(None, now),
            };
        }
        if let Err(e) = self.finish_logout(now) {
            warn!("Sync: {e}");
            self.back_off(None, now);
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
        let rp_id = &item.rp;
        let withdrawn = item.status == Status::Withdrawn;
        if withdrawn && self.sites.contains(rp_id) {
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
        self.request_deletion(id, now);
    }

    fn request_deletion(&mut self, id: &str, now: Instant) {
        let Some(item) = self.state.items.get(id) else {
            return;
        };
        let rp_id = item.rp.clone();
        let withdrawn = item.status == Status::Withdrawn && !self.state.leaving;
        let mut deleted = true;
        match self.remote.delete(id, &rp_id) {
            Ok(()) => info!("Sync: deleted the copy of a passkey for {rp_id}"),
            Err(Failure::Later(after)) => return self.no_answer(id, after, now),
            Err(Failure::Stopped(why)) => return self.stop_at(id, why, now),
            Err(Failure::Refused(SyncError::NotSynced)) => {
                warn!(
                    "Sync: the server keeps a passkey for {rp_id}: it did not come through the sync"
                );
                self.kept();
                deleted = false;
            }
            Err(Failure::Refused(why)) => {
                warn!("Sync: the server does not delete a passkey for {rp_id}: {why}");
                if !self.state.leaving {
                    self.blocked.insert(id.to_string(), Until::Compared);
                    return self.succeeded(id, now);
                }
                self.kept();
                deleted = false;
            }
        }
        if deleted {
            if let Some(listing) = &mut self.listing {
                listing.page.copies.remove(id);
            }
            if let Some(until) = self.late.get(id) {
                debug!("Sync: a copy for {rp_id} may still arrive: it is deleted again later");
                self.settled_at.insert(id.to_string(), *until);
                return self.succeeded(id, now);
            }
            self.finished();
        }
        match self.state.items.get_mut(id) {
            Some(item) if withdrawn => item.forget_copy(),
            _ => {
                self.state.items.remove(id);
                if deleted {
                    self.state.remember_deletion(id, rp_id, unix_seconds());
                }
            }
        }
        self.unsaved = true;
        self.succeeded(id, now);
        self.save();
    }

    /// Tell the user of copies that the server does not delete: all of them in one notice.
    fn kept(&mut self) {
        if let Some(asked) = &mut self.asked {
            asked.answer.kept += 1;
        }
        for notice in &mut self.notices {
            if let Notice::NotDeleted(count) = notice {
                *count += 1;
                return;
            }
        }
        self.notices.push(Notice::NotDeleted(1));
    }

    /// One more for the command that waits.
    fn finished(&mut self) {
        if let Some(asked) = &mut self.asked {
            asked.answer.finished += 1;
        }
    }

    fn send(&mut self, id: &str, now: Instant, unix_seconds: u64) {
        let started = Instant::now();
        let card = self
            .asked
            .as_ref()
            .is_some_and(|asked| asked.card && asked.card_failures < CARD_FAILURES);
        let Some(item) = self.state.items.get_mut(id) else {
            return;
        };
        let read = match self.written.remove(id) {
            Some(written) => Ok((written.credential, written.stamp)),
            None => {
                // Reading can start several processes.
                self.next_request = now + REQUEST_GAP;
                let raw = decode_id(id).map_err(|e| ReadError::from(e.to_string()));
                raw.and_then(|raw| self.reader.read(&item.rp, &raw, card))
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
                if let Some(asked) = &mut self.asked {
                    asked.card_failures += 1;
                }
                return;
            }
        };
        if let Some(asked) = &mut self.asked {
            asked.card_failures = 0;
        }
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
            return self.back_off(None, now);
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
                if let Some(listing) = &mut self.listing {
                    // Its page may have come before.
                    listing.page.copies.insert(id.to_string(), true);
                }
            }
            Err(Failure::Later(after)) => {
                // A smartcard can wait a minute for a touch before anything is sent.
                let until = now + started.elapsed() + LATE_COPY;
                self.late.insert(id.to_string(), until);
                return self.no_answer(id, after, now);
            }
            Err(Failure::Stopped(why)) => return self.stop_at(id, why, now),
            Err(Failure::Refused(why)) => {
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
        self.succeeded(id, now);
        self.finished();
        self.save();
    }

    /// Ask for the next page of the server's list. After the last one, compare.
    fn compare(&mut self, now: Instant) {
        if self.scan().is_err() {
            self.listing = None;
            self.compare_at = now + SCAN_RETRY;
            return;
        }
        let in_time = |listing: &Listing| now.duration_since(listing.since) < LONGEST_LIST;
        let mut listing = self.listing.take().filter(in_time).unwrap_or(Listing {
            since: now,
            page: Page::default(),
        });
        let gap = match listing.page.next {
            Some(_) => REQUEST_GAP,
            None => FIRST_PAGE_GAP,
        };
        let page = match self.remote.list(listing.page.next.as_deref()) {
            Ok(page) => page,
            Err(Failure::Stopped(why)) => return self.stop(why, now),
            Err(failure) => {
                // The same page again, later.
                self.listing = Some(listing);
                let after = match failure {
                    Failure::Later(after) => after,
                    _ => None,
                };
                return self.back_off(after, now);
            }
        };
        let all = &mut listing.page;
        let is_further = page.next.is_none() || page.next > all.next;
        self.pages += 1;
        all.copies.extend(page.copies);
        all.next = page.next;
        all.ahead = all.ahead.or(page.ahead);
        if !is_further || self.pages > LARGEST_LIST || all.copies.len() > LARGEST_LIST {
            return self.stop(Stop::List, now);
        }
        self.answered(gap, now);
        if let Some(asked) = &mut self.asked {
            asked.answer.listed = all.copies.len();
        }
        if all.next.is_some() {
            self.listing = Some(listing);
            return;
        }
        let Page {
            copies: server,
            ahead,
            ..
        } = listing.page;
        // Now, as passkeys that came since the first page can be sent already.
        let Ok(local) = self.scan() else {
            self.compare_at = now + SCAN_RETRY;
            return;
        };
        if let Some(asked) = &mut self.asked {
            asked.compared = true;
        }
        if let Some(ahead) = ahead.filter(|ahead| ahead.unsigned_abs() > CLOCK_WARNING) {
            let difference = clock_difference(ahead);
            warn!("Sync: the clock of this computer is {difference} the server's");
        }
        self.state.ahead = ahead;
        let unknown = |id: &&String| {
            let state = &self.state;
            !local.contains_key(*id)
                && !state.items.contains_key(*id)
                && !state.deleted.contains_key(*id)
        };
        self.state.unknown = server.keys().filter(unknown).count();
        self.state.not_synced = server.values().filter(|synced| !**synced).count();
        self.state.forget_old_deletions(unix_seconds());
        let outcome = compare(
            &mut self.state,
            &local,
            &server,
            &self.sites,
            &mut self.missing,
            now,
        );
        self.unsaved = true;
        self.pages = 0;
        self.tries.retain(|id, _| self.state.items.contains_key(id));
        self.recovered();
        let mut items = self.state.items.iter();
        if !items.any(|(id, item)| self.is_pending(id, item)) {
            // Otherwise it may still refuse what the user was told of, which can be deletions alone.
            self.told_stop = None;
        }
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

    /// The server answered, which says nothing yet about other requests.
    fn answered(&mut self, gap: Duration, now: Instant) {
        self.failures = 0;
        self.next_request = now + gap;
        self.state.last_success = Some(unix_seconds());
    }

    /// The change of a passkey is done.
    fn succeeded(&mut self, id: &str, now: Instant) {
        self.tries.remove(id);
        self.answered(REQUEST_GAP, now);
        self.recovered();
    }

    /// The server did what it was asked.
    fn recovered(&mut self) {
        self.state.stopped = None;
        self.failing_since = None;
        self.told_outage = false;
    }

    /// [`Self::stop`] by the change of a passkey. The server may refuse all deletions, or all others: what
    /// is of the other kind is tried first the next time.
    fn stop_at(&mut self, id: &str, why: Stop, now: Instant) {
        let is_deletion = |item: &Item| item.mark == Some(Mark::Deleted);
        let kind = self.state.items.get(id).map(is_deletion);
        for (id, item) in &self.state.items {
            if Some(is_deletion(item)) == kind {
                *self.tries.entry(id.clone()).or_default() += 1;
            }
        }
        self.stop(why, now);
    }

    fn no_answer(&mut self, id: &str, after: Option<Duration>, now: Instant) {
        *self.tries.entry(id.to_string()).or_default() += 1;
        self.back_off(after, now);
    }

    /// Wait longer each time, but at least for `after`. Machines that lost the same server do not
    /// come back at the same time.
    fn back_off(&mut self, after: Option<Duration>, now: Instant) {
        let delay = (FIRST_RETRY * 2u32.saturating_pow(self.failures)).min(LONGEST_RETRY);
        let delay = delay.mul_f64(rand::thread_rng().gen_range(0.8..1.2));
        self.failures = self.failures.saturating_add(1).min(10);
        self.next_request = now + delay.max(after.unwrap_or_default());
        let since = *self.failing_since.get_or_insert(now);
        if now.duration_since(since) >= LONG_OUTAGE
            && !std::mem::replace(&mut self.told_outage, true)
        {
            self.notices.push(Notice::LongOutage);
        }
        // Keys do not stay in memory for an outage.
        self.written.clear();
    }
}
