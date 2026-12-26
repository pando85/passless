//! The browser slots, seen from the daemon: the socket where their launchers connect, who may, and
//! which slot is free. docs/raa/slots.md explains the whole; `passless_core::slot` has the messages.
//!
//! A slot is hostile once its browser was taken over, so nothing that comes from one is trusted:
//!
//! - **The connection decides which slot it is**, by the user that the kernel names. Each user has one
//!   connection.
//! - **A message has to fit the state of the slot.** Any other, one that was cut, or a wrong
//!   descriptor closes the connection. That ends the session of this slot and no other.
//! - **A slot is free only after it said `Clean`.** Whoever holds a [`Slot`] cannot give it back in
//!   another way: dropping it sends `End`, and the table waits for the answer.
//! - **Each connection has a thread of its own** that reads it, and writing has a time limit, so a
//!   slot that stalls holds up nobody else.
//! - **Closing what came from a slot can block** for as long as it likes: a socket with `SO_LINGER`,
//!   also one in a message that nobody read. So a [`SlotFd`] closes on a thread of its own.
//! - **Silence is a lost slot.** The launcher says every second that it works, and only it can tell that
//!   a browser stores too much.

/// Lets a test play a slot: all its processes have one user.
#[cfg(test)]
pub(crate) mod testing {
    use std::sync::atomic::{AtomicU32, Ordering};

    const NOBODY: u32 = u32::MAX;
    /// Whom the daemon sees at the other end of each new connection of a slot.
    pub static PEER: AtomicU32 = AtomicU32::new(NOBODY);

    pub fn peer() -> Option<u32> {
        Some(PEER.load(Ordering::SeqCst)).filter(|peer| *peer != NOBODY)
    }
}

#[cfg(test)]
pub(crate) mod tests;

use super::ipc::{IpcError, accept_nonblocking, create_seqpacket_listener};
use super::lock_order::{self, LockLevel, Tracked};

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use passless_core::agent::protocol::PeerCred;
use passless_core::metrics::SlotNumbers;
use passless_core::slot::{self, FromSlot, Network, PROTOCOL, Part, SlotFile, ToSlot, Volumes};

use log::{debug, info, warn};
use rand::RngCore;

/// More connections than any installation has slots.
const MAX_SLOTS: usize = 64;
/// Only members of the slots' group can connect. The daemon also looks at who it is.
const SOCKET_MODE: u32 = 0o660;
/// They can reach the socket, and not open the directory: whoever can may lock it.
const DIR_MODE: u32 = 0o710;
/// How many descriptors of one user may be stuck while they are closed, before it gets no session.
const MAX_CLOSING: usize = 4;
/// How many of all users, before nobody new can connect.
const MAX_CLOSING_ALL: usize = 64;
/// How often a thread looks whether it has to stop.
const TICK: Duration = Duration::from_millis(200);
/// How long a session waits for a slot that is about to be free.
const WAIT_FOR_SLOT: Duration = Duration::from_secs(2);
/// How often it looks.
const LOOK: Duration = Duration::from_millis(20);
/// How the answer to a session without a browser begins; the MCP server knows the reason by it.
pub const NO_FREE_SLOT: &str = "no browser slot is free";
pub const NO_SLOT_CONNECTED: &str = "no browser slot is connected";
/// How much of a text from a slot goes to the log.
const MAX_QUOTED: usize = 200;

type PeerUid = dyn Fn(&OwnedFd) -> io::Result<u32> + Send + Sync;
type OwnDevices = dyn Fn() -> io::Result<Vec<u64>> + Send + Sync;

/// Who connects, and how long things may take.
struct Options {
    /// The daemon's user, which no slot may have.
    own_uid: u32,
    /// The users of the profiles: the agents and their browsers next to the daemon.
    profile_uids: Vec<u32>,
    /// How the user of another user namespace looks.
    unknown_uid: u32,
    /// The user of a connection.
    peer_uid: Box<PeerUid>,
    /// The file systems that the daemon has mounted, by `st_dev`.
    own_devices: Box<OwnDevices>,
    /// A new daemon admits nobody for this long, and no user again for this long after its connection
    /// closed. What keeps a browser from connecting is the launcher's seccomp filter; this is time for
    /// the launcher to end its session.
    quiet: Duration,
    greet_within: Duration,
    /// The launcher gives up before that.
    start_within: Duration,
    /// How long the end of a browser may take.
    stop_within: Duration,
    clean_within: Duration,
    /// How long it may take to read a snapshot. The launcher can be busy with a start meanwhile.
    read_within: Duration,
    /// How long a launcher that is not starting or cleaning up may say nothing.
    silent_within: Duration,
}

impl Options {
    fn production(own_uid: u32, profile_uids: Vec<u32>) -> Self {
        let unknown_uid = fs::read_to_string("/proc/sys/kernel/overflowuid")
            .ok()
            .and_then(|text| text.trim().parse().ok())
            .unwrap_or(65534);
        Self {
            own_uid,
            profile_uids,
            unknown_uid,
            peer_uid: Box::new(|socket| {
                #[cfg(test)]
                if let Some(peer) = testing::peer() {
                    return Ok(peer);
                }
                Ok(PeerCred::from_fd(socket.as_raw_fd())?.uid)
            }),
            own_devices: Box::new(|| {
                Ok(mounted_devices(&fs::read_to_string(
                    "/proc/self/mountinfo",
                )?))
            }),
            quiet: Duration::from_secs(1),
            greet_within: Duration::from_secs(5),
            start_within: Duration::from_secs(30),
            stop_within: Duration::from_secs(30),
            clean_within: Duration::from_secs(60),
            read_within: Duration::from_secs(20),
            silent_within: Duration::from_secs(10),
        }
    }
}

/// The slots that are connected, and the thread that takes new ones.
pub struct SlotPool {
    shared: Arc<Shared>,
    /// The thread, and the lock on the socket's directory.
    accepting: Mutex<Option<(JoinHandle<()>, fs::File)>>,
    path: PathBuf,
    since: Instant,
}

struct Shared {
    options: Options,
    /// For the proxy of each browser.
    network: Network,
    table: Mutex<Table>,
    closer: Arc<Closer>,
}

/// Closes what came from slots.
#[derive(Default)]
struct Closer {
    /// How many are being closed or wait for it, by the user they came from.
    closing: Mutex<BTreeMap<u32, usize>>,
    /// Those for which no thread could be started.
    waiting: Mutex<Vec<(u32, OwnedFd)>>,
    /// As if no thread can be started.
    #[cfg(test)]
    no_threads: std::sync::atomic::AtomicBool,
}

/// A descriptor that a slot has a say in: one that it sent, or a connection to it, which may hold more
/// of them. Dropping it does not wait.
pub struct SlotFd {
    fd: Option<OwnedFd>,
    uid: u32,
    closer: Arc<Closer>,
}

#[derive(Default)]
struct Table {
    stopping: bool,
    /// By user.
    slots: BTreeMap<u32, Entry>,
    /// Until when a user whose connection closed has to wait.
    barred: BTreeMap<u32, Instant>,
    /// Why a user was refused last: each reason is logged once, though launchers try every second.
    refused: BTreeMap<u32, String>,
    /// How many times a slot was taken.
    leases: u64,
    /// How many slots were lost: their connections ended, and they had not said that they leave.
    lost: u64,
    /// How often there was no slot for a browser.
    refusals: u64,
}

struct Entry {
    link: Arc<Link>,
    state: State,
    /// Its volumes, by `st_dev`.
    devices: [u64; 3],
    /// The size of `/browser` in bytes.
    space: u64,
    /// Whether the kernel's Landlock is active there.
    landlock: bool,
    /// When it said something.
    heard: Instant,
    /// Its container stops when the session is over.
    leaving: bool,
}

enum State {
    Greeting {
        nonce: String,
        until: Instant,
    },
    /// It was told why, and its connection is closed.
    Refused,
    Free {
        since: Instant,
    },
    Taken(Lease),
}

/// The use of a slot by one session.
struct Lease {
    number: u64,
    /// The part that is being started, and who waits for it.
    starting: Option<(Part, Sender<Result<SlotFd, String>>)>,
    running: Vec<Part>,
    /// `StopBrowser` was sent: by when the browser has to be gone.
    stopping: Option<Instant>,
    /// The browser has a limit that it was not over yet.
    limited: bool,
    events: Sender<SlotEvent>,
    /// How many browsers were started.
    browsers: u64,
    /// Who follows the last one, if that is not who has the slot.
    browser_events: Option<Sender<SlotEvent>>,
    /// Who waits for a snapshot.
    reading: Option<Sender<bool>>,
    /// `End` was sent: by when the slot has to be clean.
    ending: Option<Instant>,
    left: Arc<OnceLock<Left>>,
}

/// How a session's use of a slot was over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Left {
    /// The launcher said that nothing is left of the session.
    Clean,
    /// The connection ended first. The launcher ends the session and cleans up before it connects again,
    /// but this daemon does not know that.
    Lost,
    /// This daemon stops, and closed the connection.
    Stopped,
}

/// Why there is no slot for a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoSlot {
    /// So many are connected, and all are in use.
    InUse(usize),
    NotConnected,
    /// The session does not want one any more.
    Cancelled,
}

/// The connection to a launcher.
struct Link {
    uid: u32,
    socket: SlotFd,
    /// Held from a look at the slot's state to the end of the message that follows from it, so that a
    /// start cannot arrive after the end of its session.
    sending: Mutex<()>,
}

impl Closer {
    fn closing(&self) -> MutexGuard<'_, BTreeMap<u32, usize>> {
        self.closing.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn close(self: &Arc<Self>, uid: u32, fd: OwnedFd) {
        *self.closing().entry(uid).or_default() += 1;
        if let Err(e) = self.start(uid, fd) {
            warn!("cannot start a thread to close what a browser slot sent: {e}");
        }
    }

    /// Close `fd`, which is counted, on a thread of its own. Without one it has to wait for `retry`.
    fn start(self: &Arc<Self>, uid: u32, fd: OwnedFd) -> io::Result<()> {
        let fd = fd.into_raw_fd();
        // SAFETY: it was open and had this one owner, and is used only once.
        let owned = move || unsafe { OwnedFd::from_raw_fd(fd) };
        let closer = self.clone();
        let close = move || {
            drop(owned());
            let mut closing = closer.closing();
            if let Some(count) = closing.get_mut(&uid) {
                *count -= 1;
                if *count == 0 {
                    closing.remove(&uid);
                }
            }
        };
        self.spawn(close)
            .inspect_err(|_| self.waiting().push((uid, owned())))
    }

    fn spawn(&self, close: impl FnOnce() + Send + 'static) -> io::Result<()> {
        #[cfg(test)]
        if self.no_threads.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        thread::Builder::new()
            .name("agent-slot-close".to_string())
            .spawn(close)
            .map(drop)
    }

    fn waiting(&self) -> MutexGuard<'_, Vec<(u32, OwnedFd)>> {
        self.waiting.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Close what had to wait for a thread.
    fn retry(self: &Arc<Self>) {
        let waiting = std::mem::take(&mut *self.waiting());
        for (uid, fd) in waiting {
            let _ = self.start(uid, fd);
        }
    }

    /// Whether too much of this user is stuck.
    fn is_stuck(&self, uid: u32) -> bool {
        self.closing()
            .get(&uid)
            .is_some_and(|count| *count >= MAX_CLOSING)
    }

    /// If too much of all users is stuck: the user with the most.
    fn is_full(&self) -> Option<u32> {
        let closing = self.closing();
        if closing.values().sum::<usize>() < MAX_CLOSING_ALL {
            return None;
        }
        let most = closing.iter().max_by_key(|(_, count)| **count)?;
        Some(*most.0)
    }
}

impl SlotFd {
    fn new(fd: OwnedFd, uid: u32, closer: &Arc<Closer>) -> Self {
        Self {
            fd: Some(fd),
            uid,
            closer: closer.clone(),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(fd: OwnedFd) -> Self {
        Self::new(fd, 0, &Arc::default())
    }
}

impl SlotFd {
    /// Take a connection at this socket if one comes within `time`. The slot shares the socket, so it can make
    /// this wait for as long as it likes, until the socket is shut down.
    pub fn accept(&self, time: Duration) -> io::Result<Option<OwnedFd>> {
        let fd = self.as_fd().as_raw_fd();
        if !wait_readable(fd, time) {
            return Ok(None);
        }
        // SAFETY: a plain call on an open descriptor; what it returns is new.
        unsafe {
            let none = std::ptr::null_mut();
            match libc::accept4(fd, none, std::ptr::null_mut(), libc::SOCK_CLOEXEC) {
                -1 => Err(io::Error::last_os_error()),
                connection => Ok(Some(OwnedFd::from_raw_fd(connection))),
            }
        }
    }
}

impl AsFd for SlotFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_ref().expect("open until it is dropped").as_fd()
    }
}

impl std::fmt::Debug for SlotFd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.fd.fmt(f)
    }
}

impl Drop for SlotFd {
    fn drop(&mut self) {
        if let Some(fd) = self.fd.take() {
            self.closer.close(self.uid, fd);
        }
    }
}

impl Lease {
    fn tell(&self, part: Part, event: SlotEvent) {
        let events = match (&self.browser_events, part) {
            (Some(events), Part::Browser) => events,
            _ => &self.events,
        };
        let _ = events.send(event);
    }
}

impl Table {
    fn numbers(&self) -> SlotNumbers {
        let mut numbers = SlotNumbers {
            lost: self.lost,
            refusals: self.refusals,
            ..SlotNumbers::default()
        };
        for entry in self.slots.values() {
            match &entry.state {
                State::Greeting { .. } | State::Refused => continue,
                State::Free { .. } => numbers.free += 1,
                State::Taken(lease) if lease.ending.is_some() => numbers.cleaning += 1,
                State::Taken(_) => numbers.used += 1,
            }
            numbers.without_landlock += u64::from(!entry.landlock);
        }
        numbers
    }

    /// Log why a user is refused, once for each reason.
    fn log_refusal(&mut self, uid: u32, why: &str) {
        if self.refused.get(&uid).is_some_and(|last| last == why) {
            return;
        }
        if self.refused.len() < MAX_SLOTS || self.refused.contains_key(&uid) {
            self.refused.insert(uid, why.to_string());
        }
        warn!("refused a browser slot of user {uid}: {why}");
    }
}

impl Table {
    /// End the connection of each free slot that has a volume with one of these numbers.
    fn refuse_shared(&mut self, mounted: &[u64]) {
        let shared: Vec<_> = self
            .slots
            .iter()
            .filter(|(_, entry)| matches!(entry.state, State::Free { .. }))
            .filter_map(|(uid, entry)| Some((*uid, shared_path(&entry.devices, mounted)?)))
            .collect();
        for (uid, path) in shared {
            self.log_refusal(uid, &shared_volume(path, "the daemon"));
            if let Some(entry) = self.slots.get_mut(&uid) {
                entry.state = State::Refused;
                entry.link.close();
            }
        }
    }
}

impl Link {
    /// End the connection for both sides, whoever still holds it.
    fn close(&self) {
        // SAFETY: a plain call on an owned descriptor.
        unsafe { libc::shutdown(self.socket.as_fd().as_raw_fd(), libc::SHUT_RDWR) };
    }
}

/// A program of the session ended by itself, or after [`Slot::stop_browser`]. The code and the signal are
/// for people to read: a program chooses its code itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exit {
    pub part: Part,
    pub code: Option<i32>,
    pub signal: Option<i32>,
}

/// What a slot says of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotEvent {
    Exited(Exit),
    /// The browser stored more than its limit.
    OverLimit,
}

/// What the daemon has of a browser that runs in a slot.
#[derive(Debug)]
pub struct Running {
    /// Which of the slot's browsers it is.
    pub number: u64,
    /// The CDP pipe that the browser reads.
    pub input: OwnedFd,
    /// The one that it writes to.
    pub output: OwnedFd,
    /// Where it connects to the sign transport. The slot can hold on to it and change it, `O_NONBLOCK` too.
    pub listener: SlotFd,
}

impl SlotPool {
    /// Listen for launchers at `path`, which only `group` can reach. No slot may have the daemon's user or
    /// one of `profile_uids`.
    pub fn listen(
        path: &Path,
        own_uid: u32,
        group: u32,
        profile_uids: Vec<u32>,
        network: Network,
    ) -> Result<Self, String> {
        // Tests have their directories in /tmp.
        if !cfg!(test) {
            check_parents(path, own_uid)?;
        }
        Self::listen_with(
            path,
            group,
            network,
            Options::production(own_uid, profile_uids),
        )
    }

    fn listen_with(
        path: &Path,
        group: u32,
        network: Network,
        options: Options,
    ) -> Result<Self, String> {
        // SAFETY: a plain getter.
        let owner = unsafe { libc::geteuid() };
        let dir = take_dir(path, owner, group)?;
        let listener = listen_for(path, owner, group)
            .map_err(|e| format!("cannot listen at {}: {e}", path.display()))?;
        let shared = Arc::new(Shared {
            options,
            network,
            table: Mutex::default(),
            closer: Arc::default(),
        });
        let accepting = {
            let shared = shared.clone();
            thread::Builder::new()
                .name("agent-slots".to_string())
                .spawn(move || {
                    // Whoever waits in it may have sent something already.
                    let listener = SlotFd::new(listener, u32::MAX, &shared.closer);
                    shared.accept_all(&listener)
                })
                .map_err(|e| format!("cannot start a thread: {e}"))?
        };
        Ok(Self {
            shared,
            accepting: Mutex::new(Some((accepting, dir))),
            path: path.to_path_buf(),
            since: Instant::now(),
        })
    }

    /// [`Self::take`], which waits up to [`WAIT_FOR_SLOT`] if one may be free in a moment.
    pub fn wait_for_slot(
        &self,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(Slot, Receiver<SlotEvent>), NoSlot> {
        let until = Instant::now() + WAIT_FOR_SLOT;
        loop {
            if cancelled() {
                return Err(NoSlot::Cancelled);
            }
            if let Some(taken) = self.take() {
                return Ok(taken);
            }
            let mut table = self.shared.table();
            let now = Instant::now();
            if now >= until || !self.may_soon_be_free(&table, now) {
                table.refusals += 1;
                return Err(match table.numbers() {
                    SlotNumbers {
                        free: 0,
                        used: 0,
                        cleaning: 0,
                        ..
                    } => NoSlot::NotConnected,
                    numbers => NoSlot::InUse(numbers.connected() as usize),
                });
            }
            drop(table);
            thread::sleep(LOOK);
        }
    }

    /// Whether a slot is being cleaned, or connects. After the start of a daemon all of them do.
    fn may_soon_be_free(&self, table: &Table, now: Instant) -> bool {
        let connects = |entry: &Entry| match &entry.state {
            State::Greeting { .. } => true,
            State::Taken(lease) => lease.ending.is_some() && !entry.leaving,
            State::Refused | State::Free { .. } => false,
        };
        self.since.elapsed() < self.shared.options.quiet + WAIT_FOR_SLOT
            || table
                .barred
                .values()
                .any(|until| *until + WAIT_FOR_SLOT > now)
            || table.slots.values().any(connects)
    }

    /// What the metrics say of the slots.
    pub fn numbers(&self) -> SlotNumbers {
        self.shared.table().numbers()
    }

    /// Take the slot that is free for the longest time. `None`: there is none. The receiver tells what
    /// happens in it, and is disconnected when the slot is gone.
    pub fn take(&self) -> Option<(Slot, Receiver<SlotEvent>)> {
        // The daemon may have mounted something since the slot connected.
        let mounted = match self.shared.mounted() {
            Ok(mounted) => mounted,
            Err(why) => {
                warn!("no browser slot is used: {why}");
                return None;
            }
        };
        let mut table = self.shared.table();
        if table.stopping {
            return None;
        }
        table.refuse_shared(&mounted);
        let number = table.leases + 1;
        let (_, entry) = table
            .slots
            .values_mut()
            .filter_map(|entry| match entry.state {
                State::Free { since }
                    if !entry.leaving && !self.shared.closer.is_stuck(entry.link.uid) =>
                {
                    Some((since, entry))
                }
                _ => None,
            })
            .min_by_key(|(since, _)| *since)?;
        let (events, receiver) = mpsc::channel();
        let left = Arc::new(OnceLock::new());
        entry.state = State::Taken(Lease {
            number,
            starting: None,
            running: Vec::new(),
            stopping: None,
            limited: false,
            events,
            browsers: 0,
            browser_events: None,
            reading: None,
            ending: None,
            left: left.clone(),
        });
        let link = entry.link.clone();
        let space = entry.space;
        table.leases = number;
        drop(table);
        debug!("the browser slot of user {} is taken", link.uid);
        let slot = Slot {
            shared: self.shared.clone(),
            link,
            number,
            space,
            left,
        };
        Some((slot, receiver))
    }

    /// Close every connection, upon which the launchers end their sessions, and take the socket away.
    pub fn stop(&self) {
        let links: Vec<_> = {
            let mut table = self.shared.table();
            table.stopping = true;
            table.slots.values().map(|e| e.link.clone()).collect()
        };
        links.iter().for_each(|link| link.close());
        let accepting = self
            .accepting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some((accepting, dir)) = accepting {
            let _ = accepting.join();
            // It is this daemon's, as it still has the lock on the directory.
            let _ = fs::remove_file(&self.path);
            // Closing it is not enough if a child of this process is between `fork` and `exec`.
            // SAFETY: a plain call on an open descriptor.
            unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_UN) };
        }
    }
}

impl Drop for SlotPool {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Whoever can write to a directory above that of the socket can put another one in its place, and is the
/// daemon for the slots then. A sticky one does not do: before the daemon starts, anybody can take the name.
fn check_parents(socket: &Path, owner: u32) -> Result<(), String> {
    let above = socket.parent().and_then(Path::parent);
    let above = above.ok_or("the path has no directory of its own")?;
    let failed = |path: &Path, e: io::Error| format!("cannot read {}: {e}", path.display());
    // A link can be replaced too, wherever it is.
    let real = fs::canonicalize(above).map_err(|e| failed(above, e))?;
    if real != above {
        return Err(format!(
            "the path of the socket leads over a link: write {} instead of {}",
            real.display(),
            above.display()
        ));
    }
    for path in above.ancestors() {
        let metadata = fs::metadata(path).map_err(|e| failed(path, e))?;
        if ![0, owner].contains(&metadata.uid()) || metadata.mode() & 0o022 != 0 {
            return Err(format!(
                "others than root and the daemon's user can write to {}, and could replace the \
                 directory of the socket: put it elsewhere, such as below /run",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Take the directory of the socket: it is this daemon's as long as the file is open. The slots mount
/// it, so nothing else may be in it, and nobody else may write to it: a browser that replaces the
/// socket would be the daemon for the other slots.
fn take_dir(socket: &Path, owner: u32, group: u32) -> Result<fs::File, String> {
    let path = socket.parent().ok_or("the path has no directory")?;
    let failed = |what: &str, e: io::Error| format!("cannot {what} {}: {e}", path.display());
    match fs::DirBuilder::new().mode(DIR_MODE).create(path) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(failed("create", e)),
        _ => {}
    }
    let dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| failed("open", e))?;
    let metadata = dir.metadata().map_err(|e| failed("read", e))?;
    if metadata.uid() != owner || metadata.mode() & 0o022 != 0 {
        return Err(format!(
            "{} has to be a directory of the daemon's user that nobody else may write to",
            path.display()
        ));
    }
    // SAFETY: a plain call on an open descriptor. The lock ends with it, also if the daemon is killed.
    if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = io::Error::last_os_error();
        return Err(match e.kind() {
            io::ErrorKind::WouldBlock => format!("another daemon uses {}", path.display()),
            _ => failed("lock", e),
        });
    }
    for entry in fs::read_dir(path).map_err(|e| failed("read", e))? {
        let name = entry.map_err(|e| failed("read", e))?.file_name();
        if Some(name.as_os_str()) != socket.file_name() {
            return Err(format!(
                "{} holds {name:?}: the slots mount this directory, so it has to be one for the socket \
                 alone",
                path.display()
            ));
        }
    }
    std::os::unix::fs::fchown(&dir, None, Some(group))
        .map_err(|e| failed(&format!("give group {group}"), e))?;
    dir.set_permissions(fs::Permissions::from_mode(DIR_MODE))
        .map_err(|e| failed("set the mode of", e))?;
    let metadata = dir.metadata().map_err(|e| failed("read", e))?;
    if metadata.gid() != group || metadata.mode() & 0o7777 != DIR_MODE {
        return Err(format!(
            "{} does not take the group {group} and the mode {DIR_MODE:o}",
            path.display()
        ));
    }
    Ok(dir)
}

/// The socket at `path`, which `group` can reach. The daemon can give it away without being root if it is a
/// member of that group: the kernel decides.
fn listen_for(path: &Path, owner: u32, group: u32) -> Result<OwnedFd, IpcError> {
    // SAFETY: a plain getter.
    let own_group = unsafe { libc::getgid() };
    let listener = create_seqpacket_listener(path, owner, own_group, 0o600)?;
    std::os::unix::fs::lchown(path, None, Some(group))?;
    fs::set_permissions(path, fs::Permissions::from_mode(SOCKET_MODE))?;
    Ok(listener)
}

impl Shared {
    fn table(&self) -> Tracked<MutexGuard<'_, Table>> {
        lock_order::lock(&self.table, LockLevel::Slots)
    }

    /// The file systems that the daemon has mounted. Not under the lock of the table: it reads a file.
    fn mounted(&self) -> Result<Vec<u64>, String> {
        (self.options.own_devices)()
            .map_err(|e| format!("the daemon cannot read its own mounts: {e}"))
    }

    fn accept_all(self: &Arc<Self>, listener: &SlotFd) {
        let start = Instant::now();
        let mut full = false;
        while !self.table().stopping {
            self.closer.retry();
            if start.elapsed() < self.options.quiet {
                thread::sleep(TICK.min(self.options.quiet));
                continue;
            }
            if let Some(uid) = self.closer.is_full() {
                if !full {
                    warn!(
                        "browser slots keep the daemon from closing what they sent, most of all that of \
                         user {uid}: no slot can connect until that ends, or until its container does"
                    );
                }
                full = true;
                thread::sleep(TICK);
                continue;
            }
            full = false;
            if !wait_readable(listener.as_fd().as_raw_fd(), TICK) {
                continue;
            }
            match accept_nonblocking(listener.as_fd()) {
                Ok(Some(socket)) => self.admit(socket),
                Ok(None) => {}
                Err(e) => {
                    warn!("cannot accept a browser slot: {e}");
                    thread::sleep(Duration::from_secs(1));
                }
            }
        }
    }

    /// Start to talk to a launcher, or refuse it.
    fn admit(self: &Arc<Self>, socket: OwnedFd) {
        let peer = (self.options.peer_uid)(&socket);
        let uid = *peer.as_ref().unwrap_or(&self.options.unknown_uid);
        let socket = SlotFd::new(socket, uid, &self.closer);
        if let Err(e) = peer {
            warn!("cannot tell who connects as a browser slot: {e}");
            return;
        }
        // It gave up while it waited. It must not keep another one of its user from connecting.
        if hung_up(socket.as_fd()) {
            return;
        }
        let mut bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut bytes);
        let nonce = hex::encode(bytes);
        let link = Arc::new(Link {
            uid,
            socket,
            sending: Mutex::new(()),
        });

        let mut table = self.table();
        if let Err(why) = self.may_connect(&mut table, uid) {
            table.log_refusal(uid, &why);
            drop(table);
            refuse(&link, why);
            return;
        }
        table.slots.insert(
            uid,
            Entry {
                link: link.clone(),
                state: State::Greeting {
                    nonce: nonce.clone(),
                    until: Instant::now() + self.options.greet_within,
                },
                devices: [0; 3],
                space: 0,
                landlock: false,
                heard: Instant::now(),
                leaving: false,
            },
        );
        drop(table);

        let shared = self.clone();
        let theirs = link.clone();
        let started = thread::Builder::new()
            .name(format!("agent-slot-{uid}"))
            .spawn(move || {
                let end = shared.talk(&theirs, nonce);
                shared.forget(&theirs, &end);
            });
        if let Err(e) = started {
            self.forget(&link, &format!("cannot start a thread for it: {e}"));
        }
    }

    fn may_connect(&self, table: &mut Table, uid: u32) -> Result<(), String> {
        let now = Instant::now();
        table.barred.retain(|_, until| *until > now);
        let why = if uid == self.options.own_uid {
            "it has the daemon's user, and needs one of its own"
        } else if uid == 0 {
            "it runs as root"
        } else if self.options.profile_uids.contains(&uid) {
            "a profile has its user as principal_user or browser_user, and it needs one of its own"
        } else if uid == self.options.unknown_uid {
            "it is in another user namespace, so its user is not known"
        } else if table.slots.contains_key(&uid) {
            "its user has a slot already: give each slot a user of its own"
        } else if table.barred.contains_key(&uid) {
            "the last connection of its user has just closed"
        } else if self.closer.is_stuck(uid) {
            "the daemon still closes what its user sent"
        } else if table.stopping {
            "the daemon stops"
        } else if table.slots.len() >= MAX_SLOTS {
            "there are too many slots"
        } else {
            return Ok(());
        };
        Err(why.to_string())
    }

    /// Offer a slot that said hello to the sessions, or refuse it.
    fn may_serve(
        &self,
        table: &mut Table,
        uid: u32,
        protocol: u32,
        version: &str,
        volumes: &Volumes,
        mounted: Result<Vec<u64>, String>,
    ) -> Result<(), String> {
        let devices = [volumes.browser, volumes.tmp, volumes.shm].map(|volume| volume.device);
        let result = || -> Result<(), String> {
            let own = env!("CARGO_PKG_VERSION");
            if protocol != PROTOCOL || version != own {
                return Err(format!(
                    "it has version {} (protocol {protocol}), and the daemon {own} (protocol \
                     {PROTOCOL})",
                    quoted(version)
                ));
            }
            // The containers of a pod share /dev/shm unless a volume is mounted there.
            if let Some(path) = shared_path(&devices, &mounted?) {
                return Err(shared_volume(path, "the daemon"));
            }
            let mut others = table.slots.iter().filter(|(user, _)| **user != uid);
            if let Some((user, path)) = others
                .find_map(|(user, entry)| Some((user, shared_path(&devices, &entry.devices)?)))
            {
                return Err(shared_volume(path, &format!("the slot of user {user}")));
            }
            Ok(())
        }();
        if let Some(entry) = table.slots.get_mut(&uid) {
            if result.is_ok() {
                entry.devices = devices;
                entry.space = volumes.browser.size;
                entry.state = State::Free {
                    since: Instant::now(),
                };
            } else {
                entry.state = State::Refused;
            }
        }
        result
    }

    /// Read what a launcher says until its connection ends. Returns why it ended.
    fn talk(&self, link: &Link, nonce: String) -> String {
        let challenge = ToSlot::Challenge {
            protocol: PROTOCOL,
            nonce,
        };
        if let Err(e) = slot::send(link.socket.as_fd(), &challenge, &[]) {
            return format!("it cannot be written to: {e}");
        }
        loop {
            if let Some(why) = self.overdue(link.uid) {
                return why.to_string();
            }
            if !wait_readable(link.socket.as_fd().as_raw_fd(), TICK) {
                continue;
            }
            let mut fds = Vec::new();
            let received = slot::recv_into(link.socket.as_fd(), &mut fds);
            let fds: Vec<_> = fds
                .into_iter()
                .map(|fd| SlotFd::new(fd, link.uid, &self.closer))
                .collect();
            match received {
                Ok(Some(message)) => {
                    if let Err(why) = self.take_message(link, message, fds) {
                        return why;
                    }
                }
                Ok(None) => return "it closed the connection".to_string(),
                Err(e) => return format!("it cannot be understood: {e}"),
            }
        }
    }

    fn overdue(&self, uid: u32) -> Option<&'static str> {
        let table = self.table();
        let now = Instant::now();
        let entry = table.slots.get(&uid)?;
        let silent = now.duration_since(entry.heard) >= self.options.silent_within;
        match &entry.state {
            State::Greeting { until, .. } => {
                (now >= *until).then_some("it did not say hello in time")
            }
            State::Taken(Lease {
                ending: Some(until),
                ..
            }) => (now >= *until).then_some("it did not clean up in time"),
            State::Taken(lease) if lease.stopping.is_some_and(|until| now >= until) => {
                Some("it did not end the browser in time")
            }
            // `Slot::run` has a limit of its own.
            State::Taken(lease) if lease.starting.is_some() => None,
            State::Taken(_) | State::Free { .. } => {
                silent.then_some("its launcher says nothing any more")
            }
            State::Refused => None,
        }
    }

    fn take_message(&self, link: &Link, message: FromSlot, fds: Vec<SlotFd>) -> Result<(), String> {
        let uid = link.uid;
        // What needs the kernel comes first: everybody waits for the table.
        if let (FromSlot::Started { part }, [listener]) = (&message, fds.as_slice()) {
            check_listener(*part, listener.as_fd())?;
        }
        let mounted = match message {
            FromSlot::Hello { .. } => self.mounted(),
            _ => Ok(Vec::new()),
        };
        let mut table = self.table();
        let Some(entry) = table.slots.get_mut(&uid) else {
            return Err("it is not known any more".to_string());
        };
        entry.heard = Instant::now();
        match (&mut entry.state, message) {
            (
                State::Greeting { nonce, .. },
                FromSlot::Hello {
                    protocol,
                    version,
                    nonce: answer,
                    volumes,
                    memory,
                    swap,
                    landlock,
                },
            ) if fds.is_empty() && answer == *nonce => {
                if let Err(why) =
                    self.may_serve(&mut table, uid, protocol, &version, &volumes, mounted)
                {
                    table.log_refusal(uid, &why);
                    drop(table);
                    refuse(link, why.clone());
                    return Err(why);
                }
                table.refused.remove(&uid);
                if let Some(entry) = table.slots.get_mut(&uid) {
                    entry.landlock = landlock.is_some();
                }
                drop(table);
                info!(
                    "the browser slot of user {uid} is free, with {}",
                    describe(memory, &volumes)
                );
                if swap != Some(0) {
                    warn!(
                        "the browser slot of user {uid} may swap, so what a session has in memory can get \
                         to the disk of the host: turn swap off, on the host or for the slot"
                    );
                }
                if landlock.is_none() {
                    warn!(
                        "Landlock is not active in the browser slot of user {uid}: its log says what is not \
                         protected then"
                    );
                }
                Ok(())
            }
            (State::Taken(lease), FromSlot::Started { part })
                if lease.starting.as_ref().is_some_and(|(p, _)| *p == part) && fds.len() == 1 =>
            {
                let listener = fds.into_iter().next().ok_or("it sent no socket")?;
                lease.running.push(part);
                let starting = lease.starting.take();
                drop(table);
                if let Some((_, waiting)) = starting {
                    // Nobody waits any more if the session is over: `Clean` follows.
                    let _ = waiting.send(Ok(listener));
                }
                Ok(())
            }
            (State::Taken(lease), FromSlot::StartFailed { part, why })
                if lease.starting.as_ref().is_some_and(|(p, _)| *p == part) && fds.is_empty() =>
            {
                if let Some((_, waiting)) = lease.starting.take() {
                    let _ = waiting.send(Err(quoted(&why)));
                }
                Ok(())
            }
            (State::Taken(lease), FromSlot::Exited { part, code, signal })
                if lease.running.contains(&part) && fds.is_empty() =>
            {
                lease.running.retain(|running| *running != part);
                if part == Part::Browser {
                    lease.stopping = None;
                }
                lease.limited &= part != Part::Browser;
                lease.tell(part, SlotEvent::Exited(Exit { part, code, signal }));
                Ok(())
            }
            (State::Taken(lease), FromSlot::OverLimit)
                if lease.limited && lease.running.contains(&Part::Browser) && fds.is_empty() =>
            {
                lease.limited = false;
                lease.tell(Part::Browser, SlotEvent::OverLimit);
                Ok(())
            }
            (State::Taken(lease), FromSlot::Snapshot { found })
                if lease.reading.is_some() && fds.is_empty() =>
            {
                if let Some(waiting) = lease.reading.take() {
                    let _ = waiting.send(found);
                }
                Ok(())
            }
            (State::Taken(_) | State::Free { .. }, FromSlot::Alive) if fds.is_empty() => Ok(()),
            (State::Free { .. } | State::Taken(_), FromSlot::Leaving)
                if !entry.leaving && fds.is_empty() =>
            {
                entry.leaving = true;
                let taken = matches!(entry.state, State::Taken(_));
                drop(table);
                if taken {
                    info!("the browser slot of user {uid} stops after its session");
                }
                Ok(())
            }
            (State::Taken(lease), FromSlot::Clean)
                if lease.ending.is_some() && lease.starting.is_none() && fds.is_empty() =>
            {
                let _ = lease.left.set(Left::Clean);
                entry.state = State::Free {
                    since: Instant::now(),
                };
                drop(table);
                debug!("the browser slot of user {uid} is clean");
                Ok(())
            }
            (_, message) => {
                let message = quoted(&format!("{message:?}"));
                Err(format!(
                    "it sent {message} with {} descriptors out of turn",
                    fds.len()
                ))
            }
        }
    }

    /// The connection ended: so did its session, whose holder finds out by the closed channels.
    fn forget(&self, link: &Link, why: &str) {
        link.close();
        let mut table = self.table();
        table
            .barred
            .insert(link.uid, Instant::now() + self.options.quiet);
        let entry = table.slots.remove(&link.uid);
        let stopping = table.stopping;
        if let Some(entry) = &entry {
            if let State::Taken(lease) = &entry.state {
                let _ = lease.left.set(match stopping {
                    true => Left::Stopped,
                    false => Left::Lost,
                });
            }
            let was_admitted = matches!(entry.state, State::Free { .. } | State::Taken(_));
            if was_admitted && !entry.leaving && !stopping {
                table.lost += 1;
            }
        }
        drop(table);
        let Some(entry) = entry.filter(|_| !stopping) else {
            return;
        };
        let uid = link.uid;
        match entry.state {
            // It is in the log already.
            State::Refused => {}
            State::Free { .. } if entry.leaving => info!("the browser slot of user {uid} is gone"),
            State::Taken(Lease { ending: None, .. }) => {
                warn!("lost the browser slot of user {uid} during a session: {why}")
            }
            _ => warn!("lost the browser slot of user {uid}: {why}"),
        }
    }
}

/// A slot that belongs to one session. It is free for the next one when this is dropped and the
/// launcher has said that nothing is left.
pub struct Slot {
    shared: Arc<Shared>,
    link: Arc<Link>,
    number: u64,
    space: u64,
    left: Arc<OnceLock<Left>>,
}

impl std::fmt::Debug for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Slot of user {}", self.link.uid)
    }
}

impl Slot {
    /// The user that everything in the slot runs as.
    pub fn uid(&self) -> u32 {
        self.link.uid
    }

    /// The size of its `/browser` in bytes.
    pub fn space(&self) -> u64 {
        self.space
    }

    /// Close something that the slot has a say in, without waiting for it.
    pub fn close(&self, fd: OwnedFd) {
        drop(SlotFd::new(fd, self.link.uid, &self.shared.closer));
    }

    /// Whether the slot does nothing more for this session.
    pub fn is_gone(&self) -> bool {
        self.with_lease(|_| Ok(())).is_err()
    }

    /// How this use of the slot was over; `None` as long as it is not, or is being cleaned.
    pub fn left(&self) -> Option<Left> {
        self.left.get().copied()
    }

    /// Whether the browser with this number runs in the slot, or may.
    pub fn has_browser(&self, number: u64) -> bool {
        self.with_lease(|lease| {
            let starting = matches!(lease.starting, Some((Part::Browser, _)));
            let runs = starting || lease.running.contains(&Part::Browser);
            Ok(runs && lease.browsers == number)
        })
        .unwrap_or(false)
    }

    /// Run the browser: `args` in the slot, with `env` and nothing else as its environment, once `files` are
    /// written to its directory. If the last one is being stopped, this waits for its end.
    /// [`SlotEvent::OverLimit`] tells once that `/browser` holds more than `limit` bytes. `events` gets what
    /// happens to this browser; without it, whoever took the slot does.
    pub fn start_browser(
        &self,
        args: Vec<String>,
        env: Vec<(String, String)>,
        files: Vec<SlotFile>,
        limit: Option<u64>,
        events: Option<Sender<SlotEvent>>,
    ) -> Result<Running, String> {
        // It has a deadline, after which the slot is gone.
        while self.with_lease(|lease| Ok(lease.stopping.is_some()))? {
            thread::sleep(LOOK);
        }
        let failed = |e: io::Error| format!("cannot make a pipe: {e}");
        // The daemon makes the pipes: a slot that made one could change it for the daemon too.
        let (their_input, input) = std::io::pipe().map_err(failed)?;
        let (output, their_output) = std::io::pipe().map_err(failed)?;
        let message = ToSlot::Start {
            part: Part::Browser,
            args,
            env,
            files,
            limit,
            network: Some(self.shared.network.clone()),
        };
        let theirs = vec![their_input.into(), their_output.into()];
        let mut number = 0;
        let listener = self.start(Part::Browser, &message, theirs, |lease| {
            lease.browsers += 1;
            lease.browser_events = events;
            lease.limited = limit.is_some();
            number = lease.browsers;
        })?;
        Ok(Running {
            number,
            input: input.into(),
            output: output.into(),
            listener,
        })
    }

    /// Run the MCP server: `args` with `env` and nothing else as its environment. `pipes` are its standard
    /// input, output and error. Returns the socket that it reaches at [`slot::RELAY_PORT`], which the slot can
    /// hold on to and change, as that of the browser.
    pub fn start_server(
        &self,
        args: Vec<String>,
        env: Vec<(String, String)>,
        pipes: [OwnedFd; 3],
    ) -> Result<SlotFd, String> {
        let message = ToSlot::Start {
            part: Part::Server,
            args,
            env,
            files: Vec::new(),
            limit: None,
            network: None,
        };
        self.start(Part::Server, &message, pipes.into(), |_| {})
    }

    /// Send the start of `part`, and wait for its socket. `accepted` is called before it is sent, unless the
    /// slot runs one already.
    fn start(
        &self,
        part: Part,
        message: &ToSlot,
        theirs: Vec<OwnedFd>,
        accepted: impl FnOnce(&mut Lease),
    ) -> Result<SlotFd, String> {
        let sending = self.sending();
        let (reply, answer) = mpsc::channel();
        self.with_lease(|lease| {
            if lease.starting.is_some() || lease.running.contains(&part) {
                return Err("the slot runs this program already".to_string());
            }
            lease.starting = Some((part, reply));
            accepted(lease);
            Ok(())
        })?;
        let fds: Vec<_> = theirs.iter().map(|fd| fd.as_fd()).collect();
        if let Err(e) = slot::send(self.link.socket.as_fd(), message, &fds) {
            if e.kind() == io::ErrorKind::InvalidData {
                // It is too large, and was not sent.
                let _ = self.with_lease(|lease| {
                    lease.starting = None;
                    Ok(())
                });
            } else {
                self.link.close();
            }
            return Err(format!("cannot tell the slot to start: {e}"));
        }
        drop(sending);
        drop(fds);
        drop(theirs);
        self.wait_for(&answer, self.shared.options.start_within)?
    }

    /// Wait for the slot's answer. A slot that does not give it is lost.
    fn wait_for<T>(&self, answer: &Receiver<T>, time: Duration) -> Result<T, String> {
        answer.recv_timeout(time).map_err(|e| match e {
            RecvTimeoutError::Disconnected => "the slot is gone".to_string(),
            RecvTimeoutError::Timeout => {
                self.link.close();
                "the slot did not answer in time".to_string()
            }
        })
    }

    /// The content of a snapshot of the MCP server. `None`: there is no such one.
    pub fn read_snapshot(&self, stamp: &str) -> Result<Option<Vec<u8>>, String> {
        let copy = empty_file().map_err(|e| format!("cannot make a file in memory: {e}"))?;
        let (reply, answer) = mpsc::channel();
        {
            let _sending = self.sending();
            self.with_lease(|lease| {
                if lease.reading.is_some() {
                    return Err("the slot reads another snapshot".to_string());
                }
                lease.reading = Some(reply);
                Ok(())
            })?;
            let stamp = stamp.to_string();
            let message = ToSlot::ReadSnapshot { stamp };
            slot::send(self.link.socket.as_fd(), &message, &[copy.as_fd()]).map_err(|e| {
                self.link.close();
                format!("cannot talk to the slot: {e}")
            })?;
        }
        if !self.wait_for(&answer, self.shared.options.read_within)? {
            return Ok(None);
        }
        // The slot has the file too, and its position. It may still change the content, which is its own.
        let mut content = vec![0; slot::MAX_SNAPSHOT as usize];
        let mut size = 0;
        while size < content.len() {
            match copy.read_at(&mut content[size..], size as u64) {
                Ok(0) => break,
                Ok(read) => size += read,
                Err(e) => return Err(format!("cannot read a snapshot: {e}")),
            }
        }
        content.truncate(size);
        Ok(Some(content))
    }

    /// End the browser with this number, if it still runs. An [`Exit`] follows, and only then can another one
    /// be started.
    pub fn stop_browser(&self, number: u64) -> Result<(), String> {
        let _sending = self.sending();
        let until = Instant::now() + self.shared.options.stop_within;
        let is_new = self.with_lease(|lease| {
            let runs = lease.running.contains(&Part::Browser) && lease.browsers == number;
            let is_new = runs && lease.stopping.is_none();
            if is_new {
                lease.stopping = Some(until);
            }
            Ok(is_new)
        })?;
        if !is_new {
            return Ok(());
        }
        self.send(&ToSlot::StopBrowser)
    }

    /// End the session: the launcher kills everything and empties the slot. This does not wait for it.
    pub fn end(&self) {
        let _sending = self.sending();
        let until = Instant::now() + self.shared.options.clean_within;
        let ended = self.with_lease(|lease| {
            lease.ending = Some(until);
            // The end has a deadline of its own.
            lease.stopping = None;
            Ok(())
        });
        if ended.is_ok() {
            let _ = self.send(&ToSlot::End);
        }
    }

    fn sending(&self) -> Tracked<MutexGuard<'_, ()>> {
        // What follows can wait for the slot, also when this is dropped.
        #[cfg(test)]
        assert_eq!(lock_order::held_levels(), []);
        lock_order::lock(&self.link.sending, LockLevel::SlotSend)
    }

    /// Send a message without descriptors. A slot that takes none is lost.
    fn send(&self, message: &ToSlot) -> Result<(), String> {
        slot::send(self.link.socket.as_fd(), message, &[]).map_err(|e| {
            self.link.close();
            format!("cannot talk to the slot: {e}")
        })
    }

    /// Look at this session's use of the slot. After its end there is none: the slot may have another
    /// session already.
    fn with_lease<T>(
        &self,
        look: impl FnOnce(&mut Lease) -> Result<T, String>,
    ) -> Result<T, String> {
        let mut table = self.shared.table();
        match table.slots.get_mut(&self.link.uid).map(|e| &mut e.state) {
            Some(State::Taken(lease)) if lease.number == self.number && lease.ending.is_none() => {
                look(lease)
            }
            _ => Err("the slot is gone".to_string()),
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.end();
    }
}

/// A file that is only in memory.
fn empty_file() -> io::Result<fs::File> {
    // SAFETY: a plain call with a constant string; the result is new.
    unsafe {
        let fd = libc::memfd_create(c"snapshot".as_ptr(), libc::MFD_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fs::File::from_raw_fd(fd))
    }
}

fn refuse(link: &Link, why: String) {
    let _ = slot::send(link.socket.as_fd(), &ToSlot::Refused { why }, &[]);
    link.close();
}

/// Whether `socket` is what a slot has to hand over for `part`: one that listens, of the right kind.
fn check_listener(part: Part, socket: BorrowedFd) -> Result<(), String> {
    let option = |name: libc::c_int| -> io::Result<libc::c_int> {
        let mut value: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: the pointers are to a value of the given length, and outlive the call.
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                name,
                (&raw mut value).cast(),
                &mut len,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(value)
    };
    let family = match part {
        Part::Server => libc::AF_INET,
        Part::Browser => libc::AF_UNIX,
    };
    let fits = || -> io::Result<bool> {
        Ok(option(libc::SO_ACCEPTCONN)? == 1
            && option(libc::SO_TYPE)? == libc::SOCK_STREAM
            && option(libc::SO_DOMAIN)? == family)
    };
    match fits() {
        Ok(true) => Ok(()),
        _ => Err("it sent a descriptor that is not a listening socket of the right kind".into()),
    }
}

fn describe(memory: u64, volumes: &Volumes) -> String {
    format!(
        "{} MiB of memory, of which /browser can take {} MiB, /tmp {} MiB and /dev/shm {} MiB",
        memory >> 20,
        volumes.browser.size >> 20,
        volumes.tmp.size >> 20,
        volumes.shm.size >> 20
    )
}

/// Which of a slot's volumes, by `st_dev`, is one of `others`.
fn shared_path(devices: &[u64; 3], others: &[u64]) -> Option<&'static str> {
    let paths = ["/browser", "/tmp", "/dev/shm"];
    let mut pairs = paths.into_iter().zip(devices);
    pairs.find_map(|(path, device)| others.contains(device).then_some(path))
}

fn shared_volume(path: &str, with: &str) -> String {
    format!("it shares its {path} with {with}: mount a memory volume of its own there")
}

/// The file systems in `/proc/self/mountinfo`, as `st_dev` has them.
fn mounted_devices(mounts: &str) -> Vec<u64> {
    let device = |line: &str| {
        let (major, minor) = line.split(' ').nth(2)?.split_once(':')?;
        Some(libc::makedev(major.parse().ok()?, minor.parse().ok()?))
    };
    mounts.lines().filter_map(device).collect()
}

/// A text from a slot for a log line or an error.
fn quoted(text: &str) -> String {
    let mut quoted: String = text.chars().take(MAX_QUOTED).collect();
    if quoted.len() < text.len() {
        quoted.push('…');
    }
    quoted.escape_debug().to_string()
}

fn poll(fd: RawFd, events: libc::c_short, time: Duration) -> libc::c_short {
    let mut poll = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    // SAFETY: a valid pollfd.
    let ready = unsafe { libc::poll(&mut poll, 1, time.as_millis() as libc::c_int) };
    if ready == 1 { poll.revents } else { 0 }
}

/// Wait until `fd` can be read or was closed.
fn wait_readable(fd: RawFd, time: Duration) -> bool {
    poll(fd, libc::POLLIN, time) != 0
}

fn hung_up(socket: BorrowedFd) -> bool {
    poll(socket.as_raw_fd(), libc::POLLRDHUP, Duration::ZERO) != 0
}
