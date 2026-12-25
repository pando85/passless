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

// TODO: sessions do not use the slots yet.

#[cfg(test)]
mod tests;

use super::ipc::{accept_nonblocking, create_seqpacket_listener};
use super::lock_order::{self, LockLevel, Tracked};

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use passless_core::agent::protocol::PeerCred;
use passless_core::slot::{self, FromSlot, PROTOCOL, Part, SlotFile, ToSlot, Volumes};

use log::{debug, info, warn};
use rand::RngCore;

/// More connections than any installation has slots.
const MAX_SLOTS: usize = 64;
/// Any user may connect: the daemon looks at who it is.
const SOCKET_MODE: u32 = 0o666;
/// How often a thread looks whether it has to stop.
const TICK: Duration = Duration::from_millis(200);
/// How much of a text from a slot goes to the log.
const MAX_QUOTED: usize = 200;

type PeerUid = dyn Fn(&OwnedFd) -> io::Result<u32> + Send + Sync;
type OwnDevices = dyn Fn() -> io::Result<Vec<u64>> + Send + Sync;

/// Who connects, and how long things may take.
struct Options {
    /// The daemon's user, which no slot may have.
    own_uid: u32,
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
    clean_within: Duration,
}

impl Options {
    fn production(own_uid: u32) -> Self {
        let unknown_uid = fs::read_to_string("/proc/sys/kernel/overflowuid")
            .ok()
            .and_then(|text| text.trim().parse().ok())
            .unwrap_or(65534);
        Self {
            own_uid,
            unknown_uid,
            peer_uid: Box::new(|socket| Ok(PeerCred::from_fd(socket.as_raw_fd())?.uid)),
            own_devices: Box::new(|| {
                Ok(mounted_devices(&fs::read_to_string(
                    "/proc/self/mountinfo",
                )?))
            }),
            quiet: Duration::from_secs(1),
            greet_within: Duration::from_secs(5),
            start_within: Duration::from_secs(30),
            clean_within: Duration::from_secs(60),
        }
    }
}

/// The slots that are connected, and the thread that takes new ones.
pub struct SlotPool {
    shared: Arc<Shared>,
    accepting: Mutex<Option<JoinHandle<()>>>,
    path: PathBuf,
}

struct Shared {
    options: Options,
    table: Mutex<Table>,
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
}

struct Entry {
    link: Arc<Link>,
    state: State,
    /// Its volumes, by `st_dev`.
    devices: [u64; 3],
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
    starting: Option<(Part, Sender<Result<OwnedFd, String>>)>,
    running: Vec<Part>,
    exits: Sender<Exit>,
    /// `End` was sent: by when the slot has to be clean.
    ending: Option<Instant>,
}

/// The connection to a launcher.
struct Link {
    uid: u32,
    socket: OwnedFd,
    /// Held from a look at the slot's state to the end of the message that follows from it, so that a
    /// start cannot arrive after the end of its session.
    sending: Mutex<()>,
}

impl Table {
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

impl Link {
    /// End the connection for both sides, whoever still holds it.
    fn close(&self) {
        // SAFETY: a plain call on an owned descriptor.
        unsafe { libc::shutdown(self.socket.as_raw_fd(), libc::SHUT_RDWR) };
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

/// What the daemon has of a program that runs in a slot.
#[derive(Debug)]
pub struct Running {
    /// What the program reads: the MCP server's standard input, or the browser's CDP pipe.
    pub input: OwnedFd,
    /// What it writes: standard output, or the other CDP pipe.
    pub output: OwnedFd,
    /// The MCP server's standard error.
    pub errors: Option<OwnedFd>,
    /// Where it connects to the daemon: the MCP server to the CDP relay, the browser to the sign
    /// transport.
    pub listener: OwnedFd,
}

impl SlotPool {
    /// Listen for launchers at `path`.
    pub fn listen(path: &Path, own_uid: u32, own_gid: u32) -> Result<Self, String> {
        Self::listen_with(path, own_gid, Options::production(own_uid))
    }

    fn listen_with(path: &Path, own_gid: u32, options: Options) -> Result<Self, String> {
        // SAFETY: a plain getter.
        let owner = unsafe { libc::geteuid() };
        prepare_dir(path, owner)?;
        let listener = create_seqpacket_listener(path, owner, own_gid, SOCKET_MODE)
            .map_err(|e| format!("cannot listen at {}: {e}", path.display()))?;
        let shared = Arc::new(Shared {
            options,
            table: Mutex::default(),
        });
        let accepting = {
            let shared = shared.clone();
            thread::Builder::new()
                .name("agent-slots".to_string())
                .spawn(move || shared.accept_all(&listener))
                .map_err(|e| format!("cannot start a thread: {e}"))?
        };
        Ok(Self {
            shared,
            accepting: Mutex::new(Some(accepting)),
            path: path.to_path_buf(),
        })
    }

    /// Take the slot that is free for the longest time. `None`: there is none. The receiver tells which
    /// programs ended, and is disconnected when the slot is gone.
    pub fn take(&self) -> Option<(Slot, Receiver<Exit>)> {
        let mut table = self.shared.table();
        if table.stopping {
            return None;
        }
        let number = table.leases + 1;
        let (_, entry) = table
            .slots
            .values_mut()
            .filter_map(|entry| match entry.state {
                State::Free { since } if !entry.leaving => Some((since, entry)),
                _ => None,
            })
            .min_by_key(|(since, _)| *since)?;
        let (exits, receiver) = mpsc::channel();
        entry.state = State::Taken(Lease {
            number,
            starting: None,
            running: Vec::new(),
            exits,
            ending: None,
        });
        let link = entry.link.clone();
        table.leases = number;
        drop(table);
        debug!("the browser slot of user {} is taken", link.uid);
        let slot = Slot {
            shared: self.shared.clone(),
            link,
            number,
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
        if let Some(accepting) = accepting {
            let _ = accepting.join();
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl Drop for SlotPool {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The directory of the socket. The slots mount it, so nobody else may write to it: a browser that
/// replaces the socket would be the daemon for the other slots.
fn prepare_dir(socket: &Path, owner: u32) -> Result<(), String> {
    let dir = socket.parent().ok_or("the path has no directory")?;
    match fs::DirBuilder::new().mode(0o755).create(dir) {
        // Whatever the umask is: the slots have other users.
        Ok(()) => fs::set_permissions(dir, fs::Permissions::from_mode(0o755)),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
    .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let metadata =
        fs::symlink_metadata(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    if !metadata.is_dir() || ![0, owner].contains(&metadata.uid()) || metadata.mode() & 0o022 != 0 {
        return Err(format!(
            "{} has to be a directory of the daemon's user that nobody else may write to",
            dir.display()
        ));
    }
    Ok(())
}

impl Shared {
    fn table(&self) -> Tracked<MutexGuard<'_, Table>> {
        lock_order::lock(&self.table, LockLevel::Slots)
    }

    fn accept_all(self: &Arc<Self>, listener: &OwnedFd) {
        let start = Instant::now();
        while !self.table().stopping {
            if start.elapsed() < self.options.quiet {
                thread::sleep(TICK.min(self.options.quiet));
                continue;
            }
            if !wait_readable(listener.as_raw_fd(), TICK) {
                continue;
            }
            match accept_nonblocking(listener) {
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
        // It gave up while it waited. It must not keep another one of its user from connecting.
        if hung_up(&socket) {
            return;
        }
        let uid = match (self.options.peer_uid)(&socket) {
            Ok(uid) => uid,
            Err(e) => {
                warn!("cannot tell who connects as a browser slot: {e}");
                return;
            }
        };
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
                leaving: false,
            },
        );
        drop(table);

        let shared = self.clone();
        let started = thread::Builder::new()
            .name(format!("agent-slot-{uid}"))
            .spawn(move || {
                let end = shared.talk(&link, nonce);
                shared.forget(&link, &end);
            });
        if let Err(e) = started {
            warn!("cannot start a thread for a browser slot: {e}");
            self.table().slots.remove(&uid);
        }
    }

    fn may_connect(&self, table: &mut Table, uid: u32) -> Result<(), String> {
        let now = Instant::now();
        table.barred.retain(|_, until| *until > now);
        let why = if uid == self.options.own_uid {
            "it has the daemon's user, and needs one of its own"
        } else if uid == 0 {
            "it runs as root"
        } else if uid == self.options.unknown_uid {
            "it is in another user namespace, so its user is not known"
        } else if table.slots.contains_key(&uid) {
            "its user has a slot already: give each slot a user of its own"
        } else if table.barred.contains_key(&uid) {
            "the last connection of its user has just closed"
        } else if table.stopping || table.slots.len() >= MAX_SLOTS {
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
            let shares = |other: &[u64]| {
                let paths = ["/browser", "/tmp", "/dev/shm"];
                let mut pairs = paths.into_iter().zip(devices);
                pairs.find_map(|(path, device)| other.contains(&device).then_some(path))
            };
            let needs = "mount a memory volume of its own there";
            let mounted = (self.options.own_devices)()
                .map_err(|e| format!("the daemon cannot read its own mounts: {e}"))?;
            if let Some(path) = shares(&mounted) {
                return Err(format!("it shares its {path} with the daemon: {needs}"));
            }
            let mut others = table.slots.iter().filter(|(user, _)| **user != uid);
            if let Some((user, path)) =
                others.find_map(|(user, entry)| Some((user, shares(&entry.devices)?)))
            {
                return Err(format!(
                    "it shares its {path} with the slot of user {user}: {needs}"
                ));
            }
            Ok(())
        }();
        if let Some(entry) = table.slots.get_mut(&uid) {
            if result.is_ok() {
                entry.devices = devices;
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
            if !wait_readable(link.socket.as_raw_fd(), TICK) {
                continue;
            }
            match slot::recv(link.socket.as_fd()) {
                Ok(Some((message, fds))) => {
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
        match &table.slots.get(&uid)?.state {
            State::Greeting { until, .. } if now >= *until => Some("it did not say hello in time"),
            State::Taken(lease) if lease.ending.is_some_and(|until| now >= until) => {
                Some("it did not clean up in time")
            }
            _ => None,
        }
    }

    fn take_message(
        &self,
        link: &Link,
        message: FromSlot,
        fds: Vec<OwnedFd>,
    ) -> Result<(), String> {
        let uid = link.uid;
        let mut table = self.table();
        let Some(entry) = table.slots.get_mut(&uid) else {
            return Err("it is not known any more".to_string());
        };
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
                },
            ) if fds.is_empty() && answer == *nonce => {
                if let Err(why) = self.may_serve(&mut table, uid, protocol, &version, &volumes) {
                    table.log_refusal(uid, &why);
                    drop(table);
                    refuse(link, why.clone());
                    return Err(why);
                }
                table.refused.remove(&uid);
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
                Ok(())
            }
            (State::Taken(lease), FromSlot::Started { part })
                if lease.starting.as_ref().is_some_and(|(p, _)| *p == part) && fds.len() == 1 =>
            {
                let listener = fds.into_iter().next().ok_or("it sent no socket")?;
                check_listener(part, &listener)?;
                lease.running.push(part);
                if let Some((_, waiting)) = lease.starting.take() {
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
                let _ = lease.exits.send(Exit { part, code, signal });
                Ok(())
            }
            (State::Taken(_), FromSlot::Leaving) if !entry.leaving && fds.is_empty() => {
                entry.leaving = true;
                drop(table);
                info!("the browser slot of user {uid} stops after its session");
                Ok(())
            }
            (State::Taken(lease), FromSlot::Clean)
                if lease.ending.is_some() && lease.starting.is_none() && fds.is_empty() =>
            {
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
}

impl Slot {
    /// The user that everything in the slot runs as.
    pub fn uid(&self) -> u32 {
        self.link.uid
    }

    /// Run `args` in the slot, with `env` and nothing else as its environment, once `files` are written
    /// to the directory of `part`.
    pub fn start(
        &self,
        part: Part,
        args: Vec<String>,
        env: Vec<(String, String)>,
        files: Vec<SlotFile>,
    ) -> Result<Running, String> {
        let failed = |e: io::Error| format!("cannot make a pipe: {e}");
        // All pipes are made here: a slot that made one could change it for the daemon too.
        let (their_input, input) = std::io::pipe().map_err(failed)?;
        let (output, their_output) = std::io::pipe().map_err(failed)?;
        let mut theirs = vec![OwnedFd::from(their_input), OwnedFd::from(their_output)];
        let mut errors = None;
        if part.pipes() == 3 {
            let (ours, their_errors) = std::io::pipe().map_err(failed)?;
            errors = Some(OwnedFd::from(ours));
            theirs.push(their_errors.into());
        }
        let message = ToSlot::Start {
            part,
            args,
            env,
            files,
        };

        let sending = self.sending();
        let (reply, answer) = mpsc::channel();
        self.with_lease(|lease| {
            if lease.starting.is_some() || lease.running.contains(&part) {
                return Err("the slot runs this program already".to_string());
            }
            lease.starting = Some((part, reply));
            Ok(())
        })?;
        let fds: Vec<_> = theirs.iter().map(|fd| fd.as_fd()).collect();
        if let Err(e) = slot::send(self.link.socket.as_fd(), &message, &fds) {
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

        let listener = match answer.recv_timeout(self.shared.options.start_within) {
            Ok(answer) => answer?,
            Err(RecvTimeoutError::Disconnected) => return Err("the slot is gone".to_string()),
            Err(RecvTimeoutError::Timeout) => {
                self.link.close();
                return Err("the slot did not answer in time".to_string());
            }
        };
        Ok(Running {
            input: input.into(),
            output: output.into(),
            errors,
            listener,
        })
    }

    /// End the browser. An [`Exit`] follows, and only then can another one be started.
    pub fn stop_browser(&self) -> Result<(), String> {
        let _sending = self.sending();
        if !self.with_lease(|lease| Ok(lease.running.contains(&Part::Browser)))? {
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
            Ok(())
        });
        if ended.is_ok() {
            let _ = self.send(&ToSlot::End);
        }
    }

    fn sending(&self) -> Tracked<MutexGuard<'_, ()>> {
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

fn refuse(link: &Link, why: String) {
    let _ = slot::send(link.socket.as_fd(), &ToSlot::Refused { why }, &[]);
    link.close();
}

/// Whether `socket` is what a slot has to hand over for `part`: one that listens, of the right kind.
fn check_listener(part: Part, socket: &OwnedFd) -> Result<(), String> {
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

fn hung_up(socket: &OwnedFd) -> bool {
    poll(socket.as_raw_fd(), libc::POLLRDHUP, Duration::ZERO) != 0
}
