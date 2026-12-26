//! The daemon's side of the browser slots, with launchers played by the tests. The last test has the
//! real one.

use super::*;

use std::io::{BufRead, BufReader, PipeReader, PipeWriter, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use passless_core::slot::Volume;

use tempfile::TempDir;

const WAIT: Duration = Duration::from_secs(10);
const ALICE: u32 = 10011;
const BOB: u32 = 10012;
const DAEMON: u32 = 10001;
const UNKNOWN: u32 = 65534;
/// The user of a profile.
const AGENT: u32 = 1234;
/// A file system that the daemon has mounted.
const OWN_DEVICE: u64 = 7;

/// A daemon that sees every connection as one of the user that the test says.
pub(crate) struct Daemon {
    pub(crate) pool: SlotPool,
    path: PathBuf,
    peer: Arc<AtomicU32>,
    _dir: TempDir,
}

fn options(peer: &Arc<AtomicU32>) -> Options {
    let peer = peer.clone();
    Options {
        own_uid: DAEMON,
        profile_uids: vec![AGENT],
        unknown_uid: UNKNOWN,
        peer_uid: Box::new(move |_| Ok(peer.load(Ordering::SeqCst))),
        own_devices: Box::new(|| Ok(vec![OWN_DEVICE])),
        quiet: Duration::ZERO,
        greet_within: WAIT,
        start_within: WAIT,
        stop_within: WAIT,
        clean_within: WAIT,
        silent_within: 6 * WAIT,
        read_within: WAIT,
    }
}

fn network() -> Network {
    Network {
        allow_private: vec!["wiki.corp.example".to_string()],
        blocked_networks: vec!["203.0.113.0/24".to_string()],
    }
}

pub(crate) fn daemon() -> Daemon {
    daemon_with(|_| {})
}

fn daemon_with(change: impl FnOnce(&mut Options)) -> Daemon {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("slots/launcher.sock");
    let peer = Arc::new(AtomicU32::new(ALICE));
    let mut options = options(&peer);
    change(&mut options);
    // SAFETY: a plain getter.
    let gid = unsafe { libc::getgid() };
    let pool = SlotPool::listen_with(&path, gid, network(), options).unwrap();
    Daemon {
        pool,
        path,
        peer,
        _dir: dir,
    }
}

impl Daemon {
    /// A launcher of user `uid` that connected and heard the first message.
    fn connect(&self, uid: u32) -> (Launcher, ToSlot) {
        self.peer.store(uid, Ordering::SeqCst);
        let launcher = Launcher(connect(&self.path).unwrap());
        let first = launcher.hear().expect("an answer").0;
        (launcher, first)
    }

    pub(crate) fn slot(&self, uid: u32) -> Launcher {
        let (launcher, first) = self.connect(uid);
        launcher.greet(first);
        self.wait_for(|table| {
            table
                .slots
                .get(&uid)
                .is_some_and(|entry| matches!(entry.state, State::Free { .. }))
        });
        launcher
    }

    fn refusal(&self, uid: u32) -> String {
        let (launcher, first) = self.connect(uid);
        let ToSlot::Refused { why } = first else {
            panic!("{first:?}");
        };
        assert!(launcher.hear().is_none());
        why
    }

    fn wait_for(&self, state: impl Fn(&Table) -> bool) {
        let deadline = Instant::now() + WAIT;
        while !state(&self.pool.shared.table()) {
            assert!(Instant::now() < deadline, "the table does not change");
            thread::sleep(Duration::from_millis(2));
        }
    }

    fn wait_until_gone(&self, uid: u32) {
        self.wait_for(|table| !table.slots.contains_key(&uid));
    }
}

pub(crate) fn connect(path: &Path) -> io::Result<OwnedFd> {
    // SAFETY: a zeroed sockaddr_un is valid, and the path is checked to fit.
    unsafe {
        let mut address: libc::sockaddr_un = std::mem::zeroed();
        address.sun_family = libc::AF_UNIX as _;
        let bytes = path.as_os_str().as_encoded_bytes();
        assert!(bytes.len() < address.sun_path.len());
        for (to, from) in address.sun_path.iter_mut().zip(bytes) {
            *to = *from as _;
        }
        let socket = libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0);
        assert!(socket >= 0);
        let socket = OwnedFd::from_raw_fd(socket);
        let len = size_of::<libc::sockaddr_un>() as _;
        match libc::connect(socket.as_raw_fd(), (&raw const address).cast(), len) {
            0 => Ok(socket),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

pub(crate) struct Launcher(pub(crate) OwnedFd);

impl Launcher {
    pub(crate) fn say(&self, message: FromSlot, fds: &[&OwnedFd]) {
        let fds: Vec<_> = fds.iter().map(|fd| fd.as_fd()).collect();
        // The daemon may have closed the connection after the message before.
        let _ = slot::send(self.0.as_fd(), &message, &fds);
    }

    /// Whether the daemon says something within `time`, or closes the connection.
    pub(crate) fn is_spoken_to(&self, time: Duration) -> bool {
        wait_readable(self.0.as_raw_fd(), time)
    }

    /// End the connection, whoever still holds it.
    pub(crate) fn hang_up(&self) {
        // SAFETY: a plain call on an owned descriptor.
        unsafe { libc::shutdown(self.0.as_raw_fd(), libc::SHUT_RDWR) };
    }

    pub(crate) fn hear(&self) -> Option<(ToSlot, Vec<OwnedFd>)> {
        assert!(wait_readable(self.0.as_raw_fd(), WAIT), "nothing comes");
        // What the daemon had not read when it closed is an error here.
        slot::recv(self.0.as_fd()).unwrap_or(None)
    }

    fn hears(&self, expected: ToSlot) {
        assert_eq!(self.hear().map(|(message, _)| message), Some(expected));
    }

    fn greet(&self, challenge: ToSlot) {
        let ToSlot::Challenge { protocol, nonce } = challenge else {
            panic!("{challenge:?}");
        };
        self.say(hello(protocol, env!("CARGO_PKG_VERSION"), &nonce), &[]);
    }

    /// Answer a start, and return its pipes.
    fn runs(&self, part: Part) -> Vec<OwnedFd> {
        let (message, pipes) = self.hear().expect("a start");
        assert!(matches!(message, ToSlot::Start { part: p, .. } if p == part));
        assert_eq!(pipes.len(), part.pipes());
        self.say(FromSlot::Started { part }, &[&listener(part)]);
        pipes
    }
}

pub(crate) fn hello(protocol: u32, version: &str, nonce: &str) -> FromSlot {
    // No two slots have the same volume.
    static DEVICES: AtomicU64 = AtomicU64::new(1000);
    let volume = || Volume {
        size: 1 << 20,
        device: DEVICES.fetch_add(1, Ordering::Relaxed),
    };
    FromSlot::Hello {
        protocol,
        version: version.into(),
        nonce: nonce.into(),
        volumes: Volumes {
            browser: volume(),
            tmp: volume(),
            shm: volume(),
        },
        memory: 1 << 30,
        swap: Some(0),
        landlock: Some(1),
    }
}

#[test]
fn slots_without_landlock_are_counted_as_long_as_they_are_connected() {
    let daemon = daemon();
    let _alice = daemon.slot(ALICE);
    assert_eq!(daemon.pool.numbers().without_landlock, 0);
    let (bob, challenge) = daemon.connect(BOB);
    // It has not said yet what it has.
    assert_eq!(daemon.pool.numbers().without_landlock, 0);
    let ToSlot::Challenge { protocol, nonce } = challenge else {
        panic!("{challenge:?}");
    };
    let mut hello = hello(protocol, env!("CARGO_PKG_VERSION"), &nonce);
    if let FromSlot::Hello { landlock, .. } = &mut hello {
        *landlock = None;
    }
    bob.say(hello, &[]);
    daemon.wait_for(|table| matches!(table.slots[&BOB].state, State::Free { .. }));
    assert_eq!(daemon.pool.numbers().without_landlock, 1);
    let _both = [daemon.pool.take(), daemon.pool.take()].map(Option::unwrap);
    assert_eq!(daemon.pool.numbers().without_landlock, 1);
    bob.say(FromSlot::Leaving, &[]);
    drop(bob);
    daemon.wait_until_gone(BOB);
    assert_eq!(daemon.pool.numbers().without_landlock, 0);
}

/// The hello of a slot whose `/browser`, `/tmp` and `/dev/shm` are `devices`.
fn hello_with(challenge: ToSlot, devices: [u64; 3]) -> FromSlot {
    let ToSlot::Challenge { protocol, nonce } = challenge else {
        panic!("{challenge:?}");
    };
    let mut hello = hello(protocol, env!("CARGO_PKG_VERSION"), &nonce);
    if let FromSlot::Hello { volumes, .. } = &mut hello {
        volumes.browser.device = devices[0];
        volumes.tmp.device = devices[1];
        volumes.shm.device = devices[2];
    }
    hello
}

fn listener(part: Part) -> OwnedFd {
    match part {
        Part::Server => TcpListener::bind("127.0.0.1:0").unwrap().into(),
        Part::Browser => {
            let dir = tempfile::tempdir().unwrap();
            UnixListener::bind(dir.path().join("sock")).unwrap().into()
        }
    }
}

/// The exit that is the next event.
fn exit_of(events: &Receiver<SlotEvent>) -> Exit {
    match events.recv_timeout(WAIT) {
        Ok(SlotEvent::Exited(exit)) => exit,
        other => panic!("{other:?}"),
    }
}

/// The pipes of an MCP server: the ends of whoever talks to it, and its own.
fn server_pipes() -> ((PipeWriter, PipeReader, PipeReader), [OwnedFd; 3]) {
    let [
        (input, our_input),
        (our_output, output),
        (our_errors, errors),
    ] = std::array::from_fn(|_| std::io::pipe().unwrap());
    let theirs = [input.into(), output.into(), errors.into()];
    ((our_input, our_output, our_errors), theirs)
}

/// Start `part`. The browser has more than its socket.
fn start(slot: &Slot, part: Part) -> Result<Option<Running>, String> {
    let args = vec!["/program".to_string()];
    let env = vec![("A".to_string(), "b".to_string())];
    match part {
        Part::Browser => slot
            .start_browser(args, env, Vec::new(), None, None)
            .map(Some),
        Part::Server => slot.start_server(args, env, server_pipes().1).map(|_| None),
    }
}

/// Start `part` with a launcher that answers.
fn run(slot: &Slot, launcher: &Launcher, part: Part) -> (Option<Running>, Vec<OwnedFd>) {
    thread::scope(|scope| {
        let running = scope.spawn(|| start(slot, part));
        let pipes = launcher.runs(part);
        (running.join().unwrap().unwrap(), pipes)
    })
}

/// Tell that the browser was killed.
fn browser_ends(launcher: &Launcher) {
    let (part, code, signal) = (Part::Browser, None, Some(9));
    launcher.say(FromSlot::Exited { part, code, signal }, &[]);
}

const KILLED_BROWSER: Exit = Exit {
    part: Part::Browser,
    code: None,
    signal: Some(9),
};

#[test]
fn a_session_runs_its_programs_in_a_slot() {
    let daemon = daemon();
    assert!(daemon.pool.take().is_none());
    let launcher = daemon.slot(ALICE);
    let (slot, exits) = daemon.pool.take().unwrap();
    assert_eq!(slot.uid(), ALICE);

    let ((mut our_input, mut our_output, mut our_errors), theirs) = server_pipes();
    let pipes = thread::scope(|scope| {
        let started =
            scope.spawn(|| slot.start_server(vec!["/program".into()], Vec::new(), theirs));
        let pipes = launcher.runs(Part::Server);
        started.join().unwrap().unwrap();
        pipes
    });
    let mut pipes = pipes.into_iter().map(fs::File::from);
    let (mut stdin, mut stdout, mut stderr) = (
        pipes.next().unwrap(),
        pipes.next().unwrap(),
        pipes.next().unwrap(),
    );
    our_input.write_all(b"in").unwrap();
    drop(our_input);
    stdout.write_all(b"out").unwrap();
    stderr.write_all(b"error").unwrap();
    drop((stdout, stderr));
    let read = |file: &mut dyn Read| {
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        text
    };
    // Every pipe also ends: the daemon keeps no copy of the slot's ends.
    assert_eq!(read(&mut stdin), "in");
    assert_eq!(read(&mut our_output), "out");
    assert_eq!(read(&mut our_errors), "error");

    let (browser, _pipes) = run(&slot, &launcher, Part::Browser);
    let number = browser.unwrap().number;
    assert!(start(&slot, Part::Browser).unwrap_err().contains("runs"));
    slot.stop_browser(number).unwrap();
    launcher.hears(ToSlot::StopBrowser);
    browser_ends(&launcher);
    assert_eq!(exit_of(&exits), KILLED_BROWSER);
    // Nothing is sent for a browser that is gone.
    slot.stop_browser(number).unwrap();
    let (_browser, _pipes) = run(&slot, &launcher, Part::Browser);
}

#[test]
fn one_browser_after_the_other_runs_beside_the_server() {
    let daemon = daemon();
    let launcher = daemon.slot(ALICE);
    let (slot, exits) = daemon.pool.take().unwrap();
    let _server = run(&slot, &launcher, Part::Server);
    let start =
        |sender| slot.start_browser(vec!["/b".into()], vec![], vec![], Some(7), Some(sender));

    let (sender, first_events) = mpsc::channel();
    let first = thread::scope(|scope| {
        let first = scope.spawn(|| start(sender));
        launcher.runs(Part::Browser);
        first.join().unwrap().unwrap()
    });
    assert!(slot.has_browser(first.number));
    launcher.say(FromSlot::OverLimit, &[]);
    assert_eq!(first_events.recv_timeout(WAIT), Ok(SlotEvent::OverLimit));

    // It is told to stop once. The next one waits until it is gone.
    slot.stop_browser(first.number).unwrap();
    slot.stop_browser(first.number).unwrap();
    launcher.hears(ToSlot::StopBrowser);
    let (sender, second_events) = mpsc::channel();
    let second = thread::scope(|scope| {
        let second = scope.spawn(|| start(sender));
        assert!(!launcher.is_spoken_to(Duration::from_millis(300)));
        assert!(slot.has_browser(first.number));
        browser_ends(&launcher);
        launcher.runs(Part::Browser);
        second.join().unwrap().unwrap()
    });
    assert_eq!(exit_of(&first_events), KILLED_BROWSER);
    assert!(!slot.has_browser(first.number));
    assert!(slot.has_browser(second.number));
    // Whoever had the first one has no say in the second.
    slot.stop_browser(first.number).unwrap();
    assert!(!launcher.is_spoken_to(Duration::from_millis(300)));

    browser_ends(&launcher);
    assert_eq!(exit_of(&second_events), KILLED_BROWSER);
    assert!(!slot.has_browser(second.number));
    // Whoever has the server hears of the server only.
    assert!(!slot.is_gone());
    let (part, code, signal) = (Part::Server, Some(1), None);
    launcher.say(FromSlot::Exited { part, code, signal }, &[]);
    assert_eq!(exit_of(&exits).part, Part::Server);
}

#[test]
fn a_snapshot_comes_in_a_file_of_the_daemon() {
    let short = Duration::from_millis(300);
    let daemon = daemon_with(|options| options.read_within = short);
    let launcher = daemon.slot(ALICE);
    let (slot, _exits) = daemon.pool.take().unwrap();
    let read = |answer: &dyn Fn(fs::File)| {
        thread::scope(|scope| {
            let content = scope.spawn(|| slot.read_snapshot("1Z"));
            let (message, mut fds) = launcher.hear().unwrap();
            let stamp = "1Z".to_string();
            assert_eq!(message, ToSlot::ReadSnapshot { stamp });
            assert_eq!(fds.len(), 1);
            answer(fds.pop().unwrap().into());
            content.join().unwrap()
        })
    };
    let found = |found| launcher.say(FromSlot::Snapshot { found }, &[]);
    let content = read(&|mut file| {
        file.write_all(b"- button").unwrap();
        found(true);
    });
    assert_eq!(content.unwrap().unwrap(), b"- button");
    assert_eq!(read(&|_| found(false)), Ok(None));
    // Not more than a snapshot may have, however large the slot makes it.
    let content = read(&|file| {
        file.set_len(1 << 40).unwrap();
        found(true);
    });
    assert_eq!(content.unwrap().unwrap().len() as u64, slot::MAX_SNAPSHOT);

    assert!(read(&|_| {}).unwrap_err().contains("in time"));
    daemon.wait_until_gone(ALICE);

    // An answer that nobody asked for.
    let launcher = daemon.slot(ALICE);
    let (_slot, _exits) = daemon.pool.take().unwrap();
    launcher.say(FromSlot::Snapshot { found: true }, &[]);
    assert!(launcher.hear().is_none());
    daemon.wait_until_gone(ALICE);
}

#[test]
fn a_slot_is_not_used_again_before_it_is_clean() {
    let daemon = daemon();
    let launcher = daemon.slot(ALICE);
    for _ in 0..3 {
        let (slot, exits) = daemon.pool.take().unwrap();
        assert!(daemon.pool.take().is_none());
        let _running = run(&slot, &launcher, Part::Server);
        slot.end();
        assert!(start(&slot, Part::Browser).is_err());
        assert!(slot.stop_browser(1).is_err());
        // Neither does a second end reach the launcher.
        drop(slot);
        launcher.hears(ToSlot::End);
        // It was on its way when the session ended.
        launcher.say(
            FromSlot::Exited {
                part: Part::Server,
                code: Some(0),
                signal: None,
            },
            &[],
        );
        exits.recv_timeout(WAIT).unwrap();
        assert!(daemon.pool.take().is_none());
        launcher.say(FromSlot::Clean, &[]);
        daemon.wait_for(|table| matches!(table.slots[&ALICE].state, State::Free { .. }));
    }
}

#[test]
fn the_holder_of_an_old_session_has_no_say_in_the_next_one() {
    let daemon = daemon();
    let launcher = daemon.slot(ALICE);
    let (old, _) = daemon.pool.take().unwrap();
    old.end();
    launcher.hears(ToSlot::End);
    launcher.say(FromSlot::Clean, &[]);
    daemon.wait_for(|table| matches!(table.slots[&ALICE].state, State::Free { .. }));
    let (new, _exits) = daemon.pool.take().unwrap();
    let _running = run(&new, &launcher, Part::Browser);
    assert!(start(&old, Part::Server).is_err());
    assert!(old.stop_browser(1).is_err());
    drop(old);
    new.stop_browser(1).unwrap();
    // The first message since the browser's start.
    launcher.hears(ToSlot::StopBrowser);
}

#[test]
fn the_slot_that_is_free_the_longest_is_next() {
    let daemon = daemon();
    let _bob = daemon.slot(BOB);
    let _alice = daemon.slot(ALICE);
    let first = daemon.pool.take().unwrap();
    let second = daemon.pool.take().unwrap();
    assert_eq!((first.0.uid(), second.0.uid()), (BOB, ALICE));
    assert!(daemon.pool.take().is_none());
}

#[test]
fn a_user_has_one_slot() {
    let daemon = daemon();
    let launcher = daemon.slot(ALICE);
    let (slot, _exits) = daemon.pool.take().unwrap();
    for _ in 0..3 {
        assert!(daemon.refusal(ALICE).contains("has a slot already"));
    }
    let _bob = daemon.slot(BOB);
    // The first one does not notice.
    let _running = run(&slot, &launcher, Part::Server);
}

#[test]
fn a_user_whose_connection_closed_waits() {
    let quiet = Duration::from_millis(700);
    let daemon = daemon_with(|options| options.quiet = quiet);
    drop(daemon.slot(ALICE));
    daemon.wait_until_gone(ALICE);
    let closed = Instant::now();
    assert!(daemon.refusal(ALICE).contains("just closed"));
    let _bob = daemon.slot(BOB);
    thread::sleep((quiet + Duration::from_millis(50)).saturating_sub(closed.elapsed()));
    daemon.slot(ALICE);
}

#[test]
fn a_new_daemon_admits_nobody_at_once() {
    let quiet = Duration::from_millis(500);
    let start = Instant::now();
    let daemon = daemon_with(|options| options.quiet = quiet);
    // This one is gone before the daemon looks: it does not stand in the way of the next.
    drop(connect(&daemon.path).unwrap());
    daemon.slot(ALICE);
    assert!(start.elapsed() >= quiet);
}

#[test]
fn users_that_no_slot_may_have_are_refused() {
    let daemon = daemon();
    for (uid, why) in [
        (DAEMON, "daemon's user"),
        (0, "root"),
        (AGENT, "principal_user or browser_user"),
        (UNKNOWN, "another user namespace"),
    ] {
        let refusal = daemon.refusal(uid);
        assert!(refusal.contains(why), "{refusal}");
    }
    assert!(daemon.pool.shared.table().slots.is_empty());
}

#[test]
fn the_kernel_says_who_connects() {
    // SAFETY: plain getters.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("slots/launcher.sock");
    let _pool = SlotPool::listen(&path, uid, gid, Vec::new(), network()).unwrap();
    let launcher = Launcher(connect(&path).unwrap());
    let (ToSlot::Refused { why }, _) = launcher.hear().unwrap() else {
        panic!("the daemon's own user is a slot");
    };
    assert!(why.contains("daemon's user"));
}

#[test]
fn another_version_is_refused() {
    let daemon = daemon();
    for (protocol, version) in [
        (PROTOCOL, "0.0.1"),
        (PROTOCOL + 1, env!("CARGO_PKG_VERSION")),
    ] {
        let (launcher, first) = daemon.connect(ALICE);
        let ToSlot::Challenge { nonce, .. } = first else {
            panic!("{first:?}");
        };
        launcher.say(hello(protocol, version, &nonce), &[]);
        let Some((ToSlot::Refused { why }, _)) = launcher.hear() else {
            panic!("it is not refused");
        };
        assert!(why.contains(version), "{why}");
        assert!(launcher.hear().is_none());
        daemon.wait_until_gone(ALICE);
    }
}

#[test]
fn a_slot_that_shares_a_volume_is_refused() {
    let daemon = daemon();
    let (bob, first) = daemon.connect(BOB);
    bob.say(hello_with(first, [1, 2, 3]), &[]);
    daemon.wait_for(|table| matches!(table.slots[&BOB].state, State::Free { .. }));
    for (devices, why) in [
        ([10, 11, OWN_DEVICE], "its /dev/shm with the daemon"),
        ([OWN_DEVICE, 11, 12], "its /browser with the daemon"),
        ([10, 11, 3], "its /dev/shm with the slot of user 10012"),
        // Whatever it is there.
        ([10, 1, 12], "its /tmp with the slot of user 10012"),
    ] {
        // It tries again every second. Each reason is logged once.
        for _ in 0..2 {
            let (launcher, first) = daemon.connect(ALICE);
            launcher.say(hello_with(first, devices), &[]);
            let Some((ToSlot::Refused { why: said }, _)) = launcher.hear() else {
                panic!("it is not refused");
            };
            assert!(said.contains(why), "{said}");
            assert!(launcher.hear().is_none());
            daemon.wait_until_gone(ALICE);
            assert_eq!(daemon.pool.shared.table().refused[&ALICE], said);
        }
    }
    let (alice, first) = daemon.connect(ALICE);
    alice.say(hello_with(first, [10, 11, 12]), &[]);
    daemon.wait_for(|table| {
        let state = table.slots.get(&ALICE).map(|entry| &entry.state);
        matches!(state, Some(State::Free { .. })) && table.refused.is_empty()
    });
}

#[test]
fn a_slot_is_not_used_when_the_daemon_has_mounted_its_volume() {
    let mounted = Arc::new(Mutex::new(vec![OWN_DEVICE]));
    let own = mounted.clone();
    let daemon = daemon_with(|options| {
        options.own_devices = Box::new(move || Ok(own.lock().unwrap().clone()));
    });
    let (bob, first) = daemon.connect(BOB);
    bob.say(hello_with(first, [1, 2, 3]), &[]);
    daemon.wait_for(|table| matches!(table.slots[&BOB].state, State::Free { .. }));
    let _alice = daemon.slot(ALICE);
    mounted.lock().unwrap().push(2);
    let (slot, _exits) = daemon.pool.take().unwrap();
    assert_eq!(slot.uid(), ALICE);
    assert!(bob.hear().is_none());
    daemon.wait_until_gone(BOB);
    assert!(daemon.pool.shared.table().refused[&BOB].contains("its /tmp with the daemon"));
}

/// A TCP connection whose last `close` waits until `_peer` is gone, or for a minute.
fn stuck() -> (OwnedFd, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (peer, _) = listener.accept().unwrap();
    socket.set_nonblocking(true).unwrap();
    while (&socket).write(&[0; 65536]).is_ok() {}
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 60,
    };
    let len = size_of::<libc::linger>() as libc::socklen_t;
    // SAFETY: the pointer and the length are those of the struct.
    let set = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast(),
            len,
        )
    };
    assert_eq!(set, 0);
    // SAFETY: a plain call. A blocking close waits also for a socket that does not block.
    unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFL, 0) };
    (socket.into(), peer)
}

/// Send a message with more descriptors than the protocol has.
fn say_with_many(launcher: &Launcher, message: &FromSlot, fds: &[RawFd]) {
    let bytes = serde_json::to_vec(message).unwrap();
    let mut control = [0u64; 32];
    // SAFETY: all pointers are to values that outlive the call, and `control` has room for 16 descriptors.
    let sent = unsafe {
        assert!(fds.len() <= 16);
        let mut iov = libc::iovec {
            iov_base: bytes.as_ptr() as *mut _,
            iov_len: bytes.len(),
        };
        let mut header: libc::msghdr = std::mem::zeroed();
        header.msg_iov = &mut iov;
        header.msg_iovlen = 1;
        let len = size_of_val(fds) as libc::c_uint;
        header.msg_control = control.as_mut_ptr().cast();
        header.msg_controllen = libc::CMSG_SPACE(len) as _;
        let cmsg = libc::CMSG_FIRSTHDR(&header);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(len) as _;
        std::ptr::copy_nonoverlapping(fds.as_ptr(), libc::CMSG_DATA(cmsg).cast(), fds.len());
        libc::sendmsg(launcher.0.as_raw_fd(), &header, 0)
    };
    assert_eq!(sent, bytes.len() as isize);
}

#[test]
fn a_session_hears_that_a_slot_with_too_many_descriptors_is_gone() {
    let daemon = daemon();
    let launcher = daemon.slot(ALICE);
    let (_slot, exits) = daemon.pool.take().unwrap();
    let (socket, _peer) = stuck();
    let mut fds = vec![launcher.0.as_raw_fd(); 8];
    fds.push(socket.as_raw_fd());
    {
        let _table = daemon.pool.shared.table();
        say_with_many(&launcher, &FromSlot::Clean, &fds);
        // The daemon has the last one: it is closed only there.
        thread::spawn(move || drop(socket));
    }
    assert_eq!(
        exits.recv_timeout(WAIT),
        Err(RecvTimeoutError::Disconnected)
    );
    daemon.wait_until_gone(ALICE);
}

#[test]
fn what_no_thread_can_close_is_closed_later() {
    let daemon = daemon();
    let closer = &daemon.pool.shared.closer;
    closer.no_threads.store(true, Ordering::SeqCst);
    let (ours, theirs) = UnixStream::pair().unwrap();
    for _ in 0..MAX_CLOSING {
        drop(SlotFd::new(ours.try_clone().unwrap().into(), ALICE, closer));
    }
    drop(ours);
    assert!(closer.is_stuck(ALICE));
    theirs
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    assert!((&theirs).read(&mut [0]).is_err(), "it is closed already");
    closer.no_threads.store(false, Ordering::SeqCst);
    theirs.set_read_timeout(Some(WAIT)).unwrap();
    assert_eq!((&theirs).read(&mut [0]).unwrap(), 0);
    let begin = Instant::now();
    while closer.is_stuck(ALICE) {
        assert!(begin.elapsed() < WAIT, "its user stays locked out");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn the_log_names_who_keeps_the_others_out() {
    let closer = Arc::new(Closer::default());
    let set = |uid, count| closer.closing().insert(uid, count);
    set(ALICE, MAX_CLOSING_ALL - 2);
    set(BOB, 1);
    assert_eq!(closer.is_full(), None);
    set(BOB, 2);
    assert_eq!(closer.is_full(), Some(ALICE));
}

#[test]
fn nobody_else_can_write_above_the_directory_of_the_socket() {
    // SAFETY: a plain getter.
    let own = unsafe { libc::geteuid() };
    check_parents(Path::new("/usr/slots/sock"), own).unwrap();
    // Neither is sticky enough: whoever comes first has the name.
    let why = check_parents(Path::new("/tmp/slots/sock"), own).unwrap_err();
    assert!(why.contains("can write to /tmp"), "{why}");
    assert!(check_parents(Path::new("/usr/no-such-dir/slots/sock"), own).is_err());

    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path().canonicalize().unwrap();
    let open = dir.join("open");
    let deep = open.join("closed");
    fs::create_dir_all(&deep).unwrap();
    let link = dir.join("link");
    std::os::unix::fs::symlink(&deep, &link).unwrap();
    for bits in [0o775, 0o757, 0o1777] {
        fs::set_permissions(&open, fs::Permissions::from_mode(bits)).unwrap();
        for path in [open.join("slots/sock"), deep.join("slots/sock")] {
            let why = check_parents(&path, own).unwrap_err();
            let named = format!("can write to {}, and", open.display());
            assert!(why.contains(&named), "{why}");
        }
    }
    let why = check_parents(&link.join("slots/sock"), own).unwrap_err();
    assert!(
        why.contains(&format!("write {} instead", deep.display())),
        "{why}"
    );
    // Nor may another user own one.
    let why = check_parents(&deep.join("slots/sock"), own + 1).unwrap_err();
    assert!(
        why.contains(&format!("can write to {}, and", deep.display())),
        "{why}"
    );
}

#[test]
fn a_descriptor_that_blocks_its_close_holds_up_nobody() {
    let daemon = daemon();
    let mut peers = Vec::new();
    // The last one to close it has to wait. While the table is locked, the daemon does not close it.
    let mut send = |launcher: &Launcher, message: FromSlot| {
        let (socket, peer) = stuck();
        launcher.say(message, &[&socket]);
        peers.push(peer);
        socket
    };
    let start_of = Instant::now();
    let bob = daemon.slot(BOB);
    // As the answer to a start.
    let launcher = daemon.slot(ALICE);
    let (bobs, _exits) = daemon.pool.take().unwrap();
    let (slot, exits) = daemon.pool.take().unwrap();
    thread::scope(|scope| {
        let running = scope.spawn(|| start(&slot, Part::Server));
        launcher.hear().unwrap();
        let socket = send(&launcher, FromSlot::Started { part: Part::Server });
        // The daemon looks at this one before it locks the table.
        thread::spawn(move || drop(socket));
        assert!(running.join().unwrap().is_err());
    });
    assert!(exits.recv_timeout(WAIT).is_err());
    drop(slot);
    daemon.wait_until_gone(ALICE);
    // In a message that the daemon never reads, as it refuses the user.
    daemon.peer.store(0, Ordering::SeqCst);
    {
        let _table = daemon.pool.shared.table();
        let refused = Launcher(connect(&daemon.path).unwrap());
        drop(send(&refused, FromSlot::Clean));
    }
    let started = Instant::now();
    while !daemon.pool.shared.closer.closing().contains_key(&0) {
        assert!(
            started.elapsed() < WAIT,
            "it is not closed on a thread of its own"
        );
        thread::sleep(Duration::from_millis(2));
    }
    // Again and again: the user is out, and nobody else.
    let mut connections = 0;
    let why = loop {
        let (launcher, first) = daemon.connect(ALICE);
        if let ToSlot::Refused { why } = first {
            break why;
        }
        connections += 1;
        assert!(connections <= MAX_CLOSING);
        {
            let _table = daemon.pool.shared.table();
            drop(send(&launcher, FromSlot::Clean));
        }
        assert!(launcher.hear().is_none());
        daemon.wait_until_gone(ALICE);
    };
    assert!(why.contains("still closes"), "{why}");
    let _running = run(&bobs, &bob, Part::Server);
    daemon.pool.stop();
    assert!(start_of.elapsed() < Duration::from_secs(20));

    // Once they are closed, the user is as good as any.
    drop(peers);
    let start_of = Instant::now();
    while daemon.pool.shared.closer.closing().contains_key(&ALICE) {
        assert!(start_of.elapsed() < WAIT, "they are never closed");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn the_daemon_knows_what_it_has_mounted() {
    let mounted = mounted_devices(&fs::read_to_string("/proc/self/mountinfo").unwrap());
    for path in ["/proc", "/dev/shm"] {
        assert!(mounted.contains(&fs::metadata(path).unwrap().dev()));
    }
    assert_eq!(
        mounted_devices("1 2 0:300 / /x rw - tmpfs\ngarbage\n"),
        [libc::makedev(0, 300)]
    );
}

/// Each of these ends the connection and the session, and the slot of another user goes on.
#[test]
fn a_message_that_does_not_fit_ends_the_session() {
    let daemon = daemon();
    let bob = daemon.slot(BOB);
    let (bobs, _exits) = daemon.pool.take().unwrap();
    let null = || OwnedFd::from(fs::File::open("/dev/null").unwrap());
    let nonce = || hello(PROTOCOL, env!("CARGO_PKG_VERSION"), "guess");
    let exited = |part| FromSlot::Exited {
        part,
        code: Some(0),
        signal: None,
    };
    let failed = |part| FromSlot::StartFailed {
        part,
        why: String::new(),
    };

    // Instead of the greeting.
    for message in [nonce(), FromSlot::Clean, FromSlot::Leaving] {
        let (launcher, _) = daemon.connect(ALICE);
        launcher.say(message, &[]);
        assert!(launcher.hear().is_none());
        daemon.wait_until_gone(ALICE);
    }
    // In a free slot.
    for message in [
        nonce(),
        FromSlot::Clean,
        exited(Part::Server),
        failed(Part::Server),
    ] {
        let launcher = daemon.slot(ALICE);
        launcher.say(message, &[]);
        assert!(launcher.hear().is_none());
        daemon.wait_until_gone(ALICE);
    }
    // In a session that runs nothing.
    for (message, fds) in [
        (FromSlot::Clean, vec![]),
        (FromSlot::Leaving, vec![null()]),
        (exited(Part::Browser), vec![]),
        (
            FromSlot::Started { part: Part::Server },
            vec![listener(Part::Server)],
        ),
    ] {
        let launcher = daemon.slot(ALICE);
        let (_slot, exits) = daemon.pool.take().unwrap();
        launcher.say(message, &fds.iter().collect::<Vec<_>>());
        assert_eq!(
            exits.recv_timeout(WAIT),
            Err(RecvTimeoutError::Disconnected)
        );
        daemon.wait_until_gone(ALICE);
    }
    // As the answer to a start.
    let udp = OwnedFd::from(UdpSocket::bind("127.0.0.1:0").unwrap());
    let connected = OwnedFd::from(UnixStream::pair().unwrap().0);
    let datagram = OwnedFd::from(UnixDatagram::unbound().unwrap());
    for (part, answer, fds) in [
        (Part::Server, Part::Server, vec![]),
        (Part::Server, Part::Server, vec![null()]),
        (Part::Server, Part::Server, vec![udp]),
        (Part::Server, Part::Server, vec![listener(Part::Browser)]),
        (Part::Server, Part::Browser, vec![listener(Part::Browser)]),
        (
            Part::Server,
            Part::Server,
            vec![listener(Part::Server), null()],
        ),
        (Part::Browser, Part::Browser, vec![listener(Part::Server)]),
        (Part::Browser, Part::Browser, vec![connected]),
        (Part::Browser, Part::Browser, vec![datagram]),
    ] {
        let launcher = daemon.slot(ALICE);
        let (slot, _exits) = daemon.pool.take().unwrap();
        thread::scope(|scope| {
            let running = scope.spawn(|| start(&slot, part));
            launcher.hear().unwrap();
            let message = FromSlot::Started { part: answer };
            launcher.say(message, &fds.iter().collect::<Vec<_>>());
            assert!(running.join().unwrap().is_err(), "{part:?} {fds:?}");
        });
        assert!(launcher.hear().is_none());
        daemon.wait_until_gone(ALICE);
    }
    // More descriptors, or bytes, than a message has.
    let launcher = daemon.slot(ALICE);
    let garbage = [0xffu8; 100];
    // SAFETY: the pointer and the length are those of the array.
    let sent = unsafe { libc::send(launcher.0.as_raw_fd(), garbage.as_ptr().cast(), 100, 0) };
    assert_eq!(sent, 100);
    assert!(launcher.hear().is_none());

    let _running = run(&bobs, &bob, Part::Server);
}

#[test]
fn a_program_that_does_not_start_can_be_tried_again() {
    let daemon = daemon();
    let launcher = daemon.slot(ALICE);
    let (slot, _exits) = daemon.pool.take().unwrap();
    thread::scope(|scope| {
        let running = scope.spawn(|| start(&slot, Part::Server));
        launcher.hear().unwrap();
        let why = format!("no\n{}", "x".repeat(10_000));
        launcher.say(
            FromSlot::StartFailed {
                part: Part::Server,
                why,
            },
            &[],
        );
        let error = running.join().unwrap().unwrap_err();
        // It goes to the log: on one line, and not too much.
        assert!(error.starts_with("no\\nx") && error.len() < 300, "{error}");
    });
    let too_large = SlotFile {
        path: "x".into(),
        content: "x".repeat(slot::MAX_MESSAGE),
    };
    let args = vec!["/program".to_string()];
    let result = slot.start_browser(args, Vec::new(), vec![too_large], None, None);
    assert!(result.unwrap_err().contains("over the limit"));
    let _running = run(&slot, &launcher, Part::Server);
}

#[test]
fn a_slot_that_does_not_answer_is_lost() {
    let short = Duration::from_millis(300);
    let quick = daemon_with(|options| options.greet_within = short);
    let (launcher, _) = quick.connect(ALICE);
    assert!(launcher.hear().is_none());
    quick.wait_until_gone(ALICE);

    let quick = daemon_with(|options| options.start_within = short);
    let launcher = quick.slot(ALICE);
    let (slot, exits) = quick.pool.take().unwrap();
    assert!(start(&slot, Part::Server).unwrap_err().contains("in time"));
    assert!(matches!(launcher.hear(), Some((ToSlot::Start { .. }, _))));
    assert!(launcher.hear().is_none());
    assert!(exits.recv_timeout(WAIT).is_err());
    quick.wait_until_gone(ALICE);

    let quick = daemon_with(|options| options.stop_within = short);
    let launcher = quick.slot(ALICE);
    let (slot, _exits) = quick.pool.take().unwrap();
    for (number, ends) in [(1, true), (2, false)] {
        let _running = run(&slot, &launcher, Part::Browser);
        slot.stop_browser(number).unwrap();
        launcher.hears(ToSlot::StopBrowser);
        if ends {
            browser_ends(&launcher);
            quick.wait_for(|table| match &table.slots[&ALICE].state {
                State::Taken(lease) => lease.running.is_empty(),
                _ => false,
            });
            // The deadline is over with it.
            thread::sleep(short + 2 * TICK);
        }
    }
    assert!(launcher.hear().is_none());
    quick.wait_until_gone(ALICE);

    // The end of the session has more time.
    let quick = daemon_with(|options| options.stop_within = short);
    let launcher = quick.slot(ALICE);
    let (slot, _exits) = quick.pool.take().unwrap();
    let _running = run(&slot, &launcher, Part::Browser);
    slot.stop_browser(1).unwrap();
    slot.end();
    thread::sleep(short + 2 * TICK);
    launcher.hears(ToSlot::StopBrowser);
    launcher.hears(ToSlot::End);
    launcher.say(FromSlot::Clean, &[]);
    quick.wait_for(|table| {
        let slot = table.slots.get(&ALICE).expect("it is not lost");
        matches!(slot.state, State::Free { .. })
    });

    let quick = daemon_with(|options| options.clean_within = short);
    let launcher = quick.slot(ALICE);
    drop(quick.pool.take().unwrap());
    launcher.hears(ToSlot::End);
    assert!(launcher.hear().is_none());
    quick.wait_until_gone(ALICE);
}

#[test]
fn a_launcher_that_says_nothing_is_lost() {
    let short = Duration::from_millis(500);
    let daemon = daemon_with(|options| options.silent_within = short);
    let free = daemon.slot(ALICE);
    assert!(free.hear().is_none());
    daemon.wait_until_gone(ALICE);

    let launcher = daemon.slot(ALICE);
    let (slot, events) = daemon.pool.take().unwrap();
    let begin = Instant::now();
    while begin.elapsed() < 3 * short {
        launcher.say(FromSlot::Alive, &[]);
        thread::sleep(short / 10);
    }
    assert_eq!(events.try_recv(), Err(mpsc::TryRecvError::Empty));
    assert!(!slot.is_gone());
    // It cannot say it while it starts a program or cleans up: these have limits of their own.
    thread::scope(|scope| {
        let running = scope.spawn(|| start(&slot, Part::Server));
        launcher.hear().unwrap();
        thread::sleep(2 * short);
        let part = Part::Server;
        launcher.say(FromSlot::Started { part }, &[&listener(part)]);
        running.join().unwrap().unwrap();
    });
    assert!(launcher.hear().is_none());
    assert_eq!(
        events.recv_timeout(WAIT),
        Err(RecvTimeoutError::Disconnected)
    );
    daemon.wait_until_gone(ALICE);
    assert_eq!(slot.left(), Some(Left::Lost));

    let launcher = daemon.slot(ALICE);
    let (slot, _events) = daemon.pool.take().unwrap();
    slot.end();
    launcher.hears(ToSlot::End);
    thread::sleep(2 * short);
    launcher.say(FromSlot::Clean, &[]);
    daemon.wait_for(|_| slot.left() == Some(Left::Clean));
    assert_eq!(daemon.pool.numbers().lost, 2);
}

#[test]
fn only_a_browser_with_a_limit_is_over_it_and_once() {
    let daemon = daemon();
    let start_browser = |slot: &Slot, launcher: &Launcher| {
        thread::scope(|scope| {
            let args = vec!["/program".to_string()];
            let running = scope.spawn(|| slot.start_browser(args, vec![], vec![], Some(7), None));
            let (message, _pipes) = launcher.hear().unwrap();
            let ToSlot::Start {
                limit: Some(7),
                network: Some(given),
                ..
            } = message
            else {
                panic!("{message:?}");
            };
            assert_eq!(given, network());
            let part = Part::Browser;
            launcher.say(FromSlot::Started { part }, &[&listener(part)]);
            running.join().unwrap().unwrap()
        })
    };
    let launcher = daemon.slot(ALICE);
    let (slot, events) = daemon.pool.take().unwrap();
    assert_eq!(slot.space(), 1 << 20);
    let (part, code, signal) = (Part::Browser, Some(1), None);
    // Once for each start.
    for _ in 0..2 {
        let _running = start_browser(&slot, &launcher);
        launcher.say(FromSlot::OverLimit, &[]);
        assert_eq!(events.recv_timeout(WAIT), Ok(SlotEvent::OverLimit));
        launcher.say(FromSlot::Exited { part, code, signal }, &[]);
        exit_of(&events);
    }
    launcher.say(FromSlot::OverLimit, &[]);
    assert!(launcher.hear().is_none());
    daemon.wait_until_gone(ALICE);

    let launcher = daemon.slot(ALICE);
    let (slot, _events) = daemon.pool.take().unwrap();
    let _running = run(&slot, &launcher, Part::Browser);
    launcher.say(FromSlot::OverLimit, &[]);
    assert!(launcher.hear().is_none());
    daemon.wait_until_gone(ALICE);
}

#[test]
fn a_session_waits_for_a_slot_that_is_about_to_be_free() {
    let mut daemon = daemon();
    let never = || false;
    // Right after the start the slots connect.
    let begin = Instant::now();
    assert_eq!(
        daemon.pool.wait_for_slot(&never).err(),
        Some(NoSlot::NotConnected)
    );
    assert!(begin.elapsed() >= WAIT_FOR_SLOT);
    assert_eq!(
        daemon.pool.wait_for_slot(&|| true).err(),
        Some(NoSlot::Cancelled)
    );
    daemon.pool.since -= Duration::from_secs(60);

    let launcher = daemon.slot(ALICE);
    let (slot, _events) = daemon.pool.wait_for_slot(&never).unwrap();
    let begin = Instant::now();
    assert_eq!(
        daemon.pool.wait_for_slot(&never).err(),
        Some(NoSlot::InUse(1))
    );
    assert!(begin.elapsed() < WAIT_FOR_SLOT / 2, "it waits for nothing");
    thread::scope(|scope| {
        slot.end();
        launcher.hears(ToSlot::End);
        assert_eq!(daemon.pool.numbers().cleaning, 1);
        let next = scope.spawn(|| daemon.pool.wait_for_slot(&never));
        thread::sleep(Duration::from_millis(200));
        launcher.say(FromSlot::Clean, &[]);
        assert_eq!(next.join().unwrap().unwrap().0.uid(), ALICE);
    });
    launcher.hears(ToSlot::End);
    let numbers = daemon.pool.numbers();
    assert_eq!((numbers.refusals, numbers.lost), (2, 0));
}

#[test]
fn the_numbers_tell_how_many_slots_there_are() {
    let daemon = daemon();
    assert_eq!(daemon.pool.numbers(), SlotNumbers::default());
    let alice = daemon.slot(ALICE);
    let bob = daemon.slot(BOB);
    let states = || {
        let numbers = daemon.pool.numbers();
        (numbers.free, numbers.used, numbers.cleaning)
    };
    assert_eq!(states(), (2, 0, 0));
    let (slot, _events) = daemon.pool.take().unwrap();
    assert_eq!((states(), slot.left()), ((1, 1, 0), None));
    drop(slot);
    assert_eq!(states(), (1, 0, 1));
    // One that stops is not lost.
    bob.say(FromSlot::Leaving, &[]);
    daemon.wait_for(|table| table.slots[&BOB].leaving);
    drop(bob);
    daemon.wait_until_gone(BOB);
    assert_eq!(daemon.pool.numbers().lost, 0);
    drop(alice);
    daemon.wait_until_gone(ALICE);
    assert_eq!((states(), daemon.pool.numbers().lost), ((0, 0, 0), 1));
    // Neither is one whose daemon stops.
    let _alice = daemon.slot(ALICE);
    let (slot, _events) = daemon.pool.take().unwrap();
    daemon.pool.stop();
    daemon.wait_until_gone(ALICE);
    assert_eq!(slot.left(), Some(Left::Stopped));
    assert_eq!(daemon.pool.numbers().lost, 1);
}

#[test]
fn a_session_can_end_while_a_program_starts() {
    let daemon = daemon();
    let launcher = daemon.slot(ALICE);
    let (slot, _exits) = daemon.pool.take().unwrap();
    thread::scope(|scope| {
        let running = scope.spawn(|| start(&slot, Part::Server));
        launcher.hear().unwrap();
        slot.end();
        launcher.hears(ToSlot::End);
        let part = Part::Server;
        launcher.say(FromSlot::Started { part }, &[&listener(part)]);
        launcher.say(FromSlot::Clean, &[]);
        // Whatever it gets, the slot is clean, and free for the next.
        let _ = running.join().unwrap();
    });
    daemon.wait_for(|table| matches!(table.slots[&ALICE].state, State::Free { .. }));
}

#[test]
fn a_slot_that_leaves_is_not_used_again() {
    let daemon = daemon();
    let launcher = daemon.slot(ALICE);
    let (slot, _exits) = daemon.pool.take().unwrap();
    launcher.say(FromSlot::Leaving, &[]);
    daemon.wait_for(|table| table.slots[&ALICE].leaving);
    // The session goes on.
    let _running = run(&slot, &launcher, Part::Server);
    drop(slot);
    launcher.hears(ToSlot::End);
    launcher.say(FromSlot::Clean, &[]);
    daemon.wait_for(|table| matches!(table.slots[&ALICE].state, State::Free { .. }));
    assert!(daemon.pool.take().is_none());
    drop(launcher);
    daemon.wait_until_gone(ALICE);

    // Without a session.
    let launcher = daemon.slot(ALICE);
    launcher.say(FromSlot::Leaving, &[]);
    daemon.wait_for(|table| table.slots[&ALICE].leaving);
    assert!(daemon.pool.take().is_none());
}

#[test]
fn a_session_learns_that_its_slot_is_gone() {
    let daemon = daemon();
    let launcher = daemon.slot(ALICE);
    let (slot, exits) = daemon.pool.take().unwrap();
    thread::scope(|scope| {
        let running = scope.spawn(|| start(&slot, Part::Server));
        launcher.hear().unwrap();
        drop(launcher);
        assert!(running.join().unwrap().is_err());
    });
    assert!(exits.recv_timeout(WAIT).is_err());
    daemon.wait_until_gone(ALICE);
    // The slot that comes back is a new one.
    let launcher = daemon.slot(ALICE);
    assert!(start(&slot, Part::Server).is_err());
    drop(slot);
    let (slot, _exits) = daemon.pool.take().unwrap();
    let _running = run(&slot, &launcher, Part::Server);
}

#[test]
fn a_daemon_that_stops_closes_every_connection() {
    let daemon = daemon();
    let alice = daemon.slot(ALICE);
    let bob = daemon.slot(BOB);
    let (slot, exits) = daemon.pool.take().unwrap();
    daemon.pool.stop();
    assert!(alice.hear().is_none() && bob.hear().is_none());
    assert!(exits.recv_timeout(WAIT).is_err());
    assert!(daemon.pool.take().is_none());
    assert!(!daemon.path.exists());
    drop(slot);
}

#[test]
fn only_a_directory_of_the_daemon_is_taken_for_the_socket() {
    let dir = tempfile::tempdir().unwrap();
    // SAFETY: a plain getter.
    let gid = unsafe { libc::getgid() };
    let peer = Arc::new(AtomicU32::new(ALICE));
    let listen = |path: &Path| SlotPool::listen_with(path, gid, network(), options(&peer));
    let mode = |path: &Path| fs::metadata(path).unwrap().mode() & 0o777;

    let own = dir.path().join("own");
    let socket = own.join("sock");
    let pool = listen(&socket).unwrap();
    assert_eq!((mode(&own), mode(&socket)), (0o710, 0o660));
    // Another daemon neither takes the socket nor removes it.
    assert!(listen(&socket).err().unwrap().contains("another daemon"));
    drop(connect(&socket).unwrap());
    // The kernel refuses what a browser can make: see the launcher's seccomp filter.
    let error = UnixStream::connect(&socket).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EPROTOTYPE));
    drop(pool);
    // What a daemon left that was killed.
    drop(listen(&socket).unwrap());
    drop(UnixListener::bind(&socket).unwrap());
    drop(listen(&socket).unwrap());
    // One that was there before.
    fs::set_permissions(&own, fs::Permissions::from_mode(0o755)).unwrap();
    drop(listen(&socket).unwrap());
    assert_eq!(mode(&own), 0o710);

    // The slots would see it.
    let secret = own.join("agent");
    fs::set_permissions(&own, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(&secret).unwrap();
    assert!(listen(&socket).err().unwrap().contains("\"agent\""));
    assert!(mode(&own) == 0o700 && !socket.exists());
    fs::remove_dir(&secret).unwrap();

    for bits in [0o775, 0o757, 0o1777] {
        fs::set_permissions(&own, fs::Permissions::from_mode(bits)).unwrap();
        assert!(listen(&socket).is_err(), "{bits:o}");
    }
    fs::set_permissions(&own, fs::Permissions::from_mode(0o755)).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&own, &link).unwrap();
    assert!(listen(&link.join("sock")).is_err());
    fs::write(&socket, "a file").unwrap();
    assert!(listen(&socket).is_err());
    assert_eq!(fs::read_to_string(&socket).unwrap(), "a file");
    assert!(listen(&dir.path().join("no/such/sock")).is_err());
}

#[test]
fn the_socket_is_for_a_group_that_the_daemon_is_a_member_of() {
    let dir = tempfile::tempdir().unwrap();
    let peer = Arc::new(AtomicU32::new(ALICE));
    let socket = dir.path().join("slots/sock");
    let listen = |group| SlotPool::listen_with(&socket, group, network(), options(&peer));
    let mut groups = [0; 64];
    // SAFETY: plain getters, and the buffer has the size that is said.
    let (own, count, is_root) = unsafe {
        let count = libc::getgroups(groups.len() as _, groups.as_mut_ptr());
        (libc::getgid(), count, libc::geteuid() == 0)
    };
    let groups = &groups[..count.try_into().expect("fewer groups")];
    if let Some(group) = groups.iter().find(|group| **group != own) {
        let _pool = listen(*group).unwrap();
        for (path, mode) in [(socket.parent().unwrap(), 0o710), (&*socket, 0o660)] {
            let metadata = fs::metadata(path).unwrap();
            assert_eq!((metadata.gid(), metadata.mode() & 0o777), (*group, mode));
        }
    } else {
        eprintln!("not tested: this user has one group only");
    }
    if !is_root {
        // Nobody is a member of this one.
        assert!(listen(3_999_999_999).is_err());
        assert!(!socket.exists());
    }
}

/// The real launcher in a container made with bubblewrap. `cargo build -p raa-browser` first, or name
/// it in `RAA_BROWSER`.
#[test]
#[ignore = "needs bubblewrap and raa-browser"]
fn the_real_launcher_is_a_slot() {
    let launcher = std::env::var_os("RAA_BROWSER").map_or_else(
        || {
            let test = std::env::current_exe().unwrap();
            let mut dirs = test.ancestors().map(|dir| dir.join("raa-browser"));
            dirs.find(|path| path.is_file())
                .expect("cargo build -p raa-browser")
        },
        PathBuf::from,
    );
    let daemon = daemon_with(|options| options.quiet = Duration::from_millis(200));
    // Its memory limit, as a container sees it.
    let groups = tempfile::tempdir().unwrap();
    let log = groups.path().join("log");
    fs::write(groups.path().join("memory.max"), "1073741824\n").unwrap();
    let mut container = Command::new("bwrap");
    container
        .args(["--unshare-user", "--unshare-pid", "--unshare-ipc"])
        .arg("--unshare-cgroup")
        .args(["--as-pid-1", "--die-with-parent", "--clearenv"])
        .args(["--ro-bind", "/usr", "/usr"]);
    for path in ["/bin", "/lib", "/lib64"] {
        container.args(["--ro-bind-try", path, path]);
    }
    container.args(["--proc", "/proc", "--dev", "/dev"]);
    for path in ["/browser", "/tmp", "/dev/shm"] {
        container.args(["--size", "16777216", "--tmpfs", path]);
    }
    let mut container = container
        .arg("--ro-bind")
        .arg(launcher)
        .arg("/raa-browser")
        .arg("--ro-bind")
        .arg(daemon.path.parent().unwrap())
        .arg("/run/launch")
        .arg("--ro-bind")
        .arg(groups.path())
        .arg("/sys/fs/cgroup")
        .args(["--remount-ro", "/", "--remount-ro", "/dev"])
        .args(["/raa-browser", "/run/launch/launcher.sock"])
        // It refuses a terminal, which the tests may have.
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(fs::File::create(&log).unwrap())
        .spawn()
        .expect("bubblewrap is installed");

    let free = |table: &Table| {
        table
            .slots
            .get(&ALICE)
            .is_some_and(|entry| matches!(entry.state, State::Free { .. }))
    };
    for session in 0..2 {
        daemon.wait_for(free);
        let (slot, exits) = daemon.pool.take().unwrap();
        let script = "echo $NAME; ls /tmp; touch /tmp/left; read line; exit 3";
        let ((mut input, output, _errors), theirs) = server_pipes();
        let server = ["/bin/sh", "-c", script].map(String::from).to_vec();
        let env = vec![
            ("NAME".into(), format!("session {session}")),
            ("PATH".into(), "/usr/bin".into()),
        ];
        let _listener = slot.start_server(server, env, theirs).unwrap();
        let mut lines = BufReader::new(output).lines();
        assert_eq!(lines.next().unwrap().unwrap(), format!("session {session}"));
        for content in ["a note", "another note"] {
            let browser = ["/bin/sh", "-c", "cat note >&4; exec sleep 600"].map(String::from);
            let note = SlotFile {
                path: "note".into(),
                content: format!("{content}\n"),
            };
            let env = vec![("PATH".into(), "/usr/bin".into())];
            let browser = slot
                .start_browser(browser.to_vec(), env, vec![note], None, None)
                .unwrap();
            let mut lines = BufReader::new(fs::File::from(browser.output)).lines();
            assert_eq!(lines.next().unwrap().unwrap(), content);
            slot.stop_browser(browser.number).unwrap();
            assert_eq!(exit_of(&exits), KILLED_BROWSER);
        }
        input.write_all(b"go\n").unwrap();
        // Nothing of the session before is in /tmp.
        assert!(lines.next().is_none());
        let ended = exit_of(&exits);
        assert_eq!((ended.part, ended.code), (Part::Server, Some(3)));
    }
    daemon.wait_for(free);
    daemon.pool.stop();
    // It waits for another daemon.
    thread::sleep(Duration::from_millis(100));
    assert!(container.try_wait().unwrap().is_none());
    container.kill().unwrap();
    container.wait().unwrap();
    let log = fs::read_to_string(log).unwrap();
    assert!(log.contains("the daemon closed the connection"), "{log}");
}
