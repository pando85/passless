//! The launcher's life: check the container, connect, run sessions one after the other.
//!
//! One thread does everything and waits in `poll` for the daemon and for signals. The connection
//! stays open for the launcher's whole life. If the daemon closes it, everything of the session ends
//! before the launcher connects again.
//!
//! It waits for no process of a session without a deadline, and ends them with SIGKILL alone. Only the
//! launcher reaps its children, so a PID stays that of the same process until then.

use crate::container::{self, Limits};
use crate::landlock;
use crate::processes::{self, Ended};
use crate::proxy;
use crate::sandbox::{self, Report, part_name};
use crate::volumes::Volumes;

use std::fs;
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use passless_core::slot::{
    self, ALIVE_EVERY, FromSlot, MAX_SNAPSHOT, Network, PROTOCOL, Part, SERVER_DIR, SNAPSHOT_DIR,
    SlotFile, ToSlot,
};

/// How long to wait before the next try to connect.
const RETRY: Duration = Duration::from_secs(1);
/// How long a program may take to run.
const START_WITHIN: Duration = Duration::from_secs(10);
/// How long the daemon may take to read a message.
const SEND_WITHIN: Duration = Duration::from_secs(10);
/// How often to look how much the browser stored. The volume has a size, so nothing depends on seeing it
/// at once.
const LOOK_EVERY: Duration = Duration::from_millis(250);

/// Limits of everything in the slot. The processes of one slot count together. The kernel counts
/// threads, by user, over all containers of the host that have it.
const MAX_PROCESSES: u64 = 4096;
const MAX_OPEN_FILES: u64 = 8192;

/// No session needs so many files: more are worth a line in the log.
const MANY_FILES: u64 = 100_000;

fn log(text: impl std::fmt::Display) {
    eprintln!("raa-browser: {text}");
}

pub fn run(socket: &Path) -> Result<(), String> {
    close_inherited().map_err(|e| format!("cannot close what it inherited: {e}"))?;
    let limits = container::check()?;
    // Before anything that may take long: a signal that comes meanwhile waits here.
    let signals = Signals::new().map_err(|e| format!("cannot receive signals: {e}"))?;
    // Only root may look into this process, and only root owns its files in /proc. Their owner may raise the
    // OOM score of a process or lower the priority of its scheduler group.
    // SAFETY: a plain call.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) } != 0 {
        return Err(format!(
            "cannot protect the launcher: {}",
            io::Error::last_os_error()
        ));
    }
    let volumes = Volumes::open()?;
    set_limits(&volumes).map_err(|e| format!("cannot set the limits of the slot: {e}"))?;

    let mut slot = Slot {
        volumes,
        signals,
        server: None,
        browser: None,
        proxy: None,
        named_networks: false,
        ended: Vec::new(),
        limits,
        leaving: false,
        browser_limit: None,
    };
    slot.check_namespaces()?;
    let info = slot.volumes.info;
    log(format_args!(
        "the slot works; it has {} MiB of memory, of which /browser can take {} MiB, /tmp {} MiB and \
         /dev/shm {} MiB",
        limits.memory >> 20,
        info.browser.size >> 20,
        info.tmp.size >> 20,
        info.shm.size >> 20
    ));
    if limits.swap != Some(0) {
        log(
            "WARNING: the container may swap, so what a session has in memory can get to the disk of the \
             host: turn swap off, on the host or for this container",
        );
    }
    match landlock::active() {
        Some(version) => log(format_args!("Landlock is active (ABI {version})")),
        None => {
            // An old one is enough for the proxy.
            let proxy = if landlock::is_available() {
                ""
            } else {
                "Whoever takes over the proxy of a browser can read the files of its session, such as cookies. "
            };
            log(format_args!(
                "WARNING: Landlock is not active for sessions, so not everything is protected here. Whoever takes over \
                 a browser can read in /proc which addresses other browsers and the clients of the gateway are \
                 connected to, if they share this container's network. {proxy}Full protection needs Linux 5.19 or newer \
                 with `landlock` in `lsm`, and a seccomp profile that allows it"
            ));
        }
    }
    if slot.volumes.total() >= limits.memory {
        log(
            "the volumes alone can take all of the memory, and nothing is left for the browser then",
        );
    }

    let mut last = String::new();
    loop {
        let why = match connect(socket) {
            Ok(connection) => {
                let end = slot.serve(connection.as_fd());
                // Whatever happened, nothing runs any more when the connection closes.
                slot.clean()?;
                match end {
                    End::Lost(why) if !slot.leaving => why,
                    _ => return Ok(()),
                }
            }
            Err(e) => format!("cannot connect to {}: {e}", socket.display()),
        };
        if why != last {
            log(format_args!("{why}; trying again every second"));
            last = why;
        }
        if slot.signals.wait(RETRY) {
            return Ok(());
        }
    }
}

/// Close all but the standard descriptors. Whatever starts the container can leave others open by mistake,
/// and every program of a session would have them.
fn close_inherited() -> io::Result<()> {
    let mut fds: Vec<RawFd> = Vec::new();
    for entry in fs::read_dir("/proc/self/fd")? {
        fds.extend(
            entry?
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<RawFd>().ok()),
        );
    }
    for fd in fds.into_iter().filter(|fd| *fd > libc::STDERR_FILENO) {
        // SAFETY: nothing in this process owns one yet. That of the directory is closed already.
        unsafe { libc::close(fd) };
    }
    Ok(())
}

fn set_limits(volumes: &Volumes) -> io::Result<()> {
    for (limit, most) in [
        (libc::RLIMIT_NPROC, MAX_PROCESSES),
        (libc::RLIMIT_NOFILE, MAX_OPEN_FILES),
        (libc::RLIMIT_CORE, 0),
        // The volumes have a size, but Kubernetes also puts a file of the node's disk into each
        // container that everybody may write to (/dev/termination-log).
        (libc::RLIMIT_FSIZE, volumes.largest()),
    ] {
        // SAFETY: plain calls with a valid pointer.
        unsafe {
            let mut current: libc::rlimit = std::mem::zeroed();
            if libc::getrlimit(limit, &mut current) != 0 {
                return Err(io::Error::last_os_error());
            }
            let most = current.rlim_max.min(most);
            let wanted = libc::rlimit {
                rlim_cur: most,
                rlim_max: most,
            };
            if libc::setrlimit(limit, &wanted) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

fn connect(path: &Path) -> io::Result<OwnedFd> {
    // SAFETY: a zeroed sockaddr_un is valid; the path is checked to fit with its terminator.
    unsafe {
        let mut address: libc::sockaddr_un = std::mem::zeroed();
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let bytes = path.as_os_str().as_bytes();
        if bytes.len() >= address.sun_path.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the path is too long",
            ));
        }
        for (to, from) in address.sun_path.iter_mut().zip(bytes) {
            *to = *from as libc::c_char;
        }
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = OwnedFd::from_raw_fd(fd);
        let within = libc::timeval {
            tv_sec: SEND_WITHIN.as_secs() as _,
            tv_usec: 0,
        };
        let len = size_of::<libc::sockaddr_un>() as libc::socklen_t;
        if libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&raw const within).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        ) != 0
            || libc::connect(fd, (&raw const address).cast(), len) != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(socket)
    }
}

/// SIGTERM, SIGINT and SIGCHLD as a descriptor.
struct Signals(OwnedFd);

impl Signals {
    fn new() -> io::Result<Self> {
        // SAFETY: plain calls on a set that is initialized first.
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGCHLD] {
                libc::sigaddset(&mut set, signal);
            }
            if libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(OwnedFd::from_raw_fd(fd)))
        }
    }

    /// The next signal that waits. One to stop counts only from outside of the container, whose
    /// processes have no PID here: the browser has the launcher's user, so it can send them too.
    fn take(&self) -> Option<i32> {
        loop {
            // SAFETY: a zeroed signalfd_siginfo is valid, and the buffer is as large as the read.
            let (read, info) = unsafe {
                let mut info: libc::signalfd_siginfo = std::mem::zeroed();
                let size = size_of::<libc::signalfd_siginfo>();
                let read = libc::read(self.0.as_raw_fd(), (&raw mut info).cast(), size);
                (read == size as isize, info)
            };
            if !read {
                return None;
            }
            let signal = info.ssi_signo as i32;
            if signal == libc::SIGCHLD || info.ssi_pid == 0 {
                return Some(signal);
            }
        }
    }

    /// Wait for `time`. `true`: the launcher was told to stop.
    fn wait(&self, time: Duration) -> bool {
        let until = Instant::now() + time;
        loop {
            while let Some(signal) = self.take() {
                if signal != libc::SIGCHLD {
                    return true;
                }
                processes::reap();
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            readable(&[self.0.as_raw_fd()], Some(left));
        }
    }
}

/// Wait until one of `fds` can be read (or was closed); which ones.
fn readable(fds: &[RawFd], time: Option<Duration>) -> Vec<bool> {
    let mut polled: Vec<libc::pollfd> = fds
        .iter()
        .map(|fd| libc::pollfd {
            fd: *fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let time = time.map_or(-1, |time| time.as_millis().max(1) as libc::c_int);
    // SAFETY: the pointer and the length are those of the vector.
    let ready = unsafe { libc::poll(polled.as_mut_ptr(), polled.len() as libc::nfds_t, time) };
    polled.iter().map(|p| ready > 0 && p.revents != 0).collect()
}

/// Why the launcher is done with a connection.
enum End {
    /// It was told to stop, and no session is left.
    Leave,
    Lost(String),
}

struct Slot {
    volumes: Volumes,
    signals: Signals,
    /// The PIDs of what runs.
    server: Option<i32>,
    browser: Option<i32>,
    /// The browser's way to the network. It lives as long as the browser does.
    proxy: Option<i32>,
    /// Whether the log has the container's own public networks.
    named_networks: bool,
    /// Children that ended and are not dealt with yet.
    ended: Vec<Ended>,
    limits: Limits,
    /// It was told to stop during a session. There is no way back: it runs no other one.
    leaving: bool,
    /// What `/browser` may hold, until it was over that once.
    browser_limit: Option<u64>,
}

impl Slot {
    /// Talk to the daemon until the connection or the launcher ends. The caller cleans up.
    fn serve(&mut self, daemon: std::os::fd::BorrowedFd) -> End {
        match self.talk(daemon) {
            Ok(end) => end,
            Err(why) => End::Lost(why),
        }
    }

    fn talk(&mut self, daemon: std::os::fd::BorrowedFd) -> Result<End, String> {
        let say = |message: FromSlot, fds: &[std::os::fd::BorrowedFd]| {
            slot::send(daemon, &message, fds).map_err(|e| format!("cannot answer the daemon: {e}"))
        };
        let mut greeted = false;
        let mut busy = false;
        let mut alive = Instant::now();
        loop {
            let wait = match (greeted, self.browser_limit) {
                (false, _) => None,
                (true, None) => Some(ALIVE_EVERY.saturating_sub(alive.elapsed())),
                (true, Some(_)) => Some(LOOK_EVERY),
            };
            let ready = readable(&[self.signals.0.as_raw_fd(), daemon.as_raw_fd()], wait);
            if greeted && alive.elapsed() >= ALIVE_EVERY {
                alive = Instant::now();
                say(FromSlot::Alive, &[])?;
            }
            while let Some(signal) = self.signals.take() {
                match signal {
                    libc::SIGCHLD => self.ended.extend(processes::reap()),
                    // The first SIGTERM lets the session go on, as raa-gateway does.
                    libc::SIGTERM if busy && !self.leaving => {
                        self.leaving = true;
                        log("stopping when the session is over");
                        // If the daemon is gone, the next look at the connection tells.
                        let _ = say(FromSlot::Leaving, &[]);
                    }
                    _ => {
                        // So that the daemon does not take it for a slot that was lost.
                        if greeted && !busy {
                            // The daemon may stop at the same time. This signal comes only once.
                            let _ = say(FromSlot::Leaving, &[]);
                        }
                        return Ok(End::Leave);
                    }
                }
            }
            // Before `Exited`: a browser may end because there is no space left.
            if let Some(limit) = self.browser_limit
                && self.volumes.browser_used().is_ok_and(|used| used > limit)
            {
                self.browser_limit = None;
                say(FromSlot::OverLimit, &[])?;
            }
            for message in self.exits()? {
                say(message, &[])?;
            }
            if !ready[1] {
                continue;
            }
            let Some((message, fds)) =
                slot::recv(daemon).map_err(|e| format!("cannot understand the daemon: {e}"))?
            else {
                return Err("the daemon closed the connection".to_string());
            };
            match message {
                ToSlot::Challenge { protocol, nonce } if !greeted => {
                    greeted = true;
                    if protocol != PROTOCOL {
                        log(format_args!(
                            "the daemon speaks version {protocol} of the protocol, not {PROTOCOL}"
                        ));
                    }
                    let hello = FromSlot::Hello {
                        protocol: PROTOCOL,
                        version: env!("CARGO_PKG_VERSION").to_string(),
                        nonce,
                        volumes: self.volumes.info,
                        memory: self.limits.memory,
                        swap: self.limits.swap,
                        landlock: landlock::active(),
                    };
                    say(hello, &[])?;
                }
                ToSlot::Refused { why } => {
                    return Err(format!("the daemon refused this slot: {why}"));
                }
                ToSlot::Start {
                    part,
                    args,
                    env,
                    files,
                    limit,
                    network,
                } if greeted && self.pid(part).is_none() => {
                    busy = true;
                    match self.start(part, &args, &env, &files, fds, network) {
                        // Dropped right after: the daemon has the only copy.
                        Ok(listener) => {
                            say(FromSlot::Started { part }, &[listener.as_fd()])?;
                            if part == Part::Browser {
                                self.browser_limit = limit;
                            }
                        }
                        Err(why) => {
                            log(format_args!("cannot start the {}: {why}", part_name(part)));
                            say(FromSlot::StartFailed { part, why }, &[])?;
                        }
                    }
                }
                // `Exited` follows, or was on its way already.
                ToSlot::StopBrowser if busy => {
                    processes::kill_children_but(&[self.server], &mut self.ended)?;
                }
                // The server may have ended just before.
                ToSlot::ReadSnapshot { stamp } if busy && fds.len() == 1 => {
                    let copy = fds.into_iter().next().map(fs::File::from);
                    let found =
                        copy.is_some_and(|copy| copy_snapshot(&stamp, copy).unwrap_or(false));
                    say(FromSlot::Snapshot { found }, &[])?;
                }
                ToSlot::End if greeted => {
                    self.clean()?;
                    busy = false;
                    say(FromSlot::Clean, &[])?;
                    if self.leaving {
                        return Ok(End::Leave);
                    }
                }
                other => return Err(format!("the daemon sent {other:?} out of turn")),
            }
        }
    }

    fn pid(&mut self, part: Part) -> &mut Option<i32> {
        match part {
            Part::Server => &mut self.server,
            Part::Browser => &mut self.browser,
        }
    }

    /// What to say about the programs that ended. All that they started has ended with them.
    fn exits(&mut self) -> Result<Vec<FromSlot>, String> {
        // One without the other is of no use, and a browser that starts gets a proxy of its own.
        let has_ended = |pid: Option<i32>| self.ended.iter().any(|ended| Some(ended.pid) == pid);
        if has_ended(self.browser) || has_ended(self.proxy) {
            if !has_ended(self.browser) {
                log("the browser's proxy ended, so the browser has to");
            }
            processes::kill_children_but(&[self.server], &mut self.ended)?;
            self.proxy = None;
        }
        let mut messages = Vec::new();
        for ended in std::mem::take(&mut self.ended) {
            for part in [Part::Server, Part::Browser] {
                if *self.pid(part) == Some(ended.pid) {
                    *self.pid(part) = None;
                    if part == Part::Browser {
                        self.browser_limit = None;
                    }
                    messages.push(FromSlot::Exited {
                        part,
                        code: ended.code,
                        signal: ended.signal,
                    });
                }
            }
        }
        Ok(messages)
    }

    /// End everything and empty the volumes.
    fn clean(&mut self) -> Result<(), String> {
        processes::kill_all(&mut self.ended)?;
        self.ended.clear();
        self.server = None;
        self.browser = None;
        self.proxy = None;
        self.browser_limit = None;
        let files = self.volumes.empty()?;
        if files >= MANY_FILES {
            log(format_args!("the session left {files} files"));
        }
        Ok(())
    }

    /// Run a program in namespaces of its own, the browser with its proxy. Returns the socket that listens for
    /// the daemon.
    fn start(
        &mut self,
        part: Part,
        args: &[String],
        env: &[(String, String)],
        files: &[SlotFile],
        fds: Vec<OwnedFd>,
        network: Option<Network>,
    ) -> Result<OwnedFd, String> {
        if network.is_some() != (part == Part::Browser) {
            return Err("only the browser has a network, and it needs its settings".to_string());
        }
        if fds.len() != part.pipes() {
            return Err(format!("{} pipes came with it", fds.len()));
        }
        if !args.first().is_some_and(|program| program.starts_with('/')) {
            return Err("the program is not an absolute path".to_string());
        }
        prepare_dir(part.dir()).map_err(|e| format!("cannot empty its directory: {e}"))?;
        for file in files {
            write_file(part.dir(), file).map_err(|e| format!("cannot write {}: {e}", file.path))?;
        }

        let mut command = Command::new("/proc/self/exe");
        command
            .args([sandbox::INNER, part_name(part)])
            .args(args)
            .env_clear()
            .envs(env.iter().map(|(name, value)| (name, value)))
            .current_dir(part.dir())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let first = match part {
            Part::Server => 0,
            Part::Browser => 3,
        };
        let numbered = fds.into_iter().zip(first..).collect();
        let sockets = sandbox::sockets(part);
        let result = self.run(command, numbered, None, sockets);
        let result = result.and_then(|(mut listeners, pid)| {
            *self.pid(part) = Some(pid);
            let listener = listeners.remove(0);
            if let (Some(network), Some(inside)) = (network, listeners.pop()) {
                self.proxy = Some(self.start_proxy(&network, inside)?);
                self.name_networks(&network);
            }
            Ok(listener)
        });
        if result.is_err() {
            // How far it came is not known: end every child that is not a part of the session.
            *self.pid(part) = None;
            if part == Part::Browser {
                self.proxy = None;
            }
            let session = [self.server, self.browser, self.proxy];
            processes::kill_children_but(&session, &mut self.ended)?;
        }
        result
    }

    /// Say once which networks of the container itself its browsers can open, now that the settings are known.
    fn name_networks(&mut self, network: &Network) {
        if std::mem::replace(&mut self.named_networks, true) {
            return;
        }
        for network in network.rules().map(proxy::own_networks).unwrap_or_default() {
            log(format_args!(
                "WARNING: this container is in the public network {network}, so browsers can open the machines \
                 there: if they are yours, list it in `blocked_networks`, here and for the gateway"
            ));
        }
    }

    /// Start the browser's proxy. `inside` listens in the browser's network.
    fn start_proxy(&self, network: &Network, inside: OwnedFd) -> Result<i32, String> {
        let mut command = Command::new("/proc/self/exe");
        command
            .arg(proxy::PROXY)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        self.run(command, vec![(inside, proxy::LISTENER)], Some(network), 0)
            .map(|(_, pid)| pid)
            .map_err(|why| format!("its proxy: {why}"))
    }

    /// Run this executable again with `fds` at these numbers. Returns its listening sockets and its PID once it
    /// works.
    fn run(
        &self,
        mut command: Command,
        fds: Vec<(OwnedFd, RawFd)>,
        settings: Option<&Network>,
        sockets: usize,
    ) -> Result<(Vec<OwnedFd>, i32), String> {
        let failed = |e: io::Error| format!("cannot start a process: {e}");
        let (ours, theirs) = slot::socketpair().map_err(failed)?;
        if let Some(settings) = settings {
            slot::send(ours.as_fd(), settings, &[]).map_err(failed)?;
        }
        // Copies far above the numbers that the program finds them at.
        let mut moves = Vec::new();
        for (fd, to) in fds.iter().chain([&(theirs, sandbox::CHANNEL)]) {
            moves.push((dup_high(fd).map_err(failed)?, *to));
        }
        // SAFETY: dup2 is async-signal-safe, and nothing here allocates.
        unsafe {
            command.pre_exec(move || {
                for (from, to) in &moves {
                    if libc::dup2(from.as_raw_fd(), *to) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        // Not `spawn`, which waits for the new process without a limit.
        // SAFETY: this process has one thread, so the new one can do anything.
        match unsafe { libc::fork() } {
            -1 => return Err(failed(io::Error::last_os_error())),
            0 => {
                // The closed channel tells the launcher that it does not run.
                let _ = command.exec();
                // SAFETY: a plain call.
                unsafe { libc::_exit(1) }
            }
            _ => {}
        }
        // `command` holds copies of the pipes and of the channel.
        drop((command, fds));
        await_start(&ours, sockets)
    }

    /// Start something the way a session does, which then does what Chromium's sandbox does.
    fn check_namespaces(&mut self) -> Result<(), String> {
        let null = || {
            fs::File::open("/dev/null")
                .map(OwnedFd::from)
                .map_err(|e| format!("cannot open /dev/null: {e}"))
        };
        let errors = io::stderr()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|e| format!("cannot copy a descriptor: {e}"))?;
        let args = ["/proc/self/exe".to_string(), sandbox::NESTED.to_string()];
        self.start(
            Part::Server,
            &args,
            &[],
            &[],
            vec![null()?, null()?, errors],
            None,
        )?;
        let deadline = Instant::now() + START_WITHIN;
        let result = loop {
            self.ended.extend(processes::reap());
            let server = self.server;
            if let Some(ended) = self.ended.iter().find(|ended| Some(ended.pid) == server) {
                break match ended.code {
                    Some(0) => Ok(()),
                    _ => Err("no browser can run in this container: see above".to_string()),
                };
            }
            if Instant::now() >= deadline {
                break Err("the check of the namespaces did not end".to_string());
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        self.clean()?;
        result
    }
}

/// The `sockets` listening sockets and the PID, once the program runs.
fn await_start(channel: &OwnedFd, sockets: usize) -> Result<(Vec<OwnedFd>, i32), String> {
    let deadline = Instant::now() + START_WITHIN;
    let mut started = None;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("it did not start in time".to_string());
        }
        if !readable(&[channel.as_raw_fd()], Some(left))[0] {
            continue;
        }
        let report = slot::recv::<Report>(channel.as_fd())
            .map_err(|e| format!("cannot read its state: {e}"))?;
        match report {
            Some((Report::Listening { pid }, listeners))
                if started.is_none() && listeners.len() == sockets =>
            {
                started = Some((listeners, pid));
            }
            Some((Report::Failed(why), _)) => return Err(why),
            // Closed by exec, or by the proxy.
            None => return started.ok_or("it ended before it ran".to_string()),
            Some(_) => return Err("its report is wrong".to_string()),
        }
    }
}

/// Copy a snapshot of the MCP server to `copy`. `false`: there is none that may be read. The server can put
/// anything in its place meanwhile, so nothing here follows a link or waits.
fn copy_snapshot(stamp: &str, mut copy: fs::File) -> io::Result<bool> {
    let Some(name) = slot::snapshot_file(stamp) else {
        return Ok(false);
    };
    let root = open_below(None, SERVER_DIR, libc::O_DIRECTORY)?;
    let dir = open_below(Some(&root), SNAPSHOT_DIR, libc::O_DIRECTORY)?;
    let file = open_below(Some(&dir), &name, libc::O_NONBLOCK)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_SNAPSHOT {
        return Ok(false);
    }
    io::copy(&mut file.take(MAX_SNAPSHOT), &mut copy)?;
    Ok(true)
}

/// Open `name` in `dir` to read, or an absolute path, unless it is a link.
fn open_below(dir: Option<&fs::File>, name: &str, flags: libc::c_int) -> io::Result<fs::File> {
    let name = std::ffi::CString::new(name)?;
    let dir = dir.map_or(libc::AT_FDCWD, AsRawFd::as_raw_fd);
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | flags;
    // SAFETY: the string is terminated and outlives the call; the result is new.
    unsafe {
        let fd = libc::openat(dir, name.as_ptr(), flags);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fs::File::from_raw_fd(fd))
    }
}

fn dup_high(fd: &OwnedFd) -> io::Result<OwnedFd> {
    // SAFETY: a plain call on an owned descriptor; the result is new.
    unsafe {
        let copy = libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 64);
        if copy < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(copy))
    }
}

/// An empty directory at `dir`. For the browser, the MCP server of the same session may run already
/// and interfere. It could do the same without this, and only to its own session.
fn prepare_dir(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(metadata) if metadata.is_dir() => {
            crate::volumes::empty_dir(dir, Instant::now() + START_WITHIN).map(drop)
        }
        Ok(_) => {
            fs::remove_file(dir)?;
            make_dir(dir)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => make_dir(dir),
        Err(e) => Err(e),
    }
}

fn make_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(dir)
}

/// Write a new file below `dir`, and the directories to it.
fn write_file(dir: &Path, file: &SlotFile) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let path = Path::new(&file.path);
    if path.as_os_str().is_empty()
        || !path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a path below its directory",
        ));
    }
    let mut parent = dir.to_path_buf();
    for component in path.parent().into_iter().flat_map(Path::components) {
        parent.push(component);
        match make_dir(&parent) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            result => result?,
        }
    }
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join(path))?
        .write_all(file.content.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_written_below_their_directory_only() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir(&root).unwrap();
        let file = |path: &str| SlotFile {
            path: path.to_string(),
            content: "x".to_string(),
        };
        write_file(&root, &file("a")).unwrap();
        write_file(&root, &file("b/c/d")).unwrap();
        write_file(&root, &file("b/c/e")).unwrap();
        assert_eq!(fs::read_to_string(root.join("b/c/d")).unwrap(), "x");
        // What a session put in the way is not opened: that could wait forever.
        let pipe = std::ffi::CString::new(root.join("pipe").to_str().unwrap()).unwrap();
        // SAFETY: the string outlives the call.
        assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
        for path in ["", "/x", "../x", "b/../../x", "a", "a/b", "pipe"] {
            assert!(write_file(&root, &file(path)).is_err(), "{path}");
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
