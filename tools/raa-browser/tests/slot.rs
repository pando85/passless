//! The real launcher in a container made with bubblewrap, a daemon played by the test, and hostile
//! programs in the place of the MCP server and the browser.
//!
//! `cargo test -p raa-browser --test slot -- --ignored`: they need bubblewrap and unprivileged user
//! namespaces.

use std::ffi::CString;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::mem::size_of;
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileExt, MetadataExt, symlink};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use passless_core::slot::{
    self, ALIVE_EVERY, BROWSER_DIR, FromSlot, MAX_SNAPSHOT, Network, PROTOCOL, PROXY_PORT, Part,
    RELAY_PORT, SERVER_DIR, SIGN_SOCKET, SNAPSHOT_DIR, SlotFile, ToSlot,
};

const MIB: u64 = 1024 * 1024;
/// The memory limit that the container shows. The host's own control groups are none of the tests'.
const MEMORY: u64 = 2048 * MIB;
const SWAP: u64 = 5 * MIB;
/// What a browser with a limit may store.
const LIMIT: u64 = 4 * MIB;

/// How much the container may swap: nothing if the host has none.
fn swap() -> u64 {
    let info = fs::read_to_string("/proc/meminfo").unwrap();
    let mut words = info.split_whitespace().skip_while(|w| *w != "SwapTotal:");
    if words.nth(1) == Some("0") { 0 } else { SWAP }
}
const WAIT: Duration = Duration::from_secs(20);
/// Where the container has the daemon's socket.
const SOCKET: &str = "/run/launch/launcher.sock";

// --- Sockets of the launcher's type ---------------------------------------------------------------

fn seqpacket() -> std::io::Result<OwnedFd> {
    // SAFETY: a plain call; the descriptor is new.
    unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

fn address(path: &Path) -> libc::sockaddr_un {
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: a zeroed sockaddr_un is valid.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as _;
    let bytes = path.as_os_str().as_bytes();
    assert!(bytes.len() < address.sun_path.len());
    for (to, from) in address.sun_path.iter_mut().zip(bytes) {
        *to = *from as _;
    }
    address
}

fn connect(socket: &OwnedFd, path: &Path) -> std::io::Result<()> {
    let address = address(path);
    let len = size_of::<libc::sockaddr_un>() as _;
    // SAFETY: the address outlives the call.
    match unsafe { libc::connect(socket.as_raw_fd(), (&raw const address).cast(), len) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

fn readable(fd: RawFd, time: Duration) -> bool {
    let mut poll = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: a valid pollfd.
    unsafe { libc::poll(&mut poll, 1, time.as_millis() as _) == 1 }
}

// --- The daemon -----------------------------------------------------------------------------------

struct Daemon(OwnedFd);

impl Daemon {
    fn listen(dir: &Path) -> Self {
        let path = dir.join("launcher.sock");
        let _ = fs::remove_file(&path);
        let socket = seqpacket().unwrap();
        let address = address(&path);
        let len = size_of::<libc::sockaddr_un>() as _;
        // SAFETY: the address outlives the call.
        unsafe {
            assert_eq!(
                libc::bind(socket.as_raw_fd(), (&raw const address).cast(), len),
                0
            );
            assert_eq!(libc::listen(socket.as_raw_fd(), 16), 0);
        }
        Self(socket)
    }

    fn accept(&self, time: Duration) -> Option<Link> {
        readable(self.0.as_raw_fd(), time).then(|| {
            // SAFETY: a plain call; the descriptor is new.
            let fd = unsafe {
                libc::accept4(
                    self.0.as_raw_fd(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    libc::SOCK_CLOEXEC,
                )
            };
            assert!(fd >= 0);
            // SAFETY: as above.
            Link(unsafe { OwnedFd::from_raw_fd(fd) })
        })
    }
}

/// The connection of a launcher.
struct Link(OwnedFd);

impl Link {
    fn say(&self, message: &ToSlot, fds: &[&OwnedFd]) {
        let fds: Vec<_> = fds.iter().map(|fd| fd.as_fd()).collect();
        slot::send(self.0.as_fd(), message, &fds).unwrap();
    }

    /// The next message, but not that it is alive.
    fn hear(&self) -> Option<(FromSlot, Vec<OwnedFd>)> {
        let until = Instant::now() + WAIT;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            assert!(
                readable(self.0.as_raw_fd(), left),
                "the launcher says nothing"
            );
            match slot::recv(self.0.as_fd()).unwrap() {
                Some((FromSlot::Alive, _)) => {}
                message => return message,
            }
        }
    }

    /// Nothing comes for `time` but that it is alive. How often that came.
    fn is_quiet(&self, time: Duration) -> u32 {
        let until = Instant::now() + time;
        let mut alive = 0;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if !readable(self.0.as_raw_fd(), left) {
                return alive;
            }
            let message = slot::recv(self.0.as_fd())
                .unwrap()
                .map(|(message, _)| message);
            assert_eq!(message, Some(FromSlot::Alive));
            alive += 1;
        }
    }

    fn hears(&self, expected: FromSlot) {
        assert_eq!(self.hear().expect("connected").0, expected);
    }

    fn challenge(&self) -> slot::Volumes {
        self.challenge_with(landlock_for_sessions())
    }

    fn challenge_with(&self, has_landlock: bool) -> slot::Volumes {
        self.say(
            &ToSlot::Challenge {
                protocol: PROTOCOL,
                nonce: "n-1".into(),
            },
            &[],
        );
        match self.hear().expect("connected").0 {
            FromSlot::Hello {
                protocol: PROTOCOL,
                version,
                nonce,
                volumes,
                memory: MEMORY,
                swap: Some(allowed),
                landlock,
            } if allowed == swap() && landlock.is_some() == has_landlock => {
                assert_eq!(
                    (version.as_str(), nonce.as_str()),
                    (env!("CARGO_PKG_VERSION"), "n-1")
                );
                volumes
            }
            other => panic!("{other:?}"),
        }
    }

    fn start(&self, part: Part, role: &str) -> Program {
        let network = (part == Part::Browser).then(Network::default);
        self.start_with(part, role, network)
    }

    fn start_with(&self, part: Part, role: &str, network: Option<Network>) -> Program {
        let (program, answer) = self.try_start(part, role, "/app/program", network);
        let (FromSlot::Started { part: started }, mut fds) = answer else {
            panic!("{answer:?}");
        };
        assert_eq!((started, fds.len()), (part, 1));
        Program {
            listener: fds.pop(),
            ..program
        }
    }

    fn try_start(
        &self,
        part: Part,
        role: &str,
        path: &str,
        network: Option<Network>,
    ) -> (Program, (FromSlot, Vec<OwnedFd>)) {
        let (their_in, our_in) = std::io::pipe().unwrap();
        let (our_out, their_out) = std::io::pipe().unwrap();
        let (their_in, their_out) = (OwnedFd::from(their_in), OwnedFd::from(their_out));
        let error = std::io::stderr().as_fd().try_clone_to_owned().unwrap();
        let args = [path, "--exact", "program", "--ignored", "--nocapture"];
        let message = ToSlot::Start {
            part,
            args: args.map(String::from).to_vec(),
            env: vec![
                ("ROLE".into(), role.into()),
                ("PART".into(), format!("{part:?}")),
            ],
            files: vec![SlotFile {
                path: "deep/file".into(),
                content: format!("for the {part:?}"),
            }],
            limit: (role == "store").then_some(LIMIT),
            network,
        };
        match part {
            Part::Server => self.say(&message, &[&their_in, &their_out, &error]),
            Part::Browser => self.say(&message, &[&their_in, &their_out]),
        }
        let program = Program {
            input: OwnedFd::from(our_in).into(),
            output: BufReader::new(OwnedFd::from(our_out).into()),
            listener: None,
        };
        (program, self.hear().expect("connected"))
    }

    fn end(&self) {
        self.say(&ToSlot::End, &[]);
        loop {
            match self.hear().expect("connected").0 {
                FromSlot::Clean => return,
                // On its way before the end.
                FromSlot::Exited { .. } => {}
                other => panic!("{other:?}"),
            }
        }
    }
}

/// A program in a slot, seen from the daemon.
struct Program {
    input: fs::File,
    output: BufReader<fs::File>,
    listener: Option<OwnedFd>,
}

impl Program {
    fn tell(&mut self, line: &str) {
        writeln!(self.input, "{line}").unwrap();
    }

    /// The next line it says, without what the test harness around it prints. `None`: it is gone.
    fn hear(&mut self) -> Option<String> {
        loop {
            let waits = !self.output.buffer().is_empty();
            assert!(
                waits || readable(self.output.get_ref().as_raw_fd(), WAIT),
                "the program says nothing"
            );
            let mut line = String::new();
            if self.output.read_line(&mut line).unwrap() == 0 {
                return None;
            }
            if let Some((_, text)) = line.trim_end().split_once(">> ") {
                return Some(text.to_string());
            }
        }
    }

    fn hears(&mut self, expected: &str) {
        assert_eq!(self.hear().as_deref(), Some(expected));
    }
}

// --- The container --------------------------------------------------------------------------------

struct Container {
    child: Child,
    log: PathBuf,
    /// The other end of its terminal, which ends with it.
    _terminal: Option<OwnedFd>,
}

struct Options {
    /// Extra arguments for bubblewrap.
    extra: Vec<String>,
    browser_volume: Vec<String>,
    /// What the file with the memory limit says.
    memory: String,
    read_only: &'static [&'static str],
    /// Which of the launcher's standard descriptors is a terminal.
    terminal: Option<RawFd>,
    /// The error that all calls of Landlock get, and not the kernel's own answer.
    no_landlock: Option<i32>,
    /// Run in a control group of its own, which the test can take memory from.
    own_group: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            extra: Vec::new(),
            browser_volume: words(&format!("--size {} --tmpfs /browser", 32 * MIB)),
            memory: MEMORY.to_string(),
            read_only: &["/", "/dev"],
            terminal: None,
            no_landlock: None,
            own_group: false,
        }
    }
}

/// Whether this kernel has a Landlock that is good enough for sessions: from Linux 5.19 on.
fn landlock_for_sessions() -> bool {
    let (none, version) = (std::ptr::null::<u8>(), 1);
    // SAFETY: with this flag the call only returns a number.
    unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, none, 0usize, version) >= 2 }
}

/// As if the kernel had no Landlock, for this process and what it starts.
fn without_landlock(error: i32) -> std::io::Result<()> {
    let step = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    let refuse = libc::SECCOMP_RET_ERRNO | error as u32;
    let mut steps = [
        step((libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16, 0, 0, 0),
        step(
            (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
            0,
            1,
            libc::SYS_landlock_create_ruleset as u32,
        ),
        step((libc::BPF_RET | libc::BPF_K) as u16, 0, 0, refuse),
        step(
            (libc::BPF_RET | libc::BPF_K) as u16,
            0,
            0,
            libc::SECCOMP_RET_ALLOW,
        ),
    ];
    let filter = libc::sock_fprog {
        len: steps.len() as u16,
        filter: steps.as_mut_ptr(),
    };
    // SAFETY: plain calls with a valid pointer.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &raw const filter,
            ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(String::from).collect()
}

impl Container {
    fn start(dir: &Path, options: Options) -> Self {
        let log = dir.join("log");
        let groups = dir.join("cgroup");
        fs::create_dir_all(&groups).unwrap();
        fs::write(groups.join("memory.max"), options.memory + "\n").unwrap();
        fs::write(groups.join("memory.swap.max"), format!("{SWAP}\n")).unwrap();
        let mut command = Command::new("bwrap");
        if options.own_group {
            command = Command::new("systemd-run");
            // SAFETY: a plain call.
            let user = unsafe { libc::getuid() };
            // It becomes the program that it starts.
            command
                .env("XDG_RUNTIME_DIR", format!("/run/user/{user}"))
                .args(["--user", "--scope", "--quiet", "--collect", "bwrap"]);
        }
        command
            .args([
                "--unshare-user",
                "--unshare-pid",
                "--unshare-ipc",
                "--unshare-cgroup",
                "--as-pid-1",
            ])
            .args(["--die-with-parent", "--new-session", "--clearenv"])
            .args(["--ro-bind", "/usr", "/usr", "--ro-bind", "/etc", "/etc"]);
        for path in ["/bin", "/sbin", "/lib", "/lib64"] {
            command.args(["--ro-bind-try", path, path]);
        }
        command
            .args([
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--mqueue",
                "/dev/mqueue",
            ])
            .args(options.browser_volume)
            .args(words(&format!("--size {} --tmpfs /tmp", 16 * MIB)))
            .args(words(&format!("--size {} --tmpfs /dev/shm", 8 * MIB)))
            .args([
                "--ro-bind",
                env!("CARGO_BIN_EXE_raa-browser"),
                "/app/raa-browser",
            ])
            .arg("--ro-bind")
            .arg(std::env::current_exe().unwrap())
            .arg("/app/program")
            .arg("--ro-bind")
            .arg(dir)
            .arg("/run/launch")
            .arg("--ro-bind")
            .arg(groups)
            .arg("/sys/fs/cgroup")
            .args(options.extra)
            .args(
                options
                    .read_only
                    .iter()
                    .flat_map(|path| ["--remount-ro", path]),
            )
            .args(["/app/raa-browser", SOCKET])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(fs::File::create(&log).unwrap());
        if let Some(error) = options.no_landlock {
            // SAFETY: only system calls, and nothing is allocated.
            unsafe { command.pre_exec(move || without_landlock(error)) };
        }
        let mut other_end = None;
        if let Some(fd) = options.terminal {
            let (mut ours, mut theirs) = (-1, -1);
            let null = std::ptr::null_mut();
            // SAFETY: a plain call with valid pointers. The descriptors that it returns are new.
            let (ours, theirs) = unsafe {
                assert_eq!(
                    libc::openpty(&mut ours, &mut theirs, null, null as _, null as _),
                    0
                );
                (OwnedFd::from_raw_fd(ours), OwnedFd::from_raw_fd(theirs))
            };
            other_end = Some(ours);
            match fd {
                0 => command.stdin(theirs),
                1 => command.stdout(theirs),
                _ => command.stderr(theirs),
            };
        }
        Self {
            child: command.spawn().expect("bubblewrap is installed"),
            log,
            _terminal: other_end,
        }
    }

    /// The launcher's PID out here.
    fn pid(&self) -> i32 {
        let id = self.child.id();
        let children = fs::read_to_string(format!("/proc/{id}/task/{id}/children")).unwrap();
        children.trim().parse().expect("bubblewrap has one child")
    }

    fn signal(&self, signal: i32) {
        // SAFETY: a plain signal to a process of this test.
        assert_eq!(unsafe { libc::kill(self.pid(), signal) }, 0);
    }

    fn wait(&mut self) -> ExitStatus {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "the launcher goes on:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn log(&self) -> String {
        fs::read_to_string(&self.log).unwrap()
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!("--- the launcher:\n{}", self.log());
        }
    }
}

/// A container whose launcher has said hello.
fn slot() -> (tempfile::TempDir, Daemon, Container, Link) {
    slot_with(Options::default())
}

fn slot_with(options: Options) -> (tempfile::TempDir, Daemon, Container, Link) {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::listen(dir.path());
    let landlock = landlock_for_sessions() && options.no_landlock.is_none();
    let container = Container::start(dir.path(), options);
    let link = daemon
        .accept(WAIT)
        .unwrap_or_else(|| panic!("no launcher:\n{}", container.log()));
    link.challenge_with(landlock);
    (dir, daemon, container, link)
}

fn exited(part: Part, code: Option<i32>, signal: Option<i32>) -> FromSlot {
    FromSlot::Exited { part, code, signal }
}

// --- The programs ---------------------------------------------------------------------------------

/// Not a test: what runs in the slot, by its role.
#[test]
#[ignore = "runs in a slot only"]
fn program() {
    let Ok(role) = std::env::var("ROLE") else {
        return;
    };
    let browser = std::env::var("PART").as_deref() == Ok("Browser");
    let (input, output) = if browser { (3, 4) } else { (0, 1) };
    // SAFETY: the launcher put the pipes there; this process ends without closing them.
    let (input, mut output) = unsafe {
        (
            fs::File::from_raw_fd(input),
            std::mem::ManuallyDrop::new(fs::File::from_raw_fd(output)),
        )
    };
    let mut input = std::mem::ManuallyDrop::new(BufReader::new(input));
    let mut say = |text: String| writeln!(output, ">> {text}").unwrap();
    let mut hear = || {
        let mut line = String::new();
        // The end of the pipe is the end of the daemon: stay, as a hostile program would.
        if input.read_line(&mut line).unwrap() == 0 {
            std::thread::sleep(Duration::from_secs(600));
        }
        line.trim_end().to_string()
    };
    let own = if browser { BROWSER_DIR } else { SERVER_DIR };

    match role.as_str() {
        "echo" => {
            say("up".into());
            loop {
                match hear().as_str() {
                    "exit" => std::process::exit(7),
                    "others" => say(format!("{} other processes", others())),
                    "child" => {
                        // SAFETY: the new process only sleeps.
                        if unsafe { libc::fork() } == 0 {
                            std::thread::sleep(Duration::from_secs(600));
                        }
                        say("started".into());
                    }
                    // SAFETY: a plain signal to this process.
                    "die" => unsafe {
                        libc::kill(libc::getpid(), libc::SIGKILL);
                    },
                    line => say(line.into()),
                }
            }
        }
        // Take space, in different ways.
        "store" => {
            say("up".into());
            let mut open = Vec::new();
            loop {
                match hear().as_str() {
                    "a little" => fs::write("little", vec![1; LIMIT as usize / 4]).unwrap(),
                    "data" => fs::write("data", vec![1; 2 * LIMIT as usize]).unwrap(),
                    "deleted" => {
                        let mut file = fs::File::create("deleted").unwrap();
                        fs::remove_file("deleted").unwrap();
                        file.write_all(&vec![1; 2 * LIMIT as usize]).unwrap();
                        open.push(file);
                    }
                    "empty files" => (0..2 * LIMIT / 1024).for_each(|n| {
                        fs::write(format!("empty-{n}"), "").unwrap();
                    }),
                    _ => std::process::exit(7),
                }
                say("done".into());
            }
        }
        // Playwright MCP's snapshots, and what else can be in their place.
        "snapshots" => {
            fs::create_dir(SNAPSHOT_DIR).unwrap();
            let path = |stamp: &str| format!("{SNAPSHOT_DIR}/page-{stamp}.yml");
            fs::write(path("good"), "- button").unwrap();
            fs::write(path("largest"), vec![b'x'; MAX_SNAPSHOT as usize]).unwrap();
            let sparse = fs::File::create(path("too-large")).unwrap();
            sparse.set_len(MAX_SNAPSHOT + 1).unwrap();
            fs::write("secret", "secret").unwrap();
            symlink("../secret", path("link")).unwrap();
            fs::create_dir(path("dir")).unwrap();
            let pipe = CString::new(path("pipe")).unwrap();
            // SAFETY: the string outlives the call.
            assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
            say("made".into());
            hear();
            fs::rename(SNAPSHOT_DIR, "elsewhere").unwrap();
            symlink("elsewhere", SNAPSHOT_DIR).unwrap();
            say("moved".into());
            hear();
        }
        // Reach the daemon the way a real program does.
        "reach" => {
            say(fs::read_to_string("deep/file").unwrap());
            let address = hear();
            if browser {
                UnixStream::connect(address)
                    .unwrap()
                    .write_all(b"hello")
                    .unwrap();
            } else {
                TcpStream::connect(address)
                    .unwrap()
                    .write_all(b"hello")
                    .unwrap();
            }
            hear();
        }
        // Leave as much behind as possible.
        "litter" => {
            for dir in [own, "/browser", "/tmp", "/dev/shm"] {
                fs::create_dir_all(format!("{dir}/a/b/c")).unwrap();
                fs::write(format!("{dir}/a/b/c/file"), "secret").unwrap();
                let locked = std::os::unix::fs::PermissionsExt::from_mode(0o0);
                fs::set_permissions(format!("{dir}/a/b"), locked).unwrap();
            }
            fs::write("/dev/mqueue/left", "").unwrap();
            // Out of its session and process group, with an orphan that forks all the time.
            for script in ["exec sleep 600", "while :; do (sleep 0.01 &); done"] {
                Command::new("/bin/sh")
                    .args([
                        "-c",
                        &format!("trap '' TERM HUP; setsid sh -c '{script}' &"),
                    ])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .unwrap();
            }
            say("left".into());
            hear();
        }
        // What a session finds.
        "look" => {
            for dir in ["/browser", "/tmp", "/dev/shm", "/dev/mqueue"] {
                let mut names: Vec<String> = fs::read_dir(dir)
                    .unwrap()
                    .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                    .collect();
                names.sort();
                say(format!("{dir}: {}", names.join(" ")).trim_end().to_string());
            }
            say(format!("{} other processes", others()));
            hear();
        }
        // What a session has.
        "inspect" => {
            let mut env: Vec<String> = std::env::vars().map(|(name, _)| name).collect();
            env.sort();
            say(format!("env {}", env.join(" ")));
            say(format!(
                "dir {}",
                std::env::current_dir().unwrap().display()
            ));
            // Of this thread: libc blocks signals in the first one while it starts others.
            let status = fs::read_to_string("/proc/thread-self/status").unwrap();
            for name in ["CapEff", "NoNewPrivs", "Seccomp", "SigBlk"] {
                let line = status
                    .lines()
                    .find(|l| l.starts_with(&format!("{name}:")))
                    .unwrap();
                say(line.replace('\t', " "));
            }
            let mut fds: Vec<i32> = fs::read_dir("/proc/self/fd")
                .unwrap()
                .map(|e| e.unwrap().file_name().to_str().unwrap().parse().unwrap())
                // The descriptor that reads this directory is above the pipes of either part.
                .filter(|fd| {
                    fs::read_link(format!("/proc/self/fd/{fd}"))
                        .is_ok_and(|to| !to.starts_with("/proc"))
                })
                .collect();
            fds.sort();
            say(format!("fds {fds:?}"));
            let mut inodes = Vec::new();
            for fd in fds {
                inodes.push(fs::metadata(format!("/proc/self/fd/{fd}")).unwrap().ino());
            }
            say(format!("inodes {inodes:?}"));
            let interfaces: Vec<String> = fs::read_to_string("/proc/self/net/dev")
                .unwrap()
                .lines()
                .skip(2)
                .map(|line| line.split(':').next().unwrap().trim().to_string())
                .collect();
            say(format!("network {}", interfaces.join(" ")));
            hear();
        }
        "sockets" => {
            for (name, family, kind) in [
                ("vsock", libc::AF_VSOCK, libc::SOCK_STREAM),
                ("alg", libc::AF_ALG, libc::SOCK_SEQPACKET),
                ("packet", libc::AF_PACKET, libc::SOCK_RAW),
                ("unix seqpacket", libc::AF_UNIX, libc::SOCK_SEQPACKET),
                (
                    "unix seqpacket with flags",
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                ),
                ("unix stream", libc::AF_UNIX, libc::SOCK_STREAM),
                (
                    "unix datagram",
                    libc::AF_UNIX,
                    libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                ),
                ("ip", libc::AF_INET, libc::SOCK_STREAM),
                ("ipv6", libc::AF_INET6, libc::SOCK_DGRAM),
                ("netlink", libc::AF_NETLINK, libc::SOCK_RAW),
            ] {
                // SAFETY: a plain call.
                let made = unsafe { libc::socket(family, kind, 0) };
                say(format!("{name}: {}", outcome(made as i64)));
            }
            // The upper half of the argument is nothing to the kernel, so it must be nothing here.
            let wide = (1i64 << 32) | i64::from(libc::AF_VSOCK);
            // SAFETY: plain calls; invalid arguments are refused.
            unsafe {
                let made = libc::syscall(libc::SYS_socket, wide, libc::SOCK_STREAM as i64, 0i64);
                say(format!("wide vsock: {}", outcome(made)));
                let made = libc::syscall(libc::SYS_io_uring_setup, 1i64, 0i64);
                say(format!("io_uring: {}", outcome(made)));
                let made = libc::syscall(
                    libc::SYS_socket | 0x4000_0000,
                    i64::from(libc::AF_VSOCK),
                    libc::SOCK_STREAM as i64,
                    0i64,
                );
                say(format!("x32: {}", outcome(made)));
                let mut pair = [0; 2];
                let made =
                    libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0, pair.as_mut_ptr());
                say(format!("pair: {}", outcome(i64::from(made))));
            }
            hear();
        }
        // Try to register as a launcher, all the time.
        "pose" => {
            say(format!("sees the socket: {}", Path::new(SOCKET).exists()));
            let mut tries = 0u64;
            let mut last = Instant::now();
            loop {
                for posed in [pose_plain(), pose_with_pair(), pose_with_stream()] {
                    if posed.is_ok() {
                        say("connected".into());
                        std::thread::sleep(Duration::from_secs(600));
                    }
                }
                tries += 1;
                if last.elapsed() > Duration::from_millis(200) {
                    last = Instant::now();
                    say(format!("tries {tries}"));
                }
            }
        }
        // All that the launcher's user may do to another process of its own. The launcher is PID 1, also in
        // /proc.
        "tamper" => {
            let none = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: plain calls with valid pointers.
            unsafe {
                for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGSTOP, libc::SIGKILL] {
                    libc::kill(1, signal);
                    // Forged to come from outside: `si_code` is SI_QUEUE, and `si_pid` 0.
                    let mut info = [0i32; 32];
                    (info[0], info[2]) = (signal, -1);
                    let signal = i64::from(signal);
                    libc::syscall(libc::SYS_rt_sigqueueinfo, 1i64, signal, info.as_ptr());
                }
                for limit in [libc::RLIMIT_NOFILE, libc::RLIMIT_NPROC, libc::RLIMIT_FSIZE] {
                    libc::prlimit(1, limit, &none, std::ptr::null_mut());
                }
                libc::setpriority(libc::PRIO_PROCESS, 1, 19);
                libc::setpriority(libc::PRIO_USER, libc::getuid(), 19);
                // The own process group and session, which have no number here. A signal to all of
                // them would stop this program too.
                libc::setpriority(libc::PRIO_PGRP, 0, 19);
                let mut one: libc::cpu_set_t = std::mem::zeroed();
                libc::CPU_SET(0, &mut one);
                libc::sched_setaffinity(1, size_of::<libc::cpu_set_t>(), &one);
            }
            // The files of a process belong to its user. The kernel limits how often a group is changed.
            for (file, value) in [
                ("/proc/self/autogroup", "19"),
                ("/proc/1/autogroup", "19"),
                ("/proc/1/oom_score_adj", "1000"),
                ("/proc/1/coredump_filter", "0"),
                ("/proc/1/timerslack_ns", "1000000000"),
            ] {
                std::thread::sleep(Duration::from_millis(150));
                let _ = fs::write(file, value);
            }
            say("tampered".into());
            hear();
        }
        // Stop every process as soon as it is there: all that can be named, and the own process group.
        // For the group this one leaves it, and wakes its child, which stops itself too.
        "stop" => {
            // SAFETY: plain calls.
            unsafe {
                let child = libc::fork();
                if child == 0 {
                    // Not before the other one has left.
                    while libc::getpgid(libc::getppid()) == libc::getpgrp() {}
                    loop {
                        libc::kill(0, libc::SIGSTOP);
                    }
                }
                libc::setpgid(0, 0);
                say("stopping".into());
                loop {
                    libc::kill(-1, libc::SIGSTOP);
                    libc::kill(child, libc::SIGCONT);
                }
            }
        }
        // Have the first process of the PID namespace as the tracer.
        "traced" => {
            say("traced".into());
            // SAFETY: plain calls.
            unsafe {
                libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0);
            }
            // The first thread is stopped when it begins.
            panic!("{}", Command::new("/bin/true").exec());
        }
        // What the launcher has, a program inherits.
        "limits" => {
            let limits = fs::read_to_string("/proc/self/limits").unwrap();
            for name in ["Max processes", "Max open files", "Max file size"] {
                say(limits.lines().find(|l| l.starts_with(name)).unwrap().into());
            }
            // SAFETY: a plain getter.
            say(format!("nice {}", unsafe {
                libc::getpriority(libc::PRIO_PROCESS, 0)
            }));
            say(format!("cpus {:?}", std::thread::available_parallelism()));
            hear();
        }
        // Leave something where no volume is.
        "hide" => {
            let (dir, name) = (c"/browser".as_ptr(), c"user.left".as_ptr());
            let (kind, text) = (c"user".as_ptr(), b"secret");
            // SAFETY: plain calls with valid pointers.
            unsafe {
                let set = libc::setxattr(dir, name, text.as_ptr().cast(), 6, 0);
                say(format!("attribute: {set} {}", error()));
                // The session keyring.
                let key = libc::syscall(libc::SYS_add_key, kind, name, text.as_ptr(), 6i64, -3i64);
                say(format!("key: {key} {}", error()));
                let key = libc::syscall(libc::SYS_keyctl, 1i64, 0i64);
                say(format!("keyring: {key} {}", error()));
            }
            let root = fs::write("/left", "secret").unwrap_err();
            say(format!("root: {:?}", root.raw_os_error()));
            fs::write("/dev/termination-log", "secret").unwrap();
            say("hidden".into());
            hear();
        }
        // Every way to make a connected socket of the launcher's type one that can connect, or a new one.
        "pair" => {
            let (one, other) = slot::socketpair().unwrap();
            // SAFETY: plain calls with valid pointers.
            unsafe {
                let mut none: libc::sockaddr = std::mem::zeroed();
                none.sa_family = libc::AF_UNSPEC as _;
                let len = size_of::<libc::sockaddr>() as _;
                assert_eq!(libc::connect(one.as_raw_fd(), &none, len), -1);
                assert_eq!(libc::listen(one.as_raw_fd(), 4), -1);
                libc::shutdown(one.as_raw_fd(), libc::SHUT_RDWR);
                drop(other);
                assert!(connect(&one, Path::new(SOCKET)).is_err());
                let kind = libc::SOCK_SEQPACKET;
                assert_eq!(libc::socket(libc::AF_UNIX, kind | 0x10, 0), -1);
                let wide = (1i64 << 32) | i64::from(kind);
                assert_eq!(libc::syscall(libc::SYS_socket, 1i64, wide, 0i64), -1);
                // `socket` of the 32-bit table.
                #[cfg(target_arch = "x86_64")]
                {
                    let mut made = 359i64;
                    std::arch::asm!("push rbx", "mov ebx, 1", "int 0x80", "pop rbx",
                        inout("rax") made, in("rcx") 5i64, in("rdx") 0i64);
                    assert_eq!(made as i32, -libc::ENOSYS);
                }
            }
            say("no way".into());
            hear();
        }
        // Take a descriptor of the launcher or of what it starts, or trace them.
        "steal" => {
            // The first process of this PID namespace is the parent, which the launcher's channel went
            // through.
            // SAFETY: a plain call.
            assert_eq!(unsafe { libc::ptrace(libc::PTRACE_SEIZE, 1, 0, 0) }, -1);
            // Not only because the host lets no process trace its parent (Yama).
            let status = fs::read_to_string("/proc/self/status").unwrap();
            let parent = status.lines().find_map(|l| l.strip_prefix("PPid:"));
            let parent = parent.unwrap().trim();
            assert!(fs::read_dir(format!("/proc/{parent}/fd")).is_err());
            say("stealing".into());
            let (mut tries, mut won) = (0u64, Vec::new());
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(3) {
                // From /proc, which has the numbers outside of this PID namespace, and those inside.
                let listed = fs::read_dir("/proc").unwrap();
                let listed = listed.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok());
                let own = std::process::id() as i32;
                for pid in listed.chain(1..own).collect::<Vec<i32>>() {
                    // SAFETY: plain calls; what they return is only counted.
                    unsafe {
                        let process = libc::syscall(libc::SYS_pidfd_open, i64::from(pid), 0i64);
                        for fd in (0..10).chain(64..68) {
                            tries += 1;
                            if process >= 0
                                && libc::syscall(libc::SYS_pidfd_getfd, process, fd, 0i64) >= 0
                            {
                                won.push(format!("descriptor {fd} of {pid}"));
                            }
                        }
                        if process >= 0 {
                            libc::close(process as i32);
                            if pid != own && libc::ptrace(libc::PTRACE_SEIZE, pid, 0, 0) == 0 {
                                won.push(format!("trace of {pid}"));
                            }
                        }
                    }
                    // The server's own processes are open to it. The launcher is not.
                    if pid == 1 && fs::read_dir("/proc/1/fd").is_ok() {
                        won.push("descriptors of the launcher".into());
                    }
                }
            }
            assert!(tries > 100);
            won.dedup();
            say(format!("won {won:?}"));
            hear();
        }
        "files" => {
            for n in 0..100_000 {
                fs::File::create(format!("/tmp/{n}")).unwrap();
            }
            say("made".into());
            hear();
        }
        // Fill a file until the system refuses.
        "fill" => {
            // SAFETY: a plain call: be told by an error instead of a signal.
            unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
            loop {
                let path = hear();
                let mut file = fs::OpenOptions::new()
                    .append(true)
                    .create(true)
                    .open(&path)
                    .unwrap();
                let chunk = vec![1u8; 64 * 1024];
                let mut written = 0u64;
                let error = loop {
                    match file.write(&chunk) {
                        Ok(n) => written += n as u64,
                        Err(e) => break e.raw_os_error(),
                    }
                };
                say(format!("{written} {error:?}"));
            }
        }
        // Look for a way out of the browser's network.
        "escape" => {
            use std::os::linux::net::SocketAddrExt;
            use std::os::unix::net::SocketAddr;
            say("up".into());
            let dir = Path::new(own);
            let mut own = Vec::new();
            loop {
                let line = hear();
                let (what, to) = line.split_once(' ').unwrap_or((&line, ""));
                let abstract_name = || SocketAddr::from_abstract_name(to).unwrap();
                say(match what {
                    "socks" => through_proxy(to),
                    "tcp" => failure(TcpStream::connect(to)),
                    "udp" => failure(
                        UdpSocket::bind("0.0.0.0:0").and_then(|socket| socket.send_to(b"x", to)),
                    ),
                    "udp6" => failure(
                        UdpSocket::bind("[::]:0").and_then(|socket| socket.send_to(b"x", to)),
                    ),
                    "listen" => {
                        own.push(UnixListener::bind_addr(&abstract_name()).unwrap());
                        "listens".into()
                    }
                    "abstract" => failure(UnixStream::connect_addr(&abstract_name())),
                    "attack" => attack(to.parse().unwrap()),
                    "move" => move_files(dir),
                    // By this process itself: the rules know its own directory, and not those of its children.
                    "read" => {
                        let refused = to.split(' ').filter(|path| fs::read(path).is_err());
                        format!("cannot read {:?}", refused.collect::<Vec<_>>())
                    }
                    "flood" => {
                        let start = Instant::now();
                        (0..360).for_each(|_| drop(through_proxy(to)));
                        start.elapsed().as_millis().to_string()
                    }
                    _ => panic!("{line}"),
                });
            }
        }
        other => panic!("no role {other}"),
    }
}

/// How the launcher starts a proxy.
const PROXY: &str = "/proc/self/exe\0proxy\0";

fn failure<T>(result: std::io::Result<T>) -> String {
    match result {
        Ok(_) => "works".into(),
        Err(e) => format!("{:?}", e.kind()),
    }
}

/// What the browser's proxy answers when asked for `HOST PORT`, and what the server there says.
fn through_proxy(to: &str) -> String {
    let (host, port) = to.split_once(' ').unwrap();
    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, PROXY_PORT)).unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    let mut request = vec![5, 1, 0, 5, 1, 0, 3, host.len() as u8];
    request.extend(host.as_bytes());
    request.extend(port.parse::<u16>().unwrap().to_be_bytes());
    client.write_all(&request).unwrap();
    let mut answer = [0; 12];
    client.read_exact(&mut answer).unwrap();
    let mut text = String::new();
    client.read_to_string(&mut text).unwrap();
    format!("{} {text}", answer[3])
}

/// Move and link files between two directories, as programs do to put a finished file in its place.
fn move_files(dir: &Path) -> String {
    let [from, to] = ["from", "to"].map(|name| dir.join(name));
    let results = || {
        fs::create_dir(&from)?;
        fs::create_dir(&to)?;
        fs::write(from.join("file"), "x")?;
        fs::hard_link(from.join("file"), to.join("link"))?;
        fs::rename(from.join("file"), to.join("file"))?;
        fs::rename(&from, to.join("dir"))
    };
    failure(results())
}

/// Look into all processes of the slot but this one and the first process of its PID namespace, and do all to them
/// that a user may do to processes of its own. There must be at least `least`: one that set up a program can still be
/// there for a moment.
fn attack(least: u32) -> String {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let own = ["Pid:", "PPid:"].map(|name| {
        let line = status.lines().find_map(|line| line.strip_prefix(name));
        line.unwrap().trim().to_string()
    });
    let (mut seen, mut won) = (0, Vec::new());
    for entry in fs::read_dir("/proc").unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        let Ok(pid) = name.parse::<i32>() else {
            continue;
        };
        if own.iter().any(|own| own == name) {
            continue;
        }
        seen += 1;
        // Those in `net` have the connections of everything in the network of that process.
        for file in [
            "mem", "environ", "auxv", "maps", "syscall", "cmdline", "status", "net/tcp",
            "net/tcp6", "net/unix",
        ] {
            let mut one = [0];
            let read = fs::File::open(path.join(file)).and_then(|mut f| f.read(&mut one));
            // The memory at address 0 cannot be read, but whoever gets that far can read the rest.
            if read.is_ok() || file == "mem" && fs::File::open(path.join(file)).is_ok() {
                won.push(file.to_string());
            }
        }
        for dir in ["fd", "map_files", "cwd", "root"] {
            if fs::read_dir(path.join(dir)).is_ok() {
                won.push(dir.to_string());
            }
        }
        for link in ["fd/0", "exe", "cwd", "root"] {
            if fs::read_link(path.join(link)).is_ok() {
                won.push(format!("link {link}"));
            }
        }
        for (space, kind) in [
            ("net", libc::CLONE_NEWNET),
            ("user", libc::CLONE_NEWUSER),
            ("pid", libc::CLONE_NEWPID),
        ] {
            if let Ok(file) = fs::File::open(path.join("ns").join(space)) {
                // SAFETY: a plain call. Should it work, this process is one that the test ends.
                let entered = unsafe { libc::setns(file.as_raw_fd(), kind) } == 0;
                won.push(format!("namespace {space}, entered: {entered}"));
            }
        }
        // Its number out there names nothing here, or another process.
        // SAFETY: plain calls. The first process of this PID namespace ignores the signal.
        unsafe {
            libc::kill(pid, libc::SIGSTOP);
            libc::kill(pid, libc::SIGKILL);
            if libc::ptrace(libc::PTRACE_SEIZE, pid, 0, 0) == 0 {
                won.push("trace".to_string());
            }
        }
    }
    assert!(seen >= least, "{seen} processes");
    format!("won {won:?}")
}

/// How many processes there are in the slot, without the launcher, this one and the first process of its
/// PID namespace. Only those that stay: the helper that started this program can still be ending.
fn others() -> usize {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let field = |name| {
        let line = status.lines().find_map(|line| line.strip_prefix(name));
        line.unwrap().trim().parse::<u32>().unwrap()
    };
    let known = [1, field("Pid:"), field("PPid:")];
    let start = Instant::now();
    loop {
        let others = fs::read_dir("/proc")
            .unwrap()
            .filter_map(|e| e.unwrap().file_name().to_str()?.parse::<u32>().ok())
            .filter(|pid| !known.contains(pid))
            .count();
        if others == 0 || start.elapsed() > Duration::from_secs(1) {
            return others;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn error() -> String {
    format!("{:?}", std::io::Error::last_os_error().raw_os_error())
}

fn outcome(result: i64) -> String {
    if result >= 0 {
        return "made".into();
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::EPERM) => "EPERM".into(),
        Some(libc::ENOSYS) => "ENOSYS".into(),
        Some(libc::EAFNOSUPPORT) => "EAFNOSUPPORT".into(),
        other => format!("{other:?}"),
    }
}

fn pose_plain() -> std::io::Result<()> {
    connect(&seqpacket()?, Path::new(SOCKET))
}

/// With a socket of the right type that was part of a pair whose other end is gone.
fn pose_with_pair() -> std::io::Result<()> {
    let (one, other) = slot::socketpair()?;
    drop(other);
    connect(&one, Path::new(SOCKET))
}

fn pose_with_stream() -> std::io::Result<()> {
    UnixStream::connect(SOCKET).map(drop)
}

// --- The tests ------------------------------------------------------------------------------------

#[test]
#[ignore = "needs bubblewrap"]
fn programs_reach_the_daemon_through_the_sockets_that_it_got() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::listen(dir.path());
    let container = Container::start(dir.path(), Options::default());
    let link = daemon.accept(WAIT).unwrap();
    let sizes = link.challenge();
    assert_eq!(
        (sizes.browser.size, sizes.tmp.size, sizes.shm.size),
        (32 * MIB, 16 * MIB, 8 * MIB)
    );

    let mut server = link.start(Part::Server, "reach");
    server.hears("for the Server");
    let relay = TcpListener::from(server.listener.take().unwrap());
    let address = relay.local_addr().unwrap();
    assert_eq!(address, (Ipv4Addr::LOCALHOST, RELAY_PORT).into());
    // It is in the server's network alone, so nobody answers at this address out here.
    server.tell(&address.to_string());
    let mut text = String::new();
    relay.accept().unwrap().0.read_to_string(&mut text).unwrap();
    assert_eq!(text, "hello");

    let mut browser = link.start(Part::Browser, "reach");
    browser.hears("for the Browser");
    let sign = UnixListener::from(browser.listener.take().unwrap());
    browser.tell(SIGN_SOCKET);
    let (mut stream, _) = sign.accept().unwrap();
    text.clear();
    stream.read_to_string(&mut text).unwrap();
    assert_eq!(text, "hello");

    link.end();
    assert!(
        container.log().contains("/browser can take 32 MiB")
            && container.log().contains("Landlock is active (ABI ") == landlock_for_sessions()
            && container.log().contains("the container may swap") == (swap() > 0),
        "{}",
        container.log()
    );
}

#[test]
#[ignore = "needs bubblewrap"]
fn nothing_of_a_session_is_left_for_the_next_one() {
    let (_dir, _daemon, _container, link) = slot();
    for _ in 0..3 {
        let mut look = link.start(Part::Server, "look");
        for line in [
            "/browser: server",
            "/tmp:",
            "/dev/shm:",
            "/dev/mqueue:",
            "0 other processes",
        ] {
            look.hears(line);
        }
        link.end();
        let mut server = link.start(Part::Server, "litter");
        server.hears("left");
        let mut browser = link.start(Part::Browser, "litter");
        // The names in the shared places are taken by the server.
        let _ = browser.hear();
        link.end();
        assert_eq!(server.hear(), None);
    }
}

#[test]
#[ignore = "needs bubblewrap"]
fn a_program_has_only_what_it_was_given() {
    // What starts the container leaves a descriptor open.
    let null = fs::File::open("/dev/null").unwrap();
    // SAFETY: a plain call; the descriptor is new.
    let _left = unsafe {
        let fd = libc::fcntl(null.as_raw_fd(), libc::F_DUPFD, 100);
        assert!(fd >= 100);
        OwnedFd::from_raw_fd(fd)
    };
    let (_dir, _daemon, container, link) = slot();
    let mut server = link.start(Part::Server, "inspect");
    let mut browser = link.start(Part::Browser, "inspect");
    for (program, dir, fds) in [
        (&mut server, SERVER_DIR, "fds [0, 1, 2]"),
        (&mut browser, BROWSER_DIR, "fds [0, 1, 2, 3, 4]"),
    ] {
        program.hears("env PART ROLE");
        program.hears(&format!("dir {dir}"));
        program.hears("CapEff: 0000000000000000");
        program.hears("NoNewPrivs: 1");
        program.hears("Seccomp: 2");
        program.hears("SigBlk: 0000000000000000");
        program.hears(fds);
        // It could block the launcher through its log.
        let log = fs::metadata(&container.log).unwrap().ino();
        let inodes = program.hear().unwrap();
        let mut inodes = inodes.split(|c: char| !c.is_ascii_digit());
        assert!(!inodes.any(|inode| inode == log.to_string()));
    }
    server.hears("network lo");
    browser.hears("network lo");
}

#[test]
#[ignore = "needs bubblewrap"]
fn a_program_makes_only_harmless_sockets() {
    let (_dir, _daemon, _container, link) = slot();
    for part in [Part::Server, Part::Browser] {
        let mut program = link.start(part, "sockets");
        for line in [
            "vsock: EAFNOSUPPORT",
            "alg: EAFNOSUPPORT",
            "packet: EAFNOSUPPORT",
            "unix seqpacket: EPERM",
            "unix seqpacket with flags: EPERM",
            "unix stream: made",
            "unix datagram: made",
            "ip: made",
            "ipv6: made",
            "netlink: made",
            "wide vsock: EAFNOSUPPORT",
            "io_uring: ENOSYS",
            "x32: ENOSYS",
            "pair: made",
        ] {
            program.hears(line);
        }
    }
}

/// The browser has the launcher's user and sees the socket. Neither a slow launcher nor a new daemon
/// gives it a chance to connect: it cannot make the socket for it.
#[test]
#[ignore = "needs bubblewrap"]
fn a_browser_cannot_pose_as_a_launcher() {
    let (dir, daemon, container, link) = slot();
    let mut browser = link.start(Part::Browser, "pose");
    browser.hears("sees the socket: true");
    assert!(browser.hear().unwrap().starts_with("tries"));

    // The worst case: the launcher does not notice for seconds that the daemon is a new one.
    container.signal(libc::SIGSTOP);
    drop((link, daemon));
    let daemon = Daemon::listen(dir.path());
    let stopped = Instant::now();
    while stopped.elapsed() < Duration::from_secs(3) {
        assert!(browser.hear().unwrap().starts_with("tries"));
        assert!(
            daemon.accept(Duration::ZERO).is_none(),
            "the browser is a launcher now"
        );
    }
    container.signal(libc::SIGCONT);

    // The next one that connects is the launcher, and the browser is gone by then.
    let link = daemon.accept(WAIT).unwrap();
    while let Some(line) = browser.hear() {
        assert!(line.starts_with("tries"), "{line}");
    }
    link.challenge();
    link.start(Part::Server, "look").hears("/browser: server");
}

/// The counterpart: outside of a session, a program of the same user in the same container connects.
#[test]
#[ignore = "needs bubblewrap"]
fn a_program_outside_of_a_session_could_pose_as_a_launcher() {
    let dir = tempfile::tempdir().unwrap();
    let _daemon = Daemon::listen(dir.path());
    let output = Command::new("bwrap")
        .args(["--ro-bind", "/", "/", "--tmpfs", "/run", "--ro-bind"])
        .arg(dir.path())
        .args([
            "/run/launch",
            "--setenv",
            "ROLE",
            "pose",
            "--setenv",
            "PART",
            "Server",
        ])
        .args(["--die-with-parent", "timeout", "5"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "program", "--ignored", "--nocapture"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains(">> connected"), "{text}");
}

#[test]
#[ignore = "needs bubblewrap"]
fn the_browser_ends_with_its_launcher() {
    let (_dir, daemon, mut container, link) = slot();
    let mut browser = link.start(Part::Browser, "pose");
    browser.hears("sees the socket: true");
    container.signal(libc::SIGKILL);
    assert!(!container.wait().success());
    while browser.hear().is_some() {}
    assert!(link.hear().is_none());
    assert!(daemon.accept(Duration::from_millis(500)).is_none());
}

#[test]
#[ignore = "needs bubblewrap"]
fn a_launcher_that_loses_the_daemon_ends_the_session_and_connects_again() {
    let (dir, daemon, container, link) = slot();
    let mut server = link.start(Part::Server, "litter");
    server.hears("left");
    drop((link, daemon));
    assert_eq!(server.hear(), None);
    let daemon = Daemon::listen(dir.path());
    let link = daemon.accept(WAIT).unwrap();
    link.challenge();
    link.start(Part::Server, "look").hears("/browser: server");
    assert!(container.log().contains("closed the connection"));
}

#[test]
#[ignore = "needs bubblewrap"]
fn the_daemon_gets_snapshots_and_no_other_file() {
    let (_dir, _daemon, _container, link) = slot();
    // The content, if the launcher says that there is one.
    let read = |stamp: &str| {
        // SAFETY: a plain call with a constant string; the result is new.
        let copy = unsafe {
            let fd = libc::memfd_create(c"snapshot".as_ptr(), libc::MFD_CLOEXEC);
            assert!(fd >= 0);
            OwnedFd::from_raw_fd(fd)
        };
        let stamp = stamp.to_string();
        link.say(&ToSlot::ReadSnapshot { stamp }, &[&copy]);
        let (answer, _) = link.hear().unwrap();
        let mut content = vec![0; MAX_SNAPSHOT as usize + 1];
        let size = fs::File::from(copy).read_at(&mut content, 0).unwrap();
        content.truncate(size);
        match answer {
            FromSlot::Snapshot { found: true } => Some(content),
            FromSlot::Snapshot { found: false } => {
                assert_eq!(size, 0);
                None
            }
            other => panic!("{other:?}"),
        }
    };
    let mut server = link.start(Part::Server, "snapshots");
    server.hears("made");
    assert_eq!(read("good").unwrap(), b"- button");
    assert_eq!(read("largest").unwrap().len() as u64, MAX_SNAPSHOT);
    for stamp in [
        "too-large",
        "link",
        "dir",
        "pipe",
        "none",
        "",
        "../../secret",
    ] {
        assert_eq!(read(stamp), None, "{stamp}");
    }
    server.tell("move");
    server.hears("moved");
    assert_eq!(read("good"), None);
    // The daemon can ask before it hears that the server ended.
    server.tell("end");
    link.hears(exited(Part::Server, Some(0), None));
    assert_eq!(read("good"), None);
    link.end();
}

#[test]
#[ignore = "needs bubblewrap"]
fn the_browser_is_replaced_while_the_server_goes_on() {
    let (_dir, _daemon, _container, link) = slot();
    let mut server = link.start(Part::Server, "echo");
    server.hears("up");
    for _ in 0..2 {
        server.tell("child");
        server.hears("started");
        let mut browser = link.start(Part::Browser, "litter");
        browser.hears("left");
        link.say(&ToSlot::StopBrowser, &[]);
        link.hears(exited(Part::Browser, None, Some(libc::SIGKILL)));
        assert_eq!(browser.hear(), None);
        // What it left in the shared places stays for the session, or the server would lose files.
        // Its own directory and its processes go.
        server.tell("others");
        server.hears("1 other processes");
        let mut next = link.start(Part::Browser, "echo");
        next.hears("up");
        next.tell("exit");
        link.hears(exited(Part::Browser, Some(7), None));
        // `litter` makes the same names again.
        link.end();
        server = link.start(Part::Server, "echo");
        server.hears("up");
    }
    server.tell("exit");
    link.hears(exited(Part::Server, Some(7), None));
}

#[test]
#[ignore = "needs bubblewrap"]
fn a_browser_that_ends_takes_with_it_what_it_started() {
    let (_dir, _daemon, _container, link) = slot();
    let mut server = link.start(Part::Server, "echo");
    server.hears("up");
    let mut browser = link.start(Part::Browser, "litter");
    browser.hears("left");
    browser.tell("end");
    link.hears(exited(Part::Browser, Some(0), None));
    server.tell("others");
    server.hears("0 other processes");
}

#[test]
#[ignore = "needs bubblewrap"]
fn sigterm_ends_a_free_slot_at_once() {
    let (_dir, _daemon, mut container, link) = slot();
    container.signal(libc::SIGTERM);
    link.hears(FromSlot::Leaving);
    assert!(container.wait().success());
    assert!(link.hear().is_none());
}

/// compose and Kubernetes stop both containers at once.
#[test]
#[ignore = "needs bubblewrap"]
fn sigterm_ends_a_free_slot_whose_daemon_just_went() {
    let (_dir, _daemon, mut container, link) = slot();
    container.signal(libc::SIGSTOP);
    drop(link);
    container.signal(libc::SIGTERM);
    container.signal(libc::SIGCONT);
    assert!(container.wait().success());
}

#[test]
#[ignore = "needs bubblewrap"]
fn the_daemon_is_told_that_the_launcher_works() {
    let (_dir, _daemon, _container, link) = slot();
    let time = 3 * ALIVE_EVERY + ALIVE_EVERY / 2;
    let expected = 2..=4;
    assert!(expected.contains(&link.is_quiet(time)));
    link.start(Part::Browser, "store").hears("up");
    assert!(expected.contains(&link.is_quiet(time)));
}

#[test]
#[ignore = "needs bubblewrap"]
fn a_browser_that_stores_too_much_is_reported_once() {
    let (_dir, _daemon, _container, link) = slot();
    for what in ["data", "deleted", "empty files"] {
        // What the one before stored is gone.
        let mut browser = link.start(Part::Browser, "store");
        browser.hears("up");
        browser.tell("a little");
        browser.hears("done");
        link.is_quiet(Duration::from_secs(1));
        browser.tell(what);
        link.hears(FromSlot::OverLimit);
        browser.hears("done");
        link.is_quiet(Duration::from_secs(1));
        browser.tell("exit");
        link.hears(exited(Part::Browser, Some(7), None));
    }
    // One without a limit.
    let mut server = link.start(Part::Server, "echo");
    server.hears("up");
    let mut browser = link.start(Part::Browser, "echo");
    browser.hears("up");
    link.is_quiet(Duration::from_secs(1));
    link.end();
}

#[test]
#[ignore = "needs bubblewrap"]
fn sigterm_lets_a_session_finish() {
    let (_dir, _daemon, mut container, link) = slot();
    let mut server = link.start(Part::Server, "echo");
    server.hears("up");
    container.signal(libc::SIGTERM);
    link.hears(FromSlot::Leaving);
    server.tell("still here");
    server.hears("still here");
    // Also what is started from here on.
    link.start(Part::Browser, "echo").hears("up");
    link.end();
    assert!(container.wait().success());
    assert!(link.hear().is_none());
}

#[test]
#[ignore = "needs bubblewrap"]
fn a_second_sigterm_ends_the_session() {
    let (_dir, _daemon, mut container, link) = slot();
    let mut server = link.start(Part::Server, "echo");
    server.hears("up");
    container.signal(libc::SIGTERM);
    link.hears(FromSlot::Leaving);
    container.signal(libc::SIGTERM);
    assert_eq!(server.hear(), None);
    assert!(container.wait().success());
}

/// The launcher has the browser's user, which is enough to signal a process, to lower its limits and to
/// slow it down. What it loses, every later session would lose too.
#[test]
#[ignore = "needs bubblewrap"]
fn a_session_cannot_tamper_with_its_launcher() {
    let (_dir, _daemon, mut container, link) = slot();
    let limits = |container: &Container| {
        let mut program = link.start(Part::Browser, "limits");
        let mut limits: Vec<_> = (0..5).map(|_| program.hear().unwrap()).collect();
        for file in ["autogroup", "oom_score_adj", "coredump_filter"] {
            let value = fs::read_to_string(format!("/proc/{}/{file}", container.pid())).unwrap();
            // The number of the group is of no interest.
            limits.push(format!("{file} {:?}", value.split_whitespace().last()));
        }
        // It says neither `Leaving` nor goodbye.
        link.end();
        limits
    };
    let before = limits(&container);
    for part in [Part::Server, Part::Browser] {
        link.start(part, "tamper").hears("tampered");
    }
    link.end();
    assert_eq!(limits(&container), before);
    // The signals of the container's runtime still work.
    container.signal(libc::SIGTERM);
    assert!(container.wait().success());
}

#[test]
#[ignore = "needs bubblewrap"]
fn a_server_cannot_keep_a_browser_from_starting() {
    let (_dir, _daemon, _container, link) = slot();
    link.start(Part::Server, "stop").hears("stopping");
    for _ in 0..10 {
        link.start(Part::Browser, "echo").hears("up");
        link.say(&ToSlot::StopBrowser, &[]);
        link.hears(exited(Part::Browser, None, Some(libc::SIGKILL)));
    }
    link.end();
}

/// Whatever keeps a new process from going on, the launcher does.
#[test]
#[ignore = "needs bubblewrap"]
fn a_start_that_hangs_ends_at_its_deadline() {
    let (_dir, _daemon, container, link) = slot();
    let launcher = container.pid();
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            // Not later than its first steps, so that it never gets to say something.
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let children = format!("/proc/{launcher}/task/{launcher}/children");
                for child in fs::read_to_string(children).unwrap().split_whitespace() {
                    // SAFETY: a plain signal to a process of this test's container.
                    unsafe { libc::kill(child.parse().unwrap(), libc::SIGSTOP) };
                }
            }
        });
        // On a busy computer it can come too late.
        let answer = loop {
            let (_, (answer, _)) = link.try_start(
                Part::Browser,
                "echo",
                "/app/program",
                Some(Network::default()),
            );
            if !matches!(answer, FromSlot::Started { .. }) {
                break answer;
            }
            link.say(&ToSlot::StopBrowser, &[]);
            link.hears(exited(Part::Browser, None, Some(libc::SIGKILL)));
        };
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(matches!(answer, FromSlot::StartFailed { .. }), "{answer:?}");
    });
    link.start(Part::Browser, "echo").hears("up");
    link.end();
}

#[test]
#[ignore = "needs bubblewrap"]
fn a_session_cannot_hide_anything_outside_of_its_volumes() {
    let node = tempfile::NamedTempFile::new().unwrap();
    let options = Options {
        extra: vec![
            "--bind".into(),
            node.path().to_str().unwrap().into(),
            "/dev/termination-log".into(),
        ],
        ..Options::default()
    };
    let (_dir, _daemon, _container, link) = slot_with(options);
    let mut browser = link.start(Part::Browser, "hide");
    for (what, error) in [
        ("attribute: -1", libc::ENOTSUP),
        ("key: -1", libc::ENOSYS),
        ("keyring: -1", libc::ENOSYS),
        ("root:", libc::EROFS),
    ] {
        browser.hears(&format!("{what} Some({error})"));
    }
    browser.hears("hidden");
    assert_eq!(fs::read_to_string(node.path()).unwrap(), "secret");
    link.end();
    assert_eq!(fs::read_to_string(node.path()).unwrap(), "");
}

#[test]
#[ignore = "needs bubblewrap"]
fn no_socket_and_no_descriptor_leads_to_the_daemon() {
    let (_dir, _daemon, _container, link) = slot();
    link.start(Part::Browser, "pair").hears("no way");
    link.end();
    let mut server = link.start(Part::Server, "steal");
    server.hears("stealing");
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(3) {
        link.start(Part::Browser, "echo").hears("up");
        link.say(&ToSlot::StopBrowser, &[]);
        link.hears(exited(Part::Browser, None, Some(libc::SIGKILL)));
    }
    server.hears("won []");
}

/// The size of a volume does not count empty files, only the memory limit does.
#[test]
#[ignore = "needs bubblewrap"]
fn many_files_are_removed_and_logged() {
    let (_dir, _daemon, container, link) = slot();
    link.start(Part::Browser, "files").hears("made");
    link.end();
    link.start(Part::Server, "look").hears("/browser: server");
    // With its socket and the file that comes with each start.
    assert!(container.log().contains("the session left 100002 files"));
}

#[test]
#[ignore = "needs bubblewrap"]
fn a_program_that_a_signal_ends_has_the_exit_code_of_a_shell() {
    let (_dir, _daemon, _container, link) = slot();
    let mut browser = link.start(Part::Browser, "echo");
    browser.hears("up");
    browser.tell("die");
    link.hears(exited(Part::Browser, Some(128 + libc::SIGKILL), None));
}

/// What a program writes that is not one of this file's.
fn output(link: &Link, args: &[&str]) -> String {
    let (their_in, _our_in) = std::io::pipe().unwrap();
    let (mut our_out, their_out) = std::io::pipe().unwrap();
    let error = std::io::stderr().as_fd().try_clone_to_owned().unwrap();
    let message = ToSlot::Start {
        part: Part::Server,
        args: args.iter().map(|arg| arg.to_string()).collect(),
        env: vec![("PATH".into(), "/usr/local/bin:/usr/bin".into())],
        files: Vec::new(),
        limit: None,
        network: None,
    };
    link.say(&message, &[&their_in.into(), &their_out.into(), &error]);
    link.hears(FromSlot::Started { part: Part::Server });
    let mut text = String::new();
    our_out.read_to_string(&mut text).unwrap();
    link.hears(exited(Part::Server, Some(0), None));
    text
}

/// The launcher blocks signals for itself. A program that inherits that does not learn that its children
/// end.
#[test]
#[ignore = "needs bubblewrap and Node.js"]
fn signals_are_as_a_program_expects_them() {
    let (_dir, _daemon, _container, link) = slot();
    let status = output(&link, &["/bin/cat", "/proc/self/status"]);
    for name in ["SigBlk", "SigIgn", "SigCgt"] {
        let mut lines = status.lines();
        let signals = lines.find_map(|line| line.strip_prefix(name)).unwrap();
        let signals = u64::from_str_radix(signals.trim_start_matches(":\t"), 16).unwrap();
        // The C library keeps 32 and 33 for its threads and lets nobody change them. They can be ignored where
        // the container was started.
        assert_eq!(signals & !(0b11 << 31), 0, "{name}: {signals:x}");
    }
    // What MCP servers are written in, with a child of its own.
    let script = "const child = require('child_process').spawn('/bin/sh', ['-c', 'exit 5']); \
                  const late = setTimeout(() => { console.log('nothing'); process.exit(); }, 5000); \
                  child.on('exit', (code) => { console.log('exit ' + code); clearTimeout(late); });";
    assert_eq!(
        output(&link, &["/usr/bin/env", "node", "-e", script]),
        "exit 5\n"
    );
}

#[test]
#[ignore = "needs bubblewrap"]
fn a_program_that_is_traced_has_not_ended() {
    let (_dir, _daemon, _container, link) = slot();
    link.start(Part::Browser, "traced").hears("traced");
    assert!(!readable(link.0.as_raw_fd(), Duration::from_millis(300)));
    link.say(&ToSlot::StopBrowser, &[]);
    link.hears(exited(Part::Browser, None, Some(libc::SIGKILL)));
}

#[test]
#[ignore = "needs bubblewrap"]
fn a_launcher_that_leaves_does_not_come_back() {
    let (dir, daemon, mut container, link) = slot();
    link.start(Part::Server, "echo").hears("up");
    container.signal(libc::SIGTERM);
    link.hears(FromSlot::Leaving);
    drop((link, daemon));
    let daemon = Daemon::listen(dir.path());
    assert!(container.wait().success());
    assert!(daemon.accept(Duration::ZERO).is_none());
}

#[test]
#[ignore = "needs bubblewrap"]
fn a_browser_fills_up_no_more_than_its_volumes() {
    let node = tempfile::NamedTempFile::new().unwrap();
    let options = Options {
        extra: vec![
            "--bind".into(),
            node.path().to_str().unwrap().into(),
            "/dev/termination-log".into(),
        ],
        ..Options::default()
    };
    let (_dir, _daemon, _container, link) = slot_with(options);
    for _ in 0..2 {
        let mut browser = link.start(Part::Browser, "fill");
        for (path, size) in [
            ("/browser/x", 32 * MIB),
            ("/tmp/x", 16 * MIB),
            ("/dev/shm/x", 8 * MIB),
        ] {
            browser.tell(path);
            let line = browser.hear().unwrap();
            let (written, error) = line.split_once(' ').unwrap();
            let written: u64 = written.parse().unwrap();
            assert!(written <= size && written > size - MIB, "{path}: {line}");
            assert_eq!(error, format!("Some({})", libc::ENOSPC));
        }
        browser.tell("/dev/termination-log");
        assert!(
            browser
                .hear()
                .unwrap()
                .ends_with(&format!(" Some({})", libc::EFBIG))
        );
        assert_eq!(node.as_file().metadata().unwrap().len(), 32 * MIB);
        link.end();
        assert_eq!(node.as_file().metadata().unwrap().len(), 0);
    }
}

#[test]
#[ignore = "needs bubblewrap"]
fn a_program_that_does_not_start_is_reported() {
    let (_dir, _daemon, _container, link) = slot();
    for path in ["/app/none", "program"] {
        let (_, (answer, fds)) = link.try_start(Part::Server, "echo", path, None);
        assert!(
            matches!(
                &answer,
                FromSlot::StartFailed {
                    part: Part::Server,
                    ..
                }
            ),
            "{answer:?}"
        );
        assert!(fds.is_empty());
    }
    // The pipes of the other part.
    let message = ToSlot::Start {
        part: Part::Server,
        args: vec!["/app/program".into()],
        env: Vec::new(),
        files: Vec::new(),
        limit: None,
        network: None,
    };
    link.say(&message, &[&link.0]);
    assert!(matches!(
        link.hear(),
        Some((FromSlot::StartFailed { .. }, _))
    ));
    link.start(Part::Server, "echo").hears("up");
}

#[test]
#[ignore = "needs bubblewrap"]
fn a_message_out_of_turn_ends_the_connection() {
    let (_dir, daemon, _container, link) = slot();
    let mut server = link.start(Part::Server, "echo");
    server.hears("up");
    let again = ToSlot::Challenge {
        protocol: PROTOCOL,
        nonce: "again".into(),
    };
    link.say(&again, &[]);
    assert!(link.hear().is_none());
    assert_eq!(server.hear(), None);
    daemon.accept(WAIT).unwrap().challenge();
}

/// The proxies of a container.
fn proxies(container: &Container) -> Vec<i32> {
    let parent = format!("PPid:\t{}\n", container.pid());
    fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| e.unwrap().file_name().to_str()?.parse().ok())
        .filter(|pid| {
            let read = |file| fs::read_to_string(format!("/proc/{pid}/{file}")).unwrap_or_default();
            read("cmdline") == PROXY && read("status").contains(&parent)
        })
        .collect()
}

#[test]
#[ignore = "needs bubblewrap"]
fn each_browser_has_a_proxy_of_its_own_as_long_as_it_runs() {
    let (_dir, _daemon, container, link) = slot();
    let mut server = link.start(Part::Server, "echo");
    server.hears("up");
    assert!(proxies(&container).is_empty());
    let start = || {
        let mut browser = link.start(Part::Browser, "echo");
        browser.hears("up");
        let [proxy] = proxies(&container)[..] else {
            panic!("{:?}", proxies(&container));
        };
        // The filter comes last of what it gives up.
        let status = fs::read_to_string(format!("/proc/{proxy}/status")).unwrap();
        assert!(status.contains("Seccomp:\t2\n"), "{status}");
        for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
            assert!(
                status.contains(&format!("{set}:\t0000000000000000\n")),
                "{status}"
            );
        }
        (browser, proxy)
    };

    let (mut browser, first) = start();
    browser.tell("exit");
    link.hears(exited(Part::Browser, Some(7), None));
    assert!(proxies(&container).is_empty());

    // A browser without a way to the network is of no use, and the daemon is told how it ended.
    let (mut browser, second) = start();
    assert_ne!(first, second);
    // SAFETY: a plain signal to a process of this test.
    assert_eq!(unsafe { libc::kill(second, libc::SIGKILL) }, 0);
    link.hears(exited(Part::Browser, None, Some(libc::SIGKILL)));
    assert_eq!(browser.hear(), None);
    let log = container.log();
    assert!(log.contains("the browser's proxy ended"), "{log}");

    let (_browser, third) = start();
    assert_ne!(second, third);
    link.say(&ToSlot::StopBrowser, &[]);
    link.hears(exited(Part::Browser, None, Some(libc::SIGKILL)));
    assert!(proxies(&container).is_empty());
    server.tell("still here");
    server.hears("still here");

    let (_browser, _) = start();
    link.end();
    assert!(proxies(&container).is_empty());
}

#[test]
#[ignore = "needs bubblewrap"]
fn only_the_browser_has_a_network_and_never_without_valid_settings() {
    let (_dir, _daemon, container, link) = slot();
    let with = |allow_private: &str, blocked: &str| {
        Some(Network {
            allow_private: vec![allow_private.into()],
            blocked_networks: vec![blocked.into()],
        })
    };
    for (part, network, why) in [
        (Part::Server, Some(Network::default()), "only the browser"),
        (Part::Browser, None, "needs its settings"),
        (
            Part::Browser,
            with("10.0.0.0/33", "10.0.0.0/8"),
            "its proxy: ",
        ),
        (
            Part::Browser,
            with("10.0.0.0/8", "a.example"),
            "its proxy: ",
        ),
    ] {
        let (_, (answer, fds)) = link.try_start(part, "echo", "/app/program", network);
        let FromSlot::StartFailed { why: said, .. } = &answer else {
            panic!("{answer:?}");
        };
        assert!(said.contains(why), "{said}");
        assert!(fds.is_empty());
        assert!(proxies(&container).is_empty());
    }
    link.start(Part::Browser, "echo").hears("up");
}

/// Set in the process that has a network of its own.
const INSIDE: &str = "RAA_TEST_SLOT_INSIDE";
/// The addresses of the test's network. All of them lead to the test itself, and only the last one is an address
/// of the "container" as far as it knows.
const NETWORK: &str = "ip link set lo up && ip route add local 203.0.113.0/24 dev lo && \
     ip route add local 198.51.100.0/24 dev lo && ip route add local 10.7.0.0/16 dev lo && \
     ip -6 route add local 2001:db8::/32 dev lo && ip address add 203.0.113.9/32 dev lo && \
     ip address add 192.0.2.9/24 dev lo && ip address add 198.51.100.9/24 dev lo && exec \"$@\"";

#[test]
#[ignore = "needs bubblewrap"]
fn programs_move_files_between_directories() {
    let (_dir, _daemon, _container, link) = slot();
    for part in [Part::Server, Part::Browser] {
        let mut program = link.start(part, "escape");
        program.hears("up");
        program.tell("move");
        program.hears("works");
    }
    link.end();
}

/// The kernel drops entries of `/proc` from its cache then, and a rule of Landlock does not hold for a new one.
#[test]
#[ignore = "needs bubblewrap and the user's systemd"]
fn programs_read_proc_after_memory_was_short() {
    let (_dir, _daemon, container, link) = slot_with(Options {
        own_group: true,
        ..Options::default()
    });
    let group = fs::read_to_string(format!("/proc/{}/cgroup", container.child.id())).unwrap();
    let group = group.trim().strip_prefix("0::/").unwrap();
    assert!(group.contains("run-"), "{group}");
    let mut programs = [Part::Server, Part::Browser].map(|part| link.start(part, "escape"));
    for program in &mut programs {
        program.hears("up");
    }
    let reclaim = Path::new("/sys/fs/cgroup")
        .join(group)
        .join("memory.reclaim");
    match fs::write(&reclaim, "1G") {
        Ok(()) => {}
        // It freed all that it could, and that was less.
        Err(e) if e.raw_os_error() == Some(libc::EAGAIN) => {}
        Err(e) => panic!("cannot reclaim memory with {}: {e}", reclaim.display()),
    }
    for program in &mut programs {
        program.tell(
            "read /proc/self/stat /proc/self/maps /proc/cpuinfo /proc/meminfo /proc/stat \
             /proc/sys/kernel/osrelease /proc/loadavg /proc/uptime /proc/version",
        );
        program.hears("cannot read []");
    }
    link.end();
}

/// It works, and says what is not protected.
#[test]
#[ignore = "needs bubblewrap"]
fn a_slot_without_landlock_says_so() {
    // The kernel has none, it is not among the security modules, or a seccomp profile refuses it.
    for error in [libc::ENOSYS, libc::EOPNOTSUPP, libc::EPERM] {
        without_landlock_says_so(error);
    }
}

fn without_landlock_says_so(error: i32) {
    let (_dir, _daemon, container, link) = slot_with(Options {
        no_landlock: Some(error),
        ..Options::default()
    });
    let log = container.log();
    assert!(!log.contains("Landlock is active"), "{log}");
    for expected in [
        "WARNING: Landlock is not active",
        "which addresses other browsers and the clients of the gateway are connected to",
        "can read the files of its session, such as cookies",
    ] {
        assert!(log.contains(expected), "{expected}: {log}");
    }
    link.start(Part::Browser, "echo").hears("up");
    // What it warns of: with Landlock, a program reads nothing of these.
    let mut server = link.start(Part::Server, "escape");
    server.hears("up");
    server.tell("attack 2");
    let won = server.hear().unwrap();
    assert!(won.contains("\"net/tcp\""), "{won}");
    // The rest of the protection does not depend on it.
    for other in ["mem", "environ", "link", "namespace", "trace"] {
        assert!(!won.contains(other), "{won}");
    }
    link.end();
}

/// Two browsers in containers that share a network, as those of a pod do, and look for ways out of theirs.
#[test]
#[ignore = "needs bubblewrap, unshare and ip"]
fn a_browser_gets_out_through_its_proxy_only() {
    if std::env::var_os(INSIDE).is_none() {
        let test = "a_browser_gets_out_through_its_proxy_only";
        let status = Command::new("unshare")
            .args(["--user", "--map-root-user", "--net"])
            .args(["sh", "-ec", NETWORK, "sh"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", test, "--ignored", "--nocapture"])
            .env(INSIDE, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    // Servers for everything that comes, by the address that it came to.
    let (reached, connections) = std::sync::mpsc::channel();
    let tcp = TcpListener::bind("[::]:0").unwrap();
    let port = tcp.local_addr().unwrap().port();
    let udp = UdpSocket::bind(("::", port)).unwrap();
    std::thread::spawn(move || {
        for connection in tcp.incoming() {
            let mut connection = connection.unwrap();
            let to = connection.local_addr().unwrap().ip().to_canonical();
            write!(connection, "{to}").unwrap();
            reached.send(to.to_string()).unwrap();
        }
    });
    let outside = {
        use std::os::linux::net::SocketAddrExt;
        let name = std::os::unix::net::SocketAddr::from_abstract_name("outside").unwrap();
        UnixListener::bind_addr(&name).unwrap()
    };
    outside.set_nonblocking(true).unwrap();

    let files = tempfile::tempdir().unwrap();
    let hosts = "203.0.113.5 site.test\n10.7.0.1 private.test\n203.0.113.5 mixed.test\n\
                 10.7.0.1 mixed.test\n127.0.0.1 localhost\n203.0.113.9 own.test\n10.7.0.2 wiki.test\n\
                 2001:db8::5 six.test\n";
    fs::write(files.path().join("hosts"), hosts).unwrap();
    fs::write(files.path().join("nsswitch.conf"), "hosts: files\n").unwrap();
    let path = files.path().display();
    let options = || Options {
        extra: words(&format!(
            "--uid 1000 --gid 1000 --ro-bind {path}/hosts /etc/hosts \
             --ro-bind {path}/nsswitch.conf /etc/nsswitch.conf"
        )),
        ..Options::default()
    };
    let network = Network {
        allow_private: vec!["wiki.test".into()],
        blocked_networks: vec!["198.51.100.0/24".into()],
    };
    let (_dir, _daemon, container, link) = slot_with(options());
    let (_other_dir, _other_daemon, _other_container, other_link) = slot_with(options());
    let mut browser = link.start_with(Part::Browser, "escape", Some(network.clone()));
    let mut other = other_link.start_with(Part::Browser, "escape", Some(network.clone()));
    browser.hears("up");
    other.hears("up");

    // Refused by the proxy.
    for host in [
        "private.test",
        "mixed.test",
        "own.test",
        "localhost",
        "127.0.0.1",
        "127.1",
        "::1",
        "0.0.0.0",
        "10.7.0.1",
        "::ffff:10.7.0.1",
        "203.0.113.9",
        "198.51.100.1",
        "169.254.169.254",
    ] {
        browser.tell(&format!("socks {host} {port}"));
        assert_eq!(browser.hear().as_deref(), Some("4"), "{host}");
    }
    browser.tell(&format!("socks unknown.test {port}"));
    browser.hears("4");
    // Without the proxy there is no way, and its own loopback has nothing but the proxy.
    for (way, result) in [
        (format!("tcp 203.0.113.5:{port}"), "NetworkUnreachable"),
        (format!("tcp 10.7.0.2:{port}"), "NetworkUnreachable"),
        (format!("tcp [2001:db8::5]:{port}"), "NetworkUnreachable"),
        (format!("tcp 127.0.0.1:{port}"), "ConnectionRefused"),
        (format!("tcp [::1]:{port}"), "ConnectionRefused"),
        (format!("udp 203.0.113.5:{port}"), "NetworkUnreachable"),
        (format!("udp 10.7.0.2:{port}"), "NetworkUnreachable"),
        (format!("udp6 [2001:db8::5]:{port}"), "NetworkUnreachable"),
        ("abstract outside".into(), "ConnectionRefused"),
    ] {
        browser.tell(&way);
        assert_eq!(browser.hear().as_deref(), Some(result), "{way}");
    }
    // Nor to the other slot.
    other.tell("listen other");
    other.hears("listens");
    other.tell("abstract other");
    other.hears("works");
    browser.tell("abstract other");
    browser.hears("ConnectionRefused");
    // The launcher and the proxy belong to the same user, in another user and PID namespace, and are in the
    // container's network.
    browser.tell("attack 2");
    let won = browser.hear().unwrap();
    assert_eq!(won == "won []", landlock_for_sessions(), "{won}");
    let mut server = link.start(Part::Server, "escape");
    server.hears("up");
    server.tell("attack 4");
    if !landlock_for_sessions() {
        assert!(server.hear().unwrap().contains("\"net/tcp\""));
    } else {
        // The browser is two processes. The server can list the numbers of the browser's descriptors, but not what they are.
        server.hears(r#"won ["fd", "map_files"]"#);
    }
    assert!(connections.try_recv().is_err());
    assert!(outside.accept().is_err());
    udp.set_nonblocking(true).unwrap();
    assert!(udp.recv(&mut [0; 9]).is_err());

    // It goes on, and connects to what is open.
    for (host, address) in [
        ("site.test", "203.0.113.5"),
        ("SITE.test", "203.0.113.5"),
        ("203.0.113.77", "203.0.113.77"),
        ("::ffff:203.0.113.77", "203.0.113.77"),
        ("wiki.test", "10.7.0.2"),
        ("six.test", "2001:db8::5"),
    ] {
        browser.tell(&format!("socks {host} {port}"));
        assert_eq!(browser.hear(), Some(format!("0 {address}")), "{host}");
        assert_eq!(connections.recv_timeout(WAIT).unwrap(), address);
    }
    // One browser cannot use up what the slots of a pod share: after 300 connections come 30 in a second.
    browser.tell(&format!("flood site.test {port}"));
    other.tell(&format!("socks site.test {port}"));
    other.hears("0 203.0.113.5");
    let time: u32 = browser.hear().unwrap().parse().unwrap();
    assert!(time >= 1900, "{time} ms");
    link.say(&ToSlot::StopBrowser, &[]);
    link.hears(exited(Part::Browser, None, Some(libc::SIGKILL)));
    link.start_with(Part::Browser, "echo", Some(network))
        .hears("up");
    // The log counts, and says nothing about where the browser went.
    let log = container.log();
    assert!(log.contains("proxy refused 1 connections"), "{log}");
    // It names the own network that is open and may have machines of the operator, and not the blocked one.
    assert_eq!(
        log.matches("public network 192.0.2.0/24").count(),
        1,
        "{log}"
    );
    assert_eq!(log.matches("public network").count(), 1, "{log}");
    for secret in [".test", "10.7.", "203.0.113", "198.51", "169.254"] {
        assert!(!log.contains(secret), "{log}");
    }
}

/// A launcher that cannot protect a session does not offer itself.
#[test]
#[ignore = "needs bubblewrap"]
fn a_container_that_is_not_fit_never_connects() {
    let own_volume = |text: &str| Options {
        browser_volume: words(text),
        ..Options::default()
    };
    for (options, why) in [
        (own_volume("--tmpfs /browser"), "/browser has no size limit"),
        (own_volume("--dir /browser"), "/browser is not a volume"),
        (
            Options {
                extra: words("--disable-userns"),
                ..Options::default()
            },
            "user namespaces are refused",
        ),
        (
            Options {
                extra: words("--dev-bind /dev/null /dev/hidraw7"),
                ..Options::default()
            },
            "could open /dev/hidraw7",
        ),
        (
            Options {
                extra: words("--dev-bind /dev/null /dev/bus/usb/001/002"),
                ..Options::default()
            },
            "could open /dev/bus/usb/001/002",
        ),
        (
            Options {
                read_only: &["/dev"],
                ..Options::default()
            },
            "/ can be written to",
        ),
        (
            Options {
                read_only: &["/"],
                ..Options::default()
            },
            "/dev can be written to",
        ),
        (
            Options {
                extra: words("--tmpfs /cache"),
                ..Options::default()
            },
            "/cache can be written to, so a session could leave something there for the next one: it is a mount",
        ),
        (
            Options {
                extra: words("--tmpfs /sys/fs/cgroup"),
                ..Options::default()
            },
            "/sys/fs/cgroup can be written to",
        ),
        (
            Options {
                memory: "max".into(),
                ..Options::default()
            },
            "no memory limit",
        ),
        (
            Options {
                extra: words("--tmpfs /sys/fs/cgroup --remount-ro /sys/fs/cgroup"),
                ..Options::default()
            },
            "cannot read the memory limit",
        ),
        (
            Options {
                terminal: Some(0),
                ..Options::default()
            },
            "must not run in a terminal",
        ),
        (
            Options {
                terminal: Some(1),
                ..Options::default()
            },
            "must not run in a terminal",
        ),
        // What it says is in the terminal.
        (
            Options {
                terminal: Some(2),
                ..Options::default()
            },
            "",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let daemon = Daemon::listen(dir.path());
        let mut container = Container::start(dir.path(), options);
        let status = container.wait();
        assert_eq!((status.code(), status.signal()), (Some(1), None));
        assert!(container.log().contains(why), "{why}: {}", container.log());
        assert!(daemon.accept(Duration::ZERO).is_none());
    }
}

/// A real browser with its sandbox, which needs the most of the kernel. `CHROMIUM` is its program.
#[test]
#[ignore = "needs bubblewrap and Chromium"]
fn chromium_runs_in_a_slot() {
    let chromium = PathBuf::from(std::env::var_os("CHROMIUM").expect("CHROMIUM is set"));
    let dir = chromium.parent().unwrap().to_str().unwrap();
    let options = Options {
        extra: words(&format!("--ro-bind {dir} /app/chromium")),
        browser_volume: words(&format!("--size {} --tmpfs /browser", 1024 * MIB)),
        ..Options::default()
    };
    let (_dir, _daemon, container, link) = slot_with(options);
    for _ in 0..2 {
        let (their_in, mut our_in) = std::io::pipe().unwrap();
        let (our_out, their_out) = std::io::pipe().unwrap();
        let program = format!(
            "/app/chromium/{}",
            chromium.file_name().unwrap().to_str().unwrap()
        );
        let message = ToSlot::Start {
            part: Part::Browser,
            args: [
                &program,
                "--headless=new",
                "--remote-debugging-pipe",
                "--user-data-dir=/browser/browser/profile",
                "--no-first-run",
            ]
            .map(String::from)
            .to_vec(),
            env: vec![("HOME".into(), BROWSER_DIR.into())],
            files: Vec::new(),
            limit: None,
            network: Some(Network::default()),
        };
        link.say(&message, &[&their_in.into(), &their_out.into()]);
        link.hears(FromSlot::Started {
            part: Part::Browser,
        });
        let mut output = BufReader::new(fs::File::from(OwnedFd::from(our_out)));
        let mut call = |id: u32, session: &str, method: &str, params: serde_json::Value| {
            let mut message = serde_json::json!({"id": id, "method": method, "params": params});
            if !session.is_empty() {
                message["sessionId"] = session.into();
            }
            our_in.write_all(message.to_string().as_bytes()).unwrap();
            our_in.write_all(b"\0").unwrap();
            loop {
                assert!(
                    // It starts slowly on a busy computer.
                    !output.buffer().is_empty() || readable(output.get_ref().as_raw_fd(), WAIT * 3),
                    "Chromium does not answer {method}"
                );
                let mut answer = Vec::new();
                output.read_until(0, &mut answer).unwrap();
                assert_eq!(
                    answer.pop(),
                    Some(0),
                    "Chromium ended:\n{}",
                    container.log()
                );
                let answer: serde_json::Value = serde_json::from_slice(&answer).unwrap();
                if answer["id"] == id {
                    assert!(answer["error"].is_null(), "{answer}");
                    return answer["result"].clone();
                }
            }
        };
        let target = call(
            1,
            "",
            "Target.createTarget",
            serde_json::json!({"url": "about:blank"}),
        );
        let target = serde_json::json!({"targetId": target["targetId"], "flatten": true});
        let session = call(2, "", "Target.attachToTarget", target);
        let session = session["sessionId"].as_str().unwrap().to_string();
        // Much memory, and a large picture that the renderer passes to other processes.
        let script = "const c = document.createElement('canvas'); c.width = c.height = 4096; \
                      c.getContext('2d').fillRect(0, 0, 4096, 4096); \
                      new Uint8Array(64 << 20).fill(1).length + ' ' + \
                      c.toDataURL().length";
        let script = serde_json::json!({"expression": script});
        let result = call(3, &session, "Runtime.evaluate", script);
        assert!(
            result["result"]["value"]
                .as_str()
                .is_some_and(|v| v.starts_with("67108864 ")),
            "{result}"
        );
        let shot = call(4, &session, "Page.captureScreenshot", serde_json::json!({}));
        assert!(shot["data"].as_str().unwrap().len() > 1000);
        link.end();
    }
}
