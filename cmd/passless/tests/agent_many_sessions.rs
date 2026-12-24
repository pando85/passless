//! An agents-only daemon with many principal sessions, idle connections or browser launches still
//! answers its administrative socket quickly.
#![cfg(feature = "agent")]

use std::fs::DirBuilder;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;

/// Far below the 30 s a browser launch waits, and far above what a loaded machine needs.
const QUICK: Duration = Duration::from_secs(5);

struct Daemon {
    dir: TempDir,
    children: Vec<Child>,
}

impl Daemon {
    fn start() -> Self {
        Self::start_with_descriptors(None)
    }

    /// `limit`: the daemon's `RLIMIT_NOFILE`.
    fn start_with_descriptors(limit: Option<libc::rlim_t>) -> Self {
        let dir = TempDir::new().unwrap();
        for name in ["run", "home", "fido2"] {
            DirBuilder::new()
                .mode(0o700)
                .create(dir.path().join(name))
                .unwrap();
        }
        let user = Command::new("id").arg("-un").output().unwrap().stdout;
        let user = String::from_utf8(user).unwrap();
        let user = user.trim();
        // A browser that never attaches and ignores SIGTERM; it notes its pid.
        let browser = dir.path().join("browser");
        let script = format!(
            "#!/bin/sh\ncase \"$*\" in *--version*) echo 'Chromium 143.0.7499.40'; exit 0;; esac\n\
             echo $$ >> '{}'\ntrap '' TERM\nexec sleep 120\n",
            dir.path().join("browsers").display()
        );
        std::fs::write(&browser, script).unwrap();
        std::fs::set_permissions(&browser, std::fs::Permissions::from_mode(0o755)).unwrap();
        let root = dir.path().display();
        let config = format!(
            r#"
backend_type = "local"
agents_only = true

[local]
path = "{root}/fido2"

# So that the test can count the daemon's descriptors.
[security]
disable_core_dumps = false

[agents]
enabled = true
audit_path = "{root}/audit"
state_dir = "{root}/state"
browser_path = "{root}/browser"

[agents.profiles.many]
mode = "same-user"
principal_user = "{user}"

[agents.profiles.other]
mode = "same-user"
principal_user = "{user}"
"#
        );
        std::fs::write(dir.path().join("config.toml"), config).unwrap();
        let mut daemon = Self {
            dir,
            children: Vec::new(),
        };
        let mut command = daemon.passless(&["--agents-only"]);
        if let Some(limit) = limit {
            let limit = libc::rlimit {
                rlim_cur: limit,
                rlim_max: limit,
            };
            unsafe {
                command.pre_exec(move || {
                    if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let child = command.spawn().unwrap();
        daemon.children.push(child);
        daemon.wait_for("the daemon", |d| {
            d.admin(&["profile", "list"]).status.success()
        });
        daemon
    }

    fn passless(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_passless"));
        command
            .args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.dir.path().join("home"))
            .env("XDG_RUNTIME_DIR", self.dir.path().join("run"))
            .env("PASSLESS_CONFIG", self.dir.path().join("config.toml"))
            .env(
                "PASSLESS_ENCRYPTION_KEY",
                "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            )
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/nonexistent/passless-test-bus",
            )
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    }

    fn admin(&self, args: &[&str]) -> Output {
        self.passless(&["agent-admin"])
            .args(args)
            .args(["-o", "plain"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap()
    }

    fn admin_ok(&self, args: &[&str]) -> String {
        let output = self.admin(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    /// [`Self::admin_ok`], and it must not take long.
    fn admin_quick(&self, args: &[&str]) -> String {
        let started = Instant::now();
        let output = self.admin_ok(args);
        assert!(
            started.elapsed() < QUICK,
            "{args:?}: {:?}",
            started.elapsed()
        );
        output
    }

    /// Start a session that runs `command`, and return its ID.
    fn run(&mut self, profile: &str, command: &[&str]) -> String {
        let ids = |d: &Self| -> Vec<String> {
            d.admin_ok(&["principals", "list"])
                .lines()
                .filter(|line| line.contains("profile="))
                .filter_map(|line| line.split_whitespace().next().map(str::to_string))
                .collect()
        };
        let before = ids(self);
        let run = self
            .passless(&["agent", "run", "--profile", profile, "--"])
            .args(command)
            .spawn()
            .unwrap();
        self.children.push(run);
        let new = |d: &Self| ids(d).into_iter().find(|id| !before.contains(id));
        self.wait_for("the session", |d| new(d).is_some());
        new(self).unwrap()
    }

    /// Start sessions of `many` without waiting for them.
    fn start_sessions(&mut self, count: usize, command: &[&str]) {
        for _ in 0..count {
            let run = self
                .passless(&["agent", "run", "--profile", "many", "--"])
                .args(command)
                .spawn()
                .unwrap();
            self.children.push(run);
        }
    }

    /// The pids of all browsers launched so far.
    fn browsers(&self) -> Vec<i32> {
        std::fs::read_to_string(self.dir.path().join("browsers"))
            .unwrap_or_default()
            .lines()
            .map(|pid| pid.parse().unwrap())
            .collect()
    }

    /// Whether one of them still runs.
    fn has_browser(&self) -> bool {
        let runs = |pid: i32| unsafe { libc::kill(pid, 0) } == 0;
        self.browsers().into_iter().any(runs)
    }

    fn descriptors(&self) -> usize {
        let fds = format!("/proc/{}/fd", self.children[0].id());
        std::fs::read_dir(fds).unwrap().count()
    }

    /// Start a session of `many` that asks for a browser several times at once, and wait until one
    /// is being launched.
    fn launch_browsers(&mut self) -> String {
        let command = format!(
            "for i in 1 2 3 4 5; do '{}' agent browser --profile many & done; wait",
            env!("CARGO_BIN_EXE_passless")
        );
        let session = self.run("many", &["/usr/bin/bash", "-c", &command]);
        self.wait_for("the browser", |d| !d.browsers().is_empty());
        session
    }

    /// The browsers launched so far end, and no other is launched.
    fn assert_no_browser_is_left(&self) {
        self.wait_for("the end of the browser", |d| !d.has_browser());
        std::thread::sleep(Duration::from_secs(2));
        let browsers = self.browsers();
        assert_eq!(browsers.len(), 1, "{browsers:?}");
    }

    fn sessions(&self) -> usize {
        let output = self.admin_ok(&["principals", "list"]);
        output
            .lines()
            .find_map(|line| line.strip_prefix("total: "))
            .unwrap_or_else(|| panic!("no total in {output}"))
            .parse()
            .unwrap()
    }

    fn wait_for(&self, what: &str, condition: impl Fn(&Self) -> bool) {
        let started = Instant::now();
        while !condition(self) {
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "timed out waiting for {what}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn principal_socket(&self) -> PathBuf {
        self.dir.path().join("run/agent/principal/many/sock")
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Connect to a `SOCK_SEQPACKET` socket and send nothing; `None` while its queue is full.
fn connect_idle(path: &Path) -> Option<OwnedFd> {
    let flags = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    let fd = unsafe { libc::socket(libc::AF_UNIX, flags, 0) };
    assert!(fd >= 0);
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_os_str().as_bytes();
    assert!(bytes.len() < address.sun_path.len());
    for (to, from) in address.sun_path.iter_mut().zip(bytes) {
        *to = *from as libc::c_char;
    }
    let connected = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            &address as *const libc::sockaddr_un as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    (connected == 0).then_some(fd)
}

/// Open as many idle connections as the socket takes.
fn connect_for_2_seconds(socket: &Path) -> Vec<OwnedFd> {
    let mut held = Vec::new();
    let until = Instant::now() + Duration::from_secs(2);
    while Instant::now() < until {
        match connect_idle(socket) {
            Some(fd) => held.push(fd),
            None => std::thread::sleep(Duration::from_millis(10)),
        }
    }
    held
}

#[test]
fn many_sessions_leave_the_administrative_socket_free() {
    const SESSIONS: usize = 40;
    let mut daemon = Daemon::start();
    for started in 1..=SESSIONS {
        let run = daemon
            .passless(&["agent", "run", "--profile", "many", "--"])
            .args(["/usr/bin/sleep", "120"])
            .spawn()
            .unwrap();
        daemon.children.push(run);
        daemon.wait_for("the session", |d| d.sessions() == started);
    }

    // Longer than one wait of `agent run`, which ends with its session and not before.
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(daemon.sessions(), SESSIONS);

    daemon.admin_ok(&["profile", "disable", "many"]);
    assert_eq!(daemon.sessions(), 0);
    let started = Instant::now();
    for run in &mut daemon.children[1..] {
        while run.try_wait().unwrap().is_none() {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "`agent run` outlived its session"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

#[test]
fn idle_connections_leave_the_administrative_socket_free() {
    let daemon = Daemon::start();
    let held = connect_for_2_seconds(&daemon.principal_socket());
    assert!(held.len() >= 16, "only {} connections", held.len());

    daemon.admin_quick(&["profile", "disable", "many"]);
}

/// Each `agent run` connects to it once a second.
#[test]
fn the_administrative_socket_keeps_up_with_hundreds_of_sessions() {
    let daemon = Daemon::start();
    let socket = daemon.dir.path().join("run/agent/admin/admin.sock");
    let started = Instant::now();
    for _ in 0..1500 {
        while connect_idle(&socket).is_none() {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    assert!(started.elapsed() < QUICK, "{:?}", started.elapsed());
}

#[test]
fn disabling_a_profile_does_not_wait_for_a_browser_launch() {
    let mut daemon = Daemon::start();
    let other = daemon.run("other", &["/usr/bin/sleep", "120"]);
    daemon.launch_browsers();

    daemon.admin_quick(&["principals", "revoke", &other, "--confirm"]);
    daemon.admin_quick(&["profile", "disable", "many"]);
    assert_eq!(daemon.sessions(), 0);
    daemon.assert_no_browser_is_left();
}

#[test]
fn revoking_a_session_does_not_wait_for_its_own_browser_launch() {
    let mut daemon = Daemon::start();
    let session = daemon.launch_browsers();

    daemon.admin_quick(&["principals", "revoke", &session, "--confirm"]);
    assert_eq!(daemon.sessions(), 0);
    daemon.assert_no_browser_is_left();
}

#[test]
fn a_finished_session_leaves_no_descriptor_open() {
    let mut daemon = Daemon::start();
    let launch = |daemon: &mut Daemon| {
        let status = daemon
            .passless(&["agent", "run", "--profile", "many", "--", "/usr/bin/true"])
            .status()
            .unwrap();
        assert!(status.success(), "{status}");
    };
    launch(&mut daemon);
    let before = daemon.descriptors();
    for _ in 0..30 {
        launch(&mut daemon);
    }
    // A connection may still be closing.
    daemon.wait_for("the descriptors to be closed", |d| {
        d.descriptors() <= before + 3
    });
}

#[test]
fn a_closed_browser_leaves_no_descriptor_open() {
    let mut daemon = Daemon::start();
    let mut before = 0;
    for launched in 1..=9 {
        let session = daemon.launch_browsers();
        daemon.wait_for("the browser", |d| d.browsers().len() == launched);
        daemon.admin_ok(&["principals", "revoke", &session, "--confirm"]);
        daemon.wait_for("the end of the browser", |d| !d.has_browser());
        if launched == 1 {
            // The connections of the session close too.
            std::thread::sleep(Duration::from_millis(500));
            before = daemon.descriptors();
        }
    }
    daemon.wait_for("the descriptors to be closed", |d| {
        d.descriptors() <= before + 3
    });
}

/// The first ones, which create the directory of all browsers.
#[test]
fn browsers_can_be_launched_at_the_same_time() {
    const SESSIONS: usize = 6;
    let command = format!(
        "'{}' agent browser --profile many",
        env!("CARGO_BIN_EXE_passless")
    );
    for _ in 0..4 {
        let mut daemon = Daemon::start();
        daemon.start_sessions(SESSIONS, &["/usr/bin/bash", "-c", &command]);
        daemon.wait_for("the browsers", |d| d.browsers().len() == SESSIONS);
    }
}

#[test]
fn a_disabled_profile_gets_no_new_session() {
    let mut daemon = Daemon::start();
    for round in 1..=10 {
        // Among the launches, so that some of them are under way.
        daemon.start_sessions(12, &["/usr/bin/sleep", "120"]);
        let disable = ["agent-admin", "profile", "disable", "many"];
        let mut disable = daemon.passless(&disable).spawn().unwrap();
        daemon.start_sessions(12, &["/usr/bin/sleep", "120"]);
        assert!(disable.wait().unwrap().success());
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(daemon.sessions(), 0, "round {round}");
        daemon.admin_ok(&["profile", "enable", "many"]);
    }
}

#[test]
fn a_disabled_profile_gets_no_browser() {
    let daemon = Daemon::start();
    let launch = ["agent-admin", "browser", "launch", "--profile", "many"];
    let waiting = daemon
        .passless(&launch)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    daemon.wait_for("the browser", |d| d.has_browser());
    daemon.admin_quick(&["profile", "disable", "many"]);
    let cancelled = waiting.wait_with_output().unwrap();
    assert!(!cancelled.status.success());
    let error = String::from_utf8_lossy(&cancelled.stderr);
    assert!(
        error.contains("was closed while it was launched"),
        "{error}"
    );

    let refused = daemon.admin(&launch[1..]);
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(error.contains("is disabled"), "{error}");
    daemon.assert_no_browser_is_left();
}

#[test]
fn sessions_leave_descriptors_for_the_administrative_socket() {
    let mut daemon = Daemon::start_with_descriptors(Some(160));
    let mut refused = false;
    for _ in 0..160 {
        let mut run = daemon
            .passless(&["agent", "run", "--profile", "many", "--"])
            .args(["/usr/bin/sleep", "120"])
            .spawn()
            .unwrap();
        let expected = daemon.children.len();
        let started = Instant::now();
        while daemon.sessions() < expected && !refused {
            refused = run.try_wait().unwrap().is_some();
            assert!(started.elapsed() < Duration::from_secs(20));
        }
        daemon.children.push(run);
        if refused {
            break;
        }
    }
    assert!(refused, "the daemon never refused a session");
    let _held = connect_for_2_seconds(&daemon.principal_socket());

    daemon.admin_quick(&["profile", "disable", "many"]);
    assert_eq!(daemon.sessions(), 0);
}
