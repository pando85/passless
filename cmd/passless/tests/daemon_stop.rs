//! SIGTERM (systemd, a container's stop) ends the daemon as Ctrl+C does.
#![cfg(feature = "agent")]

use std::fs::{self, DirBuilder};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;

struct Daemon {
    child: Child,
    dir: TempDir,
}

impl Daemon {
    /// An agents-only daemon (no UHID device) that answers.
    fn start(log: Stdio) -> Self {
        Self::start_in(prepare(), log)
    }

    fn start_in(dir: TempDir, log: Stdio) -> Self {
        let child = command(&dir)
            .env("PASSLESS_E2E_AUTO_ACCEPT_STORAGE", "1")
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        let mut daemon = Self { child, dir };
        let deadline = Instant::now() + Duration::from_secs(30);
        while !command(&daemon.dir)
            .args(["agent-admin", "profile", "list"])
            .output()
            .unwrap()
            .status
            .success()
        {
            let running = daemon.child.try_wait().unwrap().is_none();
            assert!(
                running && Instant::now() < deadline,
                "the daemon does not answer"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        daemon
    }

    /// Start a browser, and return its PID. The daemon goes on waiting for it to be ready.
    fn launch_browser(&self) -> u32 {
        let mut launch = command(&self.dir)
            .args(["agent-admin", "browser", "launch", "--profile", "remote"])
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(pid) = fs::read_to_string(self.dir.path().join("browser.pid")) {
                // It ends with the daemon.
                std::thread::spawn(move || launch.wait());
                return pid.trim().parse().unwrap();
            }
            let failed = launch.try_wait().unwrap();
            assert!(
                failed.is_none() && Instant::now() < deadline,
                "no browser: {failed:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn stop_with(&mut self, signal: libc::c_int) -> ExitStatus {
        // SAFETY: the child is not reaped yet, so the PID is still its own.
        assert_eq!(unsafe { libc::kill(self.child.id() as i32, signal) }, 0);
        self.child.wait().unwrap()
    }
}

/// The directories, the configuration and the browser of a daemon.
fn prepare() -> TempDir {
    let dir = TempDir::new().unwrap();
    for name in ["fido2", "audit", "state", "run", "home"] {
        let path = dir.path().join(name);
        DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let root = dir.path().display();
    let user = Command::new("id").arg("-un").output().unwrap().stdout;
    let user = String::from_utf8(user).unwrap();
    let user = user.trim();
    let config = format!(
        r#"
        backend_type = "local"
        agents_only = true
        [local]
        path = "{root}/fido2"
        [agents]
        enabled = true
        audit_path = "{root}/audit"
        state_dir = "{root}/state"
        browser_path = "{root}/browser"
        [agents.profiles.remote]
        mode = "same-user"
        principal_user = "{user}"
        "#
    );
    fs::write(dir.path().join("config.toml"), config).unwrap();
    // A browser that hangs: it does not even end at SIGTERM.
    let browser = format!(
        "#!/bin/sh\n[ \"$1\" != --version ] || {{ echo Chromium 140.0.0.0; exit; }}\n\
         trap '' TERM\necho $$ >'{root}/new'\nmv '{root}/new' '{root}/browser.pid'\n\
         while :; do sleep 0.1; done\n"
    );
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(dir.path().join("browser"))
        .unwrap()
        .write_all(browser.as_bytes())
        .unwrap();
    dir
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `passless` with the test's own directories, and no desktop to notify.
fn command(dir: &TempDir) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_passless"));
    command
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir.path().join("home"))
        .env("XDG_RUNTIME_DIR", dir.path().join("run"))
        .env("PASSLESS_CONFIG", dir.path().join("config.toml"))
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/bus");
    command
}

#[test]
fn sigterm_stops_the_daemon_as_ctrl_c_does() {
    for signal in [libc::SIGTERM, libc::SIGINT] {
        let mut daemon = Daemon::start(Stdio::inherit());
        let status = daemon.stop_with(signal);
        assert!(status.success(), "{status}");

        // Its records are JSON in a binary frame.
        let audit = fs::read(daemon.dir.path().join("audit/audit-000000.log")).unwrap();
        let audit = String::from_utf8_lossy(&audit);
        assert!(audit.contains("daemon.stop"), "{audit}");
        assert!(!daemon.dir.path().join("run/agent").exists());
    }
}

/// A log that nobody reads hangs whoever writes to it, once the pipe (64 KiB) is full.
#[test]
fn a_daemon_that_hangs_while_it_stops_is_ended() {
    let (_reader, mut writer) = std::io::pipe().unwrap();
    let log = writer.try_clone().unwrap();
    let mut daemon = Daemon::start(log.into());
    let browser = daemon.launch_browser();
    set_nonblocking(&writer, true);
    while writer.write(b"\n").is_ok() {}
    set_nonblocking(&writer, false);

    let start = Instant::now();
    let status = daemon.stop_with(libc::SIGTERM);
    assert_eq!(status.signal(), Some(libc::SIGALRM), "{status}");
    assert!(start.elapsed() < Duration::from_secs(10));
    assert_ended(browser);
}

#[test]
fn a_browser_that_hangs_is_killed_and_the_stop_is_recorded() {
    let mut daemon = Daemon::start(Stdio::inherit());
    let browser = daemon.launch_browser();
    let status = daemon.stop_with(libc::SIGTERM);
    assert_ended(browser);
    assert!(status.success(), "{status}");
    let audit = fs::read(daemon.dir.path().join("audit/audit-000000.log")).unwrap();
    assert!(String::from_utf8_lossy(&audit).contains("daemon.stop"));
    assert!(!daemon.dir.path().join("run/agent").exists());
}

/// Ended, or a zombie: whoever adopted it may never reap it.
fn assert_ended(pid: u32) {
    let running = || {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        stat.rsplit_once(") ")
            .is_some_and(|(_, state)| !state.starts_with('Z'))
    };
    // The kernel may take a moment.
    let deadline = Instant::now() + Duration::from_secs(2);
    while running() {
        if Instant::now() > deadline {
            // SAFETY: a plain syscall; do not leave it behind.
            unsafe { libc::kill(pid as i32, libc::SIGKILL) };
            panic!("the browser outlives the daemon");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn set_nonblocking(pipe: &impl AsRawFd, on: bool) {
    let flags = if on { libc::O_NONBLOCK } else { 0 };
    // SAFETY: a plain syscall on an open descriptor.
    assert_eq!(
        unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, flags) },
        0
    );
}

/// Whoever replaces the directory of the socket would be the daemon for the browser slots.
#[test]
fn a_launcher_socket_that_others_can_replace_stops_the_start() {
    let dir = prepare();
    let open = dir.path().join("open");
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
    let path = dir.path().join("config.toml");
    let config = fs::read_to_string(&path).unwrap();
    let setting = format!(
        "[agents]\nlauncher_socket = \"{}/slots/sock\"\n",
        open.display()
    );
    fs::write(&path, config.replacen("[agents]\n", &setting, 1)).unwrap();
    let mut child = command(&dir)
        .env("PASSLESS_E2E_AUTO_ACCEPT_STORAGE", "1")
        .stdout(Stdio::null())
        .stderr(fs::File::create(dir.path().join("log")).unwrap())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let log = fs::read_to_string(dir.path().join("log")).unwrap();
    assert_eq!(status.code(), Some(1), "{log}");
    assert!(
        log.contains("could replace the directory of the socket"),
        "{log}"
    );
    assert!(!open.join("slots").exists());
}
