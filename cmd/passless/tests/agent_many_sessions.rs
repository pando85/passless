//! An agents-only daemon with many principal sessions, idle connections or browser launches still
//! answers its administrative socket quickly.
#![cfg(feature = "agent")]

use std::collections::HashMap;
use std::fs::DirBuilder;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use passless_core::agent::{
    AdminRequest, AdminRequestFrame, AdminResponse, AdminResponseFrame, ProfileId, RequestFrame,
    ResponseFrame, SeqpacketCodec,
};
use tempfile::TempDir;

/// Far below the 30 s a browser launch waits, and far above what a loaded machine needs.
const QUICK: Duration = Duration::from_secs(5);

/// How long the daemon waits for a browser that does not end before it kills it.
const BROWSER_STOP: Duration = Duration::from_millis(500);

const PROFILES: [&str; 8] = ["many", "other", "p3", "p4", "p5", "p6", "p7", "p8"];

struct Daemon {
    dir: TempDir,
    children: Vec<Child>,
}

impl Daemon {
    fn start() -> Self {
        Self::start_with(None, "")
    }

    /// With settings for `[agents]`.
    fn start_with_settings(settings: &str) -> Self {
        Self::start_with(None, settings)
    }

    /// `limit`: the daemon's `RLIMIT_NOFILE`.
    fn start_with_descriptors(limit: libc::rlim_t) -> Self {
        Self::start_with(Some(limit), "")
    }

    fn start_with(limit: Option<libc::rlim_t>, settings: &str) -> Self {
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
        // A browser that never attaches and ignores SIGTERM; it notes its pid. With `browsers.fill` it
        // stores 80 MB in its profile.
        let browser = dir.path().join("browser");
        let script = format!(
            "#!/bin/sh\ncase \"$*\" in *--version*) echo 'Chromium 143.0.7499.40'; exit 0;; esac\n\
             echo $$ >> '{0}'\ntrap '' TERM\n\
             if [ -e '{0}.fill' ]; then for arg in \"$@\"; do case \"$arg\" in --user-data-dir=*)\n\
             head -c 80000000 /dev/urandom > \"${{arg#*=}}/filled\";; esac; done; fi\n\
             exec sleep 120\n",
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
browser_profile_mib = 64
{settings}
"#
        );
        let profile = |name: &str| {
            format!("[agents.profiles.{name}]\nmode = \"same-user\"\nprincipal_user = \"{user}\"\n")
        };
        let config = config + &PROFILES.map(profile).concat();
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

    /// Start sessions without waiting for them.
    fn start_sessions(&mut self, profile: &str, count: usize, command: &[&str]) {
        for _ in 0..count {
            let run = self
                .passless(&["agent", "run", "--profile", profile, "--"])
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

    fn running_browsers(&self) -> usize {
        let runs = |pid: &i32| unsafe { libc::kill(*pid, 0) } == 0;
        self.browsers().iter().filter(|pid| runs(pid)).count()
    }

    /// Whether one of them still runs.
    fn has_browser(&self) -> bool {
        self.running_browsers() > 0
    }

    /// Stop the browsers launched so far, so that SIGTERM ends none of them: the daemon waits
    /// [`BROWSER_STOP`] for each. Returns how long that takes for one after the other.
    fn freeze_browsers(&self) -> Duration {
        let browsers = self.browsers();
        for pid in &browsers {
            unsafe { libc::killpg(libc::getpgid(*pid), libc::SIGSTOP) };
        }
        BROWSER_STOP * browsers.len() as u32
    }

    /// The browsers launched so far end together: from the first to the last one it takes far less
    /// than `in_turn`, the time for one after the other.
    fn assert_browsers_end_together(&self, in_turn: Duration) {
        self.assert_browsers_end_together_but(0, in_turn);
    }

    /// The same, but `left` of them go on.
    fn assert_browsers_end_together_but(&self, left: usize, in_turn: Duration) {
        let all = self.browsers().len();
        self.wait_for("the end of a browser", |d| d.running_browsers() < all);
        let started = Instant::now();
        self.wait_for("the end of the browsers", |d| d.running_browsers() <= left);
        let took = started.elapsed();
        assert!(took < in_turn / 2, "{took:?} of {in_turn:?}");
    }

    /// The answer to a request for which there is no command.
    fn ask(&self, request: AdminRequest) -> ResponseFrame {
        let path = self.dir.path().join("run/agent/admin/admin.sock");
        let socket = connect(&path, 0).unwrap();
        let request = RequestFrame::Admin(AdminRequestFrame::new(1, request));
        SeqpacketCodec::send_msg(socket.as_raw_fd(), &request).unwrap();
        SeqpacketCodec::recv_msg(socket.as_raw_fd()).unwrap()
    }

    /// End the sessions of `many`.
    fn terminate_sessions(&self) {
        let profile_id = ProfileId::new("many").unwrap();
        let ended = AdminResponseFrame::ok(1, AdminResponse::PrincipalTerminated);
        assert_eq!(
            self.ask(AdminRequest::TerminatePrincipal { profile_id }),
            ResponseFrame::Admin(ended)
        );
    }

    fn metrics(&self) -> passless_core::metrics::DaemonMetrics {
        let answer = serde_json::to_vec(&self.ask(AdminRequest::Metrics)).unwrap();
        passless_core::metrics::parse_answer(&answer).unwrap()
    }

    /// The metric of the same name.
    fn config_applied(&self) -> Option<bool> {
        self.metrics().config_applied
    }

    /// Replace the configuration file in one step.
    fn write_config(&self, config: &str) {
        let new = self.dir.path().join("new.toml");
        std::fs::write(&new, config).unwrap();
        std::fs::rename(new, self.dir.path().join("config.toml")).unwrap();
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

    /// Start a session of `profile` with a browser, and return the browser's pid.
    fn launch_browser(&mut self, profile: &str) -> i32 {
        let before = self.browsers().len();
        let command = format!(
            "'{}' agent browser --profile {profile}; sleep 120",
            env!("CARGO_BIN_EXE_passless")
        );
        self.run(profile, &["/usr/bin/bash", "-c", &command]);
        self.wait_for("the browser", |d| d.browsers().len() > before);
        self.browsers()[before]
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

    /// The files of the audit.
    fn audit(&self) -> String {
        let files = std::fs::read_dir(self.dir.path().join("audit")).unwrap();
        files
            .map(|file| std::fs::read(file.unwrap().path()).unwrap())
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .collect()
    }

    /// What a browser stored with `browsers.fill`, in bytes.
    fn filled(&self) -> u64 {
        let leases = std::fs::read_dir(self.dir.path().join("run/passless/browser")).unwrap();
        leases
            .filter_map(|lease| {
                let file = lease.ok()?.path().join("profile/filled");
                Some(file.metadata().ok()?.len())
            })
            .sum()
    }

    /// How often the audit has the end of each browser, and its cleanup.
    fn closed(&self) -> HashMap<String, (usize, usize)> {
        let mut closed = HashMap::new();
        let audit = self.audit();
        // The records are JSON between binary data.
        for (start, _) in audit.match_indices("{\"v\":") {
            let mut records = serde_json::Deserializer::from_str(&audit[start..]).into_iter();
            let Some(Ok::<serde_json::Value, _>(event)) = records.next() else {
                continue;
            };
            let (Some(kind), Some(lease)) = (event["kind"].as_str(), event["lease_id"].as_str())
            else {
                continue;
            };
            let ends: &mut (usize, usize) = closed.entry(lease.to_string()).or_default();
            match kind {
                "browser_lease.revoke" | "browser_lease.crash" | "browser_lease.expire" => {
                    ends.0 += 1
                }
                "browser_lease.cleanup" => ends.1 += 1,
                _ => {}
            }
        }
        closed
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

/// Whether the process `pid` still runs.
fn runs(pid: i32) -> bool {
    unsafe { libc::kill(pid, 0) == 0 }
}

/// Connect to a `SOCK_SEQPACKET` socket and send nothing; `None` while its queue is full.
fn connect_idle(path: &Path) -> Option<OwnedFd> {
    connect(path, libc::SOCK_NONBLOCK)
}

fn connect(path: &Path, flags: libc::c_int) -> Option<OwnedFd> {
    let flags = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | flags;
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

/// Of two profiles, with a browser launch under way. New sessions can start afterwards.
#[test]
fn one_command_ends_the_sessions_of_all_profiles_at_once() {
    let mut daemon = Daemon::start();
    daemon.run("other", &["/usr/bin/sleep", "120"]);
    daemon.launch_browsers();
    let running = daemon.sessions();
    assert!(running >= 2, "{running}");

    let refused = daemon.admin(&["principals", "revoke", "--all"]);
    assert!(!refused.status.success(), "it needs --confirm");
    assert_eq!(daemon.sessions(), running);

    let answer = daemon.admin_quick(&["principals", "revoke", "--all", "--confirm"]);
    assert!(answer.contains(&format!("sessions: {running}")), "{answer}");
    assert_eq!(daemon.sessions(), 0);
    daemon.assert_no_browser_is_left();

    daemon.run("other", &["/usr/bin/sleep", "120"]);
    assert_eq!(daemon.sessions(), 1);
}

/// A daemon that follows its file, and the file's content. The tests with it wait for several looks
/// at the file, so each case has a test of its own: they wait at the same time.
fn start_following() -> (Daemon, String) {
    let daemon = Daemon::start_with_settings("reload_on_change = true\nrestart_id = \"1\"");
    let config = std::fs::read_to_string(daemon.dir.path().join("config.toml")).unwrap();
    assert_eq!(daemon.config_applied(), Some(true));
    (daemon, config)
}

/// Where the table of the profile `other` is in `config`.
fn table_of_other(config: &str) -> std::ops::Range<usize> {
    let start = config.find("[agents.profiles.other]").unwrap();
    start..start + config[start..].find("[agents.profiles.p3]").unwrap()
}

#[test]
fn a_changed_file_ends_only_the_browsers_of_changed_profiles() {
    let (mut daemon, config) = start_following();
    let many = daemon.launch_browser("many");
    let other = daemon.launch_browser("other");

    let changed = config.replace(
        "[agents.profiles.other]",
        "[[agents.profiles.many.rules]]\nrp_id = \"example.com\"\nauthenticate = \"allow\"\n\n\
         [agents.profiles.other]",
    );
    assert_ne!(changed, config);
    daemon.write_config(&changed);
    daemon.wait_for("the end of the browser", |_| !runs(many));
    assert!(runs(other));
    assert_eq!(daemon.config_applied(), Some(true));
    assert!(daemon.audit().contains("\"policy_reload\""));
}

/// `refused`: the new content, or `None` to remove the file.
fn assert_refused_file_ends_no_browser(refused: impl Fn(&str) -> Option<String>) {
    let (mut daemon, config) = start_following();
    let many = daemon.launch_browser("many");
    match refused(&config) {
        Some(refused) => daemon.write_config(&refused),
        None => std::fs::remove_file(daemon.dir.path().join("config.toml")).unwrap(),
    }
    daemon.wait_for("the refusal", |d| d.config_applied() == Some(false));
    assert_eq!(daemon.metrics().removed_with_access, Some(0));
    assert!(runs(many));

    daemon.write_config(&config);
    daemon.wait_for("the file from before", |d| d.config_applied() == Some(true));
    assert!(!daemon.audit().contains("\"policy_reload\""));
}

#[test]
fn a_file_that_is_not_toml_ends_no_browser() {
    assert_refused_file_ends_no_browser(|_| Some("[agents".to_string()));
}

#[test]
fn a_change_that_needs_a_restart_ends_no_browser() {
    assert_refused_file_ends_no_browser(|config| {
        let new = config[table_of_other(config)].replace("profiles.other", "profiles.new");
        Some(format!("{config}\n{new}"))
    });
}

#[test]
fn a_missing_file_ends_no_browser() {
    assert_refused_file_ends_no_browser(|_| None);
}

#[test]
fn a_file_that_the_command_refused_first_is_followed_again() {
    let (daemon, config) = start_following();
    daemon.write_config("[agents");
    let refused = daemon.admin(&["policy", "reload", "many"]);
    assert!(!refused.status.success());
    assert_eq!(daemon.config_applied(), Some(false));
    daemon.write_config(&config);
    daemon.wait_for("the file from before", |d| d.config_applied() == Some(true));
}

/// First with a change that needs a restart, then alone.
#[test]
fn a_changed_file_without_a_profile_ends_its_browser() {
    let (mut daemon, config) = start_following();
    let mut without = config.clone();
    without.replace_range(table_of_other(&config), "");
    // Never attached, which ends it after 30 s.
    let other = daemon.launch_browser("other");
    let restart = without.replace("restart_id = \"1\"", "restart_id = \"2\"");
    daemon.write_config(&restart);
    daemon.wait_for("the refusal", |d| d.config_applied() == Some(false));
    assert_eq!(daemon.metrics().removed_with_access, Some(1));
    let refused = daemon.admin(&["policy", "reload", "many"]);
    let error = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(
        error.contains("restart_id changed (it waits for the restart"),
        "{error}"
    );
    assert!(
        error.contains("keep their access until the restart: other"),
        "{error}"
    );
    // A file that does not say who is removed changes nothing about that.
    daemon.write_config("[agents");
    assert!(!daemon.admin(&["policy", "reload", "many"]).status.success());
    assert_eq!(daemon.metrics().removed_with_access, Some(1));
    std::fs::remove_file(daemon.dir.path().join("config.toml")).unwrap();
    std::thread::sleep(Duration::from_secs(12)); // Two looks.
    assert_eq!(daemon.metrics().removed_with_access, Some(1));
    assert!(runs(other));
    daemon.write_config(&without);
    daemon.wait_for("the end of the removed one", |_| !runs(other));
    daemon.wait_for("the file", |d| d.config_applied() == Some(true));
    assert_eq!(daemon.metrics().removed_with_access, Some(0));
}

#[test]
fn a_changed_file_waits_for_the_command_unless_the_daemon_shall_follow_it() {
    let mut daemon = Daemon::start();
    let browser = daemon.launch_browser("many");
    let config = std::fs::read_to_string(daemon.dir.path().join("config.toml")).unwrap();
    daemon.write_config(&config.replace(
        "mode = \"same-user\"",
        "mode = \"same-user\"\nmax_operations = 3",
    ));
    std::thread::sleep(Duration::from_secs(12));
    assert!(runs(browser));
    assert_eq!(daemon.config_applied(), None);

    daemon.admin_ok(&["policy", "reload", "many"]);
    daemon.wait_for("the end of the browser", |_| !runs(browser));
    assert_eq!(daemon.sessions(), 1, "the agent goes on");
}

#[test]
fn revoking_a_session_does_not_wait_for_its_own_browser_launch() {
    let mut daemon = Daemon::start();
    let session = daemon.launch_browsers();

    daemon.admin_quick(&["principals", "revoke", &session, "--confirm"]);
    assert_eq!(daemon.sessions(), 0);
    daemon.assert_no_browser_is_left();
}

/// Its profile, and nobody else's.
#[test]
fn a_browser_that_stores_too_much_is_ended_alone() {
    let mut daemon = Daemon::start();
    daemon.launch_browsers();
    std::fs::write(daemon.dir.path().join("browsers.fill"), "").unwrap();
    let command = format!(
        "'{}' agent browser --profile other",
        env!("CARGO_BIN_EXE_passless")
    );
    daemon.run("other", &["/usr/bin/bash", "-c", &command]);
    daemon.wait_for("the second browser", |d| d.browsers().len() == 2);
    let runs = |pid: i32| unsafe { libc::kill(pid, 0) } == 0;
    daemon.wait_for("its end", |d| !runs(d.browsers()[1]));
    assert!(runs(daemon.browsers()[0]));

    let profiles = daemon.dir.path().join("run/passless/browser");
    daemon.wait_for("the removal of its profile", |_| {
        std::fs::read_dir(&profiles).unwrap().count() == 1
    });
    let audit = daemon.audit();
    let revoked: Vec<_> = audit.matches("browser_lease.revoke").collect();
    assert_eq!(revoked.len(), 1, "{audit}");
    assert!(audit.contains("profile_over_limit"), "{audit}");
}

/// The sessions are revoked, and their launches fail, just when the browsers go over the limit.
#[test]
fn a_browser_over_the_limit_is_closed_once_whatever_else_ends_it() {
    const ROUNDS: usize = 9;
    let mut daemon = Daemon::start();
    daemon.launch_browsers();
    std::fs::write(daemon.dir.path().join("browsers.fill"), "").unwrap();
    let command = format!(
        "'{}' agent browser --profile other",
        env!("CARGO_BIN_EXE_passless")
    );
    let runs = |pid: i32| unsafe { libc::kill(pid, 0) } == 0;
    for round in 1..=ROUNDS {
        let session = daemon.run("other", &["/usr/bin/bash", "-c", &command]);
        daemon.wait_for("a browser", |d| d.browsers().len() == round + 1);
        // The limit is 67 MB; in the last round nothing else ends the browser.
        let stored = 59_000_000 + round as u64 * 2_000_000;
        let started = Instant::now();
        while runs(daemon.browsers()[round]) && (round == ROUNDS || daemon.filled() < stored) {
            assert!(started.elapsed() < Duration::from_secs(20), "it goes on");
            std::thread::sleep(Duration::from_millis(1));
        }
        daemon.admin(&["principals", "revoke", &session, "--confirm"]);
    }
    daemon.wait_for("their end", |d| !d.browsers()[1..].iter().any(|b| runs(*b)));
    // One that is closed again would be audited again.
    std::thread::sleep(Duration::from_secs(1));
    let mut closed = daemon.closed();
    closed.retain(|_, ends| *ends != (0, 0));
    assert!(
        closed.len() == ROUNDS && closed.values().all(|ends| *ends == (1, 1)),
        "{closed:?}"
    );
    assert!(daemon.audit().contains("profile_over_limit"));
    assert!(runs(daemon.browsers()[0]), "the other one goes on");
}

#[test]
fn the_daemon_ends_after_the_browsers_that_it_was_closing() {
    for delay in [0, 30, 60, 90, 120, 150] {
        let mut daemon = Daemon::start();
        std::fs::write(daemon.dir.path().join("browsers.fill"), "").unwrap();
        let command = format!(
            "'{}' agent browser --profile other",
            env!("CARGO_BIN_EXE_passless")
        );
        daemon.run("other", &["/usr/bin/bash", "-c", &command]);
        daemon.wait_for("the browser", |d| d.browsers().len() == 1);
        std::thread::sleep(Duration::from_millis(delay));
        unsafe { libc::kill(daemon.children[0].id() as i32, libc::SIGTERM) };
        daemon.children[0].wait().unwrap();

        assert!(!daemon.has_browser(), "after {delay} ms");
        let closed = daemon.closed();
        assert!(
            closed.len() == 1 && closed.values().all(|ends| *ends == (1, 1)),
            "after {delay} ms: {closed:?}"
        );
        let profiles = daemon.dir.path().join("run/passless/browser");
        assert_eq!(std::fs::read_dir(profiles).unwrap().count(), 0);
    }
}

#[test]
fn terminated_sessions_lose_their_browsers_together() {
    let mut daemon = Daemon::start();
    // The daemon waits this long for each of these.
    const SESSION_STOP: Duration = Duration::from_secs(5);
    let command = format!(
        "trap '' TERM; '{}' agent browser --profile many & while :; do sleep 1; done",
        env!("CARGO_BIN_EXE_passless")
    );
    for launched in 1..=2 {
        daemon.run("many", &["/usr/bin/bash", "-c", &command]);
        daemon.wait_for("the browser", |d| d.browsers().len() == launched);
    }
    std::thread::scope(|scope| {
        let terminate = scope.spawn(|| daemon.terminate_sessions());
        daemon.assert_browsers_end_together(SESSION_STOP);
        terminate.join().unwrap();
    });
    assert_eq!(daemon.sessions(), 0);
}

/// Start a session of every profile that runs a browser.
fn start_a_browser_per_profile() -> Daemon {
    let mut daemon = Daemon::start();
    for profile in PROFILES {
        let command = format!(
            "'{}' agent browser --profile {profile}; sleep 120",
            env!("CARGO_BIN_EXE_passless")
        );
        daemon.start_sessions(profile, 1, &["/usr/bin/bash", "-c", &command]);
    }
    daemon.wait_for("the browsers", |d| d.browsers().len() == PROFILES.len());
    daemon
}

#[test]
fn sessions_without_a_client_lose_their_browsers_together() {
    let mut daemon = start_a_browser_per_profile();
    let in_turn = daemon.freeze_browsers();
    // The daemon sees the end of all clients at once.
    let pid = daemon.children[0].id() as i32;
    unsafe { libc::kill(pid, libc::SIGSTOP) };
    for run in &mut daemon.children[1..] {
        run.kill().unwrap();
        run.wait().unwrap();
    }
    unsafe { libc::kill(pid, libc::SIGCONT) };
    daemon.assert_browsers_end_together(in_turn);
    daemon.wait_for("the end of the sessions", |d| d.sessions() == 0);
}

#[test]
fn the_revocation_of_a_credential_closes_all_browsers_together() {
    let daemon = start_a_browser_per_profile();
    let in_turn = daemon.freeze_browsers();
    let credential = "0".repeat(64);
    std::thread::scope(|scope| {
        let revoke =
            scope.spawn(|| daemon.admin_ok(&["credential", "revoke", &credential, "--confirm"]));
        daemon.assert_browsers_end_together(in_turn);
        revoke.join().unwrap();
    });
}

/// Also two sessions of the same profile. Those of the other profiles keep theirs.
#[test]
fn a_policy_reload_closes_all_browsers_of_the_changed_profiles_together() {
    const UNCHANGED: [&str; 2] = ["other", "p3"];
    const CHANGED: [&str; 7] = ["many", "many", "p4", "p5", "p6", "p7", "p8"];
    let mut daemon = Daemon::start();
    let mut launch = |profiles: &[&str]| {
        let before = daemon.browsers().len();
        for profile in profiles {
            let command = format!(
                "'{}' agent browser --profile {profile}; sleep 120",
                env!("CARGO_BIN_EXE_passless")
            );
            daemon.start_sessions(profile, 1, &["/usr/bin/bash", "-c", &command]);
        }
        daemon.wait_for("the browsers", |d| {
            d.browsers().len() == before + profiles.len()
        });
        daemon.browsers()
    };
    let kept = launch(&UNCHANGED);
    launch(&CHANGED);
    daemon.freeze_browsers();
    let in_turn = BROWSER_STOP * CHANGED.len() as u32;

    let path = daemon.dir.path().join("config.toml");
    let mut config = std::fs::read_to_string(&path).unwrap();
    for profile in CHANGED {
        let table = format!("[agents.profiles.{profile}]\n");
        let changed = format!("{table}max_operations = 3\n");
        if !config.contains(&changed) {
            config = config.replace(&table, &changed);
        }
    }
    std::fs::write(&path, config).unwrap();

    std::thread::scope(|scope| {
        let reload = scope.spawn(|| daemon.admin_ok(&["policy", "reload", "other"]));
        daemon.assert_browsers_end_together_but(UNCHANGED.len(), in_turn);
        reload.join().unwrap();
    });
    let runs = |pid: &i32| unsafe { libc::kill(*pid, 0) } == 0;
    assert!(kept.iter().all(runs), "{kept:?} of {:?}", daemon.browsers());
}

/// The thread that follows the file and the command know of each other.
#[test]
fn a_file_that_is_put_back_after_a_reload_by_command_is_applied_again() {
    let daemon = Daemon::start_with_settings("reload_on_change = true");
    let path = daemon.dir.path().join("config.toml");
    let policy = |d: &Daemon| {
        let shown = d.admin_ok(&["policy", "show", "many"]);
        let digest = shown.lines().find(|line| line.contains("digest"));
        digest.expect(&shown).to_string()
    };
    let first = std::fs::read_to_string(&path).unwrap();
    let second = first.replace("profiles.many]\n", "profiles.many]\nmax_operations = 3\n");
    let before = policy(&daemon);
    std::fs::write(&path, &second).unwrap();
    daemon.wait_for("the change", |d| policy(d) != before);
    std::fs::write(&path, &first).unwrap();
    daemon.wait_for("the first file", |d| policy(d) == before);

    std::fs::write(&path, &second).unwrap();
    daemon.admin_ok(&["policy", "reload", "many"]);
    assert_ne!(policy(&daemon), before);
    std::fs::write(&path, &first).unwrap();
    daemon.wait_for("the first file again", |d| policy(d) == before);
}

/// Its agents get no other browser either, also not after `profile enable`.
#[test]
fn a_profile_that_a_reload_removes_ends_at_once_and_stays_out() {
    let mut daemon = Daemon::start();
    let command = format!(
        "'{}' agent browser --profile other; sleep 120",
        env!("CARGO_BIN_EXE_passless")
    );
    daemon.run("other", &["/usr/bin/bash", "-c", &command]);
    daemon.launch_browsers();
    daemon.wait_for("both browsers", |d| d.browsers().len() == 2);
    let listed = daemon.admin_ok(&["principals", "list"]);
    assert!(listed.contains("profile=other"), "{listed}");

    let path = daemon.dir.path().join("config.toml");
    let before = std::fs::read_to_string(&path).unwrap();
    let table = |name: &str| {
        let start = before.find(&format!("[agents.profiles.{name}]")).unwrap();
        let rest = &before[start..];
        let end = rest[1..].find("[agents.").map_or(rest.len(), |at| at + 1);
        rest[..end].to_string()
    };
    let without = before.replace(&table("other"), "");

    // With a profile that needs a restart, nothing changes, and the operator is told who is still in.
    let added = without.clone() + &table("p3").replace("p3", "new");
    std::fs::write(&path, added).unwrap();
    let refused = daemon.admin(&["policy", "reload", "many"]);
    let error = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(!refused.status.success());
    assert!(error.contains("agent profile 'new' was added"), "{error}");
    assert!(
        error.contains("keep their access until the restart: other"),
        "{error}"
    );
    assert_eq!(daemon.running_browsers(), 2);

    std::fs::write(&path, &without).unwrap();
    daemon.admin_ok(&["policy", "reload", "many"]);
    daemon.wait_for("the end of its browser", |d| d.running_browsers() == 1);
    let listed = daemon.admin_ok(&["principals", "list"]);
    assert!(!listed.contains("profile=other"), "{listed}");
    assert!(listed.contains("profile=many"), "{listed}");
    let token = daemon.dir.path().join("token");
    std::fs::write(&token, "token\n").unwrap();
    let stays_out = |daemon: &Daemon| {
        let sync = daemon
            .passless(&["agent-admin", "sync", "info", "other"])
            .stdin(std::fs::File::open(&token).unwrap())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        let error = String::from_utf8_lossy(&sync.stderr);
        assert!(
            error.contains("was removed from the configuration"),
            "{error}"
        );
        let enabled = daemon.admin(&["profile", "enable", "other"]);
        assert!(!enabled.status.success(), "{enabled:?}");
        let run = ["agent", "run", "--profile", "other", "--", "/usr/bin/true"];
        assert!(!daemon.passless(&run).status().unwrap().success());
    };
    stays_out(&daemon);

    // It comes back with a restart only.
    std::fs::write(&path, &before).unwrap();
    assert!(!daemon.admin(&["policy", "reload", "many"]).status.success());
    stays_out(&daemon);
    assert_eq!(daemon.running_browsers(), 1, "that of the other profile");
    let audit = daemon.audit();
    assert!(audit.contains("profile_disabled"), "{audit}");
}

#[test]
fn a_disabled_profile_is_not_synced_until_it_is_enabled() {
    let daemon = Daemon::start();
    let token = daemon.dir.path().join("token");
    std::fs::write(&token, "token\n").unwrap();
    let refused_as_disabled = || {
        let sync = daemon
            .passless(&["agent-admin", "sync", "info", "many"])
            .stdin(std::fs::File::open(&token).unwrap())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        String::from_utf8_lossy(&sync.stderr).contains("'many' is disabled")
    };
    assert!(!refused_as_disabled());
    daemon.admin_ok(&["profile", "disable", "many"]);
    assert!(refused_as_disabled());
    daemon.admin_ok(&["profile", "enable", "many"]);
    assert!(!refused_as_disabled());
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
        daemon.start_sessions("many", SESSIONS, &["/usr/bin/bash", "-c", &command]);
        daemon.wait_for("the browsers", |d| d.browsers().len() == SESSIONS);
    }
}

/// Also what only a new session or `browser launch` looks at.
#[test]
fn a_policy_reload_counts_for_new_sessions_and_browsers() {
    let mut daemon = Daemon::start();
    let ttl = |daemon: &mut Daemon| {
        let id = daemon.run("many", &["/usr/bin/sleep", "120"]);
        let shown = daemon.admin_ok(&["principals", "show", &id]);
        let number = |name: &str| -> u64 {
            let mut lines = shown.lines();
            let value = lines.find_map(|line| line.strip_prefix(name));
            value
                .unwrap_or_else(|| panic!("no {name} in {shown}"))
                .parse()
                .unwrap()
        };
        number("expires_at: ") - number("created_at: ")
    };
    assert!(ttl(&mut daemon) > 3500);

    let path = daemon.dir.path().join("config.toml");
    let table = "[agents.profiles.many]\n";
    let other = daemon.dir.path().join("other-browser");
    let script = std::fs::read_to_string(daemon.dir.path().join("browser")).unwrap();
    let script = script.replace("echo $$", "touch \"$0.started\"; echo $$");
    std::fs::write(&other, script).unwrap();
    std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o755)).unwrap();
    let changed = format!(
        "{table}max_session_ttl = 60\nbrowser_command = [{:?}]\n",
        other.display().to_string()
    );
    let config = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, config.replace(table, &changed)).unwrap();
    daemon.admin_ok(&["policy", "reload", "many"]);

    let ttl = ttl(&mut daemon);
    assert!((58..=60).contains(&ttl), "{ttl}");
    let launch = ["agent-admin", "browser", "launch", "--profile", "many"];
    let launch = daemon.passless(&launch).spawn().unwrap();
    daemon.children.push(launch);
    daemon.wait_for("the browser", |d| !d.browsers().is_empty());
    assert!(daemon.dir.path().join("other-browser.started").exists());
}

#[test]
fn a_disabled_profile_gets_no_new_session() {
    let mut daemon = Daemon::start();
    for round in 1..=10 {
        // Among the launches, so that some of them are under way.
        daemon.start_sessions("many", 12, &["/usr/bin/sleep", "120"]);
        let disable = ["agent-admin", "profile", "disable", "many"];
        let mut disable = daemon.passless(&disable).spawn().unwrap();
        daemon.start_sessions("many", 12, &["/usr/bin/sleep", "120"]);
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
    let mut daemon = Daemon::start_with_descriptors(160);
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
