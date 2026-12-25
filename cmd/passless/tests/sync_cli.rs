//! `passless sync` against a provider and a server on this machine. The test stands in for the running
//! daemon, which needs a UHID device: it holds the lock and answers the requests.
#![cfg(feature = "sync")]

#[allow(dead_code)]
mod fake_sync;

use std::fs::{self, DirBuilder, File, Permissions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use fake_sync::Fake;
use nix::fcntl::{Flock, FlockArg};
use serde_json::{Value, json};
use tempfile::TempDir;

struct Machine {
    fake: Fake,
    dir: TempDir,
    locks: Vec<Flock<File>>,
}

impl Machine {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        for name in ["run/passless", "home", "state/passless/sync"] {
            let path = dir.path().join(name);
            let mut builder = DirBuilder::new();
            builder.recursive(true).mode(0o700).create(path).unwrap();
        }
        Self {
            fake: Fake::start(),
            dir,
            locks: Vec::new(),
        }
    }

    fn sync_dir(&self, name: &str) -> PathBuf {
        self.dir.path().join("state/passless/sync").join(name)
    }

    /// A daemon that syncs the store `name`, and answers with `hello`.
    fn start_daemon(&mut self, name: &str, hello: Value) {
        let dir = self.sync_dir(name);
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let path = self.dir.path().join(format!("run/passless/{name}.lock"));
        let text = format!(
            "pid={}\nbackend=local\nstate=/stores/{name}\nsync={}\n",
            std::process::id(),
            dir.display()
        );
        fs::write(&path, text).unwrap();
        let file = File::open(&path).unwrap();
        let lock = Flock::lock(file, FlockArg::LockExclusiveNonblock);
        self.locks.push(lock.map_err(|(_, e)| e).unwrap());
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(50));
                let Ok(request) = fs::read(dir.join("request.json")) else {
                    continue;
                };
                let Ok(request) = serde_json::from_slice::<Value>(&request) else {
                    continue;
                };
                fs::remove_file(dir.join("request.json")).unwrap();
                let mut answer =
                    json!({ "id": request["id"], "done": true, "finished": 1, "left": 0 });
                if let Some(asked) = request["action"].get("hello") {
                    fs::write(dir.join("read"), asked["read"].to_string()).unwrap();
                    answer["hello"] = hello.clone();
                } else {
                    if request["action"].get("logout").is_some() {
                        answer["not_ended"] = "it answered 503".into();
                    }
                    fs::write(dir.join("asked"), request["action"].to_string()).unwrap();
                }
                fs::write(dir.join("answer.new"), answer.to_string()).unwrap();
                fs::rename(dir.join("answer.new"), dir.join("answer.json")).unwrap();
            }
        });
    }

    fn hello(&self) -> Value {
        json!({
            "config": {
                "server": self.fake.url,
                "sites": ["*"],
                "exclude": ["bank.example"],
                "issuer": self.fake.url,
                "client_id": "passless-sync",
                "scopes": ["passless_sync"],
                "open_login_page": true,
            },
            "passkeys": 12, "single_device": 3, "unread": 0, "locked": null, "stopped": null,
        })
    }

    fn passless(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_passless"));
        command
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.dir.path().join("home"))
            .env("XDG_RUNTIME_DIR", self.dir.path().join("run"))
            .env("XDG_STATE_HOME", self.dir.path().join("state"))
            .env("PASSLESS_CONFIG", self.dir.path().join("config.toml"))
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/bus")
            // Everything that any library logs.
            .env("RUST_LOG", "trace")
            .env("PASSLESS_LOG_LEVEL", "trace")
            .arg("sync")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    /// Whether it worked, and all that it printed.
    fn run(&self, args: &[&str], input: &str) -> (bool, String) {
        let mut child = self.passless(args).spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let output = child.wait_with_output().unwrap();
        let text = [output.stdout, output.stderr].concat();
        (
            output.status.success(),
            String::from_utf8_lossy(&text).into_owned(),
        )
    }

    /// `sync login --no-browser` by a user who answers `agrees` in the end.
    fn log_in(&self, agrees: &str) -> (bool, String) {
        self.log_in_while(agrees, None)
    }

    /// [`Self::log_in`], and before the user answers, something else happens.
    fn log_in_while(&self, agrees: &str, meanwhile: Option<&dyn Fn()>) -> (bool, String) {
        self.fake.log();
        let mut child = self.passless(&["login", "--no-browser"]).spawn().unwrap();
        let mut errors = child.stderr.take().unwrap();
        let errors = std::thread::spawn(move || {
            let mut text = String::new();
            errors.read_to_string(&mut text).unwrap();
            text
        });
        let mut text = String::new();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let mut input = child.stdin.take().unwrap();
        loop {
            let mut line = String::new();
            if output.read_line(&mut line).unwrap() == 0 {
                break;
            }
            if line.starts_with("http") {
                // The tokens come only now.
                let limits = fs::read_to_string(format!("/proc/{}/limits", child.id())).unwrap();
                let core = limits
                    .lines()
                    .find(|line| line.starts_with("Max core file size"));
                assert_eq!(
                    core.unwrap().split_whitespace().nth(4),
                    Some("0"),
                    "{limits}"
                );
                let address = self.fake.approve(line.trim());
                writeln!(input, "{address}").unwrap();
                if let Some(meanwhile) = meanwhile {
                    let is_asked = |line: &String| line.ends_with("/info");
                    while !self.fake.state().log.iter().any(is_asked) {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    meanwhile();
                }
                let _ = writeln!(input, "{agrees}");
            }
            text += &line;
        }
        let worked = child.wait().unwrap().success();
        (worked, text + &errors.join().unwrap())
    }
}

#[test]
fn a_login_shows_what_the_user_agrees_to_and_keeps_the_tokens_out_of_the_log() {
    let mut machine = Machine::new();
    let hello = machine.hello();
    machine.start_daemon("a", hello);
    let (worked, text) = machine.log_in("y\ny");
    assert!(worked, "{text}");
    let key = machine.fake.state().key.public().id.clone();
    for shown in [
        "local /stores/a",
        "profile:alice",
        &key,
        "You are logged in as: alice@example.org",
        "`*` leaves out 127.0.0.1 (your login provider)",
        "Add these to `exclude`",
        "without bank.example",
        "12 of these sites",
        "3 say \"single device\"",
        "EVERY site",
        "Logged in",
    ] {
        assert!(text.contains(shown), "{shown}: {text}");
    }

    let dir = machine.sync_dir("a");
    let token = fs::read_to_string(dir.join("token.json")).unwrap();
    let token: Value = serde_json::from_str(&token).unwrap();
    let refresh = token["refresh"].as_str().unwrap();
    assert!(machine.fake.state().refresh_tokens.contains(refresh));
    assert_eq!(fs::read_to_string(dir.join("read")).unwrap(), "true");
    let mode = fs::metadata(dir.join("token.json")).unwrap().permissions();
    assert_eq!(mode.mode() & 0o777, 0o600);
    let verifier = machine.fake.state().forms[0]["code_verifier"].clone();
    for secret in [refresh, "access-", &verifier] {
        assert!(!text.contains(secret), "{secret}: {text}");
    }

    // The key changed: the user sees it.
    machine.fake.state().key = passless_core::sync::seal::ServerKey::derive(&[2; 32]);
    let (worked, text) = machine.log_in("y");
    assert!(worked && text.contains("ANOTHER KEY"), "{text}");

    // Another account or server needs a logout first.
    machine.fake.state().store = "profile:bob".to_string();
    let (worked, text) = machine.log_in("y");
    assert!(!worked && text.contains("sync logout"), "{text}");
    let pins = fs::read_to_string(dir.join("server.json")).unwrap();
    assert!(pins.contains("profile:alice"));
}

#[test]
fn a_login_that_the_user_does_not_want_leaves_nothing() {
    let mut machine = Machine::new();
    let hello = machine.hello();
    machine.start_daemon("a", hello);
    // Another account, and then not these passkeys.
    for answers in ["n", "y\nn"] {
        let (worked, text) = machine.log_in(answers);
        assert!(!worked && text.contains("nothing was sent"), "{text}");
    }
    machine.fake.state().account = json!({ "sub": "1" });
    let (worked, text) = machine.log_in("n");
    assert!(!worked && text.contains("does not say who"), "{text}");
    assert!(!machine.sync_dir("a").join("token.json").exists());
    assert!(machine.fake.state().refresh_tokens.is_empty(), "revoked");

    // It would end within hours.
    machine.fake.state().gives_refresh_token = false;
    machine.fake.state().access_tokens.clear();
    let (worked, text) = machine.log_in("y\ny");
    assert!(!worked && text.contains("offline_access"), "{text}");
    assert!(!machine.sync_dir("a").join("token.json").exists());
    assert!(machine.fake.state().access_tokens.is_empty(), "revoked");
    machine.fake.state().gives_refresh_token = true;

    machine.fake.state().counter = "increment".to_string();
    let (worked, text) = machine.log_in("y\ny");
    assert!(!worked && text.contains("signature_counter"), "{text}");
}

#[test]
fn a_login_waits_for_the_end_of_a_logout() {
    let mut machine = Machine::new();
    let hello = machine.hello();
    machine.start_daemon("a", hello);
    leave(&machine);
    let (worked, text) = machine.log_in("y\ny");
    let way_out = "`passless sync logout` to keep the rest";
    assert!(!worked && text.contains(way_out), "{text}");
    assert!(machine.fake.log().is_empty());
}

/// Without a login it never ends.
#[test]
fn a_logout_that_lost_its_login_goes_on_with_another_one() {
    // The second one is a file that is damaged or missing.
    for reason in ["login_lost", "not_logged_in"] {
        finishes_a_logout(reason);
    }
}

fn finishes_a_logout(reason: &str) {
    let mut machine = Machine::new();
    let mut hello = machine.hello();
    hello["stopped"] = json!({ "reason": reason });
    machine.start_daemon("a", hello);
    assert!(machine.log_in("y\ny").0);
    leave(&machine);
    let token = || fs::read(machine.sync_dir("a").join("token.json")).unwrap();
    let before = token();

    let (worked, text) = machine.log_in("n");
    assert!(!worked && text.contains("nothing was deleted"), "{text}");
    let store = std::mem::replace(&mut machine.fake.state().store, "profile:bob".to_string());
    let (worked, text) = machine.log_in("y");
    assert!(!worked && text.contains("another store"), "{text}");
    machine.fake.state().store = store;
    assert_eq!(token(), before);

    // In another terminal the user logs out and in again, or only logs out.
    let state = machine.sync_dir("a").join("items.json");
    let server = machine.sync_dir("a").join("server.json");
    let pins = fs::read(&server).unwrap();
    let new_state = || fs::write(&state, r#"{"v":1,"items":{}}"#).unwrap();
    let no_pins = || fs::remove_file(&server).unwrap();
    for meanwhile in [&new_state as &dyn Fn(), &no_pins] {
        let logins = machine.fake.state().refresh_tokens.clone();
        let (worked, text) = machine.log_in_while("y", Some(meanwhile));
        assert!(!worked && text.contains("was faster"), "{text}");
        assert_eq!(machine.fake.state().refresh_tokens, logins);
        assert_eq!(token(), before);
        fs::write(&server, &pins).unwrap();
        leave(&machine);
    }

    let (worked, text) = machine.log_in("y");
    assert!(
        worked && text.contains("Delete the copies that are left (1), and log out?"),
        "{text}"
    );
    assert!(!text.contains("Send these passkeys?"), "{text}");
    assert_ne!(token(), before);
}

/// The user agreed to replace the login of before, not one that they made since in another terminal.
#[test]
fn a_login_does_not_replace_one_that_was_faster() {
    let mut machine = Machine::new();
    let hello = machine.hello();
    machine.start_daemon("a", hello);
    let token = || fs::read(machine.sync_dir("a").join("token.json")).unwrap();
    let saved = std::cell::RefCell::new(Vec::new());
    let meanwhile = || {
        assert!(machine.log_in("y\ny").0);
        *saved.borrow_mut() = token();
    };
    let (worked, text) = machine.log_in_while("y\ny", Some(&meanwhile));
    assert!(!worked && text.contains("was faster"), "{text}");
    assert_eq!(token(), *saved.borrow());
    assert_eq!(machine.fake.state().refresh_tokens.len(), 1);
}

#[test]
fn a_login_that_cannot_be_saved_does_not_stay_open_at_the_provider() {
    let mut machine = Machine::new();
    let hello = machine.hello();
    machine.start_daemon("a", hello);
    fs::create_dir(machine.sync_dir("a").join("token.json")).unwrap();
    let (worked, text) = machine.log_in("y\ny");
    assert!(!worked && text.contains("Send these passkeys?"), "{text}");
    assert!(machine.fake.state().refresh_tokens.is_empty());
}

/// `passless sync logout --delete-copies` is not finished.
fn leave(machine: &Machine) {
    let item =
        json!({ "rp": "example.com", "status": "withdrawn", "mark": "deleted", "copy": true });
    let state = json!({ "v": 1, "leaving": true, "items": { "AQ": item } });
    let file = machine.sync_dir("a").join("items.json");
    fs::write(file, state.to_string()).unwrap();
}

/// The browser of this user, on this computer.
#[test]
fn a_login_page_in_the_browser_ends_at_this_computer() {
    for starts in [false, true] {
        logs_in_with_a_copied_address(starts);
    }
}

/// The browser does not open, also if systemd says that it started it, so the user copies the address.
fn logs_in_with_a_copied_address(starts: bool) {
    let mut machine = Machine::new();
    let hello = machine.hello();
    machine.start_daemon("a", hello);
    let bin = machine.dir.path().join("bin");
    fs::create_dir(&bin).unwrap();
    if starts {
        std::os::unix::fs::symlink("/bin/true", bin.join("systemd-run")).unwrap();
    }
    let mut command = machine.passless(&["login"]);
    let mut child = command.env("PATH", bin).spawn().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
    let first = output.next().unwrap().unwrap() + &output.next().unwrap().unwrap();
    assert_eq!(first.contains("opens in your browser"), starts, "{first}");
    let page = output.find(|line| line.as_ref().unwrap().starts_with("http"));
    let answer = fake_sync::get(&machine.fake.approve(&page.unwrap().unwrap()), None);
    assert!(answer.contains("You can close this page"), "{answer}");
    write!(child.stdin.take().unwrap(), "y\ny\n").unwrap();
    let rest: Vec<_> = output.map(Result::unwrap).collect();
    assert!(child.wait().unwrap().success(), "{rest:?}");
}

#[test]
fn a_logout_tells_what_is_left() {
    let mut machine = Machine::new();
    let hello = machine.hello();
    machine.start_daemon("a", hello);
    let item = |mark: Value| json!({ "rp": "example.com", "status": "waiting", "mark": mark, "copy": true });
    let state = json!({
        "v": 1, "items": { "AQ": item("deleted".into()), "Ag": item("changed".into()) },
    });
    let file = machine.sync_dir("a").join("items.json");
    fs::write(file, state.to_string()).unwrap();
    let (worked, text) = machine.run(&["logout"], "");
    assert!(worked && text.contains("still waiting (1)"), "{text}");
    assert!(
        text.contains("did not end the login: it answered 503"),
        "{text}"
    );
}

#[test]
fn the_commands_find_the_daemon_that_runs() {
    let mut machine = Machine::new();
    // The lock of one that ended.
    let stale = "pid=1\nbackend=local\nstate=/stores/old\nsync=/nowhere\n";
    fs::write(machine.dir.path().join("run/passless/old.lock"), stale).unwrap();
    for command in [&["login"][..], &["now"], &["resend", "--all"], &["logout"]] {
        let (worked, text) = machine.run(command, "");
        assert!(!worked && text.contains("no running passless"), "{text}");
    }
    assert!(machine.fake.log().is_empty());

    let hello = machine.hello();
    machine.start_daemon("a", hello.clone());
    let asked = |machine: &Machine, name: &str| {
        fs::read_to_string(machine.sync_dir(name).join("asked")).unwrap_or_default()
    };
    let (worked, text) = machine.run(&["now"], "");
    assert!(worked, "{text}");
    assert_eq!(
        asked(&machine, "a"),
        r#"{"now":{"confirmed":{"held":[],"lost":[]}}}"#
    );
    // Only a login waits until all passkeys are read.
    let read = fs::read_to_string(machine.sync_dir("a").join("read"));
    assert_eq!(read.unwrap(), "false");

    machine.start_daemon("b", hello);
    let gone = json!({ "rp": "example.com", "status": "gone", "copy": true });
    let waiting = json!({ "rp": "example.net", "status": "waiting", "copy": false });
    let state = json!({ "v": 1, "items": { "AQ": gone, "Ag": waiting } });
    let file = machine.sync_dir("b").join("items.json");
    fs::write(file, state.to_string()).unwrap();
    for (command, answer) in [
        (
            &["resend", "exmaple.com"][..],
            "no passkey for exmaple.com is gone",
        ),
        (
            &["resend", "example.net"],
            "no passkey for example.net is gone",
        ),
    ] {
        let (worked, text) = machine.run(command, "2\n");
        assert!(!worked && text.contains(answer), "{text}");
    }
    let (worked, text) = machine.run(&["resend", "--all"], "1\n");
    assert!(!worked && text.contains("no passkey is gone"), "{text}");
    assert_eq!(asked(&machine, "b"), "");

    let (worked, text) = machine.run(&["resend", "example.com"], "2\n");
    assert!(worked && text.contains("/stores/a") && text.contains("/stores/b"));
    assert!(text.contains("`passless sync now` sends them"), "{text}");
    assert_eq!(asked(&machine, "b"), r#"{"resend":{"site":"example.com"}}"#);
    let (worked, _) = machine.run(&["logout", "--delete-copies"], "3\n");
    assert!(!worked);
}

#[test]
fn deletions_are_only_confirmed_after_they_were_shown() {
    let mut machine = Machine::new();
    let hello = machine.hello();
    machine.start_daemon("a", hello);
    let item = |status: Value| json!({ "rp": "example.com", "status": status, "copy": true });
    let state = json!({
        "v": 1, "lost": ["AQ"],
        "items": { "AQ": item("sent".into()), "Ag": item("held".into()), "Aw": item("sent".into()) },
    });
    let dir = machine.sync_dir("a");
    fs::write(dir.join("items.json"), state.to_string()).unwrap();
    for (answers, expected) in [
        ("n\nn\n", json!({ "lost": [], "held": [] })),
        ("n\ny\n", json!({ "lost": [], "held": ["Ag"] })),
        ("y\nn\n", json!({ "lost": ["AQ"], "held": [] })),
        ("y\ny\n", json!({ "lost": ["AQ"], "held": ["Ag"] })),
        ("", json!({ "lost": [], "held": [] })),
    ] {
        let (worked, text) = machine.run(&["now", "--confirm"], answers);
        assert!(worked && text.contains("example.com: 1"), "{text}");
        assert!(!text.contains("nothing to confirm"), "{text}");
        let asked = fs::read_to_string(dir.join("asked")).unwrap();
        let asked: Value = serde_json::from_str(&asked).unwrap();
        assert_eq!(asked["now"]["confirmed"], expected);
    }
    fs::write(dir.join("items.json"), r#"{"v":1,"items":{}}"#).unwrap();
    let (worked, text) = machine.run(&["now", "--confirm"], "");
    assert!(worked && text.contains("nothing to confirm"), "{text}");
}

#[test]
fn the_status_needs_no_daemon() {
    let mut machine = Machine::new();
    let (worked, text) = machine.run(&["status"], "");
    assert!(worked && text.contains("no running passless"), "{text}");

    let hello = machine.hello();
    machine.start_daemon("a", hello);
    assert!(machine.log_in("y\ny").0);
    let state = json!({
        "v": 1,
        "stopped": { "reason": "clock", "ahead": 3600 },
        "ahead": 3600, "unknown": 2, "not_synced": 1,
        "items": {
            "AQ": { "rp": "example.com", "status": "sent", "copy": true },
            "Ag": { "rp": "example.com", "status": { "refused": "different_key" }, "copy": false },
            "Aw": { "rp": "example.com", "status": { "refused": "deleted_in_vault" }, "copy": true },
            "BA": { "rp": "example.com", "status": "waiting", "mark": "deleted", "copy": true },
        },
    });
    fs::write(machine.sync_dir("a").join("items.json"), state.to_string()).unwrap();
    // Without the daemon too.
    machine.locks.clear();
    let (worked, text) = machine.run(&["status"], "");
    assert!(worked, "{text}");
    for shown in [
        "60 minutes ahead of the server's",
        "profile:alice",
        "1 sent",
        "another passkey under this ID",
        "undelete",
        "1 deletion waiting",
        "2 at the server that are not known here",
        "1 at the server that are not from the sync",
    ] {
        assert!(text.contains(shown), "{shown}: {text}");
    }
    let output = machine.passless(&["status", "-o", "json"]).output();
    let report: Value = serde_json::from_slice(&output.unwrap().stdout).unwrap();
    assert_eq!(report[0]["stopped"]["reason"], "clock");
    assert_eq!(report[0]["passkeys"]["sent"], 1);
    assert_eq!(report[0]["refused"]["different_key"], 1);
    assert_eq!(report[0]["deletions_waiting"], 1);
}
