//! The real daemon sends the user's passkeys, on both ways that it starts: with and without agents.
//!
//! These tests need the UHID device. Run them with `make test-e2e`, or with
//! `cargo test --all-features --test e2e_sync -- --ignored --test-threads=1`.
#![cfg(all(feature = "sync", feature = "agent"))]

#[allow(dead_code)]
mod fake_sync;

use std::fs::{self, DirBuilder, File, Permissions};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use fake_sync::Fake;
use serde_json::json;
use sha2::{Digest, Sha256};
use soft_fido2::request::{ClientDataHash, MakeCredentialRequest};
use soft_fido2::{Client, TransportList};
use soft_fido2_ctap::types::{RelyingParty, User};
use tempfile::TempDir;

struct Machine {
    fake: Fake,
    dir: TempDir,
    child: Option<Child>,
}

impl Machine {
    fn new(agents: bool) -> Self {
        let dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        for name in ["run", "home", "fido2"] {
            let path = dir.path().join(name);
            DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        let fake = Fake::start();
        let (root, url) = (dir.path().display(), &fake.url);
        let mut config = format!(
            r#"
backend_type = "local"
[local]
path = "{root}/fido2"
[sync]
server = "{url}"
sites = ["example.com"]
issuer = "{url}"
client_id = "passless-sync"
open_login_page = false
"#
        );
        if agents {
            config += &format!(
                r#"
[agents]
enabled = true
audit_path = "{root}/audit"
state_dir = "{root}/state"
"#
            );
        }
        fs::write(dir.path().join("config.toml"), config).unwrap();
        Self {
            fake,
            dir,
            child: None,
        }
    }

    fn passless(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_passless"));
        command
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.dir.path().join("home"))
            .env("XDG_RUNTIME_DIR", self.dir.path().join("run"))
            .env("XDG_STATE_HOME", self.dir.path().join("home/state"))
            .env("PASSLESS_CONFIG", self.dir.path().join("config.toml"))
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/bus")
            .env("PASSLESS_E2E_AUTO_ACCEPT_UV", "1")
            .env("PASSLESS_E2E_AUTO_ACCEPT_STORAGE", "1")
            .env("PASSLESS_LOG_LEVEL", "trace")
            .stdin(Stdio::null());
        command
    }

    /// Start the daemon, and return the directory of its sync.
    fn start(&mut self) -> PathBuf {
        let log = File::create(self.dir.path().join("log")).unwrap();
        let child = self.passless().stdout(Stdio::null()).stderr(log).spawn();
        self.child = Some(child.unwrap());
        let locks = self.dir.path().join("run/passless");
        let mut found = None;
        self.wait_for("daemon", |_| {
            let files = fs::read_dir(&locks).into_iter().flatten().flatten();
            let texts = files.filter_map(|file| fs::read_to_string(file.path()).ok());
            found = texts
                .flat_map(|text| text.lines().map(str::to_string).collect::<Vec<_>>())
                .find_map(|line| line.strip_prefix("sync=").map(PathBuf::from));
            found.is_some()
        });
        found.unwrap()
    }

    /// Log in as `passless sync login` does, but without a user.
    fn log_in(&self, dir: &std::path::Path) {
        let mut state = self.fake.state();
        let url = &self.fake.url;
        let pins = json!({
            "server": url, "issuer": url, "client_id": "passless-sync",
            "store": fake_sync::STORE, "key": state.key.public(),
            "endpoints": {
                "authorization_endpoint": format!("{url}/authorize"),
                "token_endpoint": format!("{url}/token"),
            },
        });
        let token = json!({ "login": "1", "refresh": state.log_in() });
        for (name, content) in [("server.json", pins), ("token.json", token)] {
            fs::write(dir.join(name), content.to_string()).unwrap();
        }
    }

    fn log(&self) -> String {
        fs::read_to_string(self.dir.path().join("log")).unwrap()
    }

    fn wait_for(&mut self, what: &str, mut done: impl FnMut(&Fake) -> bool) {
        let start = Instant::now();
        while !done(&self.fake) {
            let ended = self.child.as_mut().unwrap().try_wait().unwrap();
            let in_time = start.elapsed() < Duration::from_secs(30);
            assert!(ended.is_none() && in_time, "no {what}: {}", self.log());
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Ends the daemon as systemd does. Returns how long that took.
    fn stop(&mut self) -> Duration {
        let mut child = self.child.take().unwrap();
        let start = Instant::now();
        // SAFETY: the child is not reaped yet, so the PID is still its own.
        assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
        child.wait().unwrap();
        start.elapsed()
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Needs no access to the new hidraw device, so it also runs where nobody is logged in at the desktop.
#[test]
#[ignore]
fn the_daemon_asks_the_server_and_stops_at_once() {
    for agents in [false, true] {
        let mut machine = Machine::new(agents);
        let dir = machine.start();
        machine.log_in(&dir);
        machine.wait_for("comparison", |fake| {
            let lists = |line: &String| line == "GET /sync/v1/passkeys";
            fake.state().log.iter().any(lists)
        });
        let output = machine.passless().args(["sync", "status"]).output();
        let text = String::from_utf8(output.unwrap().stdout).unwrap();
        assert!(text.contains(fake_sync::STORE), "{text}");
        // `sync now` meets a server that hangs, and so does the stop of the daemon.
        machine.fake.state().hangs = Some("/sync".to_string());
        machine.fake.log();
        let mut now = machine.passless().args(["sync", "now"]).spawn().unwrap();
        machine.wait_for("request", |fake| !fake.state().log.is_empty());
        assert!(machine.stop() < Duration::from_secs(4));
        let _ = now.kill();
        let _ = now.wait();
        let log = machine.log();
        for secret in ["access-", "refresh-"] {
            assert!(!log.contains(secret), "{log}");
        }
    }
}

#[test]
#[ignore]
fn a_registration_reaches_the_server() {
    for agents in [false, true] {
        let mut machine = Machine::new(agents);
        let dir = machine.start();
        machine.log_in(&dir);
        register();
        machine.wait_for("copy", |fake| fake.state().copies.len() == 1);
        let items = fs::read_to_string(dir.join("items.json")).unwrap();
        assert!(items.contains("example.com"), "{items}");
        machine.stop();
    }
}

fn register() {
    let start = Instant::now();
    let mut transport = loop {
        let found = TransportList::enumerate().ok().and_then(|list| list.get(0));
        if let Some(transport) = found {
            break transport;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "no authenticator"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    let hash = ClientDataHash::from_slice(&Sha256::digest(b"{}")).unwrap();
    let rp = RelyingParty {
        id: "example.com".to_string(),
        name: None,
    };
    let user = User {
        id: vec![1; 8],
        name: Some("alice".to_string()),
        display_name: None,
    };
    let request = MakeCredentialRequest::new(hash, rp, user)
        .with_resident_key(true)
        .with_user_verification(true);
    Client::make_credential(&mut transport, request).unwrap();
}
