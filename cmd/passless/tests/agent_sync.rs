//! `passless agent-admin sync` against a real daemon: what a gateway sends for a user's passless.
#![cfg(feature = "agent")]

use std::fs::{DirBuilder, Permissions};
use std::io::Write;
use std::net::TcpListener;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant, UNIX_EPOCH};

use passless_core::sync::record::SyncRecordV1;
use passless_core::sync::seal::{Binding, seal};
use passless_core::sync::{Info, encode_id};
use serde_json::{Value, json};
use soft_fido2::{Credential, CredentialKey, RelyingParty, User};
use tempfile::TempDir;

struct Daemon {
    dir: TempDir,
    child: Option<Child>,
}

impl Daemon {
    /// With the profiles `alice` (a store of its own), `shared` (none) and `vault`, whose passkeys
    /// are at `vault`.
    fn start(vault: &str) -> Self {
        // The daemon keeps no store below a directory that others can open.
        let dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        for name in ["run", "home", "fido2"] {
            DirBuilder::new()
                .mode(0o700)
                .create(dir.path().join(name))
                .unwrap();
        }
        let user = Command::new("id").arg("-un").output().unwrap().stdout;
        let user = String::from_utf8(user).unwrap();
        let user = user.trim();
        let root = dir.path().display();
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

[agents.profiles.alice]
mode = "same-user"
principal_user = "{user}"
storage.local = {{ path = "{root}/alice", pin_path = "{root}/alice-pin" }}

[agents.profiles.shared]
mode = "same-user"
principal_user = "{user}"

[agents.profiles.vault]
mode = "same-user"
principal_user = "{user}"
storage.vault = {{}}

[agents.vault]
address = "{vault}"
role = "agents"
sync.role = "sync"
"#
        );
        std::fs::write(dir.path().join("config.toml"), config).unwrap();
        let mut daemon = Self { dir, child: None };
        daemon.child = Some(daemon.passless(&["--agents-only"]).spawn().unwrap());
        let started = Instant::now();
        while !daemon.sync(&["key"], "").status.success() {
            assert!(started.elapsed() < Duration::from_secs(20), "no daemon");
            std::thread::sleep(Duration::from_millis(50));
        }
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

    fn sync(&self, args: &[&str], input: &str) -> Output {
        let mut child = self
            .passless(&["agent-admin", "sync"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // It may refuse before it has read everything.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        child.wait_with_output().unwrap()
    }

    /// The answer to `body`, and whether the command succeeded.
    fn ask(&self, action: &str, profile: &str, body: &Value) -> (bool, Value) {
        let principal = ["--external-principal", "oidc:company:alice"];
        let args = [&[action, profile], &principal[..]].concat();
        let output = self.sync(&args, &format!("\n{body}"));
        let answer = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{action} {body}: {output:?}"));
        (output.status.success(), answer)
    }
}

impl Daemon {
    /// As a service manager does.
    fn stop(&mut self) {
        let mut child = self.child.take().unwrap();
        let pid = child.id().to_string();
        assert!(Command::new("kill").arg(pid).status().unwrap().success());
        child.wait().unwrap();
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[test]
fn a_gateway_syncs_passkeys_into_the_store_of_a_profile() {
    let mut daemon = Daemon::start("http://127.0.0.1:9");
    let none = json!({});
    let (ok, info) = daemon.ask("info", "alice", &none);
    assert!(ok);
    let info: Info = serde_json::from_value(info).unwrap();
    assert_eq!((info.version, info.store.as_str()), (1, "profile:alice"));
    let key = daemon.sync(&["key", "-o", "plain"], "").stdout;
    assert_eq!(String::from_utf8(key).unwrap().trim(), info.key.id);

    let secret = [0x5a; 32];
    let passkey = Credential {
        id: vec![1; 32],
        rp: RelyingParty {
            id: "example.com".into(),
            name: None,
        },
        user: User {
            id: vec![2; 16],
            name: Some("account-name".into()),
            display_name: None,
        },
        sign_count: 1,
        alg: -7,
        key: CredentialKey::software(soft_fido2_ctap::SecBytes::new(secret.to_vec())),
        created: 1,
        discoverable: true,
        backup_state: Default::default(),
        extensions: Default::default(),
    };
    let binding = Binding {
        store: &info.store,
        rp: "example.com",
        id: &passkey.id,
    };
    let id = encode_id(&passkey.id);
    let put_at = |time| {
        let record = SyncRecordV1::new(&passkey, time).unwrap();
        let sealed = encode_id(&seal(&info.key, binding, &record).unwrap());
        let body = json!({ "v": 1, "rp": "example.com", "key": info.key.id, "sealed": sealed });
        json!({ "id": id, "body": body })
    };
    let now = UNIX_EPOCH.elapsed().unwrap().as_secs();
    let put = put_at(now);
    for result in ["created", "unchanged"] {
        let answer = daemon.ask("put", "alice", &put);
        assert_eq!(answer, (true, json!({ "result": result })));
    }
    assert_eq!(
        daemon.ask("list", "alice", &none),
        (
            true,
            json!({
                "items": [{ "id": id, "rp": "example.com", "synced": true }],
                "next": null
            })
        )
    );
    let (ok, late) = daemon.ask("put", "alice", &put_at(now - 3600));
    assert!(!ok && late["error"] == "clock", "{late}");
    assert!((now..now + 600).contains(&late["time"].as_u64().unwrap()));
    let refused = |error: &str| (false, json!({ "error": error }));
    for profile in ["shared", "nobody", "not/a profile"] {
        assert_eq!(daemon.ask("put", profile, &put), refused("no_own_store"));
    }
    let answer = daemon.sync(&["info", "alice"], &"x".repeat(13_000)).stdout;
    let answer: Value = serde_json::from_slice(&answer).unwrap();
    assert_eq!(answer, json!({ "error": "too_large" }));
    let mut longer = put.clone();
    longer["body"]["name"] = "x".into();
    assert_eq!(daemon.ask("put", "alice", &longer), refused("malformed"));
    longer["body"]["v"] = 2.into();
    assert_eq!(daemon.ask("put", "alice", &longer), refused("version"));
    longer["body"]["name"] = "x".repeat(20_000).into();
    assert_eq!(daemon.ask("put", "alice", &longer), refused("too_large"));

    let delete = json!({ "id": id, "body": { "v": 1, "rp": "example.com" } });
    for _ in 0..2 {
        let answer = daemon.ask("delete", "alice", &delete);
        assert_eq!(answer, (true, json!({ "result": "deleted" })));
    }

    let exported = daemon
        .passless(&["agent-admin", "audit", "export"])
        .stdout(Stdio::piped())
        .output()
        .unwrap();
    let exported: Value = serde_json::from_slice(&exported.stdout).unwrap();
    let audit = std::fs::read_to_string(exported["data"]["path"].as_str().unwrap()).unwrap();
    for record in [
        "sync.put",
        "sync.delete",
        "sync.refused",
        "oidc:company:alice",
    ] {
        assert!(audit.contains(record), "{record}: {audit}");
    }
    for hidden in [id.as_str(), "account-name", &hex::encode(&passkey.id)] {
        assert!(!audit.contains(hidden), "{hidden}: {audit}");
    }
    daemon.stop();
    assert_eq!(daemon.ask("info", "alice", &none), refused("unavailable"));
}

#[test]
fn a_daemon_stops_in_time_while_a_sync_waits_for_vault() {
    let vault = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", vault.local_addr().unwrap());
    let mut daemon = Daemon::start(&address);
    let key = daemon.sync(&["key", "-o", "plain"], "").stdout;
    let key = String::from_utf8(key).unwrap();
    let body = json!({ "v": 1, "rp": "example.com", "key": key.trim(), "sealed": "AAAA" });
    let put = json!({ "id": "AQEBAQ", "body": body });
    let mut client = daemon
        .passless(&["agent-admin", "sync", "put", "vault"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = client.stdin.take().unwrap();
    // `{"sub": "alice"}`
    write!(input, "e30.eyJzdWIiOiJhbGljZSJ9.sig\n{put}").unwrap();
    drop(input);
    // Vault takes the connection of the login and never answers.
    let waiting = vault.accept().unwrap();
    let stopping = Instant::now();
    daemon.stop();
    assert!(stopping.elapsed() < Duration::from_secs(4), "killed");
    drop(waiting);
    let _ = client.wait();

    let mut audit = Vec::new();
    for file in std::fs::read_dir(daemon.dir.path().join("audit")).unwrap() {
        audit.extend(std::fs::read(file.unwrap().path()).unwrap());
    }
    let audit = String::from_utf8_lossy(&audit);
    let sync = audit.find("sync.put").expect("the sync is recorded");
    let stop = audit.find("daemon.stop").expect("the stop is recorded");
    assert!(sync < stop && audit[sync..stop].contains("unknown"));
}
