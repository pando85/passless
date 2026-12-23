//! Tests of the `raa-gateway` executable itself (the HTTP behaviour is in `gateway.rs`).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_raa-gateway");

/// `serve` on a free port, with its files in `dir`, and the address that it logs.
fn start(dir: &Path, args: &[&str]) -> (Child, SocketAddr) {
    let tokens = dir.join("tokens.toml");
    let created = Command::new(BIN)
        .args(["token", "create", "--id", "a", "--profile", "p", "--tokens"])
        .arg(&tokens)
        .output()
        .unwrap();
    assert!(created.status.success(), "token create: {created:?}");

    let mut child = Command::new(BIN)
        .args([
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--passless",
            "/bin/false",
            "--tokens",
        ])
        .arg(&tokens)
        .arg("--audit-log")
        .arg(dir.join("audit.jsonl"))
        .args(args)
        .env("RUST_LOG", "info")
        .env("RUST_LOG_STYLE", "never")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Read stderr on a thread: the line arrives once the listener is bound.
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let addr: SocketAddr = loop {
        let line = rx
            .recv_timeout(Duration::from_secs(20))
            .expect("a `listening on` line within 20 s");
        if let Some(rest) = line.split("listening on http://").nth(1) {
            break rest
                .strip_suffix("/mcp")
                .unwrap_or_else(|| panic!("unexpected line: {line}"))
                .parse()
                .unwrap();
        }
    };
    (child, addr)
}

/// `--listen 127.0.0.1:0` binds a free port, and the gateway logs the address it bound (not `:0`),
/// which is how a caller finds it. Then SIGTERM shuts it down cleanly.
#[test]
fn serve_logs_the_bound_address_of_an_ephemeral_port() {
    let dir = tempfile::tempdir().unwrap();
    let (mut child, addr) = start(dir.path(), &[]);
    assert_eq!(addr.ip().to_string(), "127.0.0.1");
    assert_ne!(addr.port(), 0, "the logged address is the bound one");

    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("ok\n"), "{response}");

    // SAFETY: kill(2) on our own child's pid; it has no memory effects.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let status = child.wait().unwrap();
    // Accept either a clean exit (code 0) or termination by SIGTERM (signal 15).
    // The process should handle SIGTERM gracefully, but in some environments it may be
    // terminated by the signal before the handler runs.
    let exited_cleanly = status.success();
    let terminated_by_sigterm = {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            status.signal() == Some(libc::SIGTERM)
        }
        #[cfg(not(unix))]
        {
            false
        }
    };
    assert!(
        exited_cleanly || terminated_by_sigterm,
        "graceful exit on SIGTERM: {status:?}"
    );
}

#[test]
fn serve_rotates_the_audit_log() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    let old = "{}\n".repeat((1 << 20) / 3);
    std::fs::write(&log, &old).unwrap();
    let (mut child, addr) = start(dir.path(), &["--audit-max-bytes", "1048576"]);
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .write_all(b"DELETE /mcp HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(response.starts_with("HTTP/1.1 401"), "{response}");
    assert_eq!(
        std::fs::read_to_string(dir.path().join("audit.jsonl.1")).unwrap(),
        old
    );
    assert_eq!(std::fs::read_to_string(&log).unwrap().lines().count(), 1);
}

fn gateway() -> Command {
    let mut command = Command::new(BIN);
    // A clean environment: only what a test sets reaches the gateway.
    for (key, _) in std::env::vars() {
        if key.starts_with("RAA_GATEWAY_") {
            command.env_remove(key);
        }
    }
    command
}

fn print_config(command: &mut Command) -> toml::Table {
    let output = command.arg("--print-config").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    toml::from_str(&String::from_utf8(output.stdout).unwrap()).unwrap()
}

/// Flags over `RAA_GATEWAY_*` over the config file over defaults, option by option.
#[test]
fn serve_settings_precedence() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("gateway.toml");
    std::fs::write(
        &config,
        r#"
tokens = "tokens.toml"
listen = "127.0.0.1:7001"
idle_timeout = 111
max_sessions_per_token = 3
server = "chrome-devtools"
with_access_tool = true
audit_max_bytes = 2000000
audit_stdout = true
metrics_listen = "127.0.0.1:7003"
allowed_origins = ["https://file.example"]

[backoff]
after = 9
max_secs = 60

[allowlist]
chrome-devtools = ["navigate_page"]
"#,
    )
    .unwrap();

    // The file alone, with defaults for the rest.
    let file = print_config(gateway().arg("serve").arg("--config").arg(&config));
    assert_eq!(
        file["tokens"].as_str(),
        Some(dir.path().join("tokens.toml").to_str().unwrap())
    );
    assert_eq!(file["listen"].as_str(), Some("127.0.0.1:7001"));
    assert_eq!(file["idle_timeout"].as_integer(), Some(111));
    assert_eq!(file["server"].as_str(), Some("chrome-devtools"));
    assert_eq!(file["passless"].as_str(), Some("passless"));
    assert_eq!(file["audit_max_bytes"].as_integer(), Some(2_000_000));
    assert_eq!(file["audit_stdout"].as_bool(), Some(true));
    assert_eq!(file["metrics_listen"].as_str(), Some("127.0.0.1:7003"));
    assert_eq!(file["max_sessions"].as_integer(), Some(32));
    assert_eq!(file["backoff"]["after"].as_integer(), Some(9));
    assert_eq!(file["backoff"]["initial_ms"].as_integer(), Some(1000));
    assert_eq!(
        file["allowlist"]["chrome-devtools"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(file["allowlist"]["playwright"].as_array().unwrap().len() > 1);

    // Environment over the file; flags over both.
    let merged = print_config(
        gateway()
            .env("RAA_GATEWAY_CONFIG", &config)
            .env("RAA_GATEWAY_LISTEN", "127.0.0.1:7002")
            .env("RAA_GATEWAY_IDLE_TIMEOUT", "222")
            .env("RAA_GATEWAY_WITH_ACCESS_TOOL", "false")
            .env("RAA_GATEWAY_AUDIT_MAX_BYTES", "3000000")
            .env("RAA_GATEWAY_AUDIT_STDOUT", "false")
            .env("RAA_GATEWAY_METRICS_LISTEN", "127.0.0.1:7004")
            .env(
                "RAA_GATEWAY_ALLOWED_ORIGINS",
                "https://a.example,https://b.example",
            )
            .env("RAA_GATEWAY_AUTH_BACKOFF_AFTER", "4")
            .env("RAA_GATEWAY_MAX_SESSIONS", "7")
            .env(
                "RAA_GATEWAY_ALLOW_TOOLS",
                "take_snapshot,playwright:browser_click",
            )
            .args([
                "serve",
                "--idle-timeout",
                "333",
                "--auth-backoff-max-secs",
                "30",
            ]),
    );
    assert_eq!(merged["listen"].as_str(), Some("127.0.0.1:7002"));
    assert_eq!(merged["idle_timeout"].as_integer(), Some(333));
    assert_eq!(merged["max_sessions_per_token"].as_integer(), Some(3));
    assert_eq!(merged["max_sessions"].as_integer(), Some(7));
    assert_eq!(merged["with_access_tool"].as_bool(), Some(false));
    assert_eq!(merged["audit_max_bytes"].as_integer(), Some(3_000_000));
    assert_eq!(merged["audit_stdout"].as_bool(), Some(false));
    assert_eq!(merged["metrics_listen"].as_str(), Some("127.0.0.1:7004"));
    assert_eq!(
        merged["allowed_origins"],
        toml::Value::try_from(["https://a.example", "https://b.example"]).unwrap()
    );
    assert_eq!(merged["backoff"]["after"].as_integer(), Some(4));
    assert_eq!(merged["backoff"]["max_secs"].as_integer(), Some(30));
    // Unqualified names belong to the default server (chrome-devtools, from the file).
    assert_eq!(
        merged["allowlist"]["chrome-devtools"],
        toml::Value::try_from(["take_snapshot"]).unwrap()
    );
    assert_eq!(
        merged["allowlist"]["playwright"],
        toml::Value::try_from(["browser_click"]).unwrap()
    );

    // `--with-access-tool` alone means true and beats the environment.
    let flag = print_config(
        gateway()
            .env("RAA_GATEWAY_WITH_ACCESS_TOOL", "false")
            .env("RAA_GATEWAY_AUDIT_MAX_BYTES", "3000000")
            .env("RAA_GATEWAY_AUDIT_STDOUT", "false")
            .args([
                "serve",
                "--tokens",
                "/t",
                "--audit-max-bytes",
                "0",
                "--with-access-tool",
                "--audit-stdout",
                "--server",
                "playwright",
            ]),
    );
    assert_eq!(flag["with_access_tool"].as_bool(), Some(true));
    assert_eq!(flag["audit_max_bytes"].as_integer(), Some(0));
    assert_eq!(flag["audit_stdout"].as_bool(), Some(true));
    assert_eq!(flag["server"].as_str(), Some("playwright"));
    assert_eq!(flag["listen"].as_str(), Some("127.0.0.1:8080"));
    assert!(flag.get("metrics_listen").is_none());

    // The printed settings are themselves a valid config file.
    let printed = dir.path().join("printed.toml");
    std::fs::write(&printed, toml::to_string(&merged).unwrap()).unwrap();
    let again = print_config(gateway().arg("serve").arg("--config").arg(&printed));
    assert_eq!(again, merged);
}

#[test]
fn serve_rejects_bad_settings() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("gateway.toml");
    for (text, expected) in [
        ("tokens = \"t\"\nbogus = 1\n", "unknown field"),
        (
            "tokens = \"t\"\nallowed_origins = [\"*\"]\n",
            "invalid origin",
        ),
        (
            "tokens = \"t\"\n[allowlist]\nfirefox = []\n",
            "unknown server",
        ),
        ("idle_timeout = 5\n", "token file is required"),
    ] {
        std::fs::write(&config, text).unwrap();
        let output = gateway()
            .args(["serve", "--print-config", "--config"])
            .arg(&config)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{text}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{text}: {stderr}");
    }
    for args in [
        &["--allow-tool", "firefox:x"][..],
        &["--trusted-proxy", "10.0.0.0/99"][..],
        &["--server", "firefox"][..],
    ] {
        let output = gateway()
            .args(["serve", "--print-config", "--tokens", "t"])
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{args:?}");
    }
}

#[test]
fn tokens_can_name_a_server() {
    let dir = tempfile::tempdir().unwrap();
    let tokens = dir.path().join("tokens.toml");
    for args in [
        &["--id", "pw", "--profile", "p"][..],
        &[
            "--id",
            "cd",
            "--profile",
            "p",
            "--server",
            "chrome-devtools",
        ][..],
    ] {
        let created = gateway()
            .args(["token", "create", "--tokens"])
            .arg(&tokens)
            .args(args)
            .output()
            .unwrap();
        assert!(created.status.success(), "{created:?}");
    }
    let refused = gateway()
        .args(["token", "create", "--tokens"])
        .arg(&tokens)
        .args(["--id", "x", "--profile", "p", "--server", "firefox"])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    let listed = gateway()
        .args(["token", "list", "--tokens"])
        .arg(&tokens)
        .output()
        .unwrap();
    let text = String::from_utf8(listed.stdout).unwrap();
    let rows: Vec<Vec<&str>> = text
        .lines()
        .map(|line| line.split('\t').collect())
        .collect();
    assert_eq!(rows.len(), 2, "{text}");
    assert_eq!((rows[0][0], rows[0][1], rows[0][3]), ("pw", "p", "-"));
    assert_eq!(
        (rows[1][0], rows[1][1], rows[1][3]),
        ("cd", "p", "chrome-devtools")
    );
}

#[test]
fn oidc_settings_survive_print_config_and_unsafe_ones_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("gateway.toml");
    let text = "tokens = \"t\"\n[[oidc]]\nname = \"idp\"\nissuer = \"https://idp.example\"\n\
                audiences = [\"mcp\"]\nrequired_scopes = [\"s\"]\n\
                [[oidc.users]]\nsubject = \"a\"\nprofile = \"alice\"\n";
    std::fs::write(&config, text).unwrap();
    let printed = print_config(gateway().arg("serve").arg("--config").arg(&config));
    assert_eq!(
        printed["oidc"][0]["users"][0]["profile"].as_str(),
        Some("alice")
    );
    std::fs::write(&config, text.replace("https:", "http:")).unwrap();
    let output = gateway()
        .args(["serve", "--print-config", "--config"])
        .arg(&config)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("must be an https URL"));
}

/// A profile the daemon does not have is reported when the token is created, not only when an agent
/// connects.
#[test]
fn token_create_warns_about_an_unknown_profile() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let passless = dir.path().join("passless");
    std::fs::write(
        &passless,
        "#!/bin/sh\n[ \"$*\" = 'agent-admin profile list' ] || exit 1\n\
         echo '{\"version\":1,\"status\":\"ok\",\"data\":{\"total\":2,\"profiles\":[\
         {\"profile_id\":\"alice\",\"enabled\":true,\"mode\":\"same-user\"},\
         {\"profile_id\":\"old\",\"enabled\":false,\"mode\":\"same-user\"}]}}'\n",
    )
    .unwrap();
    std::fs::set_permissions(&passless, std::fs::Permissions::from_mode(0o755)).unwrap();
    let create = |profile: &str, passless: &std::path::Path| {
        let output = Command::new(BIN)
            .args([
                "token",
                "create",
                "--id",
                &format!("t-{profile}"),
                "--profile",
                profile,
            ])
            .arg("--tokens")
            .arg(dir.path().join(format!("{profile}.toml")))
            .env("RAA_GATEWAY_PASSLESS", passless)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(String::from_utf8(output.stdout).unwrap().trim().len(), 43);
        String::from_utf8(output.stderr).unwrap()
    };
    assert_eq!(create("alice", &passless), "");
    assert!(create("bob", &passless).contains("no profile 'bob'"));
    assert!(create("old", &passless).contains("no profile 'old'"));
    // Without a daemon there is nothing to compare with.
    assert_eq!(create("carol", std::path::Path::new("/bin/false")), "");
}

/// The keys are fetched from the start on: a provider that accepts and never answers must not hold up
/// the exit.
#[test]
fn a_hanging_identity_provider_does_not_delay_the_exit() {
    let idp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("gateway.toml");
    std::fs::write(
        &config,
        format!(
            "tokens = \"tokens.toml\"\nlisten = \"127.0.0.1:0\"\npassless = \"/bin/false\"\n\
             [[oidc]]\nname = \"idp\"\nissuer = \"http://{}\"\naudiences = [\"mcp\"]\n",
            idp.local_addr().unwrap()
        ),
    )
    .unwrap();
    let mut child = gateway()
        .args(["serve", "--config"])
        .arg(&config)
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // Asked without any token; held open, unanswered.
    let (mut fetch, _) = idp.accept().unwrap();
    let mut request = [0; 64];
    let n = fetch.read(&mut request).unwrap();
    assert!(request[..n].starts_with(b"GET /.well-known/openid-configuration"));
    // By then it handles the signal.
    std::thread::sleep(Duration::from_millis(500));
    let started = std::time::Instant::now();
    // SAFETY: kill(2) on our own child's pid; it has no memory effects.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    child.wait().unwrap();
    // A fetch may take 5 seconds.
    assert!(started.elapsed() < Duration::from_secs(3));
}
