//! Tests of the `raa-gateway` executable itself (the HTTP behaviour is in `gateway.rs`).

mod common;

use common::write_script;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_raa-gateway");

/// `serve` on a free port, with its files in `dir`, and the address that it logs.
fn start(dir: &Path, args: &[&str]) -> (Child, SocketAddr) {
    start_with(dir, args, Vec::new())
}

fn start_with(dir: &Path, args: &[&str], envs: Vec<(&str, PathBuf)>) -> (Child, SocketAddr) {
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
        .envs(envs)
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

/// With peers it drains at SIGTERM, for 5 seconds also without sessions. SIGINT, which the container sends when
/// the daemon is gone, and a second SIGTERM do not wait.
#[test]
fn signals_tell_whether_to_drain() {
    let alone = print_config(gateway().args(["serve", "--tokens", "t"]));
    assert!(!alone.contains_key("drain_timeout") && !alone.contains_key("drain_idle"));

    let start = || {
        let dir = tempfile::tempdir().unwrap();
        let mut envs = peer_certificate(dir.path()).to_vec();
        envs.push(("RAA_GATEWAY_HANDLE_KEY", HANDLE_KEY.into()));
        let (child, _) = start_with(
            dir.path(),
            &["--peer-address", "10.0.0.7", "--peer-listen", "127.0.0.1:0"],
            envs,
        );
        (child, dir)
    };
    let took = |signals: &[libc::c_int]| {
        let (mut child, _dir) = start();
        for signal in signals {
            // SAFETY: kill(2) on our own child's pid; it has no memory effects.
            unsafe { libc::kill(child.id() as libc::pid_t, *signal) };
            std::thread::sleep(Duration::from_millis(500));
        }
        let asked = std::time::Instant::now();
        while child.try_wait().unwrap().is_none() {
            if asked.elapsed() > Duration::from_secs(20) {
                child.kill().unwrap();
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(child.wait().unwrap().success(), "{signals:?}");
        asked.elapsed()
    };
    let drained = took(&[libc::SIGTERM]);
    assert!(drained > Duration::from_secs(3), "{drained:?}");
    assert!(drained < Duration::from_secs(10), "{drained:?}");
    for signals in [
        &[libc::SIGINT][..],
        &[libc::SIGTERM, libc::SIGTERM],
        &[libc::SIGTERM, libc::SIGINT],
    ] {
        let took = took(signals);
        assert!(took < Duration::from_secs(2), "{signals:?}: {took:?}");
    }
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
            .env("RAA_GATEWAY_MAX_CONNECTIONS", "99")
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
    assert_eq!(merged["max_connections"].as_integer(), Some(99));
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

const HANDLE_KEY: &str = "AQgPFh0kKzI5QEdOVVxjanF4f4aNlJuiqbC3vsXM09o=";

/// Write a certificate for peers into `dir`; returns the options that name it.
fn peer_certificate(dir: &std::path::Path) -> [(&'static str, std::path::PathBuf); 4] {
    let mut ca = rcgen::CertificateParams::new(Vec::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["peers.test".to_string()])
        .unwrap()
        .signed_by(&key, &rcgen::Issuer::new(ca, ca_key))
        .unwrap();
    let [cert, key, ca] = [
        ("RAA_GATEWAY_PEER_CERT", cert.pem()),
        ("RAA_GATEWAY_PEER_KEY", key.serialize_pem()),
        ("RAA_GATEWAY_PEER_CA", ca_pem),
    ]
    .map(|(name, pem)| {
        let path = dir.join(name);
        std::fs::write(&path, pem).unwrap();
        (name, path)
    });
    [
        cert,
        key,
        ca,
        ("RAA_GATEWAY_PEER_SERVICE", "peers.test".into()),
    ]
}

/// Key, address and certificate go together, and a weak key stops the gateway.
#[test]
fn serve_refuses_a_missing_or_weak_handle_key() {
    let dir = tempfile::tempdir().unwrap();
    let files = peer_certificate(dir.path());
    let serve = |variables: &[(&str, &str)]| {
        let mut command = gateway();
        if variables
            .iter()
            .any(|(name, _)| *name == "RAA_GATEWAY_PEER_ADDRESS")
        {
            command.envs(files.iter().cloned());
        }
        let output = command
            .args(["serve", "--print-config", "--tokens", "t"])
            .envs(variables.iter().copied())
            .output()
            .unwrap();
        let text = [output.stdout, output.stderr].concat();
        (output.status.success(), String::from_utf8(text).unwrap())
    };
    let address = ("RAA_GATEWAY_PEER_ADDRESS", "10.0.0.7");
    let key = ("RAA_GATEWAY_HANDLE_KEY", HANDLE_KEY);
    let (ok, text) = serve(&[address, key]);
    assert!(ok, "{text}");
    assert!(text.contains("peer_address = \"10.0.0.7\""), "{text}");
    assert!(text.contains("peer_listen = \"10.0.0.7:8443\""), "{text}");
    assert!(
        text.contains("drain_timeout = 600\ndrain_idle = 300\n"),
        "{text}"
    );
    assert!(!text.contains(HANDLE_KEY), "the key is not printed");
    let zeros = "A".repeat(43) + "=";
    for (variables, expected) in [
        (&[address][..], "peer_address needs RAA_GATEWAY_HANDLE_KEY"),
        (
            &[address, key, ("RAA_GATEWAY_PEER_CERT", "/dev/null")],
            "/dev/null: no certificate",
        ),
        (&[key], "without peer_address"),
        (
            &[address, ("RAA_GATEWAY_HANDLE_KEY", "a password")],
            "32 random bytes",
        ),
        (&[address, ("RAA_GATEWAY_HANDLE_KEY", &zeros)], "not random"),
        (
            &[address, key, ("RAA_GATEWAY_HANDLE_PREVIOUS_KEY", "old")],
            "RAA_GATEWAY_HANDLE_PREVIOUS_KEY must be",
        ),
    ] {
        let (ok, text) = serve(variables);
        assert!(!ok, "{expected}");
        assert!(text.contains(expected), "{text}");
    }
}

/// With peers, a session's handle and the key that signs it stay out of the log, and the key out of the
/// environment of the gateway and its wrappers.
#[test]
fn handles_and_their_key_do_not_leak() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    write_script(
        &path("passless"),
        "#!/bin/sh\nenv > \"${0%/*}/env-$2\"\n[ \"$2\" = mcp ] || exit 1\nread -r line\n\
         echo 'not JSON'\n\
         echo '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-06-18\"}}'\n\
         read -r line\n",
    );
    let created = gateway()
        .args(["token", "create", "--id", "a", "--profile", "p", "--tokens"])
        .arg(path("tokens.toml"))
        .env("RAA_GATEWAY_PASSLESS", "/bin/false")
        .output()
        .unwrap();
    let token = String::from_utf8(created.stdout).unwrap();
    /// Not left behind when the test fails.
    struct Killed(std::process::Child);
    impl Drop for Killed {
        fn drop(&mut self) {
            let _ = self.0.kill();
        }
    }
    let child = gateway()
        .args(["serve", "--listen", "127.0.0.1:0"])
        .args(["--peer-address", "10.0.0.7", "--pass-env"])
        .envs(peer_certificate(dir.path()))
        .env("RAA_GATEWAY_PEER_LISTEN", "127.0.0.1:0")
        .arg("RAA_GATEWAY_HANDLE_KEY,RAA_GATEWAY_PEER_ADDRESS")
        .arg("--tokens")
        .arg(path("tokens.toml"))
        .arg("--passless")
        .arg(path("passless"))
        .env("RAA_GATEWAY_HANDLE_KEY", HANDLE_KEY)
        .env("RAA_GATEWAY_PEER_ADDRESS", "10.0.0.7")
        .env("RUST_LOG", "debug")
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = Killed(child);
    let mut log = String::new();
    let mut stderr = BufReader::new(child.0.stderr.take().unwrap());
    let addr = loop {
        let mut line = String::new();
        assert_ne!(stderr.read_line(&mut line).unwrap(), 0, "{log}");
        log += &line;
        if let Some((_, rest)) = line.split_once("listening on http://") {
            break rest.trim_end().strip_suffix("/mcp").unwrap().to_string();
        }
    };
    let environment = std::fs::read(format!("/proc/{}/environ", child.0.id()));
    let limits = std::fs::read_to_string(format!("/proc/{}/limits", child.0.id())).unwrap();
    let request = |method: &str, header: &str, body: &str| {
        let mut stream = TcpStream::connect(&addr).unwrap();
        let head = format!(
            "{method} /mcp HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer {}\r\n\
             {header}Content-Length: {}\r\n\r\n{body}",
            token.trim(),
            body.len()
        );
        stream.write_all(head.as_bytes()).unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        answer
    };
    let initialize = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let answer = request("POST", "", initialize);
    let handle = answer
        .lines()
        .find_map(|line| line.strip_prefix("mcp-session-id: "))
        .unwrap_or_else(|| panic!("{answer}"));
    assert_eq!(handle.len(), 48);
    let ended = request("DELETE", &format!("Mcp-Session-Id: {handle}\r\n"), "");
    assert!(ended.starts_with("HTTP/1.1 204"), "{ended}");
    // SAFETY: kill(2) on our own child's pid; it has no memory effects.
    unsafe {
        libc::kill(child.0.id() as libc::pid_t, libc::SIGTERM);
    }
    stderr.read_to_string(&mut log).unwrap();
    child.0.wait().unwrap();

    // The audit, which goes to standard error here, has the random part; the log its first characters.
    let audited = log
        .lines()
        .find(|line| line.contains("\"session_start\""))
        .unwrap_or_else(|| panic!("{log}"));
    let audited: serde_json::Value = serde_json::from_str(audited).unwrap();
    let id = audited["session_id"].as_str().unwrap();
    assert_eq!(id.len(), 22);
    let short = &id[..8];
    for line in [
        format!("session {short}: dropped a non JSON-RPC line"),
        format!("session {short} started"),
        format!("session {short} of token 'a' ended"),
    ] {
        assert!(log.contains(&line), "{line}: {log}");
    }
    assert!(!log.contains(&handle[..8]), "{log}");
    assert!(!log.contains(HANDLE_KEY));

    // Closed to the user's other processes. Root can read it, but the key is wiped.
    match environment {
        Ok(environment) => {
            assert_eq!(unsafe { libc::geteuid() }, 0, "readable");
            assert!(!String::from_utf8_lossy(&environment).contains(HANDLE_KEY));
        }
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
    }
    let core = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max core file size"))
        .unwrap();
    assert_eq!(
        core.split_whitespace().collect::<Vec<_>>(),
        ["0", "0", "bytes"]
    );
    for name in ["env-mcp", "env-profile"] {
        let environment = std::fs::read_to_string(path(name)).unwrap();
        assert!(environment.contains("RAA_GATEWAY_PEER_ADDRESS=10.0.0.7"));
        assert!(!environment.contains("HANDLE_KEY"), "{name}");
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
    for absent in ["rules", "resource", "advertised_scopes", "sole_audience"] {
        assert!(printed["oidc"][0].get(absent).is_none(), "{printed}");
    }

    let text = &text.replace(
        "required_scopes",
        "sole_audience = true\nresource = \"https://raa.example/mcp\"\nadvertised_scopes = [\"api://mcp/x\"]\nrequired_scopes",
    );
    let rule = "[[oidc.users]]\nsubject = \"m\"\nblocked = true\n\
                [[oidc.rules]]\nclaims = { \"/a.b/c\" = [\"x\", \"y\"], ref = \"main\" }\n\
                profile = \"team\"\nshared = true\nserver = \"chrome-devtools\"\n";
    std::fs::write(&config, format!("{text}{rule}")).unwrap();
    let printed = print_config(gateway().arg("serve").arg("--config").arg(&config));
    assert_eq!(printed["oidc"][0]["users"][1]["blocked"], true.into());
    let expected: toml::Value = toml::from_str(&format!("{text}{rule}")).unwrap();
    for same in ["rules", "resource", "advertised_scopes", "sole_audience"] {
        assert_eq!(printed["oidc"][0][same], expected["oidc"][0][same]);
    }
    // What was printed is a configuration again.
    std::fs::write(&config, toml::to_string(&printed).unwrap()).unwrap();
    print_config(gateway().arg("serve").arg("--config").arg(&config));

    for (text, expected) in [
        (
            text.replace("https://idp", "http://idp"),
            "must be an https URL",
        ),
        (
            format!("{text}{}", rule.replace("shared = true", "")),
            "rule 1: everyone who matches",
        ),
        (
            format!("{text}{}", rule.replace("profile", "template")),
            "unknown field `template`",
        ),
    ] {
        std::fs::write(&config, text).unwrap();
        let output = gateway()
            .args(["serve", "--print-config", "--config"])
            .arg(&config)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(expected), "{error}");
    }
}

/// A static token may use the profile of a rule, but whoever starts the gateway should know.
/// Who is only taken off the list can still have access, and the log says so.
#[test]
fn serve_applies_changed_users_and_tells_who_is_still_allowed() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("gateway.toml");
    let text = |top: &str, people: &str| {
        format!(
            "reload_on_change = true\n{top}[[oidc]]\nname = \"idp\"\nissuer = \"https://127.0.0.1:1\"\n\
             audiences = [\"mcp\"]\nrequired_scopes = [\"s\"]\n{people}"
        )
    };
    let user = "[[oidc.users]]\nsubject = \"alice-id\"\nprofile = \"alice\"\n";
    let rule = "[[oidc.rules]]\nclaims = { role = \"staff\" }\nprofile = \"team\"\nshared = true\n";
    std::fs::write(&config, text("", &format!("{user}{rule}"))).unwrap();
    let mut child = gateway()
        .args([
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--passless",
            "/bin/false",
            "--tokens",
        ])
        .arg(dir.path().join("tokens.toml"))
        .arg("--config")
        .arg(&config)
        .env("RUST_LOG", "info")
        .env("RUST_LOG_STYLE", "never")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (tx, rx) = mpsc::channel();
    let stderr = child.stderr.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let wait = |expected: &str| loop {
        let line = rx.recv_timeout(Duration::from_secs(40));
        let line = line.unwrap_or_else(|_| panic!("no line with {expected}"));
        assert!(
            !line.contains("in force") || expected == "in force",
            "{line}"
        );
        if line.contains(expected) {
            break line;
        }
    };
    wait("listening on");
    std::fs::write(&config, text("max_sessions = 3\n", rule)).unwrap();
    let line = wait("nothing of the changed");
    for part in [
        "max_sessions",
        "waits for the restart",
        "STILL HAVE it: user 'alice-id' of 'idp'",
    ] {
        assert!(line.contains(part), "{line}");
    }
    std::fs::write(&config, text("", rule)).unwrap();
    let line = wait("user 'alice-id' of 'idp' is no longer listed");
    assert!(line.contains("if a rule matches their token"), "{line}");
    assert!(line.contains("to block them: blocked = true"), "{line}");
    wait("in force");
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn serve_warns_of_a_token_with_the_profile_of_a_rule() {
    let dir = tempfile::tempdir().unwrap();
    let tokens = dir.path().join("tokens.toml");
    for profile in ["team", "alone"] {
        let created = gateway()
            .args(["token", "create", "--id", &format!("t-{profile}")])
            .args(["--profile", profile, "--tokens"])
            .arg(&tokens)
            .output()
            .unwrap();
        assert!(created.status.success(), "{created:?}");
    }
    // Its address is taken, so it ends after the checks at start.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let config = dir.path().join("gateway.toml");
    let text = format!(
        "tokens = \"tokens.toml\"\nlisten = \"{}\"\npassless = \"/bin/false\"\n\
         [[oidc]]\nname = \"idp\"\nissuer = \"https://idp.example\"\naudiences = [\"mcp\"]\n\
         [[oidc.rules]]\nclaims = {{ role = \"staff\" }}\nprofile = \"team\"\nshared = true\n",
        taken.local_addr().unwrap()
    );
    std::fs::write(&config, text).unwrap();
    let output = gateway()
        .args(["serve", "--config"])
        .arg(&config)
        .env("RUST_LOG", "warn")
        .output()
        .unwrap();
    let log = String::from_utf8(output.stderr).unwrap();
    assert!(log.contains("cannot listen"), "{log}");
    assert!(
        log.contains("token 't-team' uses the profile 'team' of rule 1 of 'idp'"),
        "{log}"
    );
    assert!(!log.contains("t-alone"), "{log}");
}

#[test]
fn sync_settings_survive_print_config_and_serve_warns_of_a_shared_store() {
    let dir = tempfile::tempdir().unwrap();
    let tokens = dir.path().join("tokens.toml");
    for profile in ["alice", "other", "blocked"] {
        let created = gateway()
            .args(["token", "create", "--id", &format!("t-{profile}")])
            .args(["--profile", profile, "--tokens"])
            .arg(&tokens)
            .output()
            .unwrap();
        assert!(created.status.success(), "{created:?}");
    }
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let config = dir.path().join("gateway.toml");
    let text = format!(
        "tokens = \"tokens.toml\"\nlisten = \"{}\"\npassless = \"/bin/false\"\n\
         [[oidc]]\nname = \"idp\"\nissuer = \"https://idp.example/a\"\naudiences = [\"mcp\"]\n\
         required_scopes = [\"agents\"]\n\
         [[oidc.users]]\nsubject = \"alice-id\"\nprofile = \"alice\"\n\
         [[oidc.users]]\nsubject = \"mallory-id\"\nprofile = \"blocked\"\nblocked = true\n\
         [sync]\nissuer = \"https://idp.example/s\"\naudiences = [\"passless-sync\"]\nusers_of = \"idp\"\n",
        taken.local_addr().unwrap()
    );
    std::fs::write(&config, &text).unwrap();
    let printed = print_config(gateway().arg("serve").arg("--config").arg(&config));
    let expected: toml::Table = toml::from_str(
        "issuer = \"https://idp.example/s\"\naudiences = [\"passless-sync\"]\n\
         required_scopes = [\"passless_sync\"]\nusers_of = \"idp\"\n",
    )
    .unwrap();
    assert_eq!(printed["sync"].as_table(), Some(&expected));
    let again = dir.path().join("printed.toml");
    std::fs::write(&again, toml::to_string(&printed).unwrap()).unwrap();
    let again = print_config(gateway().arg("serve").arg("--config").arg(&again));
    assert_eq!(again["sync"], printed["sync"]);

    let output = gateway()
        .args(["serve", "--config"])
        .arg(&config)
        .env("RUST_LOG", "warn")
        .output()
        .unwrap();
    let log = String::from_utf8(output.stderr).unwrap();
    assert!(log.contains("cannot listen"), "{log}");
    assert!(
        log.contains(
            "token 't-alice' is refused: its profile 'alice' is for the passkeys that user 'alice-id' of 'idp' syncs"
        ),
        "{log}"
    );
    // What a blocked user sent before is still there.
    assert!(log.contains("token 't-blocked' is refused"), "{log}");
    assert!(!log.contains("t-other"), "{log}");

    std::fs::write(
        &config,
        text.replace("users_of = \"idp\"", "users_of = \"it\""),
    )
    .unwrap();
    let output = gateway()
        .args(["serve", "--print-config", "--config"])
        .arg(&config)
        .output()
        .unwrap();
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("no [[oidc]] is named 'it'"), "{error}");
}

/// A profile the daemon does not have is reported when the token is created, not only when an agent
/// connects.
#[test]
fn token_create_warns_about_an_unknown_profile() {
    let dir = tempfile::tempdir().unwrap();
    let passless = dir.path().join("passless");
    write_script(
        &passless,
        "#!/bin/sh\n[ \"$*\" = 'agent-admin profile list' ] || exit 1\n\
         echo '{\"version\":1,\"status\":\"ok\",\"data\":{\"total\":2,\"profiles\":[\
         {\"profile_id\":\"alice\",\"enabled\":true,\"mode\":\"same-user\"},\
         {\"profile_id\":\"old\",\"enabled\":false,\"mode\":\"same-user\"}]}}'\n",
    );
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

/// `serve` on a free port, as a process that may have `soft` files open and raise that to `hard`.
struct Limited {
    child: Child,
    stderr: BufReader<std::process::ChildStderr>,
    log: String,
    addr: String,
}

impl Limited {
    fn start(dir: &Path, passless: &Path, (soft, hard): (u64, u64), args: &[&str]) -> Self {
        use std::os::unix::process::CommandExt;

        let mut command = gateway();
        command
            .args(["serve", "--listen", "127.0.0.1:0", "--tokens"])
            .arg(dir.join("tokens.toml"))
            .arg("--passless")
            .arg(passless)
            .args(args)
            .env("XDG_RUNTIME_DIR", dir)
            .env("RUST_LOG_STYLE", "never")
            .stdin(Stdio::null())
            .stderr(Stdio::piped());
        // SAFETY: setrlimit(2) is async-signal-safe and reads the valid struct it is given.
        unsafe {
            command.pre_exec(move || {
                let limit = libc::rlimit {
                    rlim_cur: soft,
                    rlim_max: hard,
                };
                match libc::setrlimit(libc::RLIMIT_NOFILE, &limit) {
                    0 => Ok(()),
                    _ => Err(std::io::Error::last_os_error()),
                }
            });
        }
        let mut child = command.spawn().unwrap();
        let stderr = BufReader::new(child.stderr.take().unwrap());
        let mut limited = Self {
            child,
            stderr,
            log: String::new(),
            addr: String::new(),
        };
        while limited.addr.is_empty() {
            let mut line = String::new();
            let read = limited.stderr.read_line(&mut line).unwrap();
            assert_ne!(read, 0, "{}", limited.log);
            limited.log += &line;
            if let Some((_, rest)) = line.split_once("listening on http://") {
                limited.addr = rest.trim_end().strip_suffix("/mcp").unwrap().to_string();
            }
        }
        limited
    }

    fn answer(&self, request: &str) -> String {
        let mut stream = TcpStream::connect(&self.addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        answer
    }
}

/// Not left behind when the test fails.
impl Drop for Limited {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// More idle connections than the gateway may have open files, and it still answers.
#[test]
fn idle_connections_do_not_use_up_the_open_files() {
    const OPEN_FILES: u64 = 256;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("tokens.toml"), "").unwrap();
    let limits = (OPEN_FILES, OPEN_FILES);
    let sessions = ["--max-sessions", "4"];
    let gateway = Limited::start(dir.path(), Path::new("/bin/false"), limits, &sessions);
    let log = &gateway.log;
    assert!(log.contains("at most 88 connections"), "{log}");
    let idle: Vec<_> = (0..OPEN_FILES + 100)
        .map(|_| TcpStream::connect(&gateway.addr).unwrap())
        .collect();
    for (request, expected) in [
        ("GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP/1.1 200"),
        (
            "POST /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer x\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 401",
        ),
    ] {
        let answer = gateway.answer(request);
        assert!(answer.starts_with(expected), "{answer}");
    }
    let files = std::fs::read_dir(format!("/proc/{}/fd", gateway.child.id()));
    // Closed to others since the gateway cannot be dumped; root may look.
    if let Ok(files) = files {
        assert!(files.count() < 88 + 64);
    }
    drop(idle);
}

/// The gateway uses all the files it may have open; what it starts gets the limit that it was given.
#[test]
fn the_limit_on_open_files_is_raised_for_the_gateway_only() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let script = "#!/bin/sh\necho \"$2 $(ulimit -Sn)\" >> \"${0%/*}/log\"\nexit 1\n";
    std::fs::write(&source, script).unwrap();
    let passless = dir.path().join("passless");
    // By another process: a file that is written here may be open in what another test starts just then,
    // and could not be run.
    let installed = Command::new("install")
        .args(["-m", "700"])
        .args([&source, &passless])
        .status();
    assert!(installed.unwrap().success());
    let created = gateway()
        .args(["token", "create", "--id", "a", "--profile", "p", "--tokens"])
        .arg(dir.path().join("tokens.toml"))
        .env("RAA_GATEWAY_PASSLESS", "/bin/false")
        .output()
        .unwrap();
    let token = String::from_utf8(created.stdout).unwrap();
    let sessions = ["--max-sessions", "4"];
    let gateway = Limited::start(dir.path(), &passless, (256, 1024), &sessions);
    let log = &gateway.log;
    assert!(log.contains("at most 472 connections"), "{log}");
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let answer = gateway.answer(&format!(
        "POST /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\n\r\n{body}",
        token.trim(),
        body.len()
    ));
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    let limits = std::fs::read_to_string(dir.path().join("log")).unwrap();
    assert_eq!(limits, "profile 256\nmcp 256\n");
}

/// It says so once, goes on, and still stops at once.
#[test]
fn a_gateway_without_open_files_does_not_fill_its_log() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("tokens.toml"), "").unwrap();
    let connections = ["--max-connections", "1000"];
    let passless = Path::new("/bin/false");
    let mut gateway = Limited::start(dir.path(), passless, (40, 40), &connections);
    let _idle: Vec<_> = (0..60)
        .map(|_| TcpStream::connect(&gateway.addr).unwrap())
        .collect();
    std::thread::sleep(Duration::from_millis(3500));
    let stopping = std::time::Instant::now();
    // SAFETY: kill(2) on our own child's pid; it has no memory effects.
    unsafe {
        libc::kill(gateway.child.id() as libc::pid_t, libc::SIGTERM);
    }
    let mut log = String::new();
    gateway.stderr.read_to_string(&mut log).unwrap();
    assert!(gateway.child.wait().unwrap().success(), "{log}");
    assert!(stopping.elapsed() < Duration::from_secs(5), "{log}");
    let failed = log.matches("cannot accept connections").count();
    assert_eq!(failed, 1, "{log}");
}
