//! Tests of the `raa-gateway` executable itself (the HTTP behaviour is in `gateway.rs`).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_raa-gateway");

/// `--listen 127.0.0.1:0` binds a free port, and the gateway logs the address it bound (not `:0`),
/// which is how a caller finds it. Then SIGTERM shuts it down cleanly.
#[test]
fn serve_logs_the_bound_address_of_an_ephemeral_port() {
    let dir = tempfile::tempdir().unwrap();
    let tokens = dir.path().join("tokens.toml");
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
        .arg(dir.path().join("audit.jsonl"))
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
    assert!(status.success(), "graceful exit on SIGTERM: {status:?}");
}
