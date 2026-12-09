//! End-to-end tests of the gateway over HTTP, with a fake MCP server as the wrapper.
//!
//! The fake server is this test binary itself: the wrapper program is a small shell script that
//! re-executes it with `RAA_FAKE_MCP=1`, running only `fake_mcp_child`, which then speaks
//! newline-delimited JSON-RPC on stdio. (libtest prints a header line to stdout first; the gateway
//! drops it like any non JSON-RPC line.)

use std::io::{BufRead, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use raa_gateway::allowlist::Allowlist;
use raa_gateway::audit::Audit;
use raa_gateway::server::{ServeConfig, serve};
use raa_gateway::session::Wrapper;
use raa_gateway::token::TokenFile;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const FAKE_TOOLS: &[&str] = &["browser_navigate", "browser_evaluate", "browser_click"];

/// The fake MCP server. A normal test run passes through it as a no-op.
#[test]
fn fake_mcp_child() {
    if std::env::var("RAA_FAKE_MCP").as_deref() != Ok("1") {
        return;
    }
    let argv = std::env::var("RAA_FAKE_ARGV").unwrap_or_default();
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    let mut send = |value: Value| {
        let mut line = serde_json::to_vec(&value).unwrap();
        line.push(b'\n');
        out.write_all(&line).unwrap();
        out.flush().unwrap();
    };
    let mut notifications = 0;
    let mut answered_server_request = false;
    let mut calls: Vec<String> = Vec::new();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let id = message.get("id").cloned();
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            // A response to our server request.
            if id == Some(json!("srv-1")) && message.get("error").is_some() {
                answered_server_request = true;
            }
            continue;
        };
        let Some(id) = id else {
            notifications += 1;
            continue;
        };
        match method {
            "initialize" => {
                send(json!({ "jsonrpc": "2.0", "method": "notifications/message",
                    "params": { "level": "info", "data": "hello" } }));
                send(json!({ "jsonrpc": "2.0", "id": "srv-1", "method": "roots/list" }));
                send(json!({ "jsonrpc": "2.0", "id": id, "result": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "fake-mcp",
                        "version": "1",
                        "pid": std::process::id(),
                        "argv": argv,
                    },
                }}));
            }
            "tools/list" => {
                send(json!({ "jsonrpc": "2.0", "id": "stale", "result": {} }));
                let tools: Vec<Value> = FAKE_TOOLS
                    .iter()
                    .map(|name| json!({ "name": name, "inputSchema": { "type": "object" } }))
                    .collect();
                send(json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": tools } }));
            }
            "tools/call" => {
                let name = message["params"]["name"].as_str().unwrap_or_default();
                calls.push(name.to_string());
                let echo = json!({
                    "name": name,
                    "arguments": message["params"]["arguments"],
                    "calls": calls,
                    "notifications": notifications,
                    "answered_server_request": answered_server_request,
                });
                send(json!({ "jsonrpc": "2.0", "id": id, "result": {
                    "content": [{ "type": "text", "text": echo.to_string() }],
                }}));
            }
            "fake/big" => {
                send(
                    json!({ "jsonrpc": "2.0", "id": id, "result": { "data": "x".repeat(100_000) } }),
                );
            }
            "fake/exit" => std::process::exit(3),
            _ => send(json!({ "jsonrpc": "2.0", "id": id,
                "error": { "code": -32601, "message": "unknown method" } })),
        }
    }
    std::process::exit(0);
}

struct Options {
    idle_timeout: Duration,
    max_sessions_per_token: usize,
    with_access_tool: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            idle_timeout: Duration::from_secs(600),
            max_sessions_per_token: 1,
            with_access_tool: false,
        }
    }
}

struct Gateway {
    addr: std::net::SocketAddr,
    tokens: PathBuf,
    audit: PathBuf,
    alice: String,
    bob: String,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
    _dir: tempfile::TempDir,
}

fn write_fake_wrapper(dir: &Path) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let script = dir.join("fake-passless");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nexport RAA_FAKE_MCP=1\nexport RAA_FAKE_ARGV=\"$*\"\nexec '{}' fake_mcp_child \
             --exact --nocapture --quiet --test-threads=1\n",
            exe.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script
}

impl Gateway {
    async fn start(options: Options) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let tokens = dir.path().join("tokens.toml");
        let audit = dir.path().join("audit.jsonl");
        let mut file = TokenFile::default();
        let alice = file.create("alice", "remote", "now".into()).unwrap();
        let bob = file.create("bob", "other", "now".into()).unwrap();
        file.store(&tokens).unwrap();

        let config = ServeConfig {
            tokens: tokens.clone(),
            wrapper: Wrapper {
                program: write_fake_wrapper(dir.path()),
                with_access_tool: options.with_access_tool,
            },
            idle_timeout: options.idle_timeout,
            max_sessions_per_token: options.max_sessions_per_token,
            allowlist: Allowlist::default(),
            shutdown_grace: Duration::from_secs(2),
            max_line: 64 * 1024,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(serve(
            config,
            Audit::file(&audit).unwrap(),
            listener,
            async move {
                let _ = rx.await;
            },
        ));
        Self {
            addr,
            tokens,
            audit,
            alice,
            bob,
            shutdown: Some(tx),
            task: Some(task),
            _dir: dir,
        }
    }

    async fn stop(mut self) {
        let _ = self.shutdown.take().unwrap().send(());
        self.task.take().unwrap().await.unwrap().unwrap();
    }

    async fn post(&self, token: Option<&str>, session: Option<&str>, body: &Value) -> Reply {
        self.request("POST", token, session, Some(body)).await
    }

    async fn request(
        &self,
        method: &str,
        token: Option<&str>,
        session: Option<&str>,
        body: Option<&Value>,
    ) -> Reply {
        let mut headers = Vec::new();
        if let Some(token) = token {
            headers.push(format!("Authorization: Bearer {token}"));
        }
        if let Some(session) = session {
            headers.push(format!("Mcp-Session-Id: {session}"));
        }
        let path = if method == "HEALTH" {
            "/healthz"
        } else {
            "/mcp"
        };
        let method = if method == "HEALTH" { "GET" } else { method };
        http(self.addr, method, path, &headers, body).await
    }

    /// Initialize a session; returns its ID and the fake server's pid.
    async fn initialize(&self, token: &str) -> (String, u32, Value) {
        let reply = self.post(Some(token), None, &initialize(1)).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        let session = reply
            .header("mcp-session-id")
            .expect("session id")
            .to_string();
        let json = reply.json();
        let info = json["result"]["serverInfo"].clone();
        let pid = info["pid"].as_u64().expect("pid") as u32;
        let notified = self
            .post(
                Some(token),
                Some(&session),
                &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            )
            .await;
        assert_eq!(notified.status, 202);
        (session, pid, info)
    }

    fn audit_lines(&self) -> Vec<Value> {
        std::fs::read_to_string(&self.audit)
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

fn initialize(id: u64) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": { "roots": {} },
        "clientInfo": { "name": "test", "version": "1" },
    }})
}

fn call(id: u64, tool: &str, arguments: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": { "name": tool, "arguments": arguments } })
}

fn tools_list(id: u64) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": "tools/list", "params": {} })
}

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {}", self.text()))
    }

    /// The fake server's echo of a tool call.
    fn echo(&self) -> Value {
        let json = self.json();
        let text = json["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("not a tool result: {json}"));
        serde_json::from_str(text).unwrap()
    }
}

/// A minimal HTTP/1.1 client (one request per connection).
async fn http(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    headers: &[String],
    body: Option<&Value>,
) -> Reply {
    let body = body
        .map(|b| serde_json::to_vec(b).unwrap())
        .unwrap_or_default();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAccept: application/json, \
         text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    for header in headers {
        request.push_str(header);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut raw))
        .await
        .expect("response in time")
        .unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("header end");
    let head = String::from_utf8(raw[..split].to_vec()).unwrap();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let mut body = raw[split + 4..].to_vec();
    let chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.eq_ignore_ascii_case("chunked")
    });
    if chunked {
        body = dechunk(&body);
    }
    Reply {
        status,
        headers,
        body,
    }
}

fn dechunk(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let end = data.windows(2).position(|w| w == b"\r\n").unwrap();
        let size =
            usize::from_str_radix(std::str::from_utf8(&data[..end]).unwrap().trim(), 16).unwrap();
        if size == 0 {
            return out;
        }
        out.extend_from_slice(&data[end + 2..end + 2 + size]);
        data = &data[end + 2 + size + 2..];
    }
}

fn process_gone(pid: u32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(_) => true,
        Ok(stat) => stat
            .rsplit_once(')')
            .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
    }
}

async fn wait_gone(pid: u32, within: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + within;
    while tokio::time::Instant::now() < deadline {
        if process_gone(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    process_gone(pid)
}

fn revoke(tokens: &Path, id: &str) {
    let mut file = TokenFile::load(tokens).unwrap();
    file.revoke(id).unwrap();
    file.store(tokens).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn health_and_unsupported_methods() {
    let gateway = Gateway::start(Options::default()).await;
    let health = gateway.request("HEALTH", None, None, None).await;
    assert_eq!(health.status, 200);
    let get = gateway
        .request("GET", Some(&gateway.alice), None, None)
        .await;
    assert_eq!(get.status, 405);
    assert!(get.header("allow").unwrap().contains("POST"));
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn refuses_missing_wrong_and_revoked_tokens() {
    let gateway = Gateway::start(Options::default()).await;

    let none = gateway.post(None, None, &initialize(1)).await;
    assert_eq!(none.status, 401);
    assert_eq!(none.header("www-authenticate"), Some("Bearer"));

    let wrong = gateway
        .post(Some("not-a-token"), None, &initialize(1))
        .await;
    assert_eq!(wrong.status, 401);
    assert_eq!(wrong.header("www-authenticate"), Some("Bearer"));

    // A live session of a token that is then revoked: the token is refused and the session ends.
    let (session, pid, _) = gateway.initialize(&gateway.alice).await;
    revoke(&gateway.tokens, "alice");
    let revoked = gateway
        .post(Some(&gateway.alice), Some(&session), &tools_list(2))
        .await;
    assert_eq!(revoked.status, 401);
    assert!(wait_gone(pid, Duration::from_secs(5)).await);
    let again = gateway
        .post(Some(&gateway.alice), None, &initialize(3))
        .await;
    assert_eq!(again.status, 401);

    // Other tokens are unaffected.
    gateway.initialize(&gateway.bob).await;

    let audit = gateway.audit_lines();
    assert!(audit.iter().any(|line| line["event"] == "auth_failure"));
    assert!(audit.iter().any(|line| {
        line["event"] == "session_end"
            && line["token_id"] == "alice"
            && line["outcome"] == "token_revoked"
    }));
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bridges_a_session_and_enforces_the_allowlist() {
    let gateway = Gateway::start(Options::default()).await;
    let (session, _, info) = gateway.initialize(&gateway.alice).await;
    assert_eq!(info["argv"], "agent mcp playwright --profile remote");

    let list = gateway
        .post(Some(&gateway.alice), Some(&session), &tools_list(2))
        .await;
    assert_eq!(list.status, 200);
    assert_eq!(list.header("content-type"), Some("application/json"));
    let list = list.json();
    assert_eq!(list["id"], 2);
    let names: Vec<_> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["browser_navigate", "browser_click"]);

    let refused = gateway
        .post(
            Some(&gateway.alice),
            Some(&session),
            &call(
                3,
                "browser_evaluate",
                json!({ "function": "() => document.cookie" }),
            ),
        )
        .await;
    assert_eq!(refused.status, 200);
    let refused = refused.json();
    assert_eq!(refused["id"], 3);
    assert_eq!(refused["error"]["code"], -32602);

    let allowed = gateway
        .post(
            Some(&gateway.alice),
            Some(&session),
            &call(
                4,
                "browser_navigate",
                json!({ "url": "https://secret-argument.example" }),
            ),
        )
        .await;
    assert_eq!(allowed.status, 200);
    assert_eq!(allowed.json()["id"], 4);
    let echo = allowed.echo();
    assert_eq!(echo["arguments"]["url"], "https://secret-argument.example");
    // The refused call never reached the server.
    assert_eq!(echo["calls"], json!(["browser_navigate"]));
    // The client's notification was forwarded; the server's request was answered by the gateway.
    assert_eq!(echo["notifications"], 1);
    assert_eq!(echo["answered_server_request"], true);

    // Unknown methods are forwarded and their errors returned.
    let unknown = gateway
        .post(
            Some(&gateway.alice),
            Some(&session),
            &json!({ "jsonrpc": "2.0", "id": "x", "method": "resources/list" }),
        )
        .await;
    assert_eq!(unknown.json()["error"]["code"], -32601);

    // Oversized responses are not returned.
    let big = gateway
        .post(
            Some(&gateway.alice),
            Some(&session),
            &json!({ "jsonrpc": "2.0", "id": 5, "method": "fake/big" }),
        )
        .await;
    assert_eq!(big.json()["error"]["code"], -32603);
    let after = gateway
        .post(
            Some(&gateway.alice),
            Some(&session),
            &call(6, "browser_click", json!({})),
        )
        .await;
    assert_eq!(after.echo()["name"], "browser_click");

    // Malformed input.
    let batch = gateway
        .post(
            Some(&gateway.alice),
            Some(&session),
            &json!([tools_list(7)]),
        )
        .await;
    assert_eq!(batch.status, 400);
    let no_session = gateway
        .post(Some(&gateway.alice), None, &tools_list(8))
        .await;
    assert_eq!(no_session.status, 400);

    let audit = std::fs::read_to_string(&gateway.audit).unwrap();
    assert!(!audit.contains(&gateway.alice));
    assert!(!audit.contains("secret-argument"));
    assert!(!audit.contains("document.cookie"));
    let lines = gateway.audit_lines();
    assert!(lines.iter().any(|line| line["event"] == "session_start"
        && line["outcome"] == "ok"
        && line["session_id"] == session.as_str()));
    assert!(lines.iter().any(|line| line["event"] == "refusal"
        && line["tool"] == "browser_evaluate"
        && line["outcome"] == "refused"));
    assert!(lines.iter().any(|line| line["event"] == "request"
        && line["method"] == "tools/call"
        && line["tool"] == "browser_navigate"
        && line["outcome"] == "ok"));
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn passes_the_access_tool_flag() {
    let gateway = Gateway::start(Options {
        with_access_tool: true,
        ..Options::default()
    })
    .await;
    let (_, _, info) = gateway.initialize(&gateway.bob).await;
    assert_eq!(
        info["argv"],
        "agent mcp playwright --profile other --with-access-tool"
    );
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sessions_are_bound_to_their_token() {
    let gateway = Gateway::start(Options::default()).await;
    let (session, pid, _) = gateway.initialize(&gateway.alice).await;

    let stolen = gateway
        .post(Some(&gateway.bob), Some(&session), &tools_list(2))
        .await;
    assert_eq!(stolen.status, 404);
    let deleted = gateway
        .request("DELETE", Some(&gateway.bob), Some(&session), None)
        .await;
    assert_eq!(deleted.status, 404);
    let unknown = gateway
        .post(
            Some(&gateway.alice),
            Some("no-such-session"),
            &tools_list(3),
        )
        .await;
    assert_eq!(unknown.status, 404);

    // The owner's session is unaffected.
    assert!(!process_gone(pid));
    let own = gateway
        .post(Some(&gateway.alice), Some(&session), &tools_list(4))
        .await;
    assert_eq!(own.status, 200);
    gateway.stop().await;
    assert!(wait_gone(pid, Duration::from_secs(5)).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn caps_sessions_per_token() {
    let gateway = Gateway::start(Options {
        max_sessions_per_token: 2,
        ..Options::default()
    })
    .await;
    let (first, _, _) = gateway.initialize(&gateway.alice).await;
    gateway.initialize(&gateway.alice).await;
    let over = gateway
        .post(Some(&gateway.alice), None, &initialize(1))
        .await;
    assert_eq!(over.status, 429);
    // The cap is per token.
    gateway.initialize(&gateway.bob).await;

    let deleted = gateway
        .request("DELETE", Some(&gateway.alice), Some(&first), None)
        .await;
    assert_eq!(deleted.status, 204);
    gateway.initialize(&gateway.alice).await;
    assert!(
        gateway
            .audit_lines()
            .iter()
            .any(|line| line["outcome"] == "session_limit")
    );
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_ends_the_wrapper() {
    let gateway = Gateway::start(Options::default()).await;
    let (session, pid, _) = gateway.initialize(&gateway.alice).await;
    let deleted = gateway
        .request("DELETE", Some(&gateway.alice), Some(&session), None)
        .await;
    assert_eq!(deleted.status, 204);
    assert!(wait_gone(pid, Duration::from_secs(5)).await);
    let after = gateway
        .post(Some(&gateway.alice), Some(&session), &tools_list(2))
        .await;
    assert_eq!(after.status, 404);
    assert!(
        gateway
            .audit_lines()
            .iter()
            .any(|line| { line["event"] == "session_end" && line["outcome"] == "deleted" })
    );
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_timeout_ends_the_wrapper() {
    let gateway = Gateway::start(Options {
        idle_timeout: Duration::from_millis(500),
        ..Options::default()
    })
    .await;
    let (session, pid, _) = gateway.initialize(&gateway.alice).await;
    assert!(wait_gone(pid, Duration::from_secs(5)).await);
    let after = gateway
        .post(Some(&gateway.alice), Some(&session), &tools_list(2))
        .await;
    assert_eq!(after.status, 404);
    assert!(
        gateway
            .audit_lines()
            .iter()
            .any(|line| { line["event"] == "session_end" && line["outcome"] == "idle_timeout" })
    );
    // The slot is free again.
    gateway.initialize(&gateway.alice).await;
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn wrapper_exit_ends_the_session() {
    let gateway = Gateway::start(Options {
        max_sessions_per_token: 2,
        ..Options::default()
    })
    .await;

    // Exits while answering a request.
    let (session, pid, _) = gateway.initialize(&gateway.alice).await;
    let exiting = gateway
        .post(
            Some(&gateway.alice),
            Some(&session),
            &json!({ "jsonrpc": "2.0", "id": 2, "method": "fake/exit" }),
        )
        .await;
    assert_eq!(exiting.status, 404);
    assert!(wait_gone(pid, Duration::from_secs(5)).await);
    let after = gateway
        .post(Some(&gateway.alice), Some(&session), &tools_list(3))
        .await;
    assert_eq!(after.status, 404);

    // Killed between requests.
    let (session, pid, _) = gateway.initialize(&gateway.alice).await;
    // SAFETY: signalling a child process this test started.
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGKILL);
    }
    let after = gateway
        .post(Some(&gateway.alice), Some(&session), &tools_list(4))
        .await;
    assert_eq!(after.status, 404);
    assert!(
        gateway
            .audit_lines()
            .iter()
            .any(|line| { line["event"] == "session_end" && line["outcome"] == "wrapper_exited" })
    );
    gateway.stop().await;
}
