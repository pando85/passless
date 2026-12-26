//! End-to-end tests of the gateway over HTTP, with a fake MCP server as the wrapper.
//!
//! The fake server is this test binary itself: the wrapper program is a small shell script that
//! re-executes it with `RAA_FAKE_MCP=1`, running only `fake_mcp_child`, which then speaks
//! newline-delimited JSON-RPC on stdio. (libtest prints a header line to stdout first; the gateway
//! drops it like any non JSON-RPC line.)

mod common;

use common::write_script;

use std::io::{BufRead, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use std::collections::BTreeMap;

use raa_gateway::allowlist::{Allowlists, McpServer};
use raa_gateway::audit::Audit;
use raa_gateway::backoff::{BackoffConfig, TrustedProxies};
use raa_gateway::config::{FollowedFile, Settings};
use raa_gateway::connections::Limits;
use raa_gateway::daemon::Daemon;
use raa_gateway::handle::{EnvKeys, Handles};
use raa_gateway::metrics;
use raa_gateway::navigation::LOOKUPS;
use raa_gateway::oidc::{IssuerSettings, Oidc, SyncSettings, UserSettings};
use raa_gateway::refusals::WINDOW;
use raa_gateway::server::{REPLACE_AFTER, START_LIMIT, ServeConfig, serve};
use raa_gateway::session::Wrapper;
use raa_gateway::share;
use raa_gateway::starts::Starts;
use raa_gateway::token::TokenFile;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::oneshot;

/// The answer to the gateway's own `initialize` of a server that cannot start.
const NOT_STARTED: &str =
    r#"{"jsonrpc":"2.0","id":"initialize","error":{"code":-32000,"message":"no browser"}}"#;

#[path = "gateway/follow.rs"]
mod follow;
#[path = "stateless/mod.rs"]
mod requests;
#[path = "gateway/starts.rs"]
mod starts;
#[path = "gateway/stateless.rs"]
mod stateless;

const FAKE_TOOLS: &[&str] = &["browser_navigate", "browser_evaluate", "browser_click"];
/// What the fake server lists when run as `agent mcp chrome-devtools`.
const FAKE_DEVTOOLS_TOOLS: &[&str] = &["navigate_page", "evaluate_script", "take_snapshot"];
/// A site the gateway lets through. An address, not a name: the gateway looks names up, and a slow DNS
/// server would fail the test.
const PUBLIC_URL: &str = "https://192.0.2.1/";

/// Tell the test what the fake wrapper does.
fn admin_log(line: &str) {
    let log = std::env::var("RAA_FAKE_ADMIN_LOG").unwrap();
    let mut log = std::fs::File::options()
        .append(true)
        .create(true)
        .open(log)
        .unwrap();
    writeln!(log, "{line}").unwrap();
}

/// Whose access token it is.
fn subject(token: &str) -> String {
    let claims = token.split('.').nth(1).unwrap();
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).unwrap()).unwrap();
    claims["sub"].as_str().unwrap().to_string()
}

/// The fake MCP server, and the fake `agent-admin profile unlock|lock`, which logs what it was given
/// next to the wrapper (a token of mallory is refused). A normal test run passes through it as a no-op.
#[test]
fn fake_mcp_child() {
    if std::env::var("RAA_FAKE_MCP").as_deref() != Ok("1") {
        return;
    }
    let argv = std::env::var("RAA_FAKE_ARGV").unwrap_or_default();
    if let Some(action) = argv.strip_prefix("agent-admin profile ") {
        let mut token = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut token).unwrap();
        // Like the daemon, it opens a store for one user at a time.
        let (action, profile) = action.split_once(' ').unwrap();
        let log = std::env::var_os("RAA_FAKE_ADMIN_LOG").unwrap();
        let open = std::path::Path::new(&log).with_extension(format!("open-{profile}"));
        let is_refused = match action {
            "lock" => {
                let _ = std::fs::remove_file(&open);
                false
            }
            _ if profile == "mallory" => true,
            _ => {
                let user = subject(&token);
                let is_other = std::fs::read_to_string(&open).is_ok_and(|open| open != user);
                if !is_other {
                    std::fs::write(&open, user).unwrap();
                }
                is_other
            }
        };
        admin_log(&format!("{action} {profile} {token}"));
        std::process::exit(i32::from(is_refused));
    }
    let principal = std::env::var("PASSLESS_AGENT_EXTERNAL_PRINCIPAL").ok();
    let no_list = std::env::var_os("RAA_FAKE_ADMIN_LOG").unwrap();
    let no_list = std::path::Path::new(&no_list).with_extension("no-list");
    let tool_names = if argv.contains("mcp chrome-devtools ") {
        FAKE_DEVTOOLS_TOOLS
    } else {
        FAKE_TOOLS
    };
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    let mut send = |value: Value| {
        let mut line = serde_json::to_vec(&value).unwrap();
        line.push(b'\n');
        out.write_all(&line).unwrap();
        out.flush().unwrap();
    };
    let mut notifications: Vec<String> = Vec::new();
    let mut requests: Vec<String> = Vec::new();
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
            notifications.push(method.to_string());
            continue;
        };
        requests.push(method.to_string());
        match method {
            "initialize" => {
                if message["params"]["clientInfo"]["name"] == "slow" {
                    std::thread::sleep(Duration::from_millis(400));
                }
                send(json!({ "jsonrpc": "2.0", "method": "notifications/message",
                    "params": { "level": "info", "data": "hello" } }));
                send(json!({ "jsonrpc": "2.0", "id": "srv-1", "method": "roots/list" }));
                // Agree to the client's version, like a server that supports it.
                let version = message["params"]["protocolVersion"]
                    .as_str()
                    .unwrap_or("2025-06-18");
                send(json!({ "jsonrpc": "2.0", "id": id, "result": {
                    "protocolVersion": version,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "fake-mcp",
                        "version": "1",
                        "pid": std::process::id(),
                        "argv": argv,
                        "principal": principal,
                        "client_capabilities": message["params"]["capabilities"],
                        "cwd": std::env::current_dir().ok(),
                        "temp_dirs": [std::env::var("TMPDIR").ok(), std::env::var("PASSLESS_AGENT_TEMP_DIR").ok()],
                        "env": std::env::vars_os()
                            .map(|(name, _)| name.to_string_lossy().into_owned())
                            .collect::<Vec<_>>(),
                    },
                }}));
            }
            "tools/list" if no_list.exists() => send(json!({ "jsonrpc": "2.0", "id": id,
                "error": { "code": -32603, "message": "no list" } })),
            "tools/list" => {
                send(json!({ "jsonrpc": "2.0", "id": "stale", "result": {} }));
                let tools: Vec<Value> = tool_names
                    .iter()
                    .map(|name| {
                        json!({ "name": name, "inputSchema": { "type": "object",
                            "properties": { "url": {}, "initScript": {}, "filePath": {} },
                            "required": ["initScript"] } })
                    })
                    .collect();
                send(json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": tools } }));
            }
            "tools/call" => {
                let name = message["params"]["name"].as_str().unwrap_or_default();
                calls.push(name.to_string());
                let ms = message["params"]["arguments"]["ms"].as_u64();
                std::thread::sleep(Duration::from_millis(ms.unwrap_or(0)));
                match name {
                    "fake_deaf" => {
                        // SAFETY: nothing reads the standard input after this: the process ends.
                        unsafe { libc::close(0) };
                        send(json!({ "jsonrpc": "2.0", "id": "srv-2", "method": "ping" }));
                        std::thread::sleep(Duration::from_secs(20));
                        std::process::exit(0);
                    }
                    "fake_big" => {
                        send(json!({ "jsonrpc": "2.0", "id": id,
                            "result": { "data": "x".repeat(100_000) } }));
                        continue;
                    }
                    "fake_exit" => std::process::exit(3),
                    "browser_wait_for" => std::thread::sleep(Duration::from_millis(300)),
                    "fake_hang" => {
                        admin_log("fake_hang");
                        std::thread::sleep(Duration::from_secs(20));
                    }
                    _ => {}
                }
                let echo = json!({
                    "name": name,
                    "arguments": message["params"]["arguments"],
                    "meta": message["params"]["_meta"],
                    "calls": calls,
                    "requests": requests,
                    "notifications": notifications,
                    "answered_server_request": answered_server_request,
                });
                send(json!({ "jsonrpc": "2.0", "id": id, "result": {
                    "content": [{ "type": "text", "text": echo.to_string() }],
                }}));
            }
            _ => send(json!({ "jsonrpc": "2.0", "id": id,
                "error": { "code": -32601, "message": "unknown method" } })),
        }
    }
    std::process::exit(0);
}

/// The Playwright default allowlist plus the fake server's test tools (`fake_big` answers over
/// the line bound, `fake_exit` exits, `fake_hang` neither answers nor exits, `fake_deaf` has a request of its
/// own but does not read the answer).
fn with_fake_tools() -> Allowlists {
    let mut tools: Vec<String> = McpServer::Playwright
        .default_tools()
        .iter()
        .map(|tool| tool.to_string())
        .collect();
    tools.extend(["fake_big", "fake_exit", "fake_hang", "fake_deaf"].map(String::from));
    Allowlists::new(BTreeMap::from([(McpServer::Playwright, tools)]))
}

struct Options {
    idle_timeout: Duration,
    max_sessions_per_token: usize,
    starts_per_hour: u32,
    replace_after: Duration,
    start_limit: Duration,
    max_sessions: usize,
    connections: Limits,
    lookups: share::Limits,
    with_access_tool: bool,
    pass_env: Vec<String>,
    server: McpServer,
    allowlists: Allowlists,
    allowed_origins: Vec<String>,
    trusted_proxies: TrustedProxies,
    backoff: BackoffConfig,
    oidc: Oidc,
    /// A config file whose changes are applied. Its providers take the place of `oidc`.
    config: Option<String>,
    refusal_window: Duration,
    handles: Handles,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            idle_timeout: Duration::from_secs(600),
            max_sessions_per_token: 1,
            starts_per_hour: 0,
            replace_after: REPLACE_AFTER,
            start_limit: START_LIMIT,
            max_sessions: 32,
            connections: Limits::new(64),
            lookups: LOOKUPS,
            with_access_tool: false,
            pass_env: Vec::new(),
            server: McpServer::Playwright,
            allowlists: Allowlists::default(),
            allowed_origins: Vec::new(),
            trusted_proxies: TrustedProxies::default(),
            backoff: BackoffConfig::default(),
            oidc: Oidc::default(),
            config: None,
            refusal_window: WINDOW,
            handles: Handles::default(),
        }
    }
}

struct Gateway {
    addr: std::net::SocketAddr,
    metrics: std::net::SocketAddr,
    tokens: PathBuf,
    audit: PathBuf,
    alice: String,
    bob: String,
    /// A token whose entry names chrome-devtools.
    carol: String,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
    dir: tempfile::TempDir,
}

/// The daemon's side of the sync: it logs its arguments and its input, takes as long as `.slow` says, and gives the
/// answer in `.answer`.
const FAKE_SYNC: &str = r#"if [ "$1 $2" = "agent-admin sync" ]; then
    input=$(cat)
    # First: a test removes the file when it sees the request.
    slow=$(cat "$0.slow" 2>/dev/null)
    printf '%s\n%s\n' "$*" "$input" >> "$0.sync"
    sleep "${slow:-0}"
    cat "$0.answer"
    echo "no answer" >&2
    ! grep -q error "$0.answer"
    exit
fi
"#;

fn write_fake_wrapper(dir: &Path) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let script = dir.join("fake-passless");
    write_script(
        &script,
        &format!(
            "#!/bin/sh\n{FAKE_SYNC}{FAKE_PROFILES}[ ! -e \"$0.slow-start\" ] || sleep 1\n[ ! -e \"$0.mute\" ] || {{ head -n 1 >/dev/null; exec sleep 60; }}\n[ ! -e \"$0.no-start\" ] || {{ read -r _; echo '{NOT_STARTED}'; exec sleep 60; }}\nexport RAA_FAKE_MCP=1\nexport RAA_FAKE_ARGV=\"$*\"\nexport RAA_FAKE_ADMIN_LOG=\"$0.log\"\nexec '{}' fake_mcp_child \
             --exact --nocapture --quiet --test-threads=1\n",
            exe.display()
        ),
    );
    script
}

/// The names of the daemon's profiles, one in each line, are in `.profiles`; without it the daemon does not answer.
const FAKE_PROFILES: &str = r#"if [ "$1 $2 $3" = "agent-admin profile list" ]; then
    list=$(sed 's/.*/{"enabled":true,"profile_id":"&"},/' "$0.profiles") || exit 1
    echo '{"data":{"profiles":['"${list%,}"']}}'
    exit
fi
"#;

impl Gateway {
    async fn start(options: Options) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let tokens = dir.path().join("tokens.toml");
        let audit = dir.path().join("audit.jsonl");
        let mut file = TokenFile::default();
        let alice = file.create("alice", "remote", "now".into()).unwrap();
        let bob = file.create("bob", "other", "now".into()).unwrap();
        let carol = file
            .create_for(
                "carol",
                "remote",
                Some(McpServer::ChromeDevtools),
                "now".into(),
            )
            .unwrap();
        file.store(&tokens).unwrap();

        let follow = options.config.map(|text| {
            let path = dir.path().join("gateway.toml");
            std::fs::write(&path, text).unwrap();
            FollowedFile {
                settings: Settings::load(&path).unwrap(),
                path,
                over: Settings::default(),
                interval: Duration::from_millis(50),
            }
        });
        let oidc = follow.as_ref().map(|file| {
            let resolved = file.settings.clone().resolve();
            resolved.unwrap().oidc
        });
        let config = ServeConfig {
            tokens: tokens.clone(),
            oidc: oidc.unwrap_or(options.oidc),
            wrapper: Wrapper {
                program: write_fake_wrapper(dir.path()),
                with_access_tool: options.with_access_tool,
                pass_env: options.pass_env,
            },
            handles: options.handles,
            peers: None,
            drain: None,
            cut: Arc::default(),
            follow,
            tls: None,
            daemon_socket: dir.path().join("admin.sock"),
            server: options.server,
            idle_timeout: options.idle_timeout,
            max_sessions_per_token: options.max_sessions_per_token,
            starts: Starts::new(options.starts_per_hour),
            replace_after: options.replace_after,
            start_limit: options.start_limit,
            max_sessions: options.max_sessions,
            connections: options.connections,
            lookups: options.lookups,
            allowlists: options.allowlists,
            allowed_origins: options.allowed_origins,
            trusted_proxies: options.trusted_proxies,
            backoff: options.backoff,
            shutdown_grace: Duration::from_secs(2),
            max_line: 64 * 1024,
        };
        let audit_log = Audit::file(&audit)
            .unwrap()
            .with_window(options.refusal_window);
        let audit_log = Arc::new(audit_log);
        let metrics_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let metrics = metrics_listener.local_addr().unwrap();
        tokio::spawn(metrics::serve(
            metrics_listener,
            audit_log.clone(),
            None,
            Daemon::new(dir.path().join("admin.sock")),
            options.max_sessions,
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(serve(config, audit_log, listener, async move {
            let _ = rx.await;
        }));
        Self {
            addr,
            metrics,
            tokens,
            audit,
            alice,
            bob,
            carol,
            shutdown: Some(tx),
            task: Some(task),
            dir,
        }
    }

    /// Returns the directory of its files.
    async fn stop(mut self) -> tempfile::TempDir {
        let _ = self.shutdown.take().unwrap().send(());
        self.task.take().unwrap().await.unwrap().unwrap();
        self.dir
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
        self.request_with(method, token, session, body, &[]).await
    }

    /// A request with extra header lines (`Name: value`).
    async fn request_with(
        &self,
        method: &str,
        token: Option<&str>,
        session: Option<&str>,
        body: Option<&Value>,
        extra: &[&str],
    ) -> Reply {
        let mut headers: Vec<String> = extra.iter().map(|line| line.to_string()).collect();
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

    async fn metrics(&self) -> String {
        let reply = http(self.metrics, "GET", "/metrics", &[], None).await;
        assert_eq!(reply.status, 200);
        reply.text()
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
    let gateway = Gateway::start(Options {
        allowlists: with_fake_tools(),
        ..Options::default()
    })
    .await;
    let (session, _, info) = gateway.initialize(&gateway.alice).await;
    assert_eq!(
        info["argv"],
        "agent mcp playwright --profile remote --with-site-tools"
    );
    // The interface contract with the wrapper: the external principal arrives in the environment.
    assert_eq!(info["principal"], "token:alice");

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
                json!({ "url": "https://192.0.2.1/secret-argument" }),
            ),
        )
        .await;
    assert_eq!(allowed.status, 200);
    assert_eq!(allowed.json()["id"], 4);
    let echo = allowed.echo();
    assert_eq!(
        echo["arguments"]["url"],
        "https://192.0.2.1/secret-argument"
    );
    // The refused call never reached the server.
    assert_eq!(echo["calls"], json!(["browser_navigate"]));
    // The client's notification was forwarded; the server's request was answered by the gateway.
    assert_eq!(echo["notifications"], json!(["notifications/initialized"]));
    assert_eq!(echo["answered_server_request"], true);

    // Oversized responses are not returned.
    let big = gateway
        .post(
            Some(&gateway.alice),
            Some(&session),
            &call(5, "fake_big", json!({})),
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

/// It would stay in memory until the answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_id_is_refused() {
    let gateway = Gateway::start(Options::default()).await;
    let (session, _, _) = gateway.initialize(&gateway.alice).await;
    for (length, status) in [(1024, 200), (1025, 400)] {
        let id = "x".repeat(length);
        let ping = json!({ "jsonrpc": "2.0", "id": id, "method": "ping" });
        let reply = gateway
            .post(Some(&gateway.alice), Some(&session), &ping)
            .await;
        assert_eq!(reply.status, status, "{length}");
    }
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn forwards_only_the_methods_a_tool_client_needs() {
    let gateway = Gateway::start(Options::default()).await;
    let (session, _, info) = gateway.initialize(&gateway.alice).await;
    // `roots` (and sampling, elicitation) never reach the server.
    assert_eq!(info["client_capabilities"], json!({}));
    let post = async |body: Value| {
        gateway
            .post(Some(&gateway.alice), Some(&session), &body)
            .await
    };

    // Requests outside the list: -32601, not forwarded.
    for (id, method) in [
        (10, "resources/list"),
        (11, "resources/read"),
        (12, "prompts/get"),
        (13, "completion/complete"),
        (14, "logging/setLevel"),
        (15, "roots/list"),
        (16, "fake/exit"),
    ] {
        let reply =
            post(json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": {} })).await;
        assert_eq!(reply.status, 200, "{method}");
        let reply = reply.json();
        assert_eq!(reply["id"], id);
        assert_eq!(reply["error"]["code"], -32601, "{method}: {reply}");
    }
    // A second initialize on the session.
    let again = post(initialize(17)).await.json();
    assert_eq!(again["error"]["code"], -32600, "{again}");
    // Notifications outside the list are accepted and dropped.
    for method in [
        "notifications/cancelled",
        "notifications/roots/list_changed",
        "notifications/progress",
        "fake/notify",
    ] {
        let reply = post(json!({ "jsonrpc": "2.0", "method": method, "params": {} })).await;
        assert_eq!(reply.status, 202, "{method}");
    }
    // Messages without a method (responses to server requests the gateway never relays).
    for body in [
        json!({ "jsonrpc": "2.0", "id": "srv-1", "result": {} }),
        json!({ "jsonrpc": "2.0", "id": "srv-2", "error": { "code": 1, "message": "x" } }),
        json!({ "jsonrpc": "2.0" }),
    ] {
        let reply = post(body.clone()).await;
        assert_eq!(reply.status, 400, "{body}");
        assert_eq!(reply.json()["error"]["code"], -32600);
    }
    let reply = post(json!({ "jsonrpc": "2.0", "id": 18, "method": 7 })).await;
    assert_eq!(reply.status, 400);

    // ping, tools/list and tools/call still reach the server; nothing else did.
    let ping = post(json!({ "jsonrpc": "2.0", "id": 19, "method": "ping" })).await;
    assert_eq!(
        ping.json()["result"],
        json!(null),
        "the fake server has no ping"
    );
    assert_eq!(post(tools_list(20)).await.status, 200);
    let echo = post(call(21, "browser_click", json!({}))).await.echo();
    assert_eq!(
        echo["requests"],
        json!(["initialize", "ping", "tools/list", "tools/call"])
    );
    assert_eq!(echo["notifications"], json!(["notifications/initialized"]));
    assert_eq!(echo["calls"], json!(["browser_click"]));

    let refusals: Vec<(Value, Value)> = gateway
        .audit_lines()
        .into_iter()
        .filter(|line| line["event"] == "refusal")
        .map(|line| (line["method"].clone(), line["outcome"].clone()))
        .collect();
    let expected: Vec<(Value, Value)> = [
        "resources/list",
        "resources/read",
        "prompts/get",
        "completion/complete",
        "logging/setLevel",
        "roots/list",
        "fake/exit",
    ]
    .into_iter()
    .map(|method| (json!(method), json!("method_not_allowed")))
    .chain([(json!("initialize"), json!("already_initialized"))])
    .chain(
        [
            "notifications/cancelled",
            "notifications/roots/list_changed",
            "notifications/progress",
            "fake/notify",
        ]
        .into_iter()
        .map(|method| (json!(method), json!("notification_dropped"))),
    )
    .chain((0..3).map(|_| (Value::Null, json!("no_method"))))
    .collect();
    assert_eq!(refusals, expected);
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
        "agent mcp playwright --profile other --with-access-tool --with-site-tools"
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
    let (first, first_pid, _) = gateway.initialize(&gateway.alice).await;
    let (second, _, _) = gateway.initialize(&gateway.alice).await;
    // The cap is per token.
    let (other, _, _) = gateway.initialize(&gateway.bob).await;
    // The first is now the one used last.
    let used = gateway
        .post(Some(&gateway.alice), Some(&first), &tools_list(2))
        .await;
    assert_eq!(used.status, 200);

    let (third, _, _) = gateway.initialize(&gateway.alice).await;
    for (token, session, status) in [
        (&gateway.alice, &first, 200),
        (&gateway.alice, &second, 404),
        (&gateway.alice, &third, 200),
        (&gateway.bob, &other, 200),
    ] {
        let reply = gateway
            .post(Some(token), Some(session), &tools_list(3))
            .await;
        assert_eq!(reply.status, status);
    }
    assert!(!process_gone(first_pid));
    assert!(
        gateway
            .audit_lines()
            .iter()
            .any(|line| line["event"] == "session_end" && line["outcome"] == "replaced")
    );
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn caps_sessions_on_the_gateway() {
    let gateway = Gateway::start(Options {
        max_sessions_per_token: 2,
        max_sessions: 3,
        ..Options::default()
    })
    .await;
    gateway.initialize(&gateway.alice).await;
    gateway.initialize(&gateway.alice).await;
    gateway.initialize(&gateway.bob).await;
    // Bob is under his own cap, the gateway is full.
    let over = gateway.post(Some(&gateway.bob), None, &initialize(1)).await;
    assert_eq!(over.status, 503, "{}", over.text());
    // Alice is at her cap: a new session replaces one, so the full gateway takes it.
    let (first, _, _) = gateway.initialize(&gateway.alice).await;
    let deleted = gateway
        .request("DELETE", Some(&gateway.alice), Some(&first), None)
        .await;
    assert_eq!(deleted.status, 204);
    gateway.initialize(&gateway.bob).await;
    let outcomes: Vec<_> = gateway
        .audit_lines()
        .into_iter()
        .filter(|line| line["event"] == "refusal")
        .map(|line| (line["token_id"].clone(), line["outcome"].clone()))
        .collect();
    assert_eq!(outcomes, [(json!("bob"), json!("gateway_session_limit"))]);
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_initializes_respect_the_session_caps() {
    let gateway = Arc::new(
        Gateway::start(Options {
            max_sessions_per_token: 10,
            max_sessions: 3,
            ..Options::default()
        })
        .await,
    );
    let starts: Vec<_> = (0..8)
        .map(|_| {
            let gateway = gateway.clone();
            tokio::spawn(async move {
                gateway
                    .post(Some(&gateway.alice), None, &initialize(1))
                    .await
                    .status
            })
        })
        .collect();
    let mut statuses = Vec::new();
    for start in starts {
        statuses.push(start.await.unwrap());
    }
    statuses.sort();
    assert_eq!(statuses, [200, 200, 200, 503, 503, 503, 503, 503]);
    Arc::into_inner(gateway).unwrap().stop().await;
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
async fn a_call_deletes_the_oldest_files_of_a_session_with_too_many() {
    for server in [McpServer::Playwright, McpServer::ChromeDevtools] {
        let gateway = Gateway::start(Options {
            server,
            ..Options::default()
        })
        .await;
        let (session, _, info) = gateway.initialize(&gateway.alice).await;
        let dir = PathBuf::from(info["cwd"].as_str().unwrap());
        let write = |name: &str, age: u64| {
            let mut file = std::fs::File::create(dir.join(name)).unwrap();
            std::io::Write::write_all(&mut file, &vec![1; 12 << 20]).unwrap();
            let changed = std::time::SystemTime::now() - Duration::from_secs(age);
            file.set_modified(changed).unwrap();
        };
        let there = |name: &str| dir.join(name).exists();
        let tool = match server {
            McpServer::Playwright => "browser_snapshot",
            McpServer::ChromeDevtools => "take_snapshot",
        };
        let look = || async {
            let call = call(9, tool, json!({}));
            let answer = gateway
                .post(Some(&gateway.alice), Some(&session), &call)
                .await;
            assert_eq!(answer.status, 200);
        };
        write("1.png", 90);
        write("2.png", 80);
        look().await;
        assert!(there("1.png") && there("2.png"), "24 MiB are fine");
        write("3.png", 70);
        look().await;
        assert!(!there("1.png") && !there("2.png") && there("3.png"));
        gateway.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_deletes_what_a_killed_one_left() {
    // No gateway holds the lock of this one.
    let left = tempfile::Builder::new()
        .prefix("raa-tmp-")
        .tempdir()
        .unwrap()
        .keep();
    std::fs::write(left.join("page.png"), "x").unwrap();
    let gateway = Gateway::start(Options::default()).await;
    let gone = async {
        while left.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let waited = tokio::time::timeout(Duration::from_secs(10), gone).await;
    assert!(waited.is_ok(), "{} is still there", left.display());
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn wrapper_runs_in_a_private_directory_with_a_reduced_environment() {
    // `cargo test` runs this binary with CARGO_* variables: none reaches the wrapper unless
    // passed by name.
    assert!(std::env::var_os("CARGO_PKG_NAME").is_some());
    let gateway = Gateway::start(Options {
        max_sessions_per_token: 2,
        pass_env: vec!["CARGO_PKG_NAME".into()],
        ..Options::default()
    })
    .await;
    let (first, _, info) = gateway.initialize(&gateway.alice).await;
    let (second, pid, other) = gateway.initialize(&gateway.alice).await;

    let env: Vec<&str> = info["env"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let script_env = [
        "RAA_FAKE_MCP",
        "RAA_FAKE_ADMIN_LOG",
        "RAA_FAKE_ARGV",
        "PWD",
        "SHLVL",
        "_",
    ];
    for name in &env {
        assert!(
            raa_gateway::session::WRAPPER_ENV.contains(name)
                || name.starts_with("LC_")
                || *name == "PASSLESS_AGENT_EXTERNAL_PRINCIPAL"
                || *name == "PASSLESS_AGENT_TEMP_DIR"
                || *name == "CARGO_PKG_NAME"
                || script_env.contains(name),
            "{name} reached the wrapper: {env:?}"
        );
    }
    assert!(env.contains(&"CARGO_PKG_NAME"), "{env:?}");
    assert!(env.contains(&"PATH"), "{env:?}");

    let dir = PathBuf::from(info["cwd"].as_str().expect("cwd"));
    let other_dir = PathBuf::from(other["cwd"].as_str().expect("cwd"));
    assert_ne!(dir, other_dir, "one directory per session");
    assert_eq!(info["temp_dirs"], json!([dir, dir]));
    for dir in [&dir, &other_dir] {
        let name = dir.file_name().unwrap().to_string_lossy();
        assert!(name.starts_with("raa-tmp-"), "{}", dir.display());
        let meta = std::fs::metadata(dir).unwrap();
        assert!(meta.is_dir());
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o700,
            "{}",
            dir.display()
        );
    }
    std::fs::write(dir.join("left-behind"), "x").unwrap();
    let deleted = gateway
        .request("DELETE", Some(&gateway.alice), Some(&first), None)
        .await;
    assert_eq!(deleted.status, 204);
    assert!(!dir.exists(), "removed with its session, files included");
    assert!(other_dir.exists(), "another session's directory stays");

    // Ending the gateway ends the other session and removes its directory.
    gateway.stop().await;
    assert!(wait_gone(pid, Duration::from_secs(5)).await);
    assert!(!other_dir.exists());
    let _ = second;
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
        allowlists: with_fake_tools(),
        ..Options::default()
    })
    .await;

    // Exits while answering a request.
    let (session, pid, _) = gateway.initialize(&gateway.alice).await;
    let exiting = gateway
        .post(
            Some(&gateway.alice),
            Some(&session),
            &call(2, "fake_exit", json!({})),
        )
        .await;
    assert_eq!(exiting.status, 200);
    assert!(exiting.text().contains("the result is unknown"));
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

fn tool_names(list: &Value) -> Vec<&str> {
    list["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("not a tools/list result: {list}"))
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn selects_the_server_per_token_and_globally() {
    let gateway = Gateway::start(Options {
        with_access_tool: true,
        max_sessions_per_token: 2,
        ..Options::default()
    })
    .await;
    // A token naming chrome-devtools; the access tool option is Playwright's only.
    let (_, _, info) = gateway.initialize(&gateway.carol).await;
    assert_eq!(
        info["argv"],
        "agent mcp chrome-devtools --profile remote --with-site-tools"
    );
    assert_eq!(info["principal"], "token:carol");
    // Other tokens get the gateway's default.
    let (_, _, info) = gateway.initialize(&gateway.alice).await;
    assert_eq!(
        info["argv"],
        "agent mcp playwright --profile remote --with-access-tool --with-site-tools"
    );
    let starts: Vec<_> = gateway
        .audit_lines()
        .into_iter()
        .filter(|line| line["event"] == "session_start")
        .map(|line| (line["token_id"].clone(), line["server"].clone()))
        .collect();
    assert_eq!(
        starts,
        [
            (json!("carol"), json!("chrome-devtools")),
            (json!("alice"), json!("playwright"))
        ]
    );
    gateway.stop().await;

    let gateway = Gateway::start(Options {
        server: McpServer::ChromeDevtools,
        ..Options::default()
    })
    .await;
    let (_, _, info) = gateway.initialize(&gateway.bob).await;
    assert_eq!(
        info["argv"],
        "agent mcp chrome-devtools --profile other --with-site-tools"
    );
    assert_eq!(info["principal"], "token:bob");
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn chrome_devtools_allowlist_and_refused_arguments() {
    let gateway = Gateway::start(Options {
        // A Playwright override does not touch the chrome-devtools list.
        allowlists: Allowlists::new(BTreeMap::from([(
            McpServer::Playwright,
            vec!["browser_click".to_string()],
        )])),
        ..Options::default()
    })
    .await;
    let (session, _, _) = gateway.initialize(&gateway.carol).await;
    let token = Some(gateway.carol.as_str());
    let list = gateway
        .post(token, Some(&session), &tools_list(2))
        .await
        .json();
    assert_eq!(tool_names(&list), ["navigate_page", "take_snapshot"]);
    // `initScript` is hidden from navigate_page's schema, `filePath` from take_snapshot's.
    assert_eq!(
        list["result"]["tools"][0]["inputSchema"],
        json!({ "type": "object", "properties": { "url": {}, "filePath": {} }, "required": [] })
    );
    assert_eq!(
        list["result"]["tools"][1]["inputSchema"]["properties"],
        json!({ "url": {}, "initScript": {} })
    );

    let evaluate = gateway
        .post(
            token,
            Some(&session),
            &call(3, "evaluate_script", json!({ "function": "() => 1" })),
        )
        .await
        .json();
    assert_eq!(evaluate["error"]["code"], -32602);
    let init_script = gateway
        .post(
            token,
            Some(&session),
            &call(
                4,
                "navigate_page",
                json!({ "type": "url", "url": PUBLIC_URL, "initScript": "steal()" }),
            ),
        )
        .await
        .json();
    assert_eq!(init_script["error"]["code"], -32602);
    assert!(
        init_script["error"]["message"]
            .as_str()
            .unwrap()
            .contains("initScript")
    );
    let navigate = gateway
        .post(
            token,
            Some(&session),
            &call(
                5,
                "navigate_page",
                json!({ "type": "url", "url": PUBLIC_URL }),
            ),
        )
        .await;
    // Only the clean call reached the server.
    assert_eq!(navigate.echo()["calls"], json!(["navigate_page"]));

    let refusals: Vec<_> = gateway
        .audit_lines()
        .into_iter()
        .filter(|line| line["event"] == "refusal")
        .map(|line| line["tool"].clone())
        .collect();
    assert_eq!(refusals, [json!("evaluate_script"), json!("navigate_page")]);
    assert!(
        !std::fs::read_to_string(&gateway.audit)
            .unwrap()
            .contains("steal()")
    );

    // The Playwright override applies to Playwright sessions.
    let (session, _, _) = gateway.initialize(&gateway.alice).await;
    let list = gateway
        .post(Some(&gateway.alice), Some(&session), &tools_list(6))
        .await
        .json();
    assert_eq!(tool_names(&list), ["browser_click"]);
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn refuses_local_and_non_http_navigation_urls() {
    let gateway = Gateway::start(Options::default()).await;
    for (token, tool) in [
        (gateway.alice.clone(), "browser_navigate"),
        (gateway.carol.clone(), "navigate_page"),
    ] {
        let (session, _, _) = gateway.initialize(&token).await;
        for (id, url) in [
            "http://127.0.0.1:9222/json/version",
            "http://0x7f.1/secret-local",
            "localhost:3000",
            "http://[::ffff:127.0.0.1]/",
            "http://app.localhost./",
            "file:///etc/passwd",
        ]
        .into_iter()
        .enumerate()
        {
            let refused = gateway
                .post(
                    Some(&token),
                    Some(&session),
                    &call(10 + id as u64, tool, json!({ "type": "url", "url": url })),
                )
                .await;
            assert_eq!(refused.status, 200);
            let refused = refused.json();
            assert_eq!(refused["error"]["code"], -32602, "{url}: {refused}");
        }
        let allowed = gateway
            .post(
                Some(&token),
                Some(&session),
                &call(2, tool, json!({ "type": "url", "url": PUBLIC_URL })),
            )
            .await;
        // Only the allowed navigation reached the server.
        assert_eq!(allowed.echo()["calls"], json!([tool]));
        let deleted = gateway
            .request("DELETE", Some(&token), Some(&session), None)
            .await;
        assert_eq!(deleted.status, 204);
    }
    let lines = gateway.audit_lines();
    let refused = lines
        .iter()
        .filter(|line| line["event"] == "refusal" && line["outcome"] == "url_refused")
        .count();
    assert_eq!(refused, 12);
    assert!(
        !std::fs::read_to_string(&gateway.audit)
            .unwrap()
            .contains("secret-local")
    );
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_site_is_refused_without_room_to_look_it_up() {
    let gateway = Gateway::start(Options {
        lookups: share::Limits {
            all: 1,
            per_user: 0,
        },
        ..Options::default()
    })
    .await;
    let (session, _, _) = gateway.initialize(&gateway.alice).await;
    let navigate = async |id: u64, url: &str| {
        let navigate = call(id, "browser_navigate", json!({ "url": url }));
        let reply = gateway.post(Some(&gateway.alice), Some(&session), &navigate);
        reply.await.json()
    };
    let refused = navigate(2, "https://a.example/").await;
    assert_eq!(refused["error"]["code"], -32602, "{refused}");
    let message = refused["error"]["message"].as_str().unwrap();
    assert!(message.contains("too many sites are being looked up"));
    // An address needs no lookup.
    let allowed = navigate(3, PUBLIC_URL).await;
    assert!(allowed["error"].is_null(), "{allowed}");
    let lines = gateway.audit_lines();
    let refusal = lines.iter().find(|line| line["event"] == "refusal");
    assert_eq!(refusal.unwrap()["outcome"], "lookup_limit");
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn validates_origin() {
    let gateway = Gateway::start(Options {
        allowed_origins: vec!["https://claude.ai".to_string()],
        ..Options::default()
    })
    .await;
    let alice = Some(gateway.alice.as_str());
    for origin in [
        "Origin: https://evil.example",
        "Origin: null",
        "Origin: https://claude.ai.evil.example",
        "Origin: http://claude.ai",
    ] {
        let post = gateway
            .request_with("POST", alice, None, Some(&initialize(1)), &[origin])
            .await;
        assert_eq!(post.status, 403, "{origin}");
        // Refused before authentication: a bad origin with a bad token is still 403.
        let post = gateway
            .request_with("POST", Some("wrong"), None, Some(&initialize(1)), &[origin])
            .await;
        assert_eq!(post.status, 403, "{origin}");
        let get = gateway
            .request_with("GET", alice, None, None, &[origin])
            .await;
        assert_eq!(get.status, 403, "{origin}");
    }
    // Nothing was spawned or audited as an authentication failure.
    assert!(gateway.audit_lines().is_empty());

    let allowed = gateway
        .request_with(
            "POST",
            alice,
            None,
            Some(&initialize(1)),
            &["Origin: https://Claude.ai"],
        )
        .await;
    assert_eq!(allowed.status, 200, "{}", allowed.text());
    let session = allowed.header("mcp-session-id").unwrap().to_string();
    let get = gateway
        .request_with("GET", alice, None, None, &["Origin: https://claude.ai"])
        .await;
    assert_eq!(get.status, 405);
    let evil_delete = gateway
        .request_with(
            "DELETE",
            alice,
            Some(&session),
            None,
            &["Origin: https://evil.example"],
        )
        .await;
    assert_eq!(evil_delete.status, 403);
    // No Origin at all (a non-browser client) is accepted.
    let list = gateway.post(alice, Some(&session), &tools_list(2)).await;
    assert_eq!(list.status, 200);
    gateway.stop().await;
}

/// The request sequence of a Streamable HTTP client such as Claude Code: `initialize`, then
/// every request with `MCP-Protocol-Version`, a `GET` for a stream it does not get, `DELETE`.
#[tokio::test(flavor = "multi_thread")]
async fn handles_protocol_versions_like_an_http_client() {
    let gateway = Gateway::start(Options {
        max_sessions_per_token: 2,
        ..Options::default()
    })
    .await;
    let alice = Some(gateway.alice.as_str());
    // `initialize` may carry the header; negotiation happens in the body.
    let init = gateway
        .request_with(
            "POST",
            alice,
            None,
            Some(&initialize(1)),
            &["MCP-Protocol-Version: 2025-06-18"],
        )
        .await;
    assert_eq!(init.status, 200, "{}", init.text());
    assert_eq!(init.json()["result"]["protocolVersion"], "2025-06-18");
    let session = init.header("mcp-session-id").unwrap().to_string();
    let with = |version: &'static str| [version];
    let initialized = gateway
        .request_with(
            "POST",
            alice,
            Some(&session),
            Some(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })),
            &with("MCP-Protocol-Version: 2025-06-18"),
        )
        .await;
    assert_eq!(initialized.status, 202);
    let get = gateway
        .request_with(
            "GET",
            alice,
            Some(&session),
            None,
            &with("MCP-Protocol-Version: 2025-06-18"),
        )
        .await;
    assert_eq!(get.status, 405);
    assert_eq!(get.header("allow"), Some("POST, DELETE"));
    for version in ["2025-03-26", "2025-06-18", "2025-11-25"] {
        let header = format!("MCP-Protocol-Version: {version}");
        let list = gateway
            .request_with(
                "POST",
                alice,
                Some(&session),
                Some(&tools_list(2)),
                &[&header],
            )
            .await;
        assert_eq!(list.status, 200, "{version}");
    }
    // Missing: the spec's default applies.
    let list = gateway.post(alice, Some(&session), &tools_list(3)).await;
    assert_eq!(list.status, 200);
    for version in ["2024-11-05", "garbage"] {
        let header = format!("MCP-Protocol-Version: {version}");
        let refused = gateway
            .request_with(
                "POST",
                alice,
                Some(&session),
                Some(&call(4, "browser_click", json!({}))),
                &[&header],
            )
            .await;
        assert_eq!(refused.status, 400, "{version}");
        // Plain text, not JSON-RPC: a sessionless client falls back to `initialize` on it.
        assert!(
            refused
                .header("content-type")
                .unwrap()
                .starts_with("text/plain")
        );
        let delete = gateway
            .request_with("DELETE", alice, Some(&session), None, &[&header])
            .await;
        assert_eq!(delete.status, 400, "{version}");
    }
    let call_ok = gateway
        .request_with(
            "POST",
            alice,
            Some(&session),
            Some(&call(5, "browser_click", json!({}))),
            &with("MCP-Protocol-Version: 2025-06-18"),
        )
        .await;
    // The refused requests never reached the server.
    assert_eq!(call_ok.echo()["calls"], json!(["browser_click"]));

    // A session whose server negotiated an older version accepts that version too.
    let mut old = initialize(6);
    old["params"]["protocolVersion"] = json!("2024-11-05");
    let init = gateway.post(alice, None, &old).await;
    let old_session = init.header("mcp-session-id").unwrap().to_string();
    let list = gateway
        .request_with(
            "POST",
            alice,
            Some(&old_session),
            Some(&tools_list(7)),
            &with("MCP-Protocol-Version: 2024-11-05"),
        )
        .await;
    assert_eq!(list.status, 200);

    let deleted = gateway
        .request_with(
            "DELETE",
            alice,
            Some(&session),
            None,
            &with("MCP-Protocol-Version: 2025-06-18"),
        )
        .await;
    assert_eq!(deleted.status, 204);
    gateway.stop().await;
}

/// The third failure starts a wait that no test sees the end of.
fn long_backoff() -> BackoffConfig {
    BackoffConfig {
        after: 3,
        initial: Duration::from_secs(60),
        ..BackoffConfig::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn backs_off_repeated_authentication_failures() {
    // On a busy machine a wait can be over before the test sees it. Then again, with a longer one.
    for wait in [400, 4_000, 40_000].map(Duration::from_millis) {
        if backs_off_for(wait).await {
            return;
        }
    }
    panic!("never seen in time");
}

/// Whether both waits were seen: `wait`, and twice as long after the next failure. Neither may be shorter.
async fn backs_off_for(wait: Duration) -> bool {
    let gateway = Gateway::start(Options {
        backoff: BackoffConfig {
            after: 3,
            initial: wait,
            max: wait * 2,
            ..BackoffConfig::default()
        },
        ..Options::default()
    })
    .await;
    let is_over = |since: std::time::Instant, wait: Duration, status: u16| {
        if status == 429 {
            return false;
        }
        assert!(
            since.elapsed() >= wait,
            "{status} after {:?}",
            since.elapsed()
        );
        true
    };
    let seconds = |wait: Duration| wait.as_secs_f64().ceil() as u64;
    // Missing or non-Bearer credentials do not count (clients probe for an auth scheme).
    for _ in 0..5 {
        assert_eq!(gateway.post(None, None, &initialize(1)).await.status, 401);
        let basic = gateway
            .request_with(
                "POST",
                None,
                None,
                Some(&initialize(1)),
                &["Authorization: Basic YTpi"],
            )
            .await;
        assert_eq!(basic.status, 401);
    }
    // Wrong bearer tokens do; `X-Forwarded-For` from an untrusted peer changes nothing.
    let mut failed = std::time::Instant::now();
    for i in 0..3 {
        failed = std::time::Instant::now();
        let forwarded = format!("X-Forwarded-For: 203.0.113.{i}");
        let wrong = gateway
            .request_with(
                "POST",
                Some("wrong"),
                None,
                Some(&initialize(1)),
                &[&forwarded],
            )
            .await;
        assert_eq!(wrong.status, 401);
    }
    // Now even the right token waits, without its token being checked.
    let throttled = gateway
        .post(Some(&gateway.alice), None, &initialize(1))
        .await;
    if is_over(failed, wait, throttled.status) {
        gateway.stop().await;
        return false;
    }
    let retry_after = throttled.header("retry-after").unwrap();
    assert!((1..=seconds(wait)).contains(&retry_after.parse().unwrap()));
    let throttled = gateway
        .request("DELETE", Some(&gateway.alice), Some("x"), None)
        .await;
    if is_over(failed, wait, throttled.status) {
        gateway.stop().await;
        return false;
    }

    tokio::time::sleep(wait + Duration::from_millis(50)).await;
    gateway.initialize(&gateway.alice).await;
    // The failures are not forgotten on success: the next wrong token waits twice as long.
    let failed = std::time::Instant::now();
    let wrong = gateway.post(Some("wrong"), None, &initialize(1)).await;
    assert_eq!(wrong.status, 401);
    let throttled = gateway.post(Some(&gateway.bob), None, &initialize(1)).await;
    if is_over(failed, wait * 2, throttled.status) {
        gateway.stop().await;
        return false;
    }

    let audit = gateway.audit_lines();
    let failures = audit
        .iter()
        .filter(|line| line["event"] == "auth_failure")
        .count();
    assert_eq!(failures, 14, "every 401 is audited, 429s are not failures");
    assert!(
        audit
            .iter()
            .filter(|line| line["event"] == "auth_failure")
            .all(|line| line["client"] == "127.0.0.1")
    );
    let backoff: Vec<_> = audit
        .iter()
        .filter(|line| line["event"] == "auth_backoff")
        .map(|line| {
            (
                line["outcome"].as_str().unwrap(),
                line["retry_after_secs"].as_u64().unwrap(),
            )
        })
        .collect();
    // One `throttled` record per wait, however many requests it refuses.
    let outcomes = backoff.iter().map(|(outcome, _)| *outcome);
    let waits: Vec<_> = backoff.iter().map(|(_, seconds)| *seconds).collect();
    assert!(outcomes.eq(["blocked", "throttled", "blocked", "throttled"]));
    assert_eq!([waits[0], waits[2]], [seconds(wait), seconds(wait * 2)]);
    assert!((1..=waits[0]).contains(&waits[1]) && (1..=waits[2]).contains(&waits[3]));
    gateway.stop().await;
    true
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_guesses_do_not_outrun_the_backoff() {
    let gateway = Arc::new(
        Gateway::start(Options {
            backoff: long_backoff(),
            ..Options::default()
        })
        .await,
    );
    let guesses: Vec<_> = (0..40)
        .map(|i| {
            let gateway = gateway.clone();
            tokio::spawn(async move {
                gateway
                    .post(Some(&format!("guess-{i}")), None, &initialize(1))
                    .await
                    .status
            })
        })
        .collect();
    let mut statuses = Vec::new();
    for guess in guesses {
        statuses.push(guess.await.unwrap());
    }
    statuses.sort();
    let unauthorized = statuses.iter().filter(|status| **status == 401).count();
    assert_eq!(unauthorized, 3, "{statuses:?}");
    assert!(statuses.iter().all(|status| [401, 429].contains(status)));
    let failures = gateway
        .audit_lines()
        .iter()
        .filter(|line| line["event"] == "auth_failure")
        .count();
    assert_eq!(failures, 3);
    Arc::into_inner(gateway).unwrap().stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn backoff_follows_forwarded_for_from_trusted_proxies() {
    let gateway = Gateway::start(Options {
        backoff: long_backoff(),
        trusted_proxies: TrustedProxies::new(vec!["127.0.0.1".parse().unwrap()]),
        ..Options::default()
    })
    .await;
    let from = |client: &str| format!("X-Forwarded-For: 198.51.100.1, {client}");
    for _ in 0..3 {
        let header = from("203.0.113.7");
        let wrong = gateway
            .request_with(
                "POST",
                Some("wrong"),
                None,
                Some(&initialize(1)),
                &[&header],
            )
            .await;
        assert_eq!(wrong.status, 401);
    }
    let header = from("203.0.113.7");
    let throttled = gateway
        .request_with(
            "POST",
            Some(&gateway.alice),
            None,
            Some(&initialize(1)),
            &[&header],
        )
        .await;
    assert_eq!(throttled.status, 429);
    // Another client behind the same proxy, and the proxy itself, are not affected.
    let header = from("203.0.113.8");
    let other = gateway
        .request_with(
            "POST",
            Some(&gateway.alice),
            None,
            Some(&initialize(1)),
            &[&header],
        )
        .await;
    assert_eq!(other.status, 200, "{}", other.text());
    let audit = gateway.audit_lines();
    assert!(audit.iter().any(|line| line["event"] == "auth_backoff"
        && line["outcome"] == "blocked"
        && line["client"] == "203.0.113.7"));
    gateway.stop().await;
}

/// An identity provider on loopback: discovery and one signing key, replaced by `rotate`.
struct Idp {
    issuer: String,
    key: std::sync::Mutex<(String, p256::SecretKey)>,
    fetches: std::sync::atomic::AtomicUsize,
    /// How long it takes to send its keys, in milliseconds.
    delay: std::sync::atomic::AtomicU64,
}

fn new_key() -> p256::SecretKey {
    use rand::RngCore;
    loop {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        if let Ok(key) = p256::SecretKey::from_slice(&bytes) {
            return key;
        }
    }
}

impl Idp {
    async fn start() -> Arc<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let idp = Arc::new(Self {
            issuer: format!("http://{}/idp", listener.local_addr().unwrap()),
            key: std::sync::Mutex::new(("key-1".into(), new_key())),
            fetches: Default::default(),
            delay: Default::default(),
        });
        let served = idp.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 4096];
                let n = stream.read(&mut request).await.unwrap();
                let request = String::from_utf8_lossy(&request[..n]).into_owned();
                let body = if request.contains("/.well-known/openid-configuration") {
                    json!({ "issuer": served.issuer, "jwks_uri": format!("{}/keys", served.issuer) })
                } else {
                    let delay = served.delay.load(std::sync::atomic::Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    served
                        .fetches
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    json!({ "keys": [{ "kty": "unknown" }, served.jwk()] })
                }
                .to_string();
                // Keys as the API of Kubernetes serves them.
                let (status, kind) = if !request.contains("GET /idp/keys") {
                    ("200 OK", "application/json")
                } else if request.contains("application/jwk-set+json") {
                    ("200 OK", "application/jwk-set+json")
                } else {
                    ("406 Not Acceptable", "text/plain")
                };
                let _ = stream
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\ncontent-type: {kind}\r\n\
                             content-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            }
        });
        idp
    }

    fn jwk(&self) -> Value {
        let (kid, key) = &*self.key.lock().unwrap();
        let point = key.public_key().to_sec1_bytes();
        let text = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        json!({ "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": kid,
            "x": text(&point[1..33]), "y": text(&point[33..65]) })
    }

    fn oidc(&self) -> Oidc {
        let user = |subject: &str, profile: &str| UserSettings {
            subject: subject.into(),
            profile: profile.into(),
            server: None,
            blocked: false,
        };
        Oidc::new(vec![IssuerSettings {
            name: "idp".into(),
            issuer: self.issuer.clone(),
            audiences: vec!["mcp-gateway".into()],
            sole_audience: false,
            required_scopes: vec!["mcp_passless".into()],
            jwks_url: None,
            resource: None,
            advertised_scopes: Vec::new(),
            unlock_store: false,
            users: vec![user("alice-id", "alice"), user("bob-id", "bob")],
            rules: Vec::new(),
        }])
        .unwrap()
    }

    /// A valid access token of `subject` with `changes` laid over its claims (null removes one).
    fn token(&self, subject: &str, changes: Value) -> String {
        let (kid, key) = &*self.key.lock().unwrap();
        self.sign(kid, key, subject, changes)
    }

    fn sign(&self, kid: &str, key: &p256::SecretKey, subject: &str, changes: Value) -> String {
        use p256::pkcs8::EncodePrivateKey;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut claims = json!({ "iss": self.issuer, "sub": subject, "aud": "mcp-gateway",
            "iat": now, "nbf": now, "exp": now + 900, "scope": "mcp_passless",
            "jti": rand::random::<u64>().to_string() });
        for (name, value) in changes.as_object().into_iter().flatten() {
            if value.is_null() {
                claims.as_object_mut().unwrap().remove(name);
            } else {
                claims[name] = value.clone();
            }
        }
        let header = jsonwebtoken::Header {
            kid: Some(kid.into()),
            ..jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256)
        };
        let der = key.to_pkcs8_der().unwrap();
        jsonwebtoken::encode(
            &header,
            &claims,
            &jsonwebtoken::EncodingKey::from_ec_der(der.as_bytes()),
        )
        .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn access_tokens_select_the_users_profile_and_keep_the_session() {
    let idp = Idp::start().await;
    let gateway = Gateway::start(Options {
        oidc: idp.oidc(),
        ..Options::default()
    })
    .await;
    let (alice, _, info) = gateway.initialize(&idp.token("alice-id", json!({}))).await;
    assert_eq!(
        info["argv"],
        "agent mcp playwright --profile alice --with-site-tools"
    );
    assert_eq!(info["principal"], "oidc:idp:alice-id");
    let (bob, _, info) = gateway.initialize(&idp.token("bob-id", json!({}))).await;
    assert_eq!(
        info["argv"],
        "agent mcp playwright --profile bob --with-site-tools"
    );

    // A refreshed token continues the session; another user's does not reach it.
    let refreshed = idp.token("alice-id", json!({}));
    let list = |token: String, session: String| {
        let gateway = &gateway;
        async move {
            gateway
                .post(Some(&token), Some(&session), &tools_list(2))
                .await
                .status
        }
    };
    assert_eq!(list(refreshed.clone(), alice.clone()).await, 200);
    assert_eq!(list(refreshed, bob.clone()).await, 404);
    let stolen = idp.token("bob-id", json!({}));
    assert_eq!(list(stolen.clone(), alice.clone()).await, 404);
    let deleted = gateway
        .request("DELETE", Some(&stolen), Some(&alice), None)
        .await;
    assert_eq!(deleted.status, 404);
    // Nor do static tokens, which keep working beside it.
    assert_eq!(list(gateway.alice.clone(), alice.clone()).await, 404);
    gateway.initialize(&gateway.alice).await;
    assert_eq!(
        list(idp.token("alice-id", json!({})), alice).await,
        200,
        "the owner's session is unaffected"
    );
    let audit = std::fs::read_to_string(&gateway.audit).unwrap();
    assert!(audit.contains("\"token_id\":\"oidc:idp:alice-id\""));
    assert_eq!(idp.fetches.load(std::sync::atomic::Ordering::SeqCst), 1);
    gateway.stop().await;
}

/// `idp` as the only provider, with `more` settings.
fn oidc_with(idp: &Idp, more: &str) -> Oidc {
    let settings = format!(
        "name = \"idp\"\nissuer = \"{}\"\nrequired_scopes = [\"mcp_passless\", \"mcp_browser\"]\n{more}\n\
         [[users]]\nsubject = \"alice-id\"\nprofile = \"alice\"\n",
        idp.issuer
    );
    Oidc::new(vec![toml::from_str(&settings).unwrap()]).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_without_a_token_is_told_where_to_get_one() {
    const PATH: &str = "/.well-known/oauth-protected-resource/raa/mcp";
    let idp = Idp::start().await;
    let audiences = "audiences = [\"mcp-gateway\"]";
    let start = |more: String| {
        let options = Options {
            oidc: oidc_with(&idp, &more),
            ..Options::default()
        };
        Gateway::start(options)
    };
    let both = "mcp_passless mcp_browser";
    let requests = [
        (None, 401, None),
        (Some("wrong".to_string()), 401, None),
        (
            Some(idp.token("alice-id", json!({ "exp": 1 }))),
            401,
            Some("invalid_token"),
        ),
        (
            Some(idp.token("alice-id", json!({}))),
            403,
            Some("insufficient_scope"),
        ),
        // A new token would change nothing.
        (
            Some(idp.token("eve-id", json!({ "scope": both }))),
            403,
            None,
        ),
    ];

    let gateway = start(format!(
        "{audiences}\nresource = \"https://raa.example/raa/mcp\""
    ))
    .await;
    let metadata = http(gateway.addr, "GET", PATH, &[], None).await;
    assert_eq!(metadata.status, 200);
    assert_eq!(metadata.header("content-type"), Some("application/json"));
    assert_eq!(
        metadata.json(),
        json!({
            "resource": "https://raa.example/raa/mcp",
            "authorization_servers": [idp.issuer],
            "scopes_supported": ["mcp_passless", "mcp_browser"],
            "bearer_methods_supported": ["header"],
            "resource_name": "Passless",
        })
    );
    for other in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-protected-resource/raa/mcp/x",
    ] {
        let reply = http(gateway.addr, "GET", other, &[], None).await;
        assert_eq!(reply.status, 404, "{other}");
    }
    let where_to = format!("resource_metadata=\"https://raa.example{PATH}\", scope=\"{both}\"");
    for (token, status, error) in &requests {
        let reply = gateway.post(token.as_deref(), None, &initialize(1)).await;
        assert_eq!(reply.status, *status, "{error:?}");
        let expected = match (status, error) {
            (_, Some(error)) => Some(format!("Bearer error=\"{error}\", {where_to}")),
            (401, None) => Some(format!("Bearer {where_to}")),
            _ => None,
        };
        assert_eq!(reply.header("www-authenticate"), expected.as_deref());
    }
    let (_, _, info) = gateway
        .initialize(&idp.token("alice-id", json!({ "scope": both })))
        .await;
    assert_eq!(info["principal"], "oidc:idp:alice-id");
    gateway.stop().await;

    // Clients ask for the scope by another name than the token then has.
    let gateway = start(format!(
        "{audiences}\nresource = \"https://raa.example/raa/mcp\"\nadvertised_scopes = [\"api://mcp/all\"]"
    ))
    .await;
    let metadata = http(gateway.addr, "GET", PATH, &[], None).await;
    assert_eq!(
        metadata.json()["scopes_supported"],
        json!(["api://mcp/all"])
    );
    let reply = gateway.post(None, None, &initialize(1)).await;
    let challenge = reply.header("www-authenticate").unwrap();
    assert!(
        challenge.ends_with(", scope=\"api://mcp/all\""),
        "{challenge}"
    );
    gateway
        .initialize(&idp.token("alice-id", json!({ "scope": both })))
        .await;
    gateway.stop().await;

    // Without `resource` nothing is advertised, as before.
    let gateway = start(audiences.to_string()).await;
    assert_eq!(http(gateway.addr, "GET", PATH, &[], None).await.status, 404);
    for (token, status, error) in &requests {
        let reply = gateway.post(token.as_deref(), None, &initialize(1)).await;
        assert_eq!(reply.status, *status);
        let expected = match (status, error) {
            (_, Some(error)) => Some(format!("Bearer error=\"{error}\"")),
            (401, None) => Some("Bearer".to_string()),
            _ => None,
        };
        assert_eq!(reply.header("www-authenticate"), expected.as_deref());
    }
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_that_others_could_send_too_is_refused() {
    let idp = Idp::start().await;
    let scope = "mcp_passless mcp_browser";
    let token = |aud: Value| idp.token("alice-id", json!({ "aud": aud, "scope": scope }));
    let outcome = |gateway: &Gateway| gateway.audit_lines().last().unwrap()["outcome"].clone();
    let shared = json!(["mcp-gateway", "grafana"]);

    let sole = "audiences = [\"mcp-gateway\"]\nsole_audience = true";
    let gateway = Gateway::start(Options {
        oidc: oidc_with(&idp, sole),
        ..Options::default()
    })
    .await;
    for ours in [json!("mcp-gateway"), json!(["mcp-gateway"])] {
        let (session, _, _) = gateway.initialize(&token(ours)).await;
        // On every request, not only on the first.
        let reply = gateway
            .post(Some(&token(shared.clone())), Some(&session), &tools_list(2))
            .await;
        assert_eq!(reply.status, 401);
    }
    for (aud, expected) in [
        (shared.clone(), "other_audience"),
        (json!(["grafana", "mcp-gateway"]), "other_audience"),
        (json!("grafana"), "wrong_audience"),
        (json!(["grafana"]), "wrong_audience"),
        (json!("mcp-gateway grafana"), "wrong_audience"),
        (json!([]), "wrong_audience"),
        (json!(null), "missing_claim"),
    ] {
        let reply = gateway
            .post(Some(&token(aud.clone())), None, &initialize(1))
            .await;
        assert_eq!(reply.status, 401, "{aud}");
        assert_eq!(outcome(&gateway), expected, "{aud}");
    }
    gateway.stop().await;

    // Without it, one of the audiences is enough, as before.
    let gateway = Gateway::start(Options {
        oidc: oidc_with(&idp, "audiences = [\"mcp-gateway\"]"),
        ..Options::default()
    })
    .await;
    gateway.initialize(&token(shared)).await;
    gateway.stop().await;
}

/// The configuration of docs/raa/oidc.md, "Workloads", with claims as in the documentation of each platform.
#[tokio::test(flavor = "multi_thread")]
async fn workloads_connect_with_the_tokens_of_their_platform() {
    let (cluster, github) = (Idp::start().await, Idp::start().await);
    let settings = |name: &str, idp: &Idp, claims: &str, profile: &str| {
        let settings = format!(
            "name = \"{name}\"\nissuer = \"{}\"\naudiences = [\"raa\"]\nsole_audience = true\n\
             [[rules]]\nclaims = {{ {claims} }}\nprofile = \"{profile}\"\nshared = true\n",
            idp.issuer
        );
        toml::from_str(&settings).unwrap()
    };
    let namespace = "\"/kubernetes.io/namespace\" = \"agents\"";
    let main = "repository_id = \"74\", ref = \"refs/heads/main\", event_name = \"push\"";
    let gateway = Gateway::start(Options {
        oidc: Oidc::new(vec![
            settings("cluster", &cluster, namespace, "team"),
            settings("github", &github, main, "guests"),
        ])
        .unwrap(),
        ..Options::default()
    })
    .await;
    let pod = |namespace: &str, aud: Value| {
        let claims = json!({ "aud": aud, "scope": null, "kubernetes.io": {
            "namespace": namespace, "pod": { "name": "agent" }, "serviceaccount": { "name": "claude" } } });
        cluster.token(&format!("system:serviceaccount:{namespace}:claude"), claims)
    };
    let job = |repository_id: &str, git_ref: &str, event: &str, aud: &str| {
        let claims = json!({ "aud": aud, "scope": null, "repository": "octo-org/octo-repo",
            "repository_id": repository_id, "ref": git_ref, "event_name": event });
        github.token(&format!("repo:octo-org/octo-repo:ref:{git_ref}"), claims)
    };

    for (token, principal, profile) in [
        (
            pod("agents", json!(["raa"])),
            "oidc:cluster:system:serviceaccount:agents:claude",
            "team",
        ),
        (
            job("74", "refs/heads/main", "push", "raa"),
            "oidc:github:repo:octo-org/octo-repo:ref:refs/heads/main",
            "guests",
        ),
    ] {
        let (_, _, info) = gateway.initialize(&token).await;
        assert_eq!(info["principal"], principal);
        assert_eq!(
            info["argv"],
            format!("agent mcp playwright --profile {profile} --with-site-tools")
        );
    }
    for (token, status, outcome) in [
        (pod("default", json!(["raa"])), 403, "unassigned_subject"),
        // What a pod has for the cluster's API, and one for both.
        (
            pod("agents", json!([cluster.issuer])),
            401,
            "wrong_audience",
        ),
        (
            pod("agents", json!(["raa", cluster.issuer])),
            401,
            "other_audience",
        ),
        (
            job("75", "refs/heads/main", "push", "raa"),
            403,
            "unassigned_subject",
        ),
        (
            job("74", "refs/pull/1/merge", "pull_request", "raa"),
            403,
            "unassigned_subject",
        ),
        // Started by a stranger, with the `ref` of the default branch.
        (
            job("74", "refs/heads/main", "pull_request_target", "raa"),
            403,
            "unassigned_subject",
        ),
        // GitHub's default audience.
        (
            job(
                "74",
                "refs/heads/main",
                "push",
                "https://github.com/octo-org",
            ),
            401,
            "wrong_audience",
        ),
    ] {
        let reply = gateway.post(Some(&token), None, &initialize(1)).await;
        assert_eq!(reply.status, status, "{outcome}");
        assert_eq!(gateway.audit_lines().last().unwrap()["outcome"], outcome);
    }
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn one_provider_cannot_speak_for_another() {
    let (first, second) = (Idp::start().await, Idp::start().await);
    // Nobody answers at the address of the third.
    let (_closed, gone) = closed();
    let settings = |name: &str, issuer: &str, profile: &str| {
        let settings = format!(
            "name = \"{name}\"\nissuer = \"{issuer}\"\naudiences = [\"mcp-gateway\"]\n\
             required_scopes = [\"mcp_passless\"]\n\
             [[users]]\nsubject = \"same-id\"\nprofile = \"{profile}\"\n"
        );
        toml::from_str(&settings).unwrap()
    };
    let gateway = Gateway::start(Options {
        oidc: Oidc::new(vec![
            settings("gone", &gone, "carol"),
            settings("first", &first.issuer, "alice"),
            settings("second", &second.issuer, "bob"),
        ])
        .unwrap(),
        ..Options::default()
    })
    .await;
    let outcome = || gateway.audit_lines().last().unwrap()["outcome"].clone();

    // The same subject at two providers: two users, though the third provider is down.
    let (a, b) = (
        first.token("same-id", json!({})),
        second.token("same-id", json!({})),
    );
    let (session_a, _, info_a) = gateway.initialize(&a).await;
    let (session_b, _, info_b) = gateway.initialize(&b).await;
    assert_eq!(info_a["principal"], "oidc:first:same-id");
    assert_eq!(info_b["principal"], "oidc:second:same-id");
    assert_ne!(info_a["argv"], info_b["argv"]);
    for (token, session, status) in [
        (&a, &session_a, 200),
        (&b, &session_b, 200),
        (&a, &session_b, 404),
        (&b, &session_a, 404),
    ] {
        let reply = gateway
            .post(Some(token), Some(session), &tools_list(2))
            .await;
        assert_eq!(reply.status, status);
    }
    let down = first.token("same-id", json!({ "iss": gone }));
    let reply = gateway.post(Some(&down), None, &initialize(1)).await;
    assert_eq!(reply.status, 503);
    assert_eq!(outcome(), "issuer_unavailable");

    // Signed by the second in the name of the first, whose key has the same ID.
    let forged = second.token("same-id", json!({ "iss": first.issuer }));
    for session in [None, Some(session_a.as_str())] {
        let reply = gateway.post(Some(&forged), session, &tools_list(3)).await;
        assert_eq!(reply.status, 401);
        assert_eq!(outcome(), "bad_signature");
    }
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn claim_rules_share_a_profile_but_not_a_session() {
    let idp = Idp::start().await;
    let settings = format!(
        "name = \"idp\"\nissuer = \"{}\"\naudiences = [\"mcp-gateway\"]\nrequired_scopes = [\"mcp_passless\"]\n\
         [[users]]\nsubject = \"alice-id\"\nprofile = \"alice\"\n\
         [[users]]\nsubject = \"mallory-id\"\nblocked = true\n\
         [[rules]]\nclaims = {{ \"/realm/roles\" = [\"ops\", \"staff\"] }}\nprofile = \"team\"\nshared = true\n\
         [[rules]]\nclaims = {{ \"/realm/roles\" = \"guest\" }}\nprofile = \"guests\"\nshared = true\n\
         [[rules]]\nclaims = {{ \"/realm/roles\" = \"lead\" }}\nprofile = \"team\"\nshared = true\n",
        idp.issuer
    );
    let gateway = Gateway::start(Options {
        oidc: Oidc::new(vec![toml::from_str(&settings).unwrap()]).unwrap(),
        ..Options::default()
    })
    .await;
    let token = |sub: &str, roles: &[&str]| idp.token(sub, json!({ "realm": { "roles": roles } }));
    let list = |token: String, session: String| {
        let gateway = &gateway;
        async move {
            let message = tools_list(2);
            let reply = gateway.post(Some(&token), Some(&session), &message);
            reply.await.status
        }
    };

    let (dave, _, info) = gateway.initialize(&token("dave-id", &["x", "staff"])).await;
    assert_eq!(
        info["argv"],
        "agent mcp playwright --profile team --with-site-tools"
    );
    assert_eq!(info["principal"], "oidc:idp:dave-id");
    let (erin, _, info) = gateway.initialize(&token("erin-id", &["ops"])).await;
    assert_eq!(
        info["argv"],
        "agent mcp playwright --profile team --with-site-tools"
    );
    assert_eq!(info["principal"], "oidc:idp:erin-id");
    let (_, _, info) = gateway.initialize(&token("alice-id", &["staff"])).await;
    assert_eq!(
        info["argv"],
        "agent mcp playwright --profile alice --with-site-tools"
    );

    // One profile, but each has their own sessions. Another role of the same rule changes nothing, nor does another
    // rule with the same profile.
    assert_eq!(list(token("erin-id", &["ops"]), dave.clone()).await, 404);
    assert_eq!(list(token("dave-id", &["ops"]), dave.clone()).await, 200);
    assert_eq!(list(token("dave-id", &["lead"]), dave.clone()).await, 200);
    assert_eq!(list(token("erin-id", &["ops"]), erin).await, 200);

    // Decided again for every request: mapped to something else, or to nothing.
    assert_eq!(list(token("dave-id", &["guest"]), dave.clone()).await, 404);
    let refused = |token: String, outcome: &'static str| {
        let (gateway, dave) = (&gateway, dave.clone());
        async move {
            for session in [None, Some(dave.as_str())] {
                let reply = gateway.post(Some(&token), session, &initialize(1)).await;
                assert_eq!(reply.status, 403, "{outcome}");
                assert_eq!(gateway.audit_lines().last().unwrap()["outcome"], outcome);
            }
        }
    };
    refused(token("dave-id", &["former-staff"]), "unassigned_subject").await;
    refused(idp.token("dave-id", json!({})), "unassigned_subject").await;
    refused(token("mallory-id", &["staff"]), "blocked_subject").await;
    assert_eq!(list(token("dave-id", &["staff"]), dave).await, 200);

    let audit = std::fs::read_to_string(&gateway.audit).unwrap();
    assert!(audit.contains("\"token_id\":\"oidc:idp:mallory-id\""));
    assert!(!audit.contains("staff"), "no claim but the subject");
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn access_tokens_open_the_users_store_while_they_have_sessions() {
    let idp = Idp::start().await;
    let user = |subject: &str, profile: &str| UserSettings {
        subject: subject.into(),
        profile: profile.into(),
        server: None,
        blocked: false,
    };
    let gateway = Gateway::start(Options {
        oidc: Oidc::new(vec![IssuerSettings {
            unlock_store: true,
            name: "idp".into(),
            issuer: idp.issuer.clone(),
            audiences: vec!["mcp-gateway".into()],
            sole_audience: false,
            required_scopes: vec!["mcp_passless".into()],
            jwks_url: None,
            resource: None,
            advertised_scopes: Vec::new(),
            users: vec![
                user("alice-id", "alice"),
                user("mallory-id", "mallory"),
                user("carol-id", "remote"),
            ],
            rules: Vec::new(),
        }])
        .unwrap(),
        ..Options::default()
    })
    .await;
    let log = || {
        let log = gateway.tokens.with_file_name("fake-passless.log");
        let log = std::fs::read_to_string(log).unwrap_or_default();
        log.lines().map(str::to_string).collect::<Vec<_>>()
    };
    let token = idp.token("alice-id", json!({}));
    let (first, _, info) = gateway.initialize(&token).await;
    assert_eq!(
        info["argv"],
        "agent mcp playwright --profile alice --with-site-tools"
    );
    let (second, _, _) = gateway.initialize(&token).await;
    gateway
        .post(Some(&token), Some(&first), &tools_list(2))
        .await;
    // Opened for each session, not for each request, with the user's own token.
    assert_eq!(log(), vec![format!("unlock alice {token}"); 2]);

    for (session, expected) in [(first, 2), (second, 3)] {
        gateway
            .request("DELETE", Some(&token), Some(&session), None)
            .await;
        assert_eq!(log().len(), expected, "{:?}", log());
    }
    assert_eq!(log()[2], "lock alice ", "locked with the last session");
    let fourth = gateway.initialize(&token).await.0;
    assert_eq!(log().len(), 4, "opened again for a new session");

    // No session without the store, and a static token opens none.
    let refused = gateway
        .post(
            Some(&idp.token("mallory-id", json!({}))),
            None,
            &initialize(1),
        )
        .await;
    assert_eq!(refused.status, 502);
    assert!(
        gateway
            .audit_lines()
            .iter()
            .any(|line| line["outcome"] == "unlock_failed")
    );
    assert_eq!(
        log().last().unwrap(),
        "lock mallory ",
        "in case it did open"
    );
    // The tools can be listed all the same. An agent learns why there is no browser, a client would not.
    let mallory = idp.token("mallory-id", json!({}));
    let unlocks = log().len();
    let list = requests::request("tools/list", json!({}));
    assert_eq!(gateway.ask(&mallory, &list).await.status, 200);
    assert!(
        log()[unlocks..]
            .iter()
            .all(|line| !line.starts_with("unlock"))
    );
    let error = gateway.open(&mallory).await.unwrap_err();
    assert!(error.contains("passkey store cannot be opened"), "{error}");
    let shared = gateway
        .post(Some(&gateway.alice), None, &initialize(1))
        .await;
    assert_eq!(shared.status, 403, "a static token of carol's profile");

    // A client that goes away right after its DELETE.
    let third = gateway.initialize(&token).await.0;
    let mut stream = TcpStream::connect(gateway.addr).await.unwrap();
    let request = format!(
        "DELETE /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n\
         Mcp-Session-Id: {third}\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(3)).await;
    drop(stream);
    gateway
        .request("DELETE", Some(&token), Some(&fourth), None)
        .await;
    for _ in 0..100 {
        if log().last().unwrap() == "lock alice " {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(log().last().unwrap(), "lock alice ");
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn refuses_access_tokens_not_meant_for_it() {
    let idp = Idp::start().await;
    let gateway = Gateway::start(Options {
        oidc: idp.oidc(),
        // One wrong static token locks a client out; access tokens must not count.
        backoff: BackoffConfig {
            after: 1,
            initial: Duration::from_secs(60),
            max: Duration::from_secs(60),
            ..BackoffConfig::default()
        },
        ..Options::default()
    })
    .await;
    let good = idp.token("alice-id", json!({}));
    let parts: Vec<&str> = good.split('.').collect();
    let b64 = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let hmac = jsonwebtoken::encode(
        &jsonwebtoken::Header {
            kid: Some("key-1".into()),
            ..jsonwebtoken::Header::default()
        },
        &json!({ "iss": idp.issuer, "sub": "alice-id", "aud": "mcp-gateway",
            "exp": 4_000_000_000u64, "scope": "mcp_passless" }),
        &jsonwebtoken::EncodingKey::from_secret(idp.jwk()["x"].as_str().unwrap().as_bytes())
            .unwrap(),
    )
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // Clocks may differ by half a minute.
    let just_expired = idp.token("alice-id", json!({ "exp": now - 1 }));
    gateway.initialize(&just_expired).await;
    let cases = [
        (
            idp.token("alice-id", json!({ "exp": 1_000_000 })),
            401,
            "expired_token",
        ),
        (
            idp.token("alice-id", json!({ "exp": now - 40 })),
            401,
            "expired_token",
        ),
        (
            idp.token("alice-id", json!({ "nbf": now + 300 })),
            401,
            "token_not_yet_valid",
        ),
        (idp.token("Alice-ID", json!({})), 403, "unassigned_subject"),
        (
            idp.token("alice-id", json!({ "exp": null })),
            401,
            "missing_claim",
        ),
        (
            idp.token("alice-id", json!({ "nbf": 4_000_000_000u64 })),
            401,
            "token_not_yet_valid",
        ),
        (
            idp.token("alice-id", json!({ "aud": "grafana" })),
            401,
            "wrong_audience",
        ),
        (
            idp.token("alice-id", json!({ "aud": null })),
            401,
            "missing_claim",
        ),
        (
            idp.token("alice-id", json!({ "iss": "https://other.example" })),
            401,
            "unknown_issuer",
        ),
        (
            idp.sign("key-1", &new_key(), "alice-id", json!({})),
            401,
            "bad_signature",
        ),
        (
            idp.sign("key-9", &new_key(), "alice-id", json!({})),
            401,
            "unknown_key",
        ),
        (
            format!(
                "{}.{}.{}",
                parts[0],
                b64(json!({ "iss": idp.issuer, "sub": "bob-id",
            "aud": "mcp-gateway", "exp": 4_000_000_000u64, "scope": "mcp_passless" })),
                parts[2]
            ),
            401,
            "bad_signature",
        ),
        (
            format!("{}.{}.", b64(json!({ "alg": "none" })), parts[1]),
            401,
            "malformed_token",
        ),
        (hmac, 401, "algorithm_not_allowed"),
        // Another backend behind the same MCP gateway replays the token it received.
        (
            idp.token("alice-id", json!({ "scope": "mcp_grafana mcp_passless_x" })),
            403,
            "insufficient_scope",
        ),
        (
            idp.token("alice-id", json!({ "scope": null })),
            403,
            "insufficient_scope",
        ),
        (
            idp.token("mallory-id", json!({})),
            403,
            "unassigned_subject",
        ),
        // An identity asserted beside the token is never read.
        (
            idp.token(
                "mallory-id",
                json!({ "preferred_username": "alice", "profile": "alice" }),
            ),
            403,
            "unassigned_subject",
        ),
    ];
    for (token, status, outcome) in &cases {
        let reply = gateway
            .request_with(
                "POST",
                Some(token),
                None,
                Some(&initialize(1)),
                &["X-Forwarded-User: alice-id", "X-Forwarded-For: 192.0.2.7"],
            )
            .await;
        assert_eq!(reply.status, *status, "{outcome}: {}", reply.text());
        let audit = std::fs::read_to_string(&gateway.audit).unwrap();
        let last: Value = serde_json::from_str(audit.lines().last().unwrap()).unwrap();
        assert_eq!(last["event"], "auth_failure", "{outcome}");
        assert_eq!(last["outcome"], *outcome);
        assert!(!audit.contains(token.as_str()), "the token is never logged");
    }
    let unassigned = gateway
        .post(
            Some(&idp.token("mallory-id", json!({}))),
            None,
            &initialize(1),
        )
        .await;
    assert!(unassigned.text().contains("'mallory-id'"));
    gateway.initialize(&good).await;

    // A client locked out for wrong static tokens does not lock out the users behind it.
    assert_eq!(
        gateway
            .post(Some("wrong"), None, &initialize(1))
            .await
            .status,
        401
    );
    assert_eq!(
        gateway
            .post(Some("wrong"), None, &initialize(1))
            .await
            .status,
        429
    );
    gateway.initialize(&idp.token("bob-id", json!({}))).await;
    // Unknown key IDs did not make it fetch the keys each time.
    assert_eq!(idp.fetches.load(std::sync::atomic::Ordering::SeqCst), 1);
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_refused_requests_writes_little_and_hides_no_user() {
    const FLOOD: usize = 3000;
    let idp = Idp::start().await;
    let mut gateway = Gateway::start(Options {
        oidc: idp.oidc(),
        trusted_proxies: TrustedProxies::new(vec!["127.0.0.1".parse().unwrap()]),
        ..Options::default()
    })
    .await;
    for batch in (0..FLOOD).collect::<Vec<_>>().chunks(100) {
        let requests = batch.iter().map(|i| {
            // Every other one without a token; from ever new addresses.
            let mut headers = vec![format!("X-Forwarded-For: 203.0.{}.{}", i / 250, i % 250)];
            if i % 2 == 0 {
                headers.push("Authorization: Bearer a.b.c".to_string());
            }
            let addr = gateway.addr;
            tokio::spawn(async move { http(addr, "POST", "/mcp", &headers, None).await.status })
        });
        for request in requests.collect::<Vec<_>>() {
            assert_eq!(request.await.unwrap(), 401);
        }
    }
    let stranger = idp.token("mallory-id", json!({}));
    let refused = gateway.post(Some(&stranger), None, &initialize(1)).await;
    assert_eq!(refused.status, 403);

    let _ = gateway.shutdown.take().unwrap().send(());
    gateway.task.take().unwrap().await.unwrap().unwrap();
    let audit = gateway.audit_lines();
    assert!(audit.len() < 70, "{} lines", audit.len());
    let accounted: u64 = audit
        .iter()
        .filter(|line| line["token_id"].is_null())
        .map(|line| line["suppressed"].as_u64().unwrap_or(1))
        .sum();
    assert_eq!(accounted, FLOOD as u64);
    assert!(
        audit
            .iter()
            .any(|line| line["outcome"] == "unassigned_subject"
                && line["token_id"].as_str().unwrap().ends_with(":mallory-id"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn counts_are_written_when_the_window_ends_without_another_refusal() {
    const REQUESTS: u64 = 40;
    let gateway = Gateway::start(Options {
        // Also how often the gateway looks for due counts: a quarter of it.
        idle_timeout: Duration::from_millis(400),
        refusal_window: Duration::from_secs(1),
        ..Options::default()
    })
    .await;
    for _ in 0..REQUESTS {
        assert_eq!(gateway.post(None, None, &initialize(1)).await.status, 401);
    }
    let accounted = || -> u64 {
        let lines = gateway.audit_lines();
        let counts = lines
            .iter()
            .map(|line| line["suppressed"].as_u64().unwrap_or(1));
        counts.sum()
    };
    for _ in 0..100 {
        if accounted() == REQUESTS {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(accounted(), REQUESTS);
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn counts_are_written_before_the_sessions_end_at_shutdown() {
    let mut gateway = Gateway::start(Options::default()).await;
    let (session, _, _) = gateway.initialize(&gateway.alice).await;
    for id in 2..42 {
        gateway
            .post(
                Some(&gateway.alice),
                Some(&session),
                &call(id, "browser_evaluate", json!({})),
            )
            .await;
    }
    let _ = gateway.shutdown.take().unwrap().send(());
    gateway.task.take().unwrap().await.unwrap().unwrap();
    let audit = gateway.audit_lines();
    let counted = audit.iter().position(|line| line["suppressed"] == 10);
    let ended = audit.iter().position(|line| line["event"] == "session_end");
    assert!(counted.unwrap() < ended.unwrap(), "{audit:?}");
}

/// The URL of a port where nobody listens. No other test gets it while the socket is there.
fn closed() -> (TcpSocket, String) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let url = format!("http://{}", socket.local_addr().unwrap());
    (socket, url)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreachable_identity_provider_fails_closed() {
    let idp = Idp::start().await;
    let token = idp.token("alice-id", json!({}));
    let (_closed, nobody) = closed();
    let gateway = Gateway::start(Options {
        oidc: Oidc::new(vec![IssuerSettings {
            name: "idp".into(),
            issuer: idp.issuer.clone(),
            audiences: vec!["mcp-gateway".into()],
            sole_audience: false,
            required_scopes: Vec::new(),
            jwks_url: Some(format!("{nobody}/keys")),
            resource: None,
            advertised_scopes: Vec::new(),
            unlock_store: false,
            users: Vec::new(),
            rules: Vec::new(),
        }])
        .unwrap(),
        ..Options::default()
    })
    .await;
    assert_eq!(
        gateway
            .post(Some(&token), None, &initialize(1))
            .await
            .status,
        503
    );
    // Static tokens do not depend on it.
    gateway.initialize(&gateway.alice).await;
    gateway.stop().await;
}

/// Send an `initialize` and disconnect without waiting for the answer.
async fn abandon(gateway: &Gateway, token: &str) {
    let mut message = initialize(1);
    message["params"]["clientInfo"]["name"] = json!("slow");
    post_and_leave(gateway, token, "", &message).await;
}

/// `headers`: more of them, each with its line end.
async fn post_and_leave(gateway: &Gateway, token: &str, headers: &str, message: &Value) {
    let headers = format!("{headers}Content-Type: application/json\r\n");
    send_and_leave(gateway, "POST", token, &headers, &message.to_string()).await;
}

async fn send_and_leave(gateway: &Gateway, method: &str, token: &str, headers: &str, body: &str) {
    let mut stream = TcpStream::connect(gateway.addr).await.unwrap();
    let request = format!(
        "{method} /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n{headers}\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_disconnects_does_not_waste_the_key_fetch() {
    let idp = Idp::start().await;
    idp.delay.store(300, std::sync::atomic::Ordering::SeqCst);
    let gateway = Gateway::start(Options {
        oidc: idp.oidc(),
        ..Options::default()
    })
    .await;
    // Anyone can send this: it is signed with a made-up key.
    abandon(
        &gateway,
        &idp.sign("nope", &new_key(), "alice-id", json!({})),
    )
    .await;
    gateway.initialize(&idp.token("alice-id", json!({}))).await;
    assert_eq!(idp.fetches.load(std::sync::atomic::Ordering::SeqCst), 1);
    gateway.stop().await;
}

/// New keys are fetched every 10 seconds at most.
async fn wait_for_the_next_fetch(idp: &Idp, delay: u64) {
    tokio::time::sleep(Duration::from_millis(10_500)).await;
    idp.delay.store(delay, std::sync::atomic::Ordering::SeqCst);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_ends_though_its_client_is_gone_before_the_token_is_checked() {
    let idp = Idp::start().await;
    let gateway = Gateway::start(Options {
        oidc: idp.oidc(),
        ..Options::default()
    })
    .await;
    let (session, pid, _) = gateway.initialize(&idp.token("alice-id", json!({}))).await;
    *idp.key.lock().unwrap() = ("key-2".into(), new_key());
    wait_for_the_next_fetch(&idp, 1000).await;
    let token = idp.token("alice-id", json!({}));
    let headers = format!("Mcp-Session-Id: {session}\r\n");
    send_and_leave(&gateway, "DELETE", &token, &headers, "").await;
    assert!(!process_gone(pid));
    assert!(wait_gone(pid, Duration::from_secs(10)).await);
    let gone = gateway
        .post(Some(&token), Some(&session), &tools_list(2))
        .await;
    assert_eq!(gone.status, 404);
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_key_does_not_wait_long_for_a_slow_provider() {
    let idp = Idp::start().await;
    let mut gateway = Gateway::start(Options {
        oidc: oidc_with(
            &idp,
            "audiences = [\"mcp-gateway\"]\nresource = \"https://raa.example/mcp\"",
        ),
        ..Options::default()
    })
    .await;
    let scope = json!({ "scope": "mcp_passless mcp_browser" });
    gateway
        .initialize(&idp.token("alice-id", scope.clone()))
        .await;
    wait_for_the_next_fetch(&idp, 4500).await;
    *idp.key.lock().unwrap() = ("key-2".into(), new_key());
    let token = idp.token("alice-id", scope);
    let started = std::time::Instant::now();
    let refused = gateway.post(Some(&token), None, &initialize(1)).await;
    // Not 401: the client would drop its login. Nor is it told to sign in.
    assert_eq!(refused.status, 503);
    assert_eq!(refused.header("www-authenticate"), None);
    let took = started.elapsed();
    assert!(took > Duration::from_millis(1900), "{took:?}");
    assert!(took < Duration::from_millis(4000), "{took:?}");
    tokio::time::sleep(Duration::from_millis(4000)).await;
    gateway.initialize(&token).await;
    // Now the provider has answered.
    let made_up = idp.sign("nope", &new_key(), "alice-id", json!({}));
    let refused = gateway.post(Some(&made_up), None, &initialize(1)).await;
    assert_eq!(refused.status, 401);
    let challenge = refused.header("www-authenticate").unwrap();
    assert!(
        challenge.starts_with("Bearer error=\"invalid_token\", resource_metadata="),
        "{challenge}"
    );
    let _ = gateway.shutdown.take().unwrap().send(());
    gateway.task.take().unwrap().await.unwrap().unwrap();
    let audit = gateway.audit_lines();
    let refused = audit.iter().filter(|line| line["event"] == "auth_failure");
    let outcomes: Vec<_> = refused.map(|line| &line["outcome"]).collect();
    assert_eq!(outcomes, ["issuer_unavailable", "unknown_key"]);
}

/// Anyone can send tokens with made-up key IDs. Those with a key that is known, or a static token, are served
/// meanwhile, however slow the provider is.
async fn made_up_key_ids_keep_nobody_out(keys_are_known: bool) {
    let idp = Idp::start().await;
    if !keys_are_known {
        idp.delay.store(4500, std::sync::atomic::Ordering::SeqCst);
    }
    let gateway = Gateway::start(Options {
        oidc: idp.oidc(),
        ..Options::default()
    })
    .await;
    let mut tokens = vec![gateway.alice.clone()];
    if keys_are_known {
        let token = idp.token("alice-id", json!({}));
        gateway.initialize(&token).await;
        tokens.push(token);
        wait_for_the_next_fetch(&idp, 4500).await;
    }
    let (addr, idp) = (gateway.addr, idp.clone());
    let flood = tokio::spawn(async move {
        let mut answers = tokio::task::JoinSet::new();
        let key = new_key();
        for n in 0..200 {
            let token = idp.sign(&format!("made-up-{n}"), &key, "alice-id", json!({}));
            answers.spawn(async move {
                let headers = [format!("Authorization: Bearer {token}")];
                http(addr, "POST", "/mcp", &headers, Some(&initialize(1)))
                    .await
                    .status
            });
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        answers.join_all().await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut refused = 0;
    for n in 0..100 {
        let token = &tokens[n % tokens.len()];
        // Accepted, but without a session.
        let asked = gateway.post(Some(token), None, &tools_list(1)).await;
        refused += usize::from(asked.status != 400);
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(refused, 0);
    let answers = flood.await.unwrap();
    assert!(answers.contains(&503), "{answers:?}");
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn made_up_key_ids_keep_nobody_out_while_new_keys_are_fetched() {
    made_up_key_ids_keep_nobody_out(true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn made_up_key_ids_keep_nobody_out_before_there_are_keys() {
    made_up_key_ids_keep_nobody_out(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_disconnects_while_initializing_does_not_lock_its_token_out() {
    let gateway = Gateway::start(Options::default()).await;
    abandon(&gateway, &gateway.alice).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    gateway.initialize(&gateway.alice).await;
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_count_even_if_the_client_disconnects() {
    let gateway = Gateway::start(Options::default()).await;
    abandon(&gateway, &gateway.alice).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    let (session, _, _) = gateway.initialize(&gateway.alice).await;
    let header = format!("Mcp-Session-Id: {session}\r\n");
    let wait = call(2, "browser_wait_for", json!({ "time": 1 }));
    post_and_leave(&gateway, &gateway.alice, &header, &wait).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    let text = gateway.metrics().await;
    for expected in [
        "raa_gateway_session_starts_total{outcome=\"ok\"} 2",
        "raa_gateway_requests_total{outcome=\"ok\"} 1",
        "raa_gateway_request_duration_seconds_count{method=\"tools/call\"} 1",
        // The two that start a session, one `notifications/initialized` with 202, and the call.
        "raa_gateway_http_responses_total{code=\"200\"} 3",
    ] {
        assert!(
            text.lines().any(|line| line == expected),
            "{expected}\n{text}"
        );
    }
    let lines = gateway.audit_lines();
    let call = lines
        .iter()
        .find(|line| line["event"] == "request")
        .unwrap();
    assert_eq!(call["tool"], "browser_wait_for");

    // The session ends when its call does.
    post_and_leave(&gateway, &gateway.alice, &header, &wait).await;
    send_and_leave(&gateway, "DELETE", &gateway.alice, &header, "").await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    let text = gateway.metrics().await;
    let deleted = "raa_gateway_http_responses_total{code=\"204\"} 1";
    assert!(text.lines().any(|line| line == deleted), "{text}");
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_connections_do_not_keep_the_metrics() {
    let gateway = Gateway::start(Options::default()).await;
    let mut idle = Vec::new();
    // More than get a place.
    for _ in 0..12 {
        idle.push(TcpStream::connect(gateway.metrics).await.unwrap());
    }
    let mut closed = [0; 1];
    let read = tokio::time::timeout(Duration::from_secs(10), idle[0].read(&mut closed));
    assert_eq!(read.await.unwrap().unwrap(), 0);
    let text = tokio::time::timeout(Duration::from_secs(10), gateway.metrics()).await;
    assert!(text.unwrap().contains("raa_gateway_sessions 0"));
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn metrics_count_without_naming_anyone() {
    let idp = Idp::start().await;
    let gateway = Gateway::start(Options {
        oidc: idp.oidc(),
        ..Options::default()
    })
    .await;
    let (session, _, _) = gateway.initialize(&gateway.alice).await;
    let alice = Some(gateway.alice.as_str());
    let of_session = Some(session.as_str());
    let site = json!({ "url": format!("{PUBLIC_URL}page") });
    let unknown_method = json!({ "jsonrpc": "2.0", "id": 9, "method": "odd/method" });
    for body in [
        call(2, "browser_navigate", site),
        call(3, "odd_tool", json!({})),
        unknown_method,
        tools_list(5),
    ] {
        assert_eq!(gateway.post(alice, of_session, &body).await.status, 200);
    }
    let (bobs, _, _) = gateway.initialize(&gateway.bob).await;
    let deleted = gateway
        .request("DELETE", Some(&gateway.bob), Some(&bobs), None)
        .await;
    assert_eq!(deleted.status, 204);
    let stranger = idp.token("mallory-id", json!({}));
    for token in [None, Some("raa_wrong"), Some(&stranger)] {
        gateway.post(token, None, &initialize(1)).await;
    }

    let text = gateway.metrics().await;
    for expected in [
        "raa_gateway_sessions 1",
        // The tests have no daemon.
        "passless_up 0",
        "raa_gateway_sessions_limit 32",
        "raa_gateway_session_starts_total{outcome=\"ok\"} 2",
        "raa_gateway_session_ends_total{reason=\"deleted\"} 1",
        "raa_gateway_requests_total{outcome=\"ok\"} 2",
        "raa_gateway_refusals_total{reason=\"method_not_allowed\"} 1",
        "raa_gateway_refusals_total{reason=\"refused\"} 1",
        "raa_gateway_auth_failures_total{reason=\"unauthorized\"} 1",
        "raa_gateway_auth_failures_total{reason=\"no_credentials\"} 1",
        "raa_gateway_http_responses_total{code=\"401\"} 2",
        "raa_gateway_request_duration_seconds_count{method=\"initialize\"} 2",
        "raa_gateway_request_duration_seconds_count{method=\"tools/call\"} 1",
    ] {
        assert!(
            text.lines().any(|line| line == expected),
            "{expected}\n{text}"
        );
    }
    // Users, profiles, tokens, sessions, clients, sites, and what they called.
    for secret in [
        "alice",
        "bob",
        "mallory",
        "remote",
        "other",
        "raa_",
        "127.0.0.1",
        "192.0.2.1",
        "odd",
        "browser_",
        &session,
        &bobs,
        &gateway.alice,
    ] {
        let named = text.replace("raa_gateway_", "").contains(secret);
        assert!(!named, "{secret} in\n{text}");
    }
    // Not at the address that agents reach.
    let reply = http(gateway.addr, "GET", "/metrics", &[], None).await;
    assert_eq!(reply.status, 404);
    gateway.stop().await;
}

/// The handles of a gateway at `address` whose peers have the same key.
fn shared_handles(address: &str) -> Handles {
    let key: String = (0..32u8).map(|i| format!("{:02x}", i * 7 + 1)).collect();
    let keys: EnvKeys = [Some(key.into()), None];
    Handles::new(Some(address.parse().unwrap()), &keys).unwrap()
}

/// A reply without what differs between any two.
fn comparable(reply: &Reply) -> (u16, Vec<(String, String)>, String) {
    let headers = reply.headers.iter().filter(|(name, _)| name != "date");
    (reply.status, headers.cloned().collect(), reply.text())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_handle_that_is_not_the_users_is_like_an_unknown_one() {
    let idp = Idp::start().await;
    let start = |address: &str| {
        Gateway::start(Options {
            oidc: idp.oidc(),
            handles: shared_handles(address),
            max_sessions_per_token: 2,
            ..Options::default()
        })
    };
    let (gateway, peer) = (start("10.0.0.7").await, start("10.0.0.8").await);
    let (alice, bob) = (
        idp.token("alice-id", json!({})),
        idp.token("bob-id", json!({})),
    );
    let (handle, _, _) = gateway.initialize(&alice).await;
    assert_eq!(handle.len(), 48);
    let (ended, _, _) = gateway.initialize(&alice).await;
    let deleted = gateway
        .request("DELETE", Some(&alice), Some(&ended), None)
        .await;
    assert_eq!(deleted.status, 204);
    let (elsewhere, _, _) = peer.initialize(&alice).await;
    let sessions: Vec<_> = gateway
        .audit_lines()
        .into_iter()
        .filter(|line| line["event"] == "session_start")
        .map(|line| line["session_id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(sessions.len(), 2);

    let mut forged = handle.clone().into_bytes();
    let last = forged.last_mut().unwrap();
    *last = if *last == b'A' { b'B' } else { b'A' };
    let forged = String::from_utf8(forged).unwrap();
    for method in ["POST", "DELETE"] {
        let body = (method == "POST").then(|| tools_list(2));
        let ask = |token: &str, handle: &str| {
            let (token, handle) = (token.to_string(), handle.to_string());
            let (gateway, body) = (&gateway, &body);
            async move {
                gateway
                    .request(method, Some(&token), Some(&handle), body.as_ref())
                    .await
            }
        };
        let unknown = comparable(&ask(&alice, "no-such-session").await);
        assert_eq!(unknown.0, 404);
        for (what, token, handle) in [
            ("forged", &alice, &forged),
            ("another user's", &bob, &handle),
            ("a static token's", &gateway.alice, &handle),
            ("ended", &alice, &ended),
            ("on a peer", &alice, &elsewhere),
            ("only the random part", &alice, &sessions[0]),
        ] {
            let reply = ask(token, handle).await;
            assert_eq!(comparable(&reply), unknown, "{method}: {what}");
        }
    }
    // The owner's session is unaffected.
    let own = gateway
        .post(Some(&alice), Some(&handle), &tools_list(3))
        .await;
    assert_eq!(own.status, 200);

    // The audit names sessions by the random part alone.
    let audit = std::fs::read_to_string(&gateway.audit).unwrap();
    for handle in [&handle, &ended, &elsewhere, &forged] {
        assert!(!audit.contains(handle.as_str()));
    }
    for (event, id) in [("request", &sessions[0]), ("session_end", &sessions[1])] {
        assert!(
            gateway
                .audit_lines()
                .iter()
                .any(|line| line["event"] == event && line["session_id"] == id.as_str()),
            "{event}"
        );
        assert_eq!(id.len(), 22);
    }
    gateway.stop().await;
    peer.stop().await;
}

/// A session that takes a while to end does not show in the time of a request that names it.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_does_not_wait_for_the_end_of_a_revoked_session() {
    let gateway = Arc::new(
        Gateway::start(Options {
            allowlists: with_fake_tools(),
            ..Options::default()
        })
        .await,
    );
    let (session, pid, _) = gateway.initialize(&gateway.alice).await;
    let hanging = {
        let (gateway, session) = (gateway.clone(), session.clone());
        let hang = call(2, "fake_hang", json!({}));
        tokio::spawn(async move {
            gateway
                .post(Some(&gateway.alice), Some(&session), &hang)
                .await
        })
    };
    // By then the wrapper hangs, and only a signal after the grace of 2 seconds ends it.
    tokio::time::sleep(Duration::from_millis(500)).await;
    revoke(&gateway.tokens, "alice");
    let asked = std::time::Instant::now();
    let foreign = gateway
        .post(Some(&gateway.bob), Some(&session), &tools_list(3))
        .await;
    let took = asked.elapsed();
    assert_eq!(foreign.status, 404);
    assert!(took < Duration::from_secs(1), "{took:?}");
    assert!(wait_gone(pid, Duration::from_secs(10)).await);
    // It had begun: its result is unknown, and that is all the client learns.
    let hanging = hanging.await.unwrap();
    assert_eq!(hanging.status, 200);
    assert!(hanging.text().contains("the result is unknown"));
    Arc::into_inner(gateway).unwrap().stop().await;
}

/// At its limit, a new session waits for the end of a revoked one, which the profile still counts.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_session_waits_for_a_revoked_one_at_the_limit() {
    for (max_sessions_per_token, waits) in [(1, true), (2, false)] {
        let gateway = Gateway::start(Options {
            allowlists: with_fake_tools(),
            max_sessions_per_token,
            ..Options::default()
        })
        .await;
        let (session, pid, _) = gateway.initialize(&gateway.alice).await;
        let hang = call(2, "fake_hang", json!({}));
        let hanging = gateway.post(Some(&gateway.alice), Some(&session), &hang);
        let renewed = async {
            // By then the wrapper hangs, and only a signal after the grace of 2 seconds ends it.
            tokio::time::sleep(Duration::from_millis(500)).await;
            revoke(&gateway.tokens, "alice");
            let mut file = TokenFile::load(&gateway.tokens).unwrap();
            let alice = file.create("alice", "remote", "now".into()).unwrap();
            file.store(&gateway.tokens).unwrap();
            let opened = gateway.post(Some(&alice), None, &initialize(1)).await;
            (opened.status, process_gone(pid))
        };
        let (_, renewed) = tokio::join!(hanging, renewed);
        assert_eq!(renewed, (200, waits), "{max_sessions_per_token}");
        gateway.stop().await;
        assert!(process_gone(pid), "ended before the gateway");
    }
}

/// A token whose profile or server was changed in the file keeps no session of the old one.
#[tokio::test(flavor = "multi_thread")]
async fn an_edited_token_does_not_reach_its_old_session() {
    let gateway = Gateway::start(Options::default()).await;
    let edit = |from: &str, to: &str| {
        let file = std::fs::read_to_string(&gateway.tokens).unwrap();
        assert_eq!(file.matches(from).count(), 1, "{file}");
        std::fs::write(&gateway.tokens, file.replace(from, to)).unwrap();
    };
    for (token, from, to, argv) in [
        (
            &gateway.bob,
            "profile = \"other\"",
            "profile = \"edited\"",
            "agent mcp playwright --profile edited --with-site-tools",
        ),
        (
            &gateway.carol,
            "server = \"chrome-devtools\"",
            "server = \"playwright\"",
            "agent mcp playwright --profile remote --with-site-tools",
        ),
    ] {
        let (session, pid, _) = gateway.initialize(token).await;
        edit(from, to);
        for method in ["POST", "DELETE"] {
            let body = (method == "POST").then(|| tools_list(2));
            let unknown = gateway
                .request(method, Some(token), Some("no-such-session"), body.as_ref())
                .await;
            let old = gateway
                .request(method, Some(token), Some(&session), body.as_ref())
                .await;
            assert_eq!(unknown.status, 404);
            assert_eq!(comparable(&old), comparable(&unknown), "{method}: {to}");
        }
        // At the limit of 1, the new session replaces the old one.
        assert!(!process_gone(pid));
        let (_, _, info) = gateway.initialize(token).await;
        assert_eq!(info["argv"], argv);
        assert!(process_gone(pid));
    }
    gateway.stop().await;
}

/// Connections that say nothing take no place from a tool call, nor from new requests.
#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_idle_connections_does_not_cut_a_tool_call() {
    let gateway = Gateway::start(Options {
        allowlists: with_fake_tools(),
        connections: Limits::new(16),
        ..Options::default()
    })
    .await;
    let (session, pid, _) = gateway.initialize(&gateway.alice).await;
    let hang = call(2, "fake_hang", json!({})).to_string();
    let mut calling = TcpStream::connect(gateway.addr).await.unwrap();
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {}\r\nMcp-Session-Id: {session}\r\n\
         Content-Length: {}\r\n\r\n{hang}",
        gateway.alice,
        hang.len()
    );
    calling.write_all(request.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut idle = Vec::new();
    for _ in 0..40 {
        idle.push(TcpStream::connect(gateway.addr).await.unwrap());
    }
    let health = gateway.request("HEALTH", None, None, None).await;
    assert_eq!(health.status, 200);
    gateway.initialize(&gateway.bob).await;
    let answer = tokio::time::timeout(Duration::from_millis(100), calling.read_u8()).await;
    assert!(answer.is_err(), "the call goes on: {answer:?}");
    revoke(&gateway.tokens, "alice");
    let mut answer = String::new();
    tokio::time::timeout(Duration::from_secs(15), calling.read_to_string(&mut answer))
        .await
        .unwrap()
        .unwrap();
    assert!(answer.contains("the result is unknown"), "{answer}");
    assert!(process_gone(pid));
    gateway.stop().await;
}

/// The head of a request for `length` bytes, of which none are sent.
async fn announce(gateway: &Gateway, token: &str, length: usize) -> TcpStream {
    let mut stream = TcpStream::connect(gateway.addr).await.unwrap();
    let head = format!(
        "POST /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\nContent-Length: {length}\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream
}

async fn answer_now(mut stream: TcpStream) -> String {
    let mut answer = String::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_string(&mut answer))
        .await
        .expect("an answer without the body")
        .unwrap();
    answer
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_does_not_wait_for_the_body() {
    let idp = Idp::start().await;
    let gateway = Gateway::start(Options {
        oidc: idp.oidc(),
        backoff: BackoffConfig {
            after: 2,
            ..long_backoff()
        },
        ..Options::default()
    })
    .await;
    let expired = idp.token("alice-id", json!({ "exp": 1 }));
    let stranger = idp.token("mallory-id", json!({}));
    for (token, status) in [
        (expired.as_str(), 401),
        (stranger.as_str(), 403),
        ("wrong", 401),
        ("wrong", 401),
        ("wrong", 429),
    ] {
        let answer = answer_now(announce(&gateway, token, 1000).await).await;
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status} ")),
            "{answer}"
        );
    }
    let outcomes: Vec<_> = gateway
        .audit_lines()
        .iter()
        .map(|line| line["outcome"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        outcomes,
        [
            "expired_token",
            "unassigned_subject",
            "unauthorized",
            "unauthorized",
            "blocked",
            "throttled"
        ]
    );
    gateway.stop().await;
}

/// Each user has a share of the memory for requests. A body counts as it arrives.
#[tokio::test(flavor = "multi_thread")]
async fn bodies_have_a_limit_for_each_user_and_for_all() {
    const LARGEST: usize = 4 * 1024 * 1024;
    // What each request counts with besides its body, if its headers are that small.
    const BESIDES: usize = 16 * 1024 + 1000;
    // A large body fills buffers.
    const BUFFERS: usize = 128 * 1024;
    let idp = Idp::start().await;
    let gateway = Gateway::start(Options {
        oidc: idp.oidc(),
        ..Options::default()
    })
    .await;
    let too_large = answer_now(announce(&gateway, &gateway.alice, LARGEST + 1).await).await;
    assert!(too_large.starts_with("HTTP/1.1 413 "), "{too_large}");
    // A body that is only announced takes nothing.
    let mut announced = Vec::new();
    for _ in 0..2 {
        announced.push(announce(&gateway, &gateway.alice, LARGEST).await);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    gateway.initialize(&gateway.alice).await;
    let begin = async |(token, sent): &(&str, usize)| {
        let mut stream = announce(&gateway, token, LARGEST).await;
        stream.write_all(&vec![b' '; *sent]).await.unwrap();
        stream
    };
    // So much that all four of them just have room.
    let mut bodies = vec![(gateway.alice.as_str(), LARGEST - 2 * BESIDES - BUFFERS); 2];
    let mut sent = Vec::new();
    for body in &bodies {
        sent.push(begin(body).await);
    }
    let small = call_of(200, "browser_click");
    let ask = || gateway.post(Some(&gateway.alice), None, &small);
    let refused = busy(ask, &mut sent, async |n| begin(&bodies[n]).await).await;
    assert!(refused.contains("of this user"), "{refused}");
    gateway.initialize(&gateway.bob).await;
    // The others together.
    let (alice, bob) = (
        idp.token("alice-id", json!({})),
        idp.token("bob-id", json!({})),
    );
    for token in [&gateway.bob, &alice, &bob] {
        bodies.extend([(token.as_str(), LARGEST - BESIDES - BUFFERS); 2]);
    }
    for body in &bodies[2..] {
        sent.push(begin(body).await);
    }
    let ask = || gateway.post(Some(&gateway.carol), None, &small);
    let full = busy(ask, &mut sent, async |n| begin(&bodies[n]).await).await;
    assert!(full.contains("on this gateway"), "{full}");
    // Whoever goes away frees it.
    drop((announced, sent));
    tokio::time::sleep(Duration::from_millis(300)).await;
    gateway.initialize(&gateway.alice).await;
    gateway.initialize(&gateway.carol).await;
    gateway.stop().await;
}

/// A tool call of `length` bytes.
fn call_of(length: usize, tool: &str) -> Value {
    let empty = call(1, tool, json!({ "text": "" })).to_string().len();
    call(1, tool, json!({ "text": "x".repeat(length - empty) }))
}

/// Send a request without waiting for its answer.
async fn send(gateway: &Gateway, token: &str, session: &str, body: &Value) -> TcpStream {
    let body = body.to_string();
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\nMcp-Session-Id: {session}\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut stream = TcpStream::connect(gateway.addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    stream
}

/// The answer to `ask`, a request without a session, once the bodies in `sent` leave no room for it. Nothing shows
/// when they are counted. Until then `ask` can take the room that one of them still needs: that one is refused, and
/// sent `again`.
async fn busy(
    ask: impl AsyncFn() -> Reply,
    sent: &mut [TcpStream],
    again: impl AsyncFn(usize) -> TcpStream,
) -> String {
    for _ in 0..100 {
        let reply = ask().await;
        if reply.status == 503 {
            assert_eq!(reply.header("retry-after"), Some("5"));
            return reply.text();
        }
        assert_eq!(reply.status, 400, "{}", reply.text());
        for (n, stream) in sent.iter_mut().enumerate() {
            if stream.try_read(&mut [0]).is_ok() {
                *stream = again(n).await;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("there is still room");
}

/// A call that hangs in the browser does not take the room of others, but those that wait behind it do, also when the
/// clients that sent them have gone.
#[tokio::test(flavor = "multi_thread")]
async fn bodies_count_until_the_mcp_server_has_them() {
    let gateway = Gateway::start(Options {
        allowlists: with_fake_tools(),
        max_sessions_per_token: 2,
        ..Options::default()
    })
    .await;
    const LARGE: usize = 3_700_000;
    let large = call_of(LARGE, "fake_hang");
    let log = gateway.dir.path().join("fake-passless.log");
    let begun = || std::fs::read_to_string(&log).unwrap_or_default();
    let (mut calls, mut pids, mut sessions) = (Vec::new(), Vec::new(), Vec::new());
    for n in 1..=2 {
        let (session, pid, _) = gateway.initialize(&gateway.alice).await;
        calls.push(send(&gateway, &gateway.alice, &session, &large).await);
        for _ in 0..600 {
            if begun().lines().count() == n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        pids.push(pid);
        sessions.push(session);
    }
    assert_eq!(begun(), "fake_hang\nfake_hang\n");
    for session in &sessions {
        calls.push(send(&gateway, &gateway.alice, session, &large).await);
    }
    // Until they have arrived.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    for call in &calls {
        assert!(call.try_read(&mut [0]).is_err(), "answered");
    }
    drop(calls);
    tokio::time::sleep(Duration::from_millis(500)).await;
    // Each also counts with its buffers and headers, the first two only with that.
    let room = 8 * 1024 * 1024 - 2 * LARGE - 5 * (16 + 128) * 1024;
    for (length, status) in [(room, 503), (room - 3000, 400)] {
        let request = call_of(length, "browser_click");
        let reply = gateway.post(Some(&gateway.alice), None, &request).await;
        assert_eq!(reply.status, status, "{}", reply.text());
    }
    revoke(&gateway.tokens, "alice");
    gateway.stop().await;
    assert!(pids.into_iter().all(process_gone));
}

/// Some numbers are longer in the text that waits for the MCP server than in the one that came.
#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_call_counts_with_the_text_that_waits() {
    let gateway = Gateway::start(Options {
        allowlists: with_fake_tools(),
        ..Options::default()
    })
    .await;
    let (session, _, _) = gateway.initialize(&gateway.alice).await;
    let _hanging = send(
        &gateway,
        &gateway.alice,
        &session,
        &call(1, "fake_hang", json!({})),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let begin = async |numbers: usize| {
        let numbers = vec!["1e15"; numbers].join(",");
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"browser_click","arguments":{{"n":[{numbers}]}}}}}}"#
        );
        let mut stream = TcpStream::connect(gateway.addr).await.unwrap();
        let head = format!(
            "POST /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {}\r\nMcp-Session-Id: {session}\r\nContent-Length: {}\r\n\r\n",
            gateway.alice,
            body.len()
        );
        stream.write_all((head + &body).as_bytes()).await.unwrap();
        stream
    };
    // 0.95 MB each, and 3.6 MB when it is written again.
    let waiting = [begin(190_000).await, begin(190_000).await];
    tokio::time::sleep(Duration::from_millis(1500)).await;
    for call in &waiting {
        assert!(call.try_read(&mut [0]).is_err(), "answered");
    }
    let mut refused = String::new();
    // 0.5 MB still have room, but not the 1.9 MB that they become.
    let mut third = begin(100_000).await;
    third.read_to_string(&mut refused).await.unwrap();
    assert!(
        refused.starts_with("HTTP/1.1 503 ") && refused.contains("of this user"),
        "{refused}"
    );
    // With what is left, others go on.
    gateway.initialize(&gateway.bob).await;
    revoke(&gateway.tokens, "alice");
    gateway.stop().await;
}

/// An MCP server that never answers `initialize` keeps neither the user's memory nor their place.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_does_not_start_shuts_nobody_out() {
    let gateway = Gateway::start(Options {
        max_sessions_per_token: 2,
        start_limit: Duration::from_secs(4),
        ..Options::default()
    })
    .await;
    let mute = gateway.dir.path().join("fake-passless.mute");
    std::fs::write(&mute, "").unwrap();
    let sized = |length: usize, mut message: Value| {
        message["params"]["text"] = "x".repeat(length).into();
        message
    };
    let large = sized(4_000_000, initialize(1));
    let probe = sized(
        4_000_000,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
    );
    let open = || gateway.post(Some(&gateway.alice), None, &large);
    let (first, second, ()) = tokio::join!(open(), open(), async {
        // Until the servers have the messages.
        tokio::time::sleep(Duration::from_millis(2500)).await;
        let reply = gateway.post(Some(&gateway.alice), None, &probe).await;
        assert_eq!(reply.status, 400, "{}", reply.text());
        std::fs::remove_file(&mute).unwrap();
    });
    assert_eq!([first.status, second.status], [502, 502]);
    let audit = gateway.audit_lines();
    let outcomes = |event: &str| {
        let lines = audit.iter().filter(|line| line["event"] == event);
        lines
            .map(|line| line["outcome"].clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(outcomes("session_start"), ["timeout"; 2]);
    assert_eq!(outcomes("session_end"), ["initialize_failed"; 2]);
    gateway.initialize(&gateway.alice).await;
    gateway.stop().await;
}

/// The head of a request has to fit into what a connection reads at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_head_is_refused() {
    let gateway = Gateway::start(Options::default()).await;
    for (length, status) in [(60_000, 200), (66_000, 431), (200_000, 431)] {
        let large = format!("X-Large: {}", "x".repeat(length));
        let opened = gateway
            .request_with(
                "POST",
                Some(&gateway.alice),
                None,
                Some(&initialize(1)),
                &[&large],
            )
            .await;
        assert_eq!(opened.status, status, "{length}");
    }
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn calls_that_a_user_queues_up_do_not_keep_others_out() {
    let gateway = Gateway::start(Options {
        allowlists: with_fake_tools(),
        connections: Limits::new(16),
        ..Options::default()
    })
    .await;
    let (session, _, _) = gateway.initialize(&gateway.alice).await;
    let hang = call(2, "fake_hang", json!({}));
    let mut calls = Vec::new();
    // As many as the gateway serves at once.
    for _ in 0..14 {
        calls.push(send(&gateway, &gateway.alice, &session, &hang).await);
    }
    // The user's share is taken when the other half is refused.
    let mut refused = 0;
    for _ in 0..200 {
        refused += calls
            .extract_if(.., |call| call.try_read(&mut [0]).is_ok())
            .count();
        if refused == 7 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(refused, 7);
    let refused = gateway
        .post(Some(&gateway.alice), Some(&session), &tools_list(3))
        .await;
    assert_eq!(refused.status, 503);
    assert!(
        refused.text().contains("of this user"),
        "{}",
        refused.text()
    );
    gateway.initialize(&gateway.bob).await;
    // They can still end their session.
    let ended = gateway
        .request("DELETE", Some(&gateway.alice), Some(&session), None)
        .await;
    assert_eq!(ended.status, 204);
    tokio::time::sleep(Duration::from_millis(500)).await;
    gateway.initialize(&gateway.alice).await;
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn calls_whose_clients_are_gone_do_not_shut_their_user_out() {
    let gateway = Gateway::start(Options {
        allowlists: with_fake_tools(),
        connections: Limits::new(16),
        max_sessions_per_token: 2,
        ..Options::default()
    })
    .await;
    let (session, _, _) = gateway.initialize(&gateway.alice).await;
    let hang = call(2, "fake_hang", json!({}));
    let mut calls = Vec::new();
    for _ in 0..14 {
        calls.push(send(&gateway, &gateway.alice, &session, &hang).await);
    }
    // Half of them are refused, and those that are not wait.
    let mut waiting = Vec::new();
    for mut call in calls {
        let mut answer = String::new();
        let answered = call.read_to_string(&mut answer);
        match tokio::time::timeout(Duration::from_secs(1), answered).await {
            Ok(_) => assert!(answer.contains("of this user"), "{answer}"),
            Err(_) => waiting.push(call),
        }
    }
    assert_eq!(waiting.len(), 7);
    drop(waiting);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (session, _, _) = gateway.initialize(&gateway.alice).await;
    let called = gateway
        .post(
            Some(&gateway.alice),
            Some(&session),
            &call(3, "browser_click", json!({})),
        )
        .await;
    assert_eq!(called.status, 200);
    gateway.stop().await;
}

/// A request that is answered, but whose body never comes, does not keep others out.
#[tokio::test(flavor = "multi_thread")]
async fn an_early_answer_keeps_no_place() {
    let idp = Idp::start().await;
    let gateway = Gateway::start(Options {
        oidc: oidc_with(
            &idp,
            "audiences = [\"mcp-gateway\"]\nresource = \"https://raa.example/mcp\"",
        ),
        ..Options::default()
    })
    .await;
    let (session, _, _) = gateway.initialize(&gateway.alice).await;
    let alice = format!("Authorization: Bearer {}", gateway.alice);
    let with_session =
        |id: &str| format!("DELETE /mcp HTTP/1.1\r\n{alice}\r\nMcp-Session-Id: {id}");
    let delete = with_session(&"x".repeat(22));
    let heads = [
        delete.clone(),
        format!("DELETE /mcp HTTP/1.1\r\n{alice}"),
        // Without a token: wrong ones would lock this address out.
        "DELETE /mcp HTTP/1.1".to_string(),
        "GET /mcp HTTP/1.1".to_string(),
        "PUT /mcp HTTP/1.1".to_string(),
        "GET /healthz HTTP/1.1".to_string(),
        "GET /.well-known/oauth-protected-resource/mcp HTTP/1.1".to_string(),
        "POST /other HTTP/1.1".to_string(),
        "POST /mcp HTTP/1.1\r\nOrigin: https://other.example".to_string(),
        // Too large, and after some of them over the user's share.
        format!("POST /mcp HTTP/1.1\r\n{alice}"),
    ];
    for head in heads {
        let mut open = Vec::new();
        for _ in 0..60 {
            let mut stream = TcpStream::connect(gateway.addr).await.unwrap();
            let request = format!("{head}\r\nHost: x\r\nContent-Length: 5000000\r\n\r\n");
            stream.write_all(request.as_bytes()).await.unwrap();
            open.push(stream);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let asked = gateway.post(Some(&gateway.bob), None, &tools_list(1)).await;
        assert_eq!(asked.status, 400, "{head}: {}", asked.text());
    }
    // The client keeps its side open.
    let mut open = Vec::new();
    let mut ask = async |head: &str, body: &str| {
        let mut stream = TcpStream::connect(gateway.addr).await.unwrap();
        let request = format!("{head}\r\nHost: x\r\n{body}");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        let read = stream.read_to_string(&mut answer);
        let read = tokio::time::timeout(Duration::from_secs(5), read).await;
        read.expect("an answer without the body").unwrap();
        open.push(stream);
        answer
    };
    // An accepted one gives back its share with the answer: a user may send 8 at once.
    for _ in 0..20 {
        let gone = ask(&delete, "Content-Length: 1000\r\n\r\n").await;
        assert!(gone.starts_with("HTTP/1.1 404 "), "{gone}");
    }
    // An empty body is none.
    let chunked = "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let ended = ask(&with_session(&session), chunked).await;
    assert!(ended.starts_with("HTTP/1.1 204 "), "{ended}");
    gateway.stop().await;
}

/// Without a client they do not count as requests, but their headers stay in memory.
#[tokio::test(flavor = "multi_thread")]
async fn calls_whose_clients_are_gone_do_not_use_up_the_memory() {
    let gateway = Gateway::start(Options {
        allowlists: with_fake_tools(),
        connections: Limits::new(16),
        ..Options::default()
    })
    .await;
    let (session, _, _) = gateway.initialize(&gateway.alice).await;
    let hang = call_of(240_000, "fake_hang").to_string();
    let request = format!(
        "POST /mcp?{} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {}\r\nMcp-Session-Id: {session}\r\n\
         X-Large: {}\r\nContent-Length: {}\r\n\r\n{hang}",
        "x".repeat(10_000),
        gateway.alice,
        "x".repeat(50_000),
        hang.len()
    );
    // 8 MiB have room for 19 of them: each takes 448 KB with its buffers, but the first one, which hangs,
    // only 208 KB.
    let (mut accepted, mut refused) = (0, 0);
    for _ in 0..8 {
        let mut waiting = tokio::task::JoinSet::new();
        for _ in 0..4 {
            let mut stream = TcpStream::connect(gateway.addr).await.unwrap();
            stream.write_all(request.as_bytes()).await.unwrap();
            waiting.spawn(async move {
                let mut answer = String::new();
                let answered = stream.read_to_string(&mut answer);
                let answered = tokio::time::timeout(Duration::from_secs(1), answered).await;
                answered.is_ok().then_some(answer)
            });
        }
        while let Some(answer) = waiting.join_next().await {
            match answer.unwrap() {
                Some(answer) => {
                    assert!(answer.contains("of this user"), "{answer}");
                    refused += 1;
                }
                None => accepted += 1,
            }
        }
    }
    assert_eq!((accepted, refused), (19, 13));
    // Their session can still be ended, and all of them with it.
    let ended = gateway
        .request("DELETE", Some(&gateway.alice), Some(&session), None)
        .await;
    assert_eq!(ended.status, 204);
    tokio::time::sleep(Duration::from_millis(500)).await;
    gateway.initialize(&gateway.alice).await;
    gateway.stop().await;
}

/// Requests that are on their way when the gateway stops still get an answer, but no session.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_that_stops_opens_no_more_sessions() {
    let mut gateway = Gateway::start(Options::default()).await;
    let body = initialize(1).to_string();
    let (begun, rest) = body.split_at(body.len() - 8);
    let mut stream = announce(&gateway, &gateway.alice, body.len()).await;
    stream.write_all(begun.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = gateway.shutdown.take().unwrap().send(());
    tokio::time::sleep(Duration::from_millis(300)).await;
    stream.write_all(rest.as_bytes()).await.unwrap();
    let refused = answer_now(stream).await;
    assert!(refused.starts_with("HTTP/1.1 503 "), "{refused}");
    assert!(refused.contains("this gateway is stopping"), "{refused}");
    gateway.task.take().unwrap().await.unwrap().unwrap();
    let audit = gateway.audit_lines();
    assert!(!audit.iter().any(|line| line["event"] == "session_start"));
}

/// The sessions still end, in the time that the container has to stop, and the client gets an answer.
#[tokio::test(flavor = "multi_thread")]
async fn stopping_does_not_wait_for_a_call_for_ever() {
    let gateway = Gateway::start(Options {
        allowlists: with_fake_tools(),
        connections: Limits {
            last: Duration::from_secs(1),
            ..Limits::new(16)
        },
        ..Options::default()
    })
    .await;
    let (session, pid, _) = gateway.initialize(&gateway.alice).await;
    let headers = [
        format!("Authorization: Bearer {}", gateway.alice),
        format!("Mcp-Session-Id: {session}"),
    ];
    let addr = gateway.addr;
    let calling = tokio::spawn(async move {
        let hang = call(2, "fake_hang", json!({}));
        http(addr, "POST", "/mcp", &headers, Some(&hang)).await
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let audit = gateway.audit.clone();
    let (started, dir) = (std::time::Instant::now(), gateway.stop().await);
    assert!(started.elapsed() < Duration::from_secs(12), "{started:?}");
    assert!(process_gone(pid));
    let called = calling.await.unwrap();
    assert_eq!(called.status, 200);
    assert!(called.text().contains("the result is unknown"));
    let log = std::fs::read_to_string(audit).unwrap();
    assert!(log.contains("gateway_shutdown"), "{log}");
    drop(dir);
}

const INFO: &str = "/sync/v1/info";
const PASSKEYS: &str = "/sync/v1/passkeys";
/// The ID of a passkey, and a request to store it.
const ID: &str = "AQEBAQEBAQE";

fn sync_body() -> Value {
    json!({ "v": 1, "rp": "site.example", "key": "k", "sealed": "c2VhbGVk" })
}

fn sync_answers() -> [(&'static str, String, Value, &'static str); 4] {
    let passkey = format!("{PASSKEYS}/{ID}");
    let info = json!({ "version": 1, "store": "profile:alice", "key": { "id": "k", "public": "p" },
        "counter": "clock" });
    let list =
        json!({ "items": [{ "id": ID, "rp": "site.example", "synced": true }], "next": null });
    [
        ("GET", INFO.into(), info, "ok"),
        ("GET", PASSKEYS.into(), list, "ok"),
        (
            "PUT",
            passkey.clone(),
            json!({ "result": "created" }),
            "created",
        ),
        ("DELETE", passkey, json!({ "result": "deleted" }), "deleted"),
    ]
}

/// `[sync]` with tokens of `idp`, for the users of the first `[[oidc]]` table.
fn sync_settings(idp: &Idp) -> SyncSettings {
    SyncSettings {
        issuer: idp.issuer.clone(),
        audiences: vec!["passless-sync".into()],
        required_scopes: vec!["passless_sync".into()],
        jwks_url: None,
        users_of: "idp".into(),
    }
}

/// A token of `subject` for the sync, with `changes`.
fn sync_token(idp: &Idp, subject: &str, changes: Value) -> String {
    let mut claims = json!({ "aud": "passless-sync", "scope": "openid passless_sync" });
    for (name, value) in changes.as_object().unwrap() {
        claims[name] = value.clone();
    }
    idp.token(subject, claims)
}

impl Gateway {
    async fn start_sync(oidc: Oidc) -> Self {
        let gateway = Self::start(Options {
            oidc,
            ..Options::default()
        })
        .await;
        gateway.daemon_says(&json!({ "result": "created" }));
        gateway
    }

    fn sync_file(&self, name: &str) -> PathBuf {
        self.dir.path().join(format!("fake-passless.{name}"))
    }

    fn daemon_says(&self, answer: &Value) {
        std::fs::write(self.sync_file("answer"), answer.to_string()).unwrap();
    }

    /// What the daemon's command was given, each time: its arguments, the token and the request.
    fn asked(&self) -> Vec<(String, String, Value)> {
        let log = std::fs::read_to_string(self.sync_file("sync")).unwrap_or_default();
        let lines: Vec<_> = log.lines().collect();
        let asked = lines.chunks(3).map(|call| {
            let request = serde_json::from_str(call[2]).unwrap();
            (call[0].to_string(), call[1].to_string(), request)
        });
        asked.collect()
    }

    async fn sync(&self, method: &str, path: &str, token: &str, body: Option<&Value>) -> Reply {
        let authorization = format!("Authorization: Bearer {token}");
        http(self.addr, method, path, &[authorization], body).await
    }

    async fn put(&self, token: &str) -> Reply {
        let path = format!("{PASSKEYS}/{ID}");
        self.sync("PUT", &path, token, Some(&sync_body())).await
    }

    /// Everything that it wrote.
    async fn written(&self) -> String {
        std::fs::read_to_string(&self.audit).unwrap_or_default() + &self.metrics().await
    }
}

fn refused_with(reply: &Reply, status: u16, name: &str) {
    assert_eq!(
        (reply.status, reply.json()),
        (status, json!({ "error": name }))
    );
    // A new login helps with these only. The metadata is about `/mcp`.
    let challenge = (status == 401).then_some("Bearer error=\"invalid_token\"");
    assert_eq!(reply.header("www-authenticate"), challenge, "{name}");
    let later = matches!(status, 429 | 503);
    assert_eq!(reply.header("retry-after").is_some(), later, "{name}");
}

/// The profile, the user and the token that the daemon gets are those of the verified token, whatever else the request
/// says.
#[tokio::test(flavor = "multi_thread")]
async fn a_user_syncs_with_their_own_profile_only() {
    let idp = Idp::start().await;
    let oidc = idp.oidc().with_sync(sync_settings(&idp)).unwrap();
    let gateway = Gateway::start_sync(oidc).await;
    let token = sync_token(
        &idp,
        "alice-id",
        json!({ "profile": "bob", "email": "bob-id" }),
    );
    let headers = [
        format!("Authorization: Bearer {token}"),
        "X-Forwarded-User: bob-id".into(),
        "X-Profile: bob".into(),
        "Mcp-Session-Id: bob".into(),
    ];
    let put = sync_body();
    let delete = json!({ "v": 1, "rp": "site.example" });
    for (index, (method, path, answer, outcome)) in sync_answers().into_iter().enumerate() {
        gateway.daemon_says(&answer);
        let (action, body, request) = [
            ("info", None, json!({})),
            ("list", None, json!({ "after": ID })),
            ("put", Some(&put), json!({ "id": ID, "body": put })),
            ("delete", Some(&delete), json!({ "id": ID, "body": delete })),
        ][index]
            .clone();
        let query = if action == "list" {
            format!("?after={ID}")
        } else {
            String::new()
        };
        let reply = http(
            gateway.addr,
            method,
            &format!("{path}{query}"),
            &headers,
            body,
        )
        .await;
        assert_eq!((reply.status, reply.json()), (200, answer), "{action}");
        assert!(
            reply.header("date").is_some(),
            "clients compare their clock"
        );
        assert_eq!(reply.header("cache-control"), Some("no-store"));
        let args =
            format!("agent-admin sync {action} alice --external-principal oidc:idp:alice-id");
        assert_eq!(gateway.asked()[index], (args, token.clone(), request));

        let audit = gateway.audit_lines();
        let line = audit.last().unwrap();
        let logged = |name: &str| line[name].as_str().unwrap().to_string();
        assert_eq!(audit.len(), index + 1);
        assert_eq!(logged("event"), "sync");
        assert_eq!(logged("token_id"), "oidc:idp:alice-id");
        assert_eq!(logged("method"), format!("sync/{action}"));
        assert_eq!(logged("outcome"), outcome);
    }
    // Another's name in what they can choose is refused, and does not reach the daemon.
    let mut named = put.clone();
    named["profile"] = "bob".into();
    let passkey = format!("{PASSKEYS}/{ID}");
    let list = format!("{PASSKEYS}?profile=bob");
    refused_with(
        &gateway.sync("PUT", &passkey, &token, Some(&named)).await,
        400,
        "malformed",
    );
    refused_with(
        &gateway.sync("GET", &list, &token, None).await,
        400,
        "malformed",
    );
    assert_eq!(gateway.asked().len(), 4);

    let written = gateway.written().await;
    assert!(written.contains("raa_gateway_sync_requests_total{outcome=\"created\"} 1\n"));
    for hidden in [token.as_str(), ID, "site.example", "c2VhbGVk"] {
        assert!(!written.contains(hidden), "{hidden}: {written}");
    }
    gateway.stop().await;
}

/// Without `[sync]` there is no such path, whatever the token.
#[tokio::test(flavor = "multi_thread")]
async fn the_sync_is_off_by_default() {
    let idp = Idp::start().await;
    let gateway = Gateway::start_sync(idp.oidc()).await;
    let token = sync_token(&idp, "alice-id", json!({}));
    for (method, path, ..) in sync_answers() {
        let reply = gateway.sync(method, &path, &token, None).await;
        assert_eq!(
            (reply.status, reply.body.len()),
            (404, 0),
            "{method} {path}"
        );
    }
    assert!(gateway.asked().is_empty());
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_tokens_for_the_sync_open_it_and_for_users_with_a_profile_of_their_own() {
    let idp = Idp::start().await;
    let settings = format!(
        "name = \"idp\"\nissuer = \"{}\"\naudiences = [\"mcp-gateway\"]\nrequired_scopes = [\"mcp_passless\"]\n\
         [[users]]\nsubject = \"alice-id\"\nprofile = \"alice\"\n\
         [[users]]\nsubject = \"mallory-id\"\nblocked = true\n\
         [[users]]\nsubject = \"bob-id\"\nprofile = \"both\"\n\
         [[users]]\nsubject = \"carol-id\"\nprofile = \"both\"\n\
         [[users]]\nsubject = \"dave-id\"\nprofile = \"dave\"\n\
         [[rules]]\nclaims = {{ role = \"staff\" }}\nprofile = \"team\"\nshared = true\n",
        idp.issuer
    );
    // Whoever that is at another provider.
    let other = "name = \"other\"\nissuer = \"https://other.example\"\naudiences = [\"mcp-gateway\"]\n\
         required_scopes = [\"mcp_passless\"]\n[[users]]\nsubject = \"dave-id\"\nprofile = \"dave\"\n";
    let issuers = [settings.as_str(), other].map(|text| toml::from_str(text).unwrap());
    let oidc = Oidc::new(issuers.into())
        .unwrap()
        .with_sync(sync_settings(&idp));
    let gateway = Gateway::start_sync(oidc.unwrap()).await;

    let token = |subject, changes| sync_token(&idp, subject, changes);
    let stranger = Idp::start().await;
    let forged = idp.sign(
        "key-1",
        &new_key(),
        "alice-id",
        json!({ "aud": "passless-sync", "scope": "passless_sync" }),
    );
    let agents =
        json!({ "aud": ["passless-sync", "mcp-gateway"], "scope": "passless_sync mcp_passless" });
    let mut unauthorized = 0;
    for (what, token, status, name, outcome) in [
        (
            "a static token",
            gateway.alice.clone(),
            401,
            "unauthorized",
            "unknown_issuer",
        ),
        (
            "no token at all",
            "wrong".into(),
            401,
            "unauthorized",
            "unknown_issuer",
        ),
        (
            "expired",
            token("alice-id", json!({ "exp": 1 })),
            401,
            "expired",
            "expired_token",
        ),
        ("forged", forged, 401, "unauthorized", "bad_signature"),
        (
            "another issuer",
            sync_token(&stranger, "alice-id", json!({})),
            401,
            "unauthorized",
            "unknown_issuer",
        ),
        (
            "an agent's token",
            idp.token("alice-id", json!({})),
            401,
            "unauthorized",
            "wrong_audience",
        ),
        (
            "another audience",
            token("alice-id", json!({ "aud": "wiki" })),
            401,
            "unauthorized",
            "wrong_audience",
        ),
        (
            "no scope",
            token("alice-id", json!({ "scope": "openid" })),
            403,
            "insufficient_scope",
            "insufficient_scope",
        ),
        (
            "the agents' scope",
            token("alice-id", json!({ "scope": "mcp_passless" })),
            403,
            "insufficient_scope",
            "insufficient_scope",
        ),
        (
            "good for /mcp too",
            token("alice-id", agents),
            403,
            "mixed_scopes",
            "mixed_scopes",
        ),
        (
            "not listed",
            token("eve-id", json!({})),
            403,
            "not_listed",
            "unassigned_subject",
        ),
        (
            "by a rule",
            token("erin-id", json!({ "role": "staff" })),
            403,
            "not_listed",
            "unassigned_subject",
        ),
        (
            "blocked",
            token("mallory-id", json!({})),
            403,
            "blocked",
            "blocked_subject",
        ),
        (
            "two users",
            token("bob-id", json!({})),
            403,
            "shared_profile",
            "shared_profile",
        ),
        (
            "of two providers",
            token("dave-id", json!({})),
            403,
            "shared_profile",
            "shared_profile",
        ),
    ] {
        eprintln!("{what}");
        // Its body is not waited for.
        let mut stream = TcpStream::connect(gateway.addr).await.unwrap();
        let head = format!(
            "PUT {PASSKEYS}/{ID} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\nContent-Length: 100\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        let answer = answer_now(stream).await;
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status} ")),
            "{answer}"
        );
        refused_with(&gateway.sync("GET", INFO, &token, None).await, status, name);
        let audit = gateway.audit_lines();
        for line in &audit[audit.len() - 2..] {
            assert_eq!(
                (&line["event"], &line["outcome"]),
                (&json!("auth_failure"), &json!(outcome))
            );
        }
        unauthorized += u32::from(status == 401);
    }
    let without = http(gateway.addr, "GET", INFO, &[], None).await;
    refused_with(&without, 401, "unauthorized");
    assert_eq!(
        gateway.audit_lines().last().unwrap()["outcome"],
        "no_credentials"
    );
    assert!(gateway.asked().is_empty());

    // None of this counts as guessing static tokens.
    assert!(unauthorized > BackoffConfig::default().after);
    gateway.initialize(&gateway.alice).await;
    let alice = token("alice-id", json!({}));
    assert_eq!(gateway.put(&alice).await.status, 200);
    gateway.stop().await;
}

/// Also when the sync has a client, and so an issuer, of its own.
#[tokio::test(flavor = "multi_thread")]
async fn a_token_for_the_sync_is_refused_at_mcp() {
    let (idp, syncs) = (Idp::start().await, Idp::start().await);
    for issuer in [&idp, &syncs] {
        let oidc = idp.oidc().with_sync(sync_settings(issuer)).unwrap();
        let gateway = Gateway::start_sync(oidc).await;
        let sync = sync_token(issuer, "alice-id", json!({}));
        assert_eq!(gateway.put(&sync).await.status, 200);
        let refused = gateway.post(Some(&sync), None, &initialize(1)).await;
        assert_eq!(refused.status, 401, "{}", refused.text());

        let both = json!({ "aud": ["mcp-gateway", "passless-sync"], "scope": "mcp_passless passless_sync" });
        let both = idp.token("alice-id", both);
        let refused = gateway.post(Some(&both), None, &initialize(1)).await;
        assert_eq!(refused.status, 403, "{}", refused.text());
        assert_eq!(refused.header("www-authenticate"), None);
        assert_eq!(
            gateway.audit_lines().last().unwrap()["outcome"],
            "sync_token"
        );
        gateway.initialize(&idp.token("alice-id", json!({}))).await;
        gateway.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_is_checked_before_the_daemon_gets_it() {
    let idp = Idp::start().await;
    let mut connections = Limits::new(64);
    connections.body = Duration::from_millis(500);
    let gateway = Gateway::start(Options {
        oidc: idp.oidc().with_sync(sync_settings(&idp)).unwrap(),
        connections,
        ..Options::default()
    })
    .await;
    gateway.daemon_says(&json!({ "result": "created" }));
    let alice = sync_token(&idp, "alice-id", json!({}));
    let with = |change: fn(&mut Value)| {
        let mut body = sync_body();
        change(&mut body);
        body
    };
    for (path, body, name) in [
        (format!("{PASSKEYS}/a.b"), sync_body(), "malformed"),
        (
            format!("{PASSKEYS}/{}", "A".repeat(100)),
            sync_body(),
            "malformed",
        ),
        (format!("{PASSKEYS}/{ID}"), json!([]), "malformed"),
        (
            format!("{PASSKEYS}/{ID}"),
            with(|b| b["id"] = "x".into()),
            "malformed",
        ),
        (
            format!("{PASSKEYS}/{ID}"),
            with(|b| b["sealed"] = Value::Null),
            "malformed",
        ),
        (
            format!("{PASSKEYS}/{ID}"),
            json!({ "v": 2, "new": 1 }),
            "version",
        ),
    ] {
        let reply = gateway.sync("PUT", &path, &alice, Some(&body)).await;
        refused_with(&reply, 400, name);
    }
    let other = format!("{PASSKEYS}?after=a.b");
    refused_with(
        &gateway.sync("GET", &other, &alice, None).await,
        400,
        "malformed",
    );

    let put = |length: &str| {
        format!(
            "PUT {PASSKEYS}/{ID} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {alice}\r\n{length}\r\n\r\n"
        )
    };
    // What is announced is refused at once, and what is not when it gets too long.
    let long = format!("1100\r\n{}\r\n", "x".repeat(0x1100));
    for (sent, status) in [
        (put("Content-Length: 4097"), "413"),
        (put("Transfer-Encoding: chunked") + &long, "413"),
        (put("Content-Length: 9") + "{", "408"),
    ] {
        let mut stream = TcpStream::connect(gateway.addr).await.unwrap();
        stream.write_all(sent.as_bytes()).await.unwrap();
        let answer = answer_now(stream).await;
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status} ")),
            "{answer}"
        );
        assert!(answer.contains("{\"error\":\""), "{answer}");
    }
    let origin = [
        format!("Authorization: Bearer {alice}"),
        "Origin: https://evil.example".into(),
    ];
    let browser = http(gateway.addr, "GET", INFO, &origin, None).await;
    refused_with(&browser, 403, "origin_not_allowed");
    assert!(gateway.asked().is_empty());

    let mut largest = sync_body();
    let room = 4096 - largest.to_string().len();
    largest["sealed"] = ("c2VhbGVk".to_string() + &"A".repeat(room)).into();
    let path = format!("{PASSKEYS}/{ID}");
    assert_eq!(
        gateway
            .sync("PUT", &path, &alice, Some(&largest))
            .await
            .status,
        200
    );
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn each_error_of_the_daemon_has_its_answer() {
    let idp = Idp::start().await;
    let oidc = idp.oidc().with_sync(sync_settings(&idp)).unwrap();
    let gateway = Gateway::start_sync(oidc).await;
    // Two users: each may ask 20 times at once.
    let tokens = ["alice-id", "bob-id"].map(|user| sync_token(&idp, user, json!({})));
    for (index, (name, status)) in [
        ("malformed", 400),
        ("version", 400),
        ("too_large", 413),
        ("expired", 401),
        ("unauthorized", 401),
        ("no_own_store", 403),
        ("off", 403),
        ("cannot_open", 422),
        ("different_key", 409),
        ("unknown_key", 409),
        ("counter_mode", 409),
        ("deleted_in_vault", 409),
        ("not_synced", 409),
        ("too_many", 409),
        ("busy", 429),
        ("unavailable", 503),
    ]
    .into_iter()
    .enumerate()
    {
        gateway.daemon_says(&json!({ "error": name }));
        let token = &tokens[index % 2];
        refused_with(&gateway.put(token).await, status, name);
        let audit = gateway.audit_lines();
        let line = audit.last().unwrap();
        assert_eq!(
            (&line["event"], &line["outcome"]),
            (&json!("sync"), &json!(name))
        );
    }
    gateway.daemon_says(&json!({ "error": "clock", "time": 1_800_000_000 }));
    let clock = gateway.put(&tokens[0]).await;
    assert_eq!(clock.status, 409);
    assert_eq!(
        clock.json(),
        json!({ "error": "clock", "time": 1_800_000_000 })
    );

    // No daemon, or another version of it.
    for answer in [
        json!({ "error": "something_new" }),
        json!({ "result": 1 }),
        json!(null),
    ] {
        gateway.daemon_says(&answer);
        refused_with(&gateway.put(&tokens[1]).await, 503, "unavailable");
    }
    std::fs::remove_file(gateway.dir.path().join("fake-passless")).unwrap();
    refused_with(&gateway.put(&tokens[1]).await, 503, "unavailable");
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_has_one_request_for_the_sync_at_a_time_even_if_they_leave() {
    let idp = Idp::start().await;
    let oidc = idp.oidc().with_sync(sync_settings(&idp)).unwrap();
    let gateway = Gateway::start_sync(oidc).await;
    let alice = sync_token(&idp, "alice-id", json!({}));
    let bob = sync_token(&idp, "bob-id", json!({}));
    std::fs::write(gateway.sync_file("slow"), "2").unwrap();
    let (body, authorization) = (
        sync_body().to_string(),
        format!("Authorization: Bearer {alice}"),
    );
    let mut stream = TcpStream::connect(gateway.addr).await.unwrap();
    let request = format!(
        "PUT {PASSKEYS}/{ID} HTTP/1.1\r\nHost: x\r\n{authorization}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    while gateway.asked().is_empty() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(stream);
    std::fs::remove_file(gateway.sync_file("slow")).unwrap();
    for _ in 0..30 {
        // More than they may send at once: they do not count.
        refused_with(&gateway.sync("GET", INFO, &alice, None).await, 429, "busy");
    }
    assert_eq!(gateway.put(&bob).await.status, 200);
    let ended = |line: &Value| line["event"] == "sync" && line["token_id"] == "oidc:idp:alice-id";
    while !gateway.audit_lines().iter().any(ended) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // One after the other, without a pause.
    for _ in 0..5 {
        assert_eq!(gateway.put(&alice).await.status, 200);
    }
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_for_the_sync_are_limited_for_each_user_and_for_all() {
    let idp = Idp::start().await;
    let users: String = (0..10)
        .map(|n| format!("[[users]]\nsubject = \"u{n}\"\nprofile = \"p{n}\"\n"))
        .collect();
    let settings = format!(
        "name = \"idp\"\nissuer = \"{}\"\naudiences = [\"mcp-gateway\"]\nrequired_scopes = [\"mcp_passless\"]\n{users}",
        idp.issuer
    );
    let oidc = Oidc::new(vec![toml::from_str(&settings).unwrap()]).unwrap();
    let gateway = Gateway::start_sync(oidc.with_sync(sync_settings(&idp)).unwrap()).await;
    let token = |n: usize| sync_token(&idp, &format!("u{n}"), json!({}));

    // What a client that logs in sends, and more. The others are not kept waiting.
    let (first, second) = (token(0), token(1));
    let mut sent = 0;
    let refused = loop {
        let reply = gateway.put(&first).await;
        if reply.status != 200 {
            break reply;
        }
        sent += 1;
        assert!(sent < 60, "no limit");
    };
    assert!(sent >= 20, "{sent}");
    refused_with(&refused, 429, "too_many_requests");
    assert_eq!(refused.header("retry-after"), Some("1"));
    assert_eq!(gateway.put(&second).await.status, 200);

    // The daemon has eight at once.
    let before = gateway.asked().len();
    std::fs::write(gateway.sync_file("slow"), "2").unwrap();
    let mut running = tokio::task::JoinSet::new();
    for user in 1..9 {
        let (address, authorization) = (
            gateway.addr,
            format!("Authorization: Bearer {}", token(user)),
        );
        running.spawn(async move {
            http(address, "GET", INFO, &[authorization], None)
                .await
                .status
        });
    }
    while gateway.asked().len() < before + 8 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    refused_with(&gateway.put(&token(9)).await, 429, "busy");
    // `info` got the answer to a `put`.
    assert_eq!(running.join_all().await, [503; 8]);
    assert_eq!(gateway.put(&token(9)).await.status, 200);
    gateway.stop().await;
}

/// What agents have open counts too, for their user and for the connections.
#[tokio::test(flavor = "multi_thread")]
async fn the_sync_has_no_more_places_than_other_requests() {
    let idp = Idp::start().await;
    let gateway = Gateway::start(Options {
        oidc: idp.oidc().with_sync(sync_settings(&idp)).unwrap(),
        allowlists: with_fake_tools(),
        connections: Limits::new(16),
        ..Options::default()
    })
    .await;
    gateway.daemon_says(&json!({ "result": "created" }));
    let users = ["alice-id", "bob-id"];
    let [alice, bob] = users.map(|user| sync_token(&idp, user, json!({})));
    let hang = call(2, "fake_hang", json!({}));
    let mut calls = Vec::new();
    let agent = idp.token("alice-id", json!({}));
    for token in [&agent, &gateway.bob] {
        let (session, _, _) = gateway.initialize(token).await;
        // The connections of `initialize` have ended.
        tokio::time::sleep(Duration::from_millis(300)).await;
        if token == &agent {
            assert_eq!(gateway.put(&alice).await.status, 200);
        } else {
            // All that alice may have open are her agent's; bob's own passless still gets in.
            refused_with(&gateway.put(&alice).await, 429, "busy");
            assert_eq!(gateway.put(&bob).await.status, 200);
        }
        // Half of what the gateway serves at once.
        for _ in 0..7 {
            calls.push(send(&gateway, token, &session, &hang).await);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    refused_with(&gateway.put(&bob).await, 503, "unavailable");
    assert_eq!(gateway.asked().len(), 2);
    drop(calls);
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_daemon_that_does_not_answer_is_not_waited_for_longer_than_the_client_does() {
    let idp = Idp::start().await;
    let oidc = idp.oidc().with_sync(sync_settings(&idp)).unwrap();
    let gateway = Gateway::start_sync(oidc).await;
    std::fs::write(gateway.sync_file("slow"), "17").unwrap();
    let start = std::time::Instant::now();
    let reply = gateway.put(&sync_token(&idp, "alice-id", json!({}))).await;
    refused_with(&reply, 503, "unavailable");
    // The daemon takes 10 seconds at most, and a client waits for 15.
    let took = start.elapsed().as_secs();
    assert!((11..14).contains(&took), "{took} s");
    gateway.stop().await;
}

/// Also one that was made after the start.
#[tokio::test(flavor = "multi_thread")]
async fn a_static_token_does_not_open_the_profile_of_a_user_who_syncs() {
    let idp = Idp::start().await;
    for syncs in [true, false] {
        let mut oidc = idp.oidc();
        if syncs {
            oidc = oidc.with_sync(sync_settings(&idp)).unwrap();
        }
        let gateway = Gateway::start_sync(oidc).await;
        let mut file = TokenFile::load(&gateway.tokens).unwrap();
        let token = file.create("late", "alice", "now".into()).unwrap();
        file.store(&gateway.tokens).unwrap();
        let opened = gateway.post(Some(&token), None, &initialize(1)).await;
        assert_eq!(opened.status, if syncs { 403 } else { 200 });
        if syncs {
            let audit = gateway.audit_lines();
            let line = audit.last().unwrap();
            assert_eq!(line["token_id"], "late");
            assert_eq!(line["outcome"], "profile_of_oidc_user");
        }
        // Another profile, and the user's own agent.
        gateway.initialize(&gateway.bob).await;
        gateway.initialize(&idp.token("bob-id", json!({}))).await;
        gateway.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_body_does_not_keep_the_users_place_for_long() {
    let idp = Idp::start().await;
    let oidc = idp.oidc().with_sync(sync_settings(&idp)).unwrap();
    let gateway = Gateway::start_sync(oidc).await;
    let alice = sync_token(&idp, "alice-id", json!({}));
    let mut stream = TcpStream::connect(gateway.addr).await.unwrap();
    let head = format!(
        "PUT {PASSKEYS}/{ID} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {alice}\r\nContent-Length: 9\r\n\r\n{{"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(8)).await;
    refused_with(&gateway.put(&alice).await, 429, "busy");
    let answer = answer_now(stream).await;
    assert!(answer.starts_with("HTTP/1.1 408 "), "{answer}");
    assert_eq!(gateway.put(&alice).await.status, 200);
    gateway.stop().await;
}

/// A client whose session ended opens the next one without a word to the agent.
#[tokio::test(flavor = "multi_thread")]
async fn the_first_result_says_that_the_session_is_new() {
    let gateway = Gateway::start(Options::default()).await;
    let alice = Some(gateway.alice.as_str());
    for _ in 0..2 {
        let (session, ..) = gateway.initialize(&gateway.alice).await;
        let mut notes = Vec::new();
        for tool in [
            "browser_evaluate",
            "passless_request_access",
            "browser_click",
            "browser_click",
        ] {
            let message = call(2, tool, json!({}));
            let answer = gateway.post(alice, Some(&session), &message).await.json();
            let content = answer["result"]["content"].as_array().cloned();
            notes.push(content.unwrap_or_default().get(1).cloned());
        }
        // A refused call is no result, and an answer in JSON stays whole.
        let [None, None, Some(note), None] = &notes[..] else {
            panic!("{notes:?}");
        };
        assert!(note["text"].as_str().unwrap().contains("new session"));
    }
    let list = gateway.post(alice, None, &tools_list(3)).await;
    assert!(!list.text().contains("new session"));
    gateway.stop().await;
}

/// Such a call may have been carried out, although the last thing the gateway wrote did not arrive.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_stops_reading_during_a_call_leaves_the_result_unknown() {
    let gateway = Gateway::start(Options {
        allowlists: with_fake_tools(),
        ..Options::default()
    })
    .await;
    let (session, ..) = gateway.initialize(&gateway.alice).await;
    let message = call(2, "fake_deaf", json!({}));
    let reply = gateway
        .post(Some(&gateway.alice), Some(&session), &message)
        .await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert!(reply.text().contains("result is unknown"));
    gateway.stop().await;
}
