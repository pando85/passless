//! Gateways that serve each other: the peers' port, with a fake MCP server as the wrapper.
//!
//! As in `gateway.rs`, the fake server is this test binary itself, run by a small shell script.

mod common;

use common::write_script;

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use raa_gateway::allowlist::{Allowlists, McpServer};
use raa_gateway::audit::Audit;
use raa_gateway::backoff::{BackoffConfig, TrustedProxies};
use raa_gateway::connections::Limits;
use raa_gateway::daemon::Daemon;
use raa_gateway::drain::Drain;
use raa_gateway::handle::{EnvKeys, Handles};
use raa_gateway::metrics;
use raa_gateway::navigation::LOOKUPS;
use raa_gateway::oidc::{IssuerSettings, Oidc, SyncSettings, UserSettings};
use raa_gateway::peer::forward::{Forwards, Others};
use raa_gateway::peer::{
    CLIENT_HEADER, DONE, Members, PATH, PeerFiles, PeerTls, Peers, VERDICT_HEADER, ends, limits,
};
use raa_gateway::server::{REPLACE_AFTER, START_LIMIT, ServeConfig, serve};
use raa_gateway::session::Wrapper;
use raa_gateway::starts::Starts;
use raa_gateway::token::{Credential, Principal, TokenClaims, TokenFile};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde_json::{Value, json};
use socket2::{Domain, SockAddr, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Notify, oneshot};
use tokio_rustls::TlsConnector;

#[path = "stateless/mod.rs"]
mod requests;
#[path = "peers/stateless.rs"]
mod stateless;

/// The name in the peers' certificate.
const NAME: &str = "raa-peers.test";
/// Of the client whose requests a peer passes on.
const CLIENT: &str = "203.0.113.7";

/// The bytes that this process has allocated.
static ALLOCATED: AtomicUsize = AtomicUsize::new(0);

struct Counting;

// SAFETY: everything is passed on to `System`.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, memory: *mut u8, layout: Layout) {
        ALLOCATED.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(memory, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Answers every request; `fake_wait` after so many milliseconds, or once a file is there, and `tools/list` once no
/// `.slow-list` is there any more. Logs each tool call beside the script.
#[test]
fn fake_mcp_child() {
    if std::env::var("RAA_FAKE_MCP").as_deref() != Ok("1") {
        return;
    }
    let log = std::env::var("RAA_FAKE_CALLS").unwrap();
    let slow_list = PathBuf::from(&log).with_extension("slow-list");
    let mut log = std::fs::File::options()
        .append(true)
        .create(true)
        .open(log)
        .unwrap();
    for line in std::io::stdin().lock().lines() {
        let Ok(message) = serde_json::from_str::<Value>(&line.unwrap()) else {
            continue;
        };
        let Some(id) = message.get("id") else {
            continue;
        };
        let result = match message["method"].as_str().unwrap_or_default() {
            "initialize" => {
                json!({ "protocolVersion": "2025-06-18", "capabilities": { "tools": {} },
                "serverInfo": { "name": "fake-mcp", "version": "1" } })
            }
            "tools/call" => {
                let tool = message["params"]["name"].as_str().unwrap();
                writeln!(log, "{tool}").unwrap();
                if tool == "fake_wait" {
                    let wait = message["params"]["arguments"]["ms"].as_u64().unwrap();
                    let until = message["params"]["arguments"]["until"].as_str();
                    let end = std::time::Instant::now() + Duration::from_millis(wait);
                    while std::time::Instant::now() < end
                        && !until.is_some_and(|file| Path::new(file).exists())
                    {
                        std::thread::sleep(Duration::from_millis(wait.min(10)));
                    }
                }
                json!({ "content": [{ "type": "text", "text": format!("did {tool}") }] })
            }
            method => {
                while method == "tools/list" && slow_list.exists() {
                    std::thread::sleep(Duration::from_millis(10));
                }
                json!({ "tools": [] })
            }
        };
        let answer = json!({ "jsonrpc": "2.0", "id": id, "result": result });
        println!("\n{answer}");
        std::io::stdout().flush().unwrap();
    }
    std::process::exit(0);
}

/// A CA, and the certificates it signs.
struct Ca {
    cert: rcgen::Certificate,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
}

impl Ca {
    fn new() -> Self {
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let issuer = rcgen::Issuer::new(params, key);
        Self { cert, issuer }
    }

    /// Write a new certificate for the peers, its key and this CA into `dir`.
    fn write(&self, dir: &Path) -> PeerFiles {
        self.write_for(NAME, dir)
    }

    fn write_for(&self, name: &str, dir: &Path) -> PeerFiles {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec![name.to_string()])
            .unwrap()
            .signed_by(&key, &self.issuer)
            .unwrap();
        std::fs::create_dir_all(dir).unwrap();
        let file = |name: &str, content: String| {
            let path = dir.join(name);
            std::fs::write(&path, content).unwrap();
            path
        };
        PeerFiles {
            cert: file("cert.pem", cert.pem()),
            key: file("key.pem", key.serialize_pem()),
            ca: file("ca.pem", self.cert.pem()),
        }
    }
}

/// A client that trusts the CA of `files`, with the certificate in them or none.
fn tls_client(files: &PeerFiles, with_certificate: bool) -> TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(&files.ca).unwrap())
        .unwrap();
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let config = if with_certificate {
        let chain = vec![CertificateDer::from_pem_file(&files.cert).unwrap()];
        let key = PrivateKeyDer::from_pem_file(&files.key).unwrap();
        config.with_client_auth_cert(chain, key).unwrap()
    } else {
        config.with_no_client_auth()
    };
    TlsConnector::from(Arc::new(config))
}

struct Gateway {
    /// For clients.
    addr: SocketAddr,
    /// For peers.
    peer_addr: SocketAddr,
    metrics: SocketAddr,
    forwards: Arc<Forwards>,
    files: PeerFiles,
    alice: String,
    bob: String,
    dir: tempfile::TempDir,
    shutdown: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

fn write_fake_wrapper(dir: &Path) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let script = dir.join("fake-passless");
    let text = format!(
        "#!/bin/sh\n\
         [ \"$1\" != agent-admin ] || {{ echo '{{\"result\":\"created\"}}'; exit; }}\n\
         export RAA_FAKE_MCP=1 RAA_FAKE_CALLS=\"$0.calls\"\nexec '{}' fake_mcp_child --exact \
         --nocapture --quiet --test-threads=1\n",
        exe.display()
    );
    write_script(&script, &text);
    script
}

fn handles(address: IpAddr) -> Handles {
    let key: String = (0..32u8).map(|i| format!("{:02x}", i * 7 + 1)).collect();
    let keys: EnvKeys = [Some(key.into()), None];
    Handles::new(Some(address), &keys).unwrap()
}

/// What gateways that belong together share.
struct Group {
    ca: Ca,
    /// Of the peers, on each gateway's own address.
    port: u16,
    /// Keep the port for this group while nobody listens on it.
    _reserved: Vec<TcpSocket>,
    members: Vec<IpAddr>,
    tokens: TokenFile,
    alice: String,
    bob: String,
}

/// The address of the gateway number `n` of a group, from 0 on.
fn address(n: u8) -> IpAddr {
    [127, 0, 0, n + 1].into()
}

/// What differs between the gateways of a group.
#[derive(Default)]
struct Options {
    oidc: Oidc,
    max_sessions: Option<usize>,
    connections: Option<Limits>,
    /// Another CA that signed its certificate.
    signed_by: Option<Ca>,
    drain: Option<Drain>,
    cut: Arc<Notify>,
    /// Without it, a gateway makes no connections that the test does not cause.
    reach: Duration,
}

/// `limit` and `idle` in milliseconds.
fn drain(limit: u64, idle: u64) -> Drain {
    Drain {
        limit: Duration::from_millis(limit),
        idle: Duration::from_millis(idle),
        settle: Duration::from_millis(300),
    }
}

impl Group {
    /// Of `size` gateways, none of them started.
    async fn new(size: u8) -> Self {
        let mut tokens = TokenFile::default();
        let [alice, bob] =
            ["alice", "bob"].map(|name| tokens.create(name, name, "now".into()).unwrap());
        let members: Vec<_> = (0..size).map(address).collect();
        // A port that is free on all addresses, and that no connection of another test takes: those have
        // higher ones.
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let (port, reserved) = 'port: loop {
            let n = std::process::id() * 64 + NEXT.fetch_add(1, Ordering::Relaxed);
            let port = 10_000 + (n % 20_000) as u16;
            let mut reserved = Vec::new();
            for member in &members {
                let socket = TcpSocket::new_v4().unwrap();
                if socket.bind(SocketAddr::new(*member, port)).is_err() {
                    continue 'port;
                }
                // Only from now on: others can listen there, but not reserve it. This one never listens: then a
                // process that another test starts just now would keep them out until its exec.
                socket.set_reuseaddr(true).unwrap();
                reserved.push(socket);
            }
            break (port, reserved);
        };
        Self {
            ca: Ca::new(),
            port,
            _reserved: reserved,
            members,
            tokens,
            alice,
            bob,
        }
    }

    async fn start(&self, n: u8) -> Gateway {
        self.start_with(n, Options::default()).await
    }

    async fn start_all(&self) -> Vec<Gateway> {
        let mut all = Vec::new();
        for n in 0..self.members.len() {
            all.push(self.start(n as u8).await);
        }
        all
    }

    async fn start_with(&self, n: u8, options: Options) -> Gateway {
        let dir = tempfile::tempdir().unwrap();
        let mut files = self.ca.write(&dir.path().join("tls"));
        if let Some(other) = options.signed_by {
            files = other.write(&dir.path().join("other"));
            let both = [&self.ca, &other].map(|ca| ca.cert.pem()).concat();
            std::fs::write(&files.ca, both).unwrap();
        }
        self.tokens.store(&dir.path().join("tokens.toml")).unwrap();
        let mut tools = McpServer::Playwright.default_tools().to_vec();
        tools.push("fake_wait");
        let tools = tools.iter().map(|tool| tool.to_string()).collect();
        let peer_addr = SocketAddr::new(address(n), self.port);
        let forwards = Arc::<Forwards>::default();
        let config = ServeConfig {
            tokens: dir.path().join("tokens.toml"),
            oidc: options.oidc,
            wrapper: Wrapper {
                program: write_fake_wrapper(dir.path()),
                with_access_tool: false,
                pass_env: Vec::new(),
            },
            handles: handles(address(n)),
            peers: Some(Peers {
                listen: peer_addr,
                members: Members::Fixed(self.members.clone()),
                tls: PeerTls::load(files.clone(), NAME).unwrap(),
                reload: Duration::from_millis(50),
                reach: options.reach,
                forwards: forwards.clone(),
            }),
            drain: options.drain,
            cut: options.cut,
            follow: None,
            tls: None,
            daemon_socket: dir.path().join("admin.sock"),
            server: McpServer::Playwright,
            idle_timeout: Duration::from_secs(600),
            max_sessions_per_token: 4,
            starts: Starts::default(),
            replace_after: REPLACE_AFTER,
            start_limit: START_LIMIT,
            max_sessions: options.max_sessions.unwrap_or(32),
            connections: options.connections.unwrap_or(Limits::new(1024)),
            lookups: LOOKUPS,
            allowlists: Allowlists::new(BTreeMap::from([(McpServer::Playwright, tools)])),
            allowed_origins: Vec::new(),
            trusted_proxies: TrustedProxies::default(),
            backoff: BackoffConfig {
                after: 2,
                initial: Duration::from_secs(60),
                ..BackoffConfig::default()
            },
            shutdown_grace: Duration::from_secs(2),
            max_line: 64 * 1024,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown, stopped) = oneshot::channel();
        let audit = Arc::new(Audit::file(&dir.path().join("audit.jsonl")).unwrap());
        let metrics_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let metrics = metrics_listener.local_addr().unwrap();
        tokio::spawn(metrics::serve(
            metrics_listener,
            audit.clone(),
            Some(forwards.clone()),
            Daemon::new(dir.path().join("admin.sock")),
            32,
        ));
        let task = tokio::spawn(serve(config, audit, listener, async move {
            let _ = stopped.await;
        }));
        while TcpStream::connect(peer_addr).await.is_err() {
            assert!(!task.is_finished());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Gateway {
            addr,
            peer_addr,
            metrics,
            forwards,
            files,
            alice: self.alice.clone(),
            bob: self.bob.clone(),
            dir,
            shutdown: Some(shutdown),
            task,
        }
    }

    /// The user of `idp` among `names` whose gateway is the number `n`.
    async fn user_of<'a>(&self, n: u8, names: &[&'a str]) -> &'a str {
        let dir = tempfile::tempdir().unwrap();
        let peers = Peers {
            listen: SocketAddr::new(address(n), self.port),
            members: Members::Fixed(self.members.clone()),
            tls: PeerTls::load(self.ca.write(dir.path()), NAME).unwrap(),
            reload: Duration::from_secs(60),
            reach: Duration::ZERO,
            forwards: Arc::default(),
        };
        let limits = limits(1, 1);
        let others = Others::new(address(n), &peers, limits, ends(limits, 1));
        for name in names {
            if others.in_order(&format!("oidc:idp:{name}")).await.0[0] == address(n) {
                return name;
            }
        }
        panic!("none of them");
    }

    /// A handle of `user` with a session that the gateway `n` never had.
    fn handle(&self, n: u8, user: &str) -> String {
        handles(address(n)).issue(&principal(user)).text
    }
}

/// As handles know the holder of a static token.
fn principal(user: &str) -> Principal {
    Principal {
        token_id: user.to_string(),
        profile: user.to_string(),
        server: None,
        credential: Credential::Token {
            sha256: String::new(),
        },
        rule: None,
        max_sessions: None,
        claims: TokenClaims::default(),
    }
}

impl Gateway {
    /// One whose peers are not started.
    async fn alone() -> Self {
        Group::new(1).await.start(0).await
    }

    async fn stop(mut self) {
        self.begin_stop();
        self.task.await.unwrap().unwrap();
    }

    fn begin_stop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
    }

    /// Why sessions ended here.
    fn ends(&self) -> Vec<String> {
        let audit = self.audit();
        let ends = audit.iter().filter(|line| line["event"] == "session_end");
        ends.map(|line| line["outcome"].as_str().unwrap().to_string())
            .collect()
    }

    /// Open a session of `token` here, wherever the user belongs.
    async fn open_here(&self, token: &str) -> String {
        let opened = self
            .ask_as_peer("POST", token, None, Some(&initialize()))
            .await;
        assert_eq!(opened.status, 200, "{}", opened.body);
        opened.session().to_string()
    }

    /// A request as a peer passes it on, for [`CLIENT`].
    async fn ask_as_peer(
        &self,
        method: &str,
        token: &str,
        session: Option<&str>,
        body: Option<&Value>,
    ) -> Reply {
        let mut headers = vec![
            format!("{CLIENT_HEADER}: {CLIENT}"),
            format!("Authorization: Bearer {token}"),
        ];
        headers.extend(session.map(|session| format!("Mcp-Session-Id: {session}")));
        self.over_tls(&tls_client(&self.files, true), method, PATH, &headers, body)
            .await
            .unwrap()
    }

    async fn over_tls(
        &self,
        client: &TlsConnector,
        method: &str,
        path: &str,
        headers: &[String],
        body: Option<&Value>,
    ) -> std::io::Result<Reply> {
        let stream = TcpStream::connect(self.peer_addr).await?;
        let stream = client
            .connect(ServerName::try_from(NAME).unwrap(), stream)
            .await?;
        exchange(stream, method, path, headers, body).await
    }

    /// A client's request at `/mcp`.
    async fn ask(
        &self,
        method: &str,
        token: &str,
        session: Option<&str>,
        body: Option<&Value>,
    ) -> Reply {
        let mut headers = vec![format!("Authorization: Bearer {token}")];
        headers.extend(session.map(|session| format!("Mcp-Session-Id: {session}")));
        let stream = TcpStream::connect(self.addr).await.unwrap();
        exchange(stream, method, "/mcp", &headers, body)
            .await
            .unwrap()
    }

    /// Open a session of alice through this gateway, wherever it is then.
    async fn open(&self) -> String {
        let opened = self
            .ask("POST", &self.alice, None, Some(&initialize()))
            .await;
        assert_eq!(opened.status, 200, "{}", opened.body);
        opened.session().to_string()
    }

    /// The sessions that were started here.
    fn started(&self) -> usize {
        let audit = self.audit();
        let started = audit.iter().filter(|line| line["event"] == "session_start");
        started.count()
    }

    /// The tool calls that reached an MCP server of this gateway.
    fn calls(&self) -> Vec<String> {
        let log = self.dir.path().join("fake-passless.calls");
        let log = std::fs::read_to_string(log).unwrap_or_default();
        log.lines().map(String::from).collect()
    }

    fn forwarded(&self, outcome: &str) -> u64 {
        let counts = self.forwards.counts();
        counts.iter().find(|(name, _)| *name == outcome).unwrap().1
    }

    /// The value of a metric, by its name and labels.
    async fn metric(&self, name: &str) -> Option<u64> {
        let stream = TcpStream::connect(self.metrics).await.unwrap();
        let reply = exchange(stream, "GET", "/metrics", &[], None)
            .await
            .unwrap();
        let line = reply.body.lines().find_map(|line| line.strip_prefix(name));
        line.map(|value| value.trim().parse::<f64>().unwrap().ceil() as u64)
    }

    /// Whom this gateway refused, and why.
    fn refused(&self) -> Vec<(String, String)> {
        let audit = self.audit();
        let refused = audit.iter().filter(|line| line["event"] == "auth_failure");
        let text = |line: &Value, name: &str| line[name].as_str().unwrap_or_default().to_string();
        refused
            .map(|line| (text(line, "token_id"), text(line, "outcome")))
            .collect()
    }

    async fn ask_as_client(&self, method: &str, path: &str, headers: &[String]) -> Reply {
        let stream = TcpStream::connect(self.addr).await.unwrap();
        exchange(stream, method, path, headers, None).await.unwrap()
    }

    fn audit(&self) -> Vec<Value> {
        std::fs::read_to_string(self.dir.path().join("audit.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().find_map(|line| {
            let (key, value) = line.split_once(": ")?;
            key.eq_ignore_ascii_case(name).then_some(value)
        })
    }

    fn session(&self) -> &str {
        self.header("mcp-session-id")
            .unwrap_or_else(|| panic!("no session: {} {}", self.head, self.body))
    }
}

/// One HTTP/1.1 request on `stream`; the answer must have a length or end the connection.
async fn exchange(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    method: &str,
    path: &str,
    headers: &[String],
    body: Option<&Value>,
) -> std::io::Result<Reply> {
    let body = body.map(Value::to_string).unwrap_or_default();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for header in headers {
        request += header;
        request += "\r\n";
    }
    request += "\r\n";
    request += &body;
    stream.write_all(request.as_bytes()).await?;
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(60), stream.read_to_end(&mut raw))
        .await
        .expect("an answer in time")?;
    let text = String::from_utf8(raw).unwrap();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or(std::io::ErrorKind::UnexpectedEof)?;
    Ok(Reply {
        status: head.split(' ').nth(1).unwrap().parse().unwrap(),
        head: head.to_string(),
        body: body.to_string(),
    })
}

fn initialize() -> Value {
    json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": { "name": "test", "version": "1" } } })
}

fn call(tool: &str, arguments: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": { "name": tool, "arguments": arguments } })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_gets_what_a_client_gets() {
    let gateway = Gateway::alone().await;
    let alice = &gateway.alice;
    let opened = gateway
        .ask_as_peer("POST", alice, None, Some(&initialize()))
        .await;
    assert_eq!(opened.status, 200, "{}", opened.body);
    let session = opened.session();
    let wait = call("fake_wait", json!({ "ms": 1500 }));
    let called = gateway
        .ask_as_peer("POST", alice, Some(session), Some(&wait))
        .await;
    assert_eq!(called.status, 200);
    assert!(called.body.contains("did fake_wait"), "{}", called.body);

    // The user is checked as for a client.
    let answers = [
        ("another user's session", gateway.bob.as_str(), 404),
        ("a wrong token", "wrong", 401),
    ];
    for (what, token, status) in answers {
        let refused = gateway
            .ask_as_peer("POST", token, Some(session), Some(&wait))
            .await;
        assert_eq!(refused.status, status, "{what}");
        let refused = gateway
            .ask_as_peer("DELETE", token, Some(session), None)
            .await;
        assert_eq!(refused.status, status, "{what}");
    }
    // Refused twice, so `CLIENT` must wait: an address that only the peer told. Another one need not.
    let throttled = gateway
        .ask_as_peer("DELETE", alice, Some(session), None)
        .await;
    assert_eq!(throttled.status, 429);
    assert!(throttled.header("retry-after").is_some());
    let failures: Vec<_> = gateway
        .audit()
        .into_iter()
        .filter(|line| line["event"] == "auth_failure")
        .collect();
    assert_eq!(failures.len(), 2);
    assert!(failures.iter().all(|line| line["client"] == CLIENT));

    let ended = gateway
        .over_tls(
            &tls_client(&gateway.files, true),
            "DELETE",
            PATH,
            &[
                format!("{CLIENT_HEADER}: 203.0.113.8"),
                format!("X-Forwarded-For: {CLIENT}"),
                format!("Authorization: Bearer {alice}"),
                format!("Mcp-Session-Id: {session}"),
            ],
            None,
        )
        .await
        .unwrap();
    assert_eq!(ended.status, 204);
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_peers_port_has_one_path_and_clients_do_not_reach_it() {
    let gateway = Gateway::alone().await;
    let peer = tls_client(&gateway.files, true);
    let token = format!("Authorization: Bearer {}", gateway.alice);
    let client = format!("{CLIENT_HEADER}: {CLIENT}");
    let ask = async |method: &str, path: &str, headers: &[String], body: Option<&Value>| {
        gateway
            .over_tls(&peer, method, path, headers, body)
            .await
            .unwrap()
            .status
    };
    let both = [token.clone(), client.clone()];
    for path in ["/mcp", "/healthz", "/readyz", "/", "/peer/v2/mcp"] {
        assert_eq!(ask("GET", path, &both, None).await, 404, "{path}");
        let opened = ask("POST", path, &both, Some(&initialize())).await;
        assert_eq!(opened, 404, "{path}");
    }
    assert_eq!(ask("GET", PATH, &both, None).await, 405);
    // A peer that does not say for whom it asks.
    let nobody = [token.clone(), format!("{CLIENT_HEADER}: proxy")];
    for headers in [&nobody[..], &nobody[..1]] {
        let opened = ask("POST", PATH, headers, Some(&initialize())).await;
        assert_eq!(opened, 400);
        assert_eq!(ask("DELETE", PATH, headers, None).await, 400);
    }
    let huge = Value::from("x".repeat(4 * 1024 * 1024));
    assert_eq!(ask("POST", PATH, &both, Some(&huge)).await, 413);

    // A client that says it comes from elsewhere is not believed.
    assert_eq!(gateway.ask_as_client("POST", PATH, &both).await.status, 404);
    let wrong = ["Authorization: Bearer wrong".to_string(), client];
    for _ in 0..2 {
        let refused = gateway.ask_as_client("DELETE", "/mcp", &wrong).await;
        assert_eq!(refused.status, 401);
    }
    assert!(
        gateway
            .audit()
            .iter()
            .any(|line| line["event"] == "auth_failure" && line["client"] == "127.0.0.1")
    );
    assert!(gateway.audit().iter().all(|line| line["client"] != CLIENT));
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_certificate_of_the_peers_ca_opens_a_connection() {
    let gateway = Gateway::alone().await;
    let foreign = Ca::new().write(&gateway.dir.path().join("foreign"));
    // It trusts the gateway, so that only the gateway can refuse.
    let trusting = PeerFiles {
        ca: gateway.files.ca.clone(),
        ..foreign
    };
    let headers = [
        format!("{CLIENT_HEADER}: {CLIENT}"),
        format!("Authorization: Bearer {}", gateway.alice),
    ];
    // Closing the connection before all of it has arrived would cut off the reason.
    let mut large = initialize();
    large["params"]["padding"] = "x".repeat(3 << 20).into();
    for (what, client, alert) in [
        (
            "without a certificate",
            tls_client(&gateway.files, false),
            "CertificateRequired",
        ),
        ("of another CA", tls_client(&trusting, true), "DecryptError"),
    ] {
        let error = gateway
            .over_tls(&client, "POST", PATH, &headers, Some(&large))
            .await
            .err()
            .unwrap_or_else(|| panic!("{what}: served"));
        // It is told why.
        assert!(error.to_string().contains(alert), "{what}: {error}");
    }
    // Without TLS there is no HTTP either.
    let plain = TcpStream::connect(gateway.peer_addr).await.unwrap();
    let answer = exchange(plain, "POST", PATH, &headers, Some(&initialize())).await;
    assert!(answer.is_err());
    assert!(gateway.audit().is_empty());

    // Connections that never say anything do not keep a peer out.
    let mut silent = Vec::new();
    for _ in 0..300 {
        silent.push(TcpStream::connect(gateway.peer_addr).await.unwrap());
    }
    // More than there are places for: a peer waits 2 seconds for its handshake.
    let stream = TcpStream::connect(gateway.peer_addr).await.unwrap();
    let handshake = tls_client(&gateway.files, true);
    let handshake = handshake.connect(ServerName::try_from(NAME).unwrap(), stream);
    tokio::time::timeout(Duration::from_secs(2), handshake)
        .await
        .expect("a handshake in time")
        .unwrap();
    let opened = gateway
        .ask_as_peer("POST", &gateway.alice, None, Some(&initialize()))
        .await;
    assert_eq!(opened.status, 200);
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn certificates_are_read_again_when_they_change() {
    let (gateway, new) = (Gateway::alone().await, Ca::new());
    let tls = gateway.dir.path().join("tls");
    let list = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" });
    let opened = gateway
        .ask_as_peer("POST", &gateway.alice, None, Some(&initialize()))
        .await;
    let headers = [
        format!("{CLIENT_HEADER}: {CLIENT}"),
        format!("Authorization: Bearer {}", gateway.alice),
        format!("Mcp-Session-Id: {}", opened.session()),
    ];
    let ask = async |client: &TlsConnector| {
        gateway
            .over_tls(client, "POST", PATH, &headers, Some(&list))
            .await
            .map(|reply| reply.status)
            .ok()
    };
    let before = tls_client(&gateway.files, true);
    // Half of a change, and a broken file: the previous certificate stays.
    let key = std::fs::read(&gateway.files.key).unwrap();
    new.write(&tls);
    std::fs::write(&gateway.files.key, "broken").unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(ask(&before).await, Some(200));
    std::fs::write(&gateway.files.key, key).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(ask(&before).await, Some(200));

    new.write(&tls);
    let after = tls_client(&gateway.files, true);
    let changed = async {
        while ask(&after).await.is_none() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), changed)
        .await
        .expect("the new certificate");
    // The session goes on, and the old certificate is no longer good.
    assert_eq!(ask(&after).await, Some(200));
    assert_eq!(ask(&before).await, None);
    gateway.stop().await;
}

/// Something else than a gateway on a peer's port: with a certificate of the test's choice, or none. It
/// keeps what it gets, and answers each request as `script` says.
struct Stub {
    got: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

/// Send this after so many milliseconds.
type Script = Vec<(u64, String)>;

impl Stub {
    async fn start(at: SocketAddr, files: Option<&PeerFiles>, script: Script) -> Self {
        let tls = files.map(|files| {
            let chain = vec![CertificateDer::from_pem_file(&files.cert).unwrap()];
            let key = PrivateKeyDer::from_pem_file(&files.key).unwrap();
            let provider = rustls::crypto::aws_lc_rs::default_provider();
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .unwrap();
            tokio_rustls::TlsAcceptor::from(Arc::new(config))
        });
        // A process that another test starts just now may hold the listener of the stub before, until its exec.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let listener = loop {
            match TcpListener::bind(at).await {
                Ok(listener) => break listener,
                Err(e) => assert!(tokio::time::Instant::now() < deadline, "{at}: {e}"),
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let got = Arc::<Mutex<Vec<String>>>::default();
        let log = got.clone();
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (tls, log, script) = (tls.clone(), log.clone(), script.clone());
                tokio::spawn(async move {
                    match tls {
                        None => Self::answer(stream, &log, script).await,
                        Some(tls) => {
                            if let Ok(stream) = tls.accept(stream).await {
                                Self::answer(stream, &log, script).await;
                            }
                        }
                    }
                });
            }
        });
        Self { got, task }
    }

    async fn answer(
        mut stream: impl AsyncRead + AsyncWrite + Unpin,
        log: &Mutex<Vec<String>>,
        script: Script,
    ) {
        let mut request = [0; 16 * 1024];
        let n = stream.read(&mut request).await.unwrap_or(0);
        log.lock()
            .unwrap()
            .push(String::from_utf8_lossy(&request[..n]).into_owned());
        for (wait, text) in script {
            tokio::time::sleep(Duration::from_millis(wait)).await;
            if stream.write_all(text.as_bytes()).await.is_err() {
                return;
            }
        }
        let _ = stream.shutdown().await;
    }

    fn got(&self) -> Vec<String> {
        self.got.lock().unwrap().clone()
    }

    async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_is_reached_through_any_gateway() {
    let group = Group::new(3).await;
    let gateways = group.start_all().await;
    let list = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" });
    // All of a user's sessions are on one gateway, whichever gets the request.
    let mut sessions = Vec::new();
    for gateway in &gateways {
        sessions.push(gateway.open().await);
    }
    let started: Vec<_> = gateways.iter().map(Gateway::started).collect();
    assert_eq!(started.iter().sum::<usize>(), 3);
    let owner = started.iter().position(|started| *started == 3).unwrap();

    for gateway in &gateways {
        let alice = &gateway.alice;
        let wait = call("fake_wait", json!({ "ms": 1500 }));
        for (what, token, session, status) in [
            ("alice", alice, sessions[0].as_str(), 200),
            ("bob", &gateway.bob, &sessions[0], 404),
        ] {
            let called = gateway.ask("POST", token, Some(session), Some(&wait)).await;
            assert_eq!(called.status, status, "{what}");
            assert_eq!(called.body.contains("did fake_wait"), status == 200);
        }
        // What the owner refuses, by a header of MCP.
        let stream = TcpStream::connect(gateway.addr).await.unwrap();
        let headers = [
            format!("Authorization: Bearer {alice}"),
            format!("Mcp-Session-Id: {}", sessions[0]),
            "MCP-Protocol-Version: 1999-01-01".to_string(),
        ];
        let refused = exchange(stream, "POST", "/mcp", &headers, Some(&list))
            .await
            .unwrap();
        assert_eq!(refused.status, 400);
        assert_eq!(refused.body, "unsupported MCP-Protocol-Version");
    }
    assert_eq!(gateways[owner].calls().len(), 3);
    // Bob's requests went nowhere: the handle says that it is not his.
    let others: Vec<_> = (0..3).filter(|n| *n != owner).collect();
    for n in &others {
        assert_eq!(gateways[*n].forwarded("answered"), 3);
        assert!(gateways[*n].calls().is_empty());
    }
    assert_eq!(gateways[owner].forwarded("answered"), 0);

    // The end of a session, and what follows, look the same everywhere.
    let through = &gateways[others[0]];
    let alice = &group.alice;
    let ended = through.ask("DELETE", alice, Some(&sessions[0]), None).await;
    assert_eq!(ended.status, 204);
    for gateway in &gateways {
        let session = Some(sessions[0].as_str());
        let gone = gateway.ask("POST", alice, session, Some(&list)).await;
        assert_eq!((gone.status, gone.body.as_str()), (404, "unknown session"));
    }
    let live = through
        .ask("POST", alice, Some(&sessions[1]), Some(&list))
        .await;
    assert_eq!(live.status, 200);

    // A gateway that goes takes its sessions along, and only those: the next one takes the user.
    let mut gateways: Vec<_> = gateways.into_iter().map(Some).collect();
    gateways[owner].take().unwrap().stop().await;
    let through = gateways[others[0]].as_ref().unwrap();
    let gone = through
        .ask("POST", alice, Some(&sessions[1]), Some(&list))
        .await;
    assert_eq!((gone.status, gone.body.as_str()), (404, "unknown session"));
    let again = through.open().await;
    let through = gateways[others[1]].as_ref().unwrap();
    let live = through.ask("POST", alice, Some(&again), Some(&list)).await;
    assert_eq!(live.status, 200);
    for gateway in gateways.into_iter().flatten() {
        gateway.stop().await;
    }
}

/// An answer at `/mcp` counts where the client asked, and what its session did where that is.
#[tokio::test(flavor = "multi_thread")]
async fn metrics_count_a_forwarded_request_once() {
    let group = Group::new(2).await;
    let (gateway, owner) = (group.start(0).await, group.start(1).await);
    let ok = "raa_gateway_http_responses_total{code=\"200\"}";
    let deleted = "raa_gateway_http_responses_total{code=\"204\"}";
    let opened = owner
        .ask_as_peer("POST", &group.alice, None, Some(&initialize()))
        .await;
    let session = opened.session();
    assert_eq!(owner.metric(ok).await, None);
    let quick = call("fake_wait", json!({ "ms": 1 }));
    let called = gateway.ask("POST", &group.alice, Some(session), Some(&quick));
    assert_eq!(called.await.status, 200);
    let ended = gateway.ask("DELETE", &group.alice, Some(session), None);
    assert_eq!(ended.await.status, 204);
    let requests = "raa_gateway_requests_total{outcome=\"ok\"}";
    for (counted, expected) in [(ok, 1), (deleted, 1)] {
        assert_eq!(gateway.metric(counted).await, Some(expected), "{counted}");
        assert_eq!(owner.metric(counted).await, None, "{counted}");
    }
    assert_eq!(owner.metric(requests).await, Some(1));
    assert_eq!(gateway.metric(requests).await, None);
    for (outcome, expected) in [
        ("answered", 2),
        ("refused", 0),
        ("overloaded", 0),
        ("given_up", 0),
    ] {
        let name = format!("raa_gateway_forwards_total{{outcome=\"{outcome}\"}}");
        assert_eq!(gateway.metric(&name).await, Some(expected), "{outcome}");
        assert_eq!(owner.metric(&name).await, Some(0), "{outcome}");
    }

    // Also if its client does not wait for the answer.
    let opened = owner
        .ask_as_peer("POST", &group.alice, None, Some(&initialize()))
        .await;
    let headers = [
        format!("Authorization: Bearer {}", group.alice),
        format!("Mcp-Session-Id: {}", opened.session()),
    ];
    let slow = call("fake_wait", json!({ "ms": 1500 }));
    let stream = TcpStream::connect(gateway.addr).await.unwrap();
    let asked = exchange(stream, "POST", "/mcp", &headers, Some(&slow));
    let gone = tokio::time::timeout(Duration::from_millis(500), asked).await;
    assert!(gone.is_err());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while gateway.metric(ok).await != Some(2) {
        assert!(tokio::time::Instant::now() < deadline, "never counted");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(owner.metric(ok).await, None);

    // Wherever it opens.
    gateway.open().await;
    assert_eq!(gateway.metric(ok).await, Some(3));
    assert_eq!(owner.metric(ok).await, None);
    for gateway in [gateway, owner] {
        gateway.stop().await;
    }
}

/// Handles never expire, so one may name an address that something else has by now.
#[tokio::test(flavor = "multi_thread")]
async fn what_took_over_a_peers_address_gets_nothing() {
    let group = Group::new(2).await;
    let gateway = group.start(0).await;
    let taken = SocketAddr::new(address(1), group.port);
    let dir = tempfile::tempdir().unwrap();
    let foreign = Ca::new().write(&dir.path().join("foreign"));
    // Of the right CA, for another name.
    let other_name = group.ca.write_for("other.test", &dir.path().join("name"));
    let mut not_sent = 1;
    let ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi".to_string();
    let list = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" });
    for (what, files) in [
        ("no TLS", None),
        ("another CA", Some(&foreign)),
        ("another name", Some(&other_name)),
    ] {
        let stub = Stub::start(taken, files, vec![(0, ok.clone())]).await;
        // That address is alice's first choice. Her sessions are opened here instead, and after the first
        // time it is not even asked.
        gateway.open().await;
        assert_eq!(gateway.forwarded("not_sent"), not_sent, "{what}");
        let handle = group.handle(1, "alice");
        for (method, body) in [("POST", Some(&list)), ("DELETE", None)] {
            let answer = gateway.ask(method, &group.alice, Some(&handle), body).await;
            assert_eq!(answer.status, 404, "{what}");
            assert_eq!(answer.body, "unknown session", "{what}");
            not_sent += 1;
        }
        for got in stub.got() {
            assert!(files.is_none(), "{what}: {got}");
            assert!(!got.contains("HTTP") && !got.contains(&group.alice));
        }
        stub.stop().await;
    }
    assert_eq!(gateway.started(), 3);
    assert_eq!(gateway.forwarded("answered"), 0);
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peers_request_is_never_sent_on() {
    let group = Group::new(3).await;
    let gateways = group.start_all().await;
    let list = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" });
    let session = gateways[0].open().await;
    let owner = gateways.iter().position(|g| g.started() == 1).unwrap();
    for (n, gateway) in gateways.iter().enumerate().filter(|(n, _)| *n != owner) {
        // Neither to the owner of the session, ...
        for (method, body) in [("POST", Some(&list)), ("DELETE", None)] {
            let answer = gateway
                .ask_as_peer(method, &group.alice, Some(&session), body)
                .await;
            assert_eq!(answer.status, 404);
        }
        // ... nor to the user's gateway: the peer that asks has looked for it already.
        let opened = gateway
            .ask_as_peer("POST", &group.alice, None, Some(&initialize()))
            .await;
        assert_eq!(opened.status, 200);
        assert_eq!(gateway.started(), 1, "{n}");
    }
    assert_eq!(gateways[owner].started(), 1);
    let sent: u64 = gateways.iter().map(|g| g.forwarded("answered")).sum();
    assert_eq!(sent, u64::from(owner != 0));
    for gateway in gateways {
        gateway.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn events_arrive_as_they_are_sent() {
    let group = Group::new(2).await;
    let gateway = group.start(0).await;
    let files = group.ca.write(&gateway.dir.path().join("stub"));
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Raa-Verdict: done\r\nX-Internal: 1\r\n\
                Mcp-Session-Id: s\r\nConnection: close\r\n\r\n";
    let script = vec![
        (0, format!("{head}data: first\n\n")),
        (1500, "data: second\n\n".to_string()),
    ];
    let stub = Stub::start(
        SocketAddr::new(address(1), group.port),
        Some(&files),
        script,
    )
    .await;
    let mut stream = TcpStream::connect(gateway.addr).await.unwrap();
    let body = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }).to_string();
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer {}\r\n\
         Cookie: private=1\r\nX-Raa-Client-Address: 192.0.2.8\r\nMcp-Session-Id: {}\r\nMcp-Extra: kept\r\nX-Forwarded-For: 192.0.2.9\r\n\
         Content-Length: {}\r\n\r\n{body}",
        group.alice,
        group.handle(1, "alice"),
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut got = String::new();
    let mut chunk = [0; 1024];
    let started = std::time::Instant::now();
    while !got.contains("data: first") {
        let n = stream.read(&mut chunk).await.unwrap();
        assert_ne!(n, 0, "{got}");
        got += std::str::from_utf8(&chunk[..n]).unwrap();
    }
    assert!(started.elapsed() < Duration::from_millis(1200));
    assert!(!got.contains("second"));
    stream.read_to_string(&mut got).await.unwrap();
    assert!(got.contains("data: second"), "{got}");
    let got = got.to_ascii_lowercase();
    assert!(
        got.contains("mcp-session-id: s\r\n")
            && !got.contains("x-internal")
            && !got.contains("x-raa")
    );

    // The peer gets the body as it came, and of the headers only what it needs.
    let sent = stub.got().remove(0);
    let (head, sent_body) = sent.split_once("\r\n\r\n").unwrap();
    assert_eq!(sent_body, body);
    assert!(head.starts_with("POST /peer/v1/mcp HTTP/1.1\r\n"));
    let head = head.to_ascii_lowercase();
    for expected in ["mcp-extra: kept", "x-raa-client-address: 127.0.0.1"] {
        assert!(head.contains(expected), "{head}");
    }
    assert!(!head.contains("cookie") && !head.contains("192.0.2."));
    stub.stop().await;
    gateway.stop().await;
}

/// The access tokens of an identity provider.
struct Idp {
    issuer: String,
    key: p256::SecretKey,
}

impl Idp {
    async fn start() -> Self {
        use axum::routing::get;
        use base64::Engine;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let key = p256::SecretKey::from_slice(&[7; 32]).unwrap();
        let point = key.public_key().to_sec1_bytes();
        let text = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let keys = json!({ "keys": [{ "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
            "kid": "k", "x": text(&point[1..33]), "y": text(&point[33..65]) }] })
        .to_string();
        let app = axum::Router::new().route("/keys", get(|| async { keys }));
        tokio::spawn(async move { axum::serve(listener, app).await });
        Self { issuer, key }
    }

    /// As configured on a gateway that knows `users`.
    fn oidc(&self, users: &[&str]) -> Oidc {
        self.oidc_blocking(users, &[])
    }

    fn oidc_blocking(&self, users: &[&str], blocked: &[&str]) -> Oidc {
        Oidc::new(vec![self.settings(users, blocked)]).unwrap()
    }

    fn settings(&self, users: &[&str], blocked: &[&str]) -> IssuerSettings {
        let user = |name: &&str| UserSettings {
            subject: name.to_string(),
            profile: name.to_string(),
            server: None,
            blocked: blocked.contains(name),
        };
        IssuerSettings {
            name: "idp".into(),
            issuer: self.issuer.clone(),
            audiences: vec!["mcp".into()],
            sole_audience: false,
            required_scopes: Vec::new(),
            jwks_url: Some(format!("{}/keys", self.issuer)),
            unlock_store: false,
            resource: None,
            advertised_scopes: Vec::new(),
            users: users.iter().map(user).collect(),
            rules: Vec::new(),
        }
    }

    fn token(&self, subject: &str) -> String {
        self.token_for(subject, "mcp", "")
    }

    fn token_for(&self, subject: &str, audience: &str, scope: &str) -> String {
        use p256::pkcs8::EncodePrivateKey;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let claims = json!({ "iss": self.issuer, "sub": subject, "aud": audience, "iat": now,
            "scope": scope, "exp": now + 900 });
        let header = jsonwebtoken::Header {
            kid: Some("k".into()),
            ..jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256)
        };
        let der = self.key.to_pkcs8_der().unwrap();
        let key = jsonwebtoken::EncodingKey::from_ec_der(der.as_bytes());
        jsonwebtoken::encode(&header, &claims, &key).unwrap()
    }
}

/// A user who was just added, while only one of the gateways knows it.
#[tokio::test(flavor = "multi_thread")]
async fn a_user_whom_only_a_peer_knows_is_sent_there() {
    let (group, idp) = (Group::new(2).await, Idp::start().await);
    let start = async |n, users: &[&str]| {
        let oidc = idp.oidc(users);
        group
            .start_with(
                n,
                Options {
                    oidc,
                    ..Options::default()
                },
            )
            .await
    };
    let (old, new) = (
        start(0, &["alice"]).await,
        start(1, &["alice", "zoe"]).await,
    );
    let zoe = idp.token("zoe");
    let opened = old.ask("POST", &zoe, None, Some(&initialize())).await;
    assert_eq!(opened.status, 200, "{}", opened.body);
    assert_eq!((old.started(), new.started()), (0, 1));
    let session = opened.session();
    let wait = call("fake_wait", json!({ "ms": 1 }));
    let called = old.ask("POST", &zoe, Some(session), Some(&wait)).await;
    assert_eq!(called.status, 200);
    let stolen = old
        .ask("POST", &idp.token("alice"), Some(session), Some(&wait))
        .await;
    assert_eq!(stolen.status, 404);

    // Whom nobody knows is refused, for a session of this gateway too.
    let eve = idp.token("eve");
    let own = group.handle(0, "alice");
    for session in [None, Some(own.as_str())] {
        let refused = old.ask("POST", &eve, session, Some(&initialize())).await;
        assert_eq!(refused.status, 403);
        assert!(refused.body.contains("subject 'eve'"), "{}", refused.body);
    }
    for gateway in [old, new] {
        gateway.stop().await;
    }
}
/// One who is blocked where they ask, or where a peer sends them on, does not get in through a gateway that has not
/// heard of it yet.
#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_user_is_not_sent_on() {
    let (group, idp) = (Group::new(2).await, Idp::start().await);
    let start = async |n, blocked: &[&str]| {
        let options = Options {
            oidc: idp.oidc_blocking(&["alice", "zoe"], blocked),
            ..Options::default()
        };
        group.start_with(n, options).await
    };
    let (old, new) = (start(0, &[]).await, start(1, &["zoe"]).await);
    let zoe = idp.token("zoe");
    let opened = old
        .ask_as_peer("POST", &zoe, None, Some(&initialize()))
        .await;
    let session = opened.session();
    let wait = call("fake_wait", json!({ "ms": 1 }));

    for refused in [
        new.ask("POST", &zoe, None, Some(&initialize())).await,
        new.ask("POST", &zoe, Some(session), Some(&wait)).await,
        new.ask("DELETE", &zoe, Some(session), None).await,
    ] {
        assert_eq!(refused.status, 403);
        assert!(refused.body.contains("blocked"), "{}", refused.body);
    }
    assert!(new.forwards.counts().iter().all(|(_, count)| *count == 0));
    assert_eq!((old.started(), old.calls().len()), (1, 0));

    // It is the answer, and no reason to ask another one.
    let refused = new
        .ask_as_peer("POST", &zoe, None, Some(&initialize()))
        .await;
    assert_eq!(refused.status, 403);
    assert_eq!(refused.header(VERDICT_HEADER), Some(DONE));
    assert!(refused.body.contains("blocked"), "{}", refused.body);
    let expected = ("oidc:idp:zoe".to_string(), "blocked_subject".to_string());
    let written = new.refused();
    assert!(!written.is_empty() && written.iter().all(|line| *line == expected));
    for gateway in [old, new] {
        gateway.stop().await;
    }
}

/// Any gateway answers a request for the sync itself, and none takes one from a peer.
#[tokio::test(flavor = "multi_thread")]
async fn requests_for_the_sync_are_not_sent_on() {
    let (group, idp) = (Group::new(2).await, Idp::start().await);
    let start = async |n, users: &[&str]| {
        let sync = SyncSettings {
            issuer: idp.issuer.clone(),
            audiences: vec!["sync".into()],
            required_scopes: vec!["passless_sync".into()],
            jwks_url: Some(format!("{}/keys", idp.issuer)),
            users_of: "idp".into(),
        };
        let options = Options {
            oidc: idp.oidc(users).with_sync(sync).unwrap(),
            ..Options::default()
        };
        group.start_with(n, options).await
    };
    let (old, new) = (
        start(0, &["alice"]).await,
        start(1, &["alice", "zoe"]).await,
    );
    let path = "/sync/v1/passkeys/AQEBAQEBAQE";
    let body = json!({ "v": 1, "rp": "site.example", "key": "k", "sealed": "c2VhbGVk" });
    let authorization = |user| {
        let token = idp.token_for(user, "sync", "passless_sync");
        format!("Authorization: Bearer {token}")
    };
    let put = async |gateway: &Gateway, user| {
        let stream = TcpStream::connect(gateway.addr).await.unwrap();
        exchange(stream, "PUT", path, &[authorization(user)], Some(&body))
            .await
            .unwrap()
    };
    for gateway in [&old, &new, &old] {
        let stored = put(gateway, "alice").await;
        assert_eq!(stored.status, 200, "{}", stored.body);
    }
    // Known to the other one only.
    assert_eq!(put(&old, "zoe").await.status, 403);
    assert_eq!(put(&new, "zoe").await.status, 200);
    for gateway in [&old, &new] {
        assert!(gateway.forwards.counts().iter().all(|(_, n)| *n == 0));
        let peer = tls_client(&gateway.files, true);
        let headers = [authorization("alice"), format!("{CLIENT_HEADER}: {CLIENT}")];
        let asked = gateway.over_tls(&peer, "PUT", path, &headers, Some(&body));
        assert_eq!(asked.await.unwrap().status, 404);
    }
    for gateway in [old, new] {
        gateway.stop().await;
    }
}

/// Whoever refuses a token, the client learns the same: where to get one, unless a new one would not help.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_client_learns_from_any_gateway_where_to_sign_in() {
    let (group, idp) = (Group::new(2).await, Idp::start().await);
    let start = async |n, change: fn(&mut IssuerSettings)| {
        let mut settings = idp.settings(&USERS, &[]);
        settings.resource = Some("https://raa.example/mcp".into());
        settings.advertised_scopes = vec!["raa".into()];
        change(&mut settings);
        let options = Options {
            oidc: Oidc::new(vec![settings]).unwrap(),
            ..Options::default()
        };
        group.start_with(n, options).await
    };
    let gateway = start(0, |_| {}).await;
    let user = group.user_of(1, &USERS).await;
    let place = "resource_metadata=\"https://raa.example/.well-known/oauth-protected-resource/mcp\", \
                 scope=\"raa\"";
    let open = initialize();

    // While the settings change, a peer may refuse what this gateway accepts, or a user whom it does not know.
    let scope: fn(&mut IssuerSettings) = |settings| settings.required_scopes = vec!["raa".into()];
    let audience: fn(&mut IssuerSettings) = |settings| settings.audiences = vec!["new".into()];
    for (change, status, error) in [
        (scope, 403, "insufficient_scope"),
        (audience, 401, "invalid_token"),
    ] {
        let peer = start(1, change).await;
        for name in [user, "eve"] {
            let holder = Principal {
                credential: Credential::Oidc {
                    unlock_store: false,
                },
                ..principal(&format!("oidc:idp:{name}"))
            };
            let handle = handles(address(1)).issue(&holder).text;
            for session in [None, Some(handle.as_str())] {
                let answered = gateway.forwarded("answered");
                let token = idp.token(name);
                let refused = gateway.ask("POST", &token, session, Some(&open)).await;
                assert_eq!(refused.status, status, "{name}: {}", refused.body);
                let expected = format!("Bearer error=\"{error}\", {place}");
                assert_eq!(refused.header("www-authenticate"), Some(&*expected));
                assert_eq!(gateway.forwarded("answered"), answered + 1, "{name}");
            }
        }
        assert_eq!(gateway.refused(), [], "refused by the peer");
        peer.stop().await;
    }

    // Whom no gateway knows would come back with the same token, so there is no challenge.
    let peer = start(1, |_| {}).await;
    let refused = gateway
        .ask("POST", &idp.token("eve"), None, Some(&open))
        .await;
    assert_eq!(refused.status, 403);
    assert!(refused.body.contains("subject 'eve'"), "{}", refused.body);
    assert_eq!(refused.header("www-authenticate"), None);
    assert_eq!(gateway.forwarded("refused"), 1);
    // Without a token no other gateway is asked.
    let refused = gateway.ask_as_client("DELETE", "/mcp", &[]).await;
    assert_eq!(refused.status, 401);
    let expected = format!("Bearer {place}");
    assert_eq!(refused.header("www-authenticate"), Some(&*expected));
    for gateway in [gateway, peer] {
        assert_eq!(gateway.started(), 0);
        gateway.stop().await;
    }
}

/// Of the requests between gateways each user has a share, on both sides of the hop.
#[tokio::test(flavor = "multi_thread")]
async fn a_user_with_many_calls_does_not_keep_others_out() {
    let group = Group::new(2).await;
    let gateway = group.start(0).await;
    let files = group.ca.write(&gateway.dir.path().join("stub"));
    let done = http("202 Accepted", Some("done"), "");
    let at = SocketAddr::new(address(1), group.port);
    let stub = Stub::start(at, Some(&files), vec![(3000, done)]).await;
    let list = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" });
    let statuses = async |asked: Vec<tokio::task::JoinHandle<Reply>>| {
        let mut statuses = Vec::new();
        for answer in asked {
            statuses.push(answer.await.unwrap().status);
        }
        statuses.sort();
        statuses
    };
    // With 4 sessions a user has 32 of the 256.
    let gateway = Arc::new(gateway);
    let ask = |token: &str, handle: String| {
        let (gateway, token, list) = (gateway.clone(), token.to_string(), list.clone());
        tokio::spawn(async move {
            gateway
                .ask("POST", &token, Some(&handle), Some(&list))
                .await
        })
    };
    let mut asked: Vec<_> = (0..40)
        .map(|_| ask(&group.alice, group.handle(1, "alice")))
        .collect();
    tokio::time::sleep(Duration::from_millis(1000)).await;
    asked.push(ask(&group.bob, group.handle(1, "bob")));
    let expected: Vec<u16> = [[202; 33].as_slice(), &[503; 8]].concat();
    assert_eq!(statuses(asked).await, expected);
    // Refused before they are sent on.
    assert_eq!(gateway.forwarded("busy"), 0);
    stub.stop().await;

    // As the owner, for what a peer sends on.
    let opened = gateway
        .ask_as_peer("POST", &group.alice, None, Some(&initialize()))
        .await;
    let session = opened.session().to_string();
    let wait = call("fake_wait", json!({ "ms": 100 }));
    let asked: Vec<_> = (0..40)
        .map(|_| {
            let (gateway, session) = (gateway.clone(), session.clone());
            let (alice, wait) = (group.alice.clone(), wait.clone());
            tokio::spawn(async move {
                gateway
                    .ask_as_peer("POST", &alice, Some(&session), Some(&wait))
                    .await
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let bob = gateway
        .ask_as_peer("POST", &group.bob, None, Some(&initialize()))
        .await;
    assert_eq!(bob.status, 200);
    let statuses = statuses(asked).await;
    assert_eq!(statuses.last(), Some(&503));
    assert!(statuses.iter().filter(|status| **status == 200).count() >= 32);
    Arc::into_inner(gateway).unwrap().stop().await;
}

const USERS: [&str; 16] = [
    "u0", "u1", "u2", "u3", "u4", "u5", "u6", "u7", "u8", "u9", "u10", "u11", "u12", "u13", "u14",
    "u15",
];

fn http(status: &str, verdict: Option<&str>, body: &str) -> String {
    let verdict = verdict.map(|verdict| format!("X-Raa-Verdict: {verdict}\r\n"));
    format!(
        "HTTP/1.1 {status}\r\n{}Content-Length: {}\r\n\r\n{body}",
        verdict.unwrap_or_default(),
        body.len()
    )
}

/// The whole table: what the user's gateway says to a request for a new session, and what the client gets.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_session_goes_on_only_to_who_may_take_it() {
    let (group, idp) = (Group::new(2).await, Idp::start().await);
    let options = Options {
        oidc: idp.oidc(&USERS),
        max_sessions: Some(100),
        ..Options::default()
    };
    let gateway = group.start_with(0, options).await;
    let files = group.ca.write(&gateway.dir.path().join("stub"));
    let user = group.user_of(1, &USERS).await;
    let token = idp.token(user);
    let at = SocketAddr::new(address(1), group.port);
    let refusal = |verdict| vec![(0, http("503 Service Unavailable", Some(verdict), "no"))];
    let unknown = "the result is unknown";
    for (what, script, status, expected) in [
        ("draining", refusal("draining"), 200, "serverInfo"),
        ("pod_full", refusal("pod_full"), 200, "serverInfo"),
        ("unknown_user", refusal("unknown_user"), 200, "serverInfo"),
        ("overloaded", refusal("overloaded"), 200, "serverInfo"),
        ("busy", refusal("busy"), 503, "of this user"),
        (
            "user_limit",
            refusal("user_limit"),
            429,
            "too many sessions",
        ),
        ("start_limit", refusal("start_limit"), 429, "new sessions"),
        (
            "start_limit_failed",
            refusal("start_limit_failed"),
            503,
            "could not be started",
        ),
        (
            "store_closed",
            refusal("store_closed"),
            502,
            "passkey store",
        ),
        ("not_started", refusal("not_started"), 502, "cannot start"),
        // Not something that this version knows, so perhaps it began.
        ("a new verdict", refusal("later"), 200, unknown),
        (
            "no verdict",
            vec![(0, http("404 Not Found", None, "no"))],
            200,
            unknown,
        ),
        ("nothing", Vec::new(), 200, unknown),
        (
            "half an answer",
            vec![(0, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhalf".into())],
            200,
            unknown,
        ),
        (
            "done",
            vec![(0, http("418 I'm a teapot", Some("done"), "tea"))],
            418,
            "tea",
        ),
    ] {
        let started = gateway.started();
        let refused = gateway.forwarded("refused");
        let said_no = script
            .first()
            .is_some_and(|(_, answer)| answer.contains("503") && what != "a new verdict");
        let stub = Stub::start(at, Some(&files), script).await;
        let answer = gateway.ask("POST", &token, None, Some(&initialize())).await;
        assert_eq!(answer.status, status, "{what}: {}", answer.body);
        assert!(answer.body.contains(expected), "{what}: {}", answer.body);
        assert!(!answer.head.to_ascii_lowercase().contains("x-raa"));
        assert_eq!(stub.got().len(), 1, "{what}: asked once");
        let here = usize::from(expected == "serverInfo");
        assert_eq!(gateway.started() - started, here, "{what}");
        let refused = gateway.forwarded("refused") - refused;
        assert_eq!(refused, u64::from(said_no), "{what}");
        if expected == unknown {
            let error: Value = serde_json::from_str(&answer.body).unwrap();
            assert_eq!(error["error"]["code"], -32603);
            assert_eq!(error["id"], 1);
        }
        stub.stop().await;
    }
    let audit = gateway.audit();
    let lines = audit
        .iter()
        .filter(|line| line["outcome"] == "result_unknown");
    assert_eq!(lines.count(), 4);
    gateway.stop().await;
}

/// The owner of a session has it alone: whatever it says, nobody else is asked, and nothing is sent twice.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_is_sent_once_whatever_becomes_of_it() {
    let group = Group::new(3).await;
    let (gateway, third) = (group.start(0).await, group.start(2).await);
    let files = group.ca.write(&gateway.dir.path().join("stub"));
    let at = SocketAddr::new(address(1), group.port);
    let handle = group.handle(1, "alice");
    let click = call("browser_click", json!({ "ref": "secret-ref" }));
    let list = json!({ "jsonrpc": "2.0", "id": "a", "method": "tools/list" });
    let note = json!({ "jsonrpc": "2.0", "method": "notifications/cancelled" });
    let refusal = |verdict| vec![(0, http("404 Not Found", Some(verdict), "no"))];
    let large = http("200 OK", Some("done"), &"x".repeat((64 << 20) + 1));
    for (what, method, body, script, status, expected) in [
        (
            "call",
            "POST",
            Some(&click),
            Vec::new(),
            200,
            "\"isError\":true",
        ),
        ("request", "POST", Some(&list), Vec::new(), 200, "-32603"),
        (
            "notification",
            "POST",
            Some(&note),
            Vec::new(),
            502,
            "unknown",
        ),
        ("end", "DELETE", None, Vec::new(), 502, "unknown"),
        (
            "too large",
            "POST",
            Some(&click),
            vec![(0, large)],
            200,
            "size limit",
        ),
        (
            "lost",
            "POST",
            Some(&click),
            refusal("unknown_session"),
            404,
            "unknown session",
        ),
        (
            "ended",
            "POST",
            Some(&click),
            refusal("session_ended"),
            404,
            "session ended",
        ),
        (
            "unknown user",
            "POST",
            Some(&click),
            refusal("unknown_user"),
            403,
            "no Passless",
        ),
        (
            "busy",
            "POST",
            Some(&click),
            refusal("busy"),
            503,
            "of this user",
        ),
        (
            "overloaded",
            "POST",
            Some(&click),
            refusal("overloaded"),
            503,
            "on this gateway",
        ),
        (
            "draining",
            "POST",
            Some(&click),
            refusal("draining"),
            503,
            "stopping",
        ),
    ] {
        let stub = Stub::start(at, Some(&files), script).await;
        let answer = gateway.ask(method, &group.alice, Some(&handle), body).await;
        assert_eq!(answer.status, status, "{what}: {}", answer.body);
        assert!(answer.body.contains(expected), "{what}: {}", answer.body);
        assert_eq!(stub.got().len(), 1, "{what}");
        if status == 200 {
            let answer: Value = serde_json::from_str(&answer.body).unwrap();
            assert_eq!(answer["id"], body.unwrap()["id"], "{what}");
        }
        stub.stop().await;
    }
    assert_eq!((gateway.started(), third.started()), (0, 0));
    let audit = gateway.audit();
    let outcomes: Vec<_> = audit.iter().map(|line| &line["outcome"]).collect();
    assert_eq!(
        outcomes,
        [
            "result_unknown",
            "result_unknown",
            "result_unknown",
            "result_unknown",
            "response_too_large",
            "unassigned_subject"
        ]
    );
    assert_eq!(audit[0]["tool"], "browser_click");
    assert_eq!(audit[0]["token_id"], "alice");
    assert!(!handle.is_empty() && !format!("{audit:?}").contains(&handle));
    assert!(!format!("{audit:?}").contains("secret-ref"));
    for gateway in [gateway, third] {
        gateway.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_that_breaks_off_ends_with_an_answer() {
    let group = Group::new(2).await;
    let gateway = group.start(0).await;
    let files = group.ca.write(&gateway.dir.path().join("stub"));
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Raa-Verdict: done\r\n\
                Content-Length: 1000\r\n\r\n";
    let script = vec![
        (
            0,
            format!("{head}data: {{\"progress\":1}}\n\ndata: {{\"pro"),
        ),
        (300, "gress\":2}\n\ndata: cut o".to_string()),
        (300, "ff in the middle".to_string()),
    ];
    let stub = Stub::start(
        SocketAddr::new(address(1), group.port),
        Some(&files),
        script,
    )
    .await;
    let click = call("browser_click", json!({ "ref": "e1" }));
    let handle = group.handle(1, "alice");
    let answer = gateway
        .ask("POST", &group.alice, Some(&handle), Some(&click))
        .await;
    assert_eq!(answer.status, 200);
    let events: Vec<Value> = answer
        .body
        .lines()
        .filter_map(|line| line.split_once("data: "))
        .map(|(_, data)| serde_json::from_str(data).unwrap())
        .collect();
    assert_eq!(events.len(), 3, "{}", answer.body);
    assert_eq!(events[0], json!({ "progress": 1 }));
    assert_eq!(events[1], json!({ "progress": 2 }));
    assert_eq!(events[2]["id"], 2);
    assert_eq!(events[2]["result"]["isError"], true);
    stub.stop().await;
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_that_dies_leaves_the_result_unknown() {
    let group = Group::new(3).await;
    let mut gateways = group.start_all().await;
    let session = gateways[0].open().await;
    let owner = gateways.iter().position(|g| g.started() == 1).unwrap();
    let dying = gateways.remove(owner);
    let wait = call("fake_wait", json!({ "ms": 60_000 }));
    let asked = std::time::Instant::now();
    let (answer, ()) = tokio::join!(
        gateways[0].ask("POST", &group.alice, Some(&session), Some(&wait)),
        async {
            while dying.calls().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // With all its connections.
            dying.task.abort();
        }
    );
    assert!(asked.elapsed() < Duration::from_secs(20));
    assert_eq!(answer.status, 200);
    let result: Value = serde_json::from_str(&answer.body).unwrap();
    assert_eq!(result["result"]["isError"], true, "{result}");
    assert_eq!(dying.calls().len(), 1);

    // Now it is known that the session is gone, and the next gateway takes the user.
    let list = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" });
    let gone = gateways[1]
        .ask("POST", &group.alice, Some(&session), Some(&list))
        .await;
    assert_eq!(gone.status, 404);
    let again = gateways[1].open().await;
    let live = gateways[0]
        .ask("POST", &group.alice, Some(&again), Some(&list))
        .await;
    assert_eq!(live.status, 200);
    for gateway in gateways {
        gateway.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_gateway_passes_its_users_on() {
    let group = Group::new(2).await;
    let start = async |n| {
        let options = Options {
            max_sessions: Some(1),
            ..Options::default()
        };
        group.start_with(n, options).await
    };
    let gateways = [start(0).await, start(1).await];
    // Whichever is the user's, one of these requests starts at the other one.
    let sessions = [gateways[0].open().await, gateways[1].open().await];
    assert_eq!(gateways.each_ref().map(Gateway::started), [1, 1]);
    let list = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" });
    for gateway in &gateways {
        for session in &sessions {
            let live = gateway
                .ask("POST", &group.alice, Some(session), Some(&list))
                .await;
            assert_eq!(live.status, 200);
        }
        let full = gateway
            .ask("POST", &group.bob, None, Some(&initialize()))
            .await;
        assert_eq!(full.status, 503);
        assert_eq!(full.body, "too many sessions on this gateway");
    }
    for gateway in gateways {
        gateway.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn whom_nobody_knows_is_asked_for_once() {
    let (group, idp) = (Group::new(3).await, Idp::start().await);
    let start = async |n, users: &[&str]| {
        let oidc = idp.oidc(users);
        group
            .start_with(
                n,
                Options {
                    oidc,
                    ..Options::default()
                },
            )
            .await
    };
    let gateways = [
        start(0, &["alice"]).await,
        start(1, &["alice"]).await,
        start(2, &["alice", "zoe"]).await,
    ];
    let eve = idp.token("eve");
    for _ in 0..3 {
        let refused = gateways[0]
            .ask("POST", &eve, None, Some(&initialize()))
            .await;
        assert_eq!(refused.status, 403);
        assert!(refused.body.contains("subject 'eve'"), "{}", refused.body);
        assert_eq!(gateways[0].forwarded("refused"), 2);
        assert_eq!(gateways[0].forwarded("answered"), 0);
    }
    // Written down where the client asked.
    let eve = ("oidc:idp:eve".to_string(), "unassigned_subject".to_string());
    let refused = vec![eve; 3];
    assert_eq!(
        gateways.each_ref().map(Gateway::refused),
        [refused.clone(), vec![], vec![]]
    );
    // Wherever the one that knows a user is in their order.
    let zoe = idp.token("zoe");
    for gateway in &gateways {
        let opened = gateway.ask("POST", &zoe, None, Some(&initialize())).await;
        assert_eq!(opened.status, 200, "{}", opened.body);
    }
    assert_eq!(gateways.each_ref().map(Gateway::started), [0, 0, 3]);
    // Who is served was not refused.
    assert_eq!(
        gateways.each_ref().map(Gateway::refused),
        [refused, vec![], vec![]]
    );
    for gateway in gateways {
        gateway.stop().await;
    }
}

/// In TLS 1.3 this gateway has sent its request by the time that it is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_refuses_the_certificate_has_not_begun() {
    let group = Group::new(2).await;
    let options = Options {
        signed_by: Some(Ca::new()),
        ..Options::default()
    };
    let (refused, other) = (group.start_with(0, options).await, group.start(1).await);
    let click = call("browser_click", json!({ "ref": "e1" }));
    let handle = group.handle(1, "alice");
    for _ in 0..5 {
        let gone = refused
            .ask("POST", &group.alice, Some(&handle), Some(&click))
            .await;
        assert_eq!((gone.status, gone.body.as_str()), (404, "unknown session"));
        refused.open().await;
    }
    assert_eq!((refused.started(), other.started()), (5, 0));
    assert_eq!(refused.forwarded("lost"), 0);
    for gateway in [refused, other] {
        gateway.stop().await;
    }
}

/// The other way round: this gateway knows a new user, whose first gateway does not yet.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_user_is_served_where_they_are_known() {
    let (group, idp) = (Group::new(2).await, Idp::start().await);
    let zoe = group.user_of(1, &USERS).await;
    let start = async |n, users: &[&str]| {
        let oidc = idp.oidc(users);
        let options = Options {
            oidc,
            ..Options::default()
        };
        group.start_with(n, options).await
    };
    let (new, old) = (start(0, &USERS).await, start(1, &["alice"]).await);
    let zoe = idp.token(zoe);
    let opened = new.ask("POST", &zoe, None, Some(&initialize())).await;
    assert_eq!(opened.status, 200, "{}", opened.body);
    assert_eq!((new.started(), old.started()), (1, 0));
    assert_eq!(new.forwarded("refused"), 1);
    let click = call("browser_click", json!({ "ref": "e1" }));
    let clicked = new
        .ask("POST", &zoe, Some(opened.session()), Some(&click))
        .await;
    assert_eq!(clicked.status, 200);
    for gateway in [new, old] {
        gateway.stop().await;
    }
}

/// The text of all requests that are being answered has a limit, for a user and for all.
#[tokio::test(flavor = "multi_thread")]
async fn large_requests_do_not_use_up_the_memory() {
    let group = Group::new(2).await;
    let (gateway, owner) = (group.start(0).await, group.start(1).await);
    let direct = owner
        .ask_as_peer("POST", &group.alice, None, Some(&initialize()))
        .await;
    let session = direct.session().to_string();
    // Answered when the test has seen who is refused.
    let seen = owner.dir.path().join("seen");
    let large = call(
        "fake_wait",
        json!({ "ms": 30_000, "until": seen, "text": "x".repeat(3_000_000) }),
    );
    let refused = AtomicU32::new(0);
    let refusals = async |expected: u32| {
        for _ in 0..400 {
            if refused.load(Ordering::SeqCst) == expected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let small = call("fake_wait", json!({ "ms": 1 }));
    // Until it has ended, the others wait, and need their memory.
    let hold = call("fake_wait", json!({ "ms": 30_000, "until": seen }));
    let held = async |before: usize| {
        while owner.calls().len() == before {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let bob = owner
        .ask_as_peer("POST", &group.bob, None, Some(&initialize()))
        .await;
    // Directly, and through the other gateway.
    for asked in [&owner, &gateway] {
        let way = asked.addr;
        let ask = async |token: &str, session: &str, body: &Value| {
            let answer = asked.ask("POST", token, Some(session), Some(body)).await;
            refused.fetch_add(u32::from(answer.status == 503), Ordering::SeqCst);
            answer
        };
        let before = owner.calls().len();
        let first = ask(&group.alice, &session, &hold);
        let many = async {
            held(before).await;
            tokio::join!(
                ask(&group.alice, &session, &large),
                ask(&group.alice, &session, &large),
                ask(&group.alice, &session, &large),
                ask(&group.alice, &session, &large),
            )
        };
        let other = async {
            refusals(2).await;
            let answer = ask(&group.bob, bob.session(), &small).await;
            std::fs::write(&seen, "").unwrap();
            answer
        };
        let (first, (a, b, c, d), other) = tokio::join!(first, many, other);
        assert_eq!(first.status, 200, "{way}: {}", first.body);
        assert_eq!(other.status, 200, "{way}: {}", other.body);
        let mut statuses = [a, b, c, d].map(|answer| {
            assert!(
                answer.status == 200 || answer.body.contains("of this user at once"),
                "{way}: {}",
                answer.body
            );
            answer.status
        });
        statuses.sort();
        assert_eq!(statuses, [200, 200, 503, 503], "{way}");
        // All of it is free again.
        let again = ask(&group.alice, &session, &large).await;
        assert_eq!(again.status, 200, "{way}: {}", again.body);
        std::fs::remove_file(&seen).unwrap();
        refused.store(0, Ordering::SeqCst);
    }
    // What is only announced takes nothing.
    let mut announced = Vec::new();
    for _ in 0..2 {
        let mut stream = TcpStream::connect(owner.addr).await.unwrap();
        let head = format!(
            "POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Length: 4000000\r\n\
             Authorization: Bearer {}\r\n\r\n",
            group.alice
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        announced.push(stream);
    }
    let medium = call(
        "fake_wait",
        json!({ "ms": 1, "text": "x".repeat(1_000_000) }),
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    let ask_medium = || owner.ask("POST", &group.alice, Some(&session), Some(&medium));
    assert_eq!(ask_medium().await.status, 200);
    // What has arrived does, until its sender goes away.
    for stream in &mut announced {
        stream.write_all(&[b' '; 3_900_000]).await.unwrap();
    }
    // Nothing shows when it is counted. Until then a request can take the room that one of them still needs: that
    // one is refused, and sent again.
    let mut busy = false;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let answer = ask_medium().await;
        busy = answer.status == 503;
        if busy {
            break;
        }
        assert_eq!(answer.status, 200, "{}", answer.body);
        for stream in &mut announced {
            if stream.try_read(&mut [0]).is_ok() {
                *stream = begin(owner.addr, &group.alice, 4_000_000, 3_900_000).await;
            }
        }
    }
    assert!(busy, "there is still room");
    drop(announced);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(ask_medium().await.status, 200);
    // A length that is not known before does not count as the largest one.
    let chunked = async |body: &Value| {
        let body = body.to_string();
        let mut stream = TcpStream::connect(owner.addr).await.unwrap();
        let head = format!(
            "POST /mcp HTTP/1.1\r\nHost: x\r\nConnection: close\r\nMcp-Session-Id: {session}\r\n\
             Authorization: Bearer {}\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n",
            group.alice,
            body.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        stream.write_all(b"0\r\n\r\n").await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        answer
    };
    let answers = tokio::join!(
        chunked(&small),
        chunked(&small),
        chunked(&small),
        chunked(&small)
    );
    for answer in <[String; 4]>::from(answers) {
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    }
    // It counts all the same: one of three has no room.
    let count = |status: u16| {
        refused.fetch_add(u32::from(status == 503), Ordering::SeqCst);
        status
    };
    let before = owner.calls().len();
    let first = owner.ask("POST", &group.alice, Some(&session), Some(&hold));
    let ask = async || {
        held(before).await;
        let answer = owner.ask("POST", &group.alice, Some(&session), Some(&large));
        count(answer.await.status)
    };
    let unknown = async {
        held(before).await;
        count(chunked(&large).await[9..12].parse().unwrap())
    };
    let all_seen = async {
        refusals(1).await;
        std::fs::write(&seen, "").unwrap();
    };
    let (_, one, two, three, ()) = tokio::join!(first, ask(), ask(), unknown, all_seen);
    let mut statuses = [one, two, three];
    statuses.sort();
    assert_eq!(statuses, [200, 200, 503]);
    for gateway in [gateway, owner] {
        gateway.stop().await;
    }
}

/// A refusal arrives, though it is certain before the request is there.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_request_gets_its_refusal() {
    async fn send(mut stream: impl AsyncRead + AsyncWrite + Unpin, path: &str) -> String {
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 3000000\r\n\
             Authorization: Bearer wrong\r\n{CLIENT_HEADER}: {CLIENT}\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        for _ in 0..2 {
            stream.write_all(&vec![b'x'; 1_500_000]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        answer
    }
    let gateway = Gateway::alone().await;
    let client = TcpStream::connect(gateway.addr).await.unwrap();
    let answer = send(client, "/mcp").await;
    assert!(answer.starts_with("HTTP/1.1 401 "), "{answer}");
    let peer = TcpStream::connect(gateway.peer_addr).await.unwrap();
    let peer = tls_client(&gateway.files, true)
        .connect(ServerName::try_from(NAME).unwrap(), peer)
        .await
        .unwrap();
    let answer = send(peer, PATH).await;
    assert!(answer.starts_with("HTTP/1.1 401 "), "{answer}");
    gateway.stop().await;
}

/// A client that goes away does not keep its request out of the audit and the counters.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_without_its_client_is_counted_once() {
    let group = Group::new(2).await;
    let (gateway, owner) = (group.start(0).await, group.start(1).await);
    let opened = owner
        .ask_as_peer("POST", &group.alice, None, Some(&initialize()))
        .await;
    let session = opened.session().to_string();
    let wait = call("fake_wait", json!({ "ms": 600 }));
    for (n, asked) in [&owner, &gateway].into_iter().enumerate() {
        let ask = asked.ask("POST", &group.alice, Some(&session), Some(&wait));
        let gone = tokio::time::timeout(Duration::from_millis(200), ask).await;
        assert!(gone.is_err(), "answered too early");
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let audit = owner.audit();
        let lines: Vec<_> = audit
            .iter()
            .filter(|line| line["event"] == "request")
            .collect();
        assert_eq!(lines.len(), n + 1, "{lines:?}");
        assert_eq!(lines[n]["outcome"], "ok");
        assert_eq!(gateway.forwarded("answered"), n as u64);
        assert_eq!(gateway.forwarded("lost"), 0);
    }
    for gateway in [gateway, owner] {
        gateway.stop().await;
    }
}

/// Whether this gateway is ready, which also needs a daemon ([`answer_as_daemon`]).
async fn is_ready(gateway: &Gateway) -> bool {
    let stream = TcpStream::connect(gateway.addr).await.unwrap();
    let answer = exchange(stream, "GET", "/readyz", &[], None).await.unwrap();
    assert!([200, 503].contains(&answer.status), "{}", answer.body);
    answer.status == 200
}

/// Hang up on whoever connects, which counts as an answer.
fn answer_as_daemon(gateway: &Gateway) {
    let socket = Socket::new(Domain::UNIX, Type::SEQPACKET, None).unwrap();
    let path = gateway.dir.path().join("admin.sock");
    socket.bind(&SockAddr::unix(path).unwrap()).unwrap();
    socket.listen(4).unwrap();
    std::thread::spawn(move || while socket.accept().is_ok() {});
}

/// Clients would lose the sessions of a gateway that this one cannot reach yet. Later it does not matter.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_gateway_is_ready_when_it_has_reached_the_others() {
    let group = Group::new(2).await;
    let options = |reach| Options {
        reach: Duration::from_secs(reach),
        ..Options::default()
    };
    let new = group.start_with(0, options(600)).await;
    answer_as_daemon(&new);
    // Longer than it takes to see the daemon.
    tokio::time::sleep(Duration::from_secs(7)).await;
    assert!(!is_ready(&new).await);
    // It serves all the same.
    new.open().await;
    let other = group.start(1).await;
    let becomes_ready = async |gateway: &Gateway| {
        let started = std::time::Instant::now();
        while !is_ready(gateway).await {
            assert!(started.elapsed() < Duration::from_secs(20), "never ready");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        started.elapsed()
    };
    becomes_ready(&new).await;
    other.stop().await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(is_ready(&new).await);
    new.stop().await;

    // One that is gone does not hold it up for ever.
    let alone = group.start_with(1, options(8)).await;
    answer_as_daemon(&alone);
    let took = becomes_ready(&alone).await;
    assert!(took > Duration::from_secs(6), "{took:?}");

    // One that refuses its certificate is not reached.
    let refused = Options {
        signed_by: Some(Ca::new()),
        ..options(8)
    };
    let refused = group.start_with(0, refused).await;
    answer_as_daemon(&refused);
    let took = becomes_ready(&refused).await;
    assert!(took > Duration::from_secs(6), "{took:?}");
    refused.stop().await;
    alone.stop().await;
}

/// A gateway that drains keeps its sessions while they are used, and new ones start elsewhere.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_that_drains_lets_its_sessions_finish() {
    let group = Group::new(2).await;
    let options = Options {
        drain: Some(drain(60_000, 4000)),
        ..Options::default()
    };
    let (mut stopping, other) = (group.start_with(0, options).await, group.start(1).await);
    let own = stopping.open_here(&group.alice).await;
    let theirs = other.open_here(&group.alice).await;
    let slow = call("fake_wait", json!({ "ms": 1200 }));
    let click = call("browser_click", json!({ "ref": "e1" }));

    let draining = "raa_gateway_draining_seconds";
    assert_eq!(stopping.metric(draining).await, Some(0));
    let shutdown = stopping.shutdown.take().unwrap();
    let (slow, ()) = tokio::join!(
        stopping.ask("POST", &group.alice, Some(&own), Some(&slow)),
        async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = shutdown.send(());
            tokio::time::sleep(Duration::from_millis(200)).await;
            for user in [&group.alice, &group.bob] {
                let opened = stopping.ask("POST", user, None, Some(&initialize())).await;
                assert_eq!(opened.status, 200, "{}", opened.body);
            }
            let asked = stopping
                .ask_as_peer("POST", &group.bob, None, Some(&initialize()))
                .await;
            assert_eq!(asked.status, 503);
            assert_eq!(asked.header("x-raa-verdict"), Some("draining"));
        }
    );
    assert_eq!(slow.status, 200, "{}", slow.body);
    assert_eq!((stopping.started(), other.started()), (1, 3));
    // Longer than a session may be idle, but it is used.
    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_millis(5500) {
        tokio::time::sleep(Duration::from_millis(500)).await;
        for (gateway, session) in [(&stopping, &own), (&other, &own), (&stopping, &theirs)] {
            let clicked = gateway
                .ask("POST", &group.alice, Some(session), Some(&click))
                .await;
            assert_eq!(clicked.status, 200, "{}", clicked.body);
        }
    }
    assert!(!stopping.task.is_finished());
    assert!(stopping.metric(draining).await > Some(1));
    assert_eq!(other.metric(draining).await, Some(0));
    // Now it is not.
    let stopped = tokio::time::timeout(Duration::from_secs(20), &mut stopping.task).await;
    stopped.expect("drained").unwrap().unwrap();
    assert_eq!(stopping.ends(), ["drained"]);
    let gone = other
        .ask("POST", &group.alice, Some(&own), Some(&click))
        .await;
    assert_eq!(gone.status, 404);
    other.stop().await;
}

/// Sessions that are in use when the time is up, or when it must stop at once, end at the same time.
#[tokio::test(flavor = "multi_thread")]
async fn what_is_left_after_draining_ends_together() {
    for at_once in [false, true] {
        let group = Group::new(1).await;
        let options = Options {
            drain: Some(drain(if at_once { 600_000 } else { 1000 }, 600_000)),
            ..Options::default()
        };
        let cut = options.cut.clone();
        let mut gateway = group.start_with(0, options).await;
        // A server that is busy does not notice the end of its input: each takes the whole grace of 2 s.
        let busy = call("fake_wait", json!({ "ms": 60_000 }));
        let mut sessions = Vec::new();
        for user in [&group.alice, &group.alice, &group.bob, &group.bob] {
            sessions.push((user, gateway.open_here(user).await));
        }
        let shutdown = gateway.shutdown.take().unwrap();
        let calls = async {
            let calls = sessions
                .iter()
                .map(|(user, session)| gateway.ask("POST", user, Some(session), Some(&busy)));
            let calls: [_; 4] = calls.collect::<Vec<_>>().try_into().ok().unwrap();
            let [a, b, c, d] = calls;
            let (a, b, c, d) = tokio::join!(a, b, c, d);
            [a, b, c, d]
        };
        let stop = async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let _ = shutdown.send(());
            tokio::time::sleep(Duration::from_millis(500)).await;
            if at_once {
                cut.notify_one();
            }
        };
        let started = std::time::Instant::now();
        let (answers, ()) = tokio::join!(calls, stop);
        for answer in answers {
            assert_eq!(answer.status, 200);
            assert!(answer.body.contains("the result is unknown"));
        }
        let stopped = tokio::time::timeout(Duration::from_secs(3), &mut gateway.task).await;
        stopped.expect("stopped").unwrap().unwrap();
        let took = started.elapsed();
        assert!(took < Duration::from_millis(7500), "{at_once}: {took:?}");
        assert_eq!(gateway.ends(), ["gateway_shutdown"; 4]);
    }
}

/// Without draining, what is nearly done may finish, and nothing else holds up the stop. A second signal does not
/// wait for that either.
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_without_draining_does_not_wait_for_long_calls() {
    let group = Group::new(1).await;
    let options = Options {
        connections: Some(Limits {
            last: Duration::from_secs(2),
            ..Limits::new(64)
        }),
        ..Options::default()
    };
    let mut gateway = group.start_with(0, options).await;
    let sessions = [gateway.open().await, gateway.open().await];
    // Has nothing to do, and ends as soon as the gateway ends the sessions.
    gateway.open().await;
    let shutdown = gateway.shutdown.take().unwrap();
    let ask = async |session: &str, ms: u64| {
        let wait = call("fake_wait", json!({ "ms": ms }));
        gateway
            .ask("POST", &group.alice, Some(session), Some(&wait))
            .await
            .body
    };
    let stop = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let _ = shutdown.send(());
        let stopping = std::time::Instant::now();
        while gateway.ends().is_empty() {
            assert!(stopping.elapsed() < Duration::from_secs(20), "none ends");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        stopping.elapsed()
    };
    let (short, long, left) =
        tokio::join!(ask(&sessions[0], 1200), ask(&sessions[1], 60_000), stop);
    // What is open then may finish.
    assert!(left > Duration::from_millis(1900), "{left:?}");
    assert!(!short.contains("isError"), "{short}");
    assert!(long.contains("the result is unknown"), "{long}");
    let stopped = tokio::time::timeout(Duration::from_secs(10), &mut gateway.task).await;
    stopped.expect("stopped").unwrap().unwrap();

    let options = Options {
        connections: Some(Limits {
            last: Duration::from_secs(60),
            ..Limits::new(64)
        }),
        ..Options::default()
    };
    let cut = options.cut.clone();
    let mut gateway = group.start_with(0, options).await;
    let session = gateway.open().await;
    let shutdown = gateway.shutdown.take().unwrap();
    let hang = call("fake_wait", json!({ "ms": 60_000 }));
    let (answer, ()) = tokio::join!(
        gateway.ask("POST", &group.alice, Some(&session), Some(&hang)),
        async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let _ = shutdown.send(());
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(gateway.ends(), Vec::<String>::new());
            cut.notify_one();
        }
    );
    assert!(answer.body.contains("the result is unknown"));
    let stopped = tokio::time::timeout(Duration::from_secs(10), &mut gateway.task).await;
    stopped.expect("stopped").unwrap().unwrap();
}

/// The session goes on at its owner, but this gateway will not have the answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_that_is_passed_on_has_an_unknown_result_when_the_time_is_up() {
    for at_once in [false, true] {
        let group = Group::new(2).await;
        let options = Options {
            drain: Some(drain(if at_once { 600_000 } else { 1000 }, 600_000)),
            ..Options::default()
        };
        let cut = options.cut.clone();
        let (mut stopping, owner) = (group.start_with(0, options).await, group.start(1).await);
        let session = owner.open_here(&group.alice).await;
        let shutdown = stopping.shutdown.take().unwrap();
        let hang = call("fake_wait", json!({ "ms": 60_000 }));
        let (answer, ()) = tokio::join!(
            stopping.ask("POST", &group.alice, Some(&session), Some(&hang)),
            async {
                while owner.calls().is_empty() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                let _ = shutdown.send(());
                tokio::time::sleep(Duration::from_millis(1000)).await;
                if at_once {
                    cut.notify_one();
                }
            }
        );
        assert_eq!(answer.status, 200);
        assert!(
            answer.body.contains("the result is unknown"),
            "{}",
            answer.body
        );
        let stopped = tokio::time::timeout(Duration::from_secs(10), &mut stopping.task).await;
        stopped.expect("stopped").unwrap().unwrap();
        assert_eq!(stopping.forwarded("lost"), 1);
        let audit = stopping.audit();
        let told = audit
            .iter()
            .filter(|line| line["outcome"] == "result_unknown");
        assert_eq!(told.count(), 1);
        assert_eq!(owner.ends(), Vec::<String>::new());
        owner.stop().await;
    }
}

/// A gateway that drains may be the last one with a user who was removed. That is no reason to ask them to wait.
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_user_is_refused_while_the_last_gateway_drains() {
    let (group, idp) = (Group::new(2).await, Idp::start().await);
    let old = Options {
        oidc: idp.oidc(&["alice", "zoe"]),
        drain: Some(drain(60_000, 60_000)),
        ..Options::default()
    };
    let new = Options {
        oidc: idp.oidc(&["alice"]),
        ..Options::default()
    };
    let (mut old, new) = (
        group.start_with(0, old).await,
        group.start_with(1, new).await,
    );
    let zoe = idp.token("zoe");
    let session = old.open_here(&zoe).await;
    let _ = old.shutdown.take().unwrap().send(());
    while old.metric("raa_gateway_draining_seconds").await == Some(0) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let refused = new.ask("POST", &zoe, None, Some(&initialize())).await;
    assert_eq!(refused.status, 403, "{}", refused.body);
    let expected = ("oidc:idp:zoe".to_string(), "unassigned_subject".to_string());
    assert_eq!(new.refused(), [expected]);
    let ended = new.ask("DELETE", &zoe, Some(&session), None).await;
    assert_eq!(ended.status, 204);
    let stopped = tokio::time::timeout(Duration::from_secs(10), &mut old.task).await;
    stopped.expect("drained").unwrap().unwrap();
    new.stop().await;
}

/// A gateway without sessions may still be passing on a call to another one's.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_that_is_passed_on_outlives_the_sessions() {
    let group = Group::new(2).await;
    let options = Options {
        drain: Some(drain(60_000, 60_000)),
        ..Options::default()
    };
    let (mut stopping, owner) = (group.start_with(0, options).await, group.start(1).await);
    let session = owner.open_here(&group.alice).await;
    let shutdown = stopping.shutdown.take().unwrap();
    let wait = call("fake_wait", json!({ "ms": 4000 }));
    let (answer, ()) = tokio::join!(
        stopping.ask("POST", &group.alice, Some(&session), Some(&wait)),
        async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let _ = shutdown.send(());
            // It has no session itself, but its process must not end yet.
            tokio::time::sleep(Duration::from_millis(3000)).await;
            assert!(!stopping.task.is_finished());
        }
    );
    assert_eq!(answer.status, 200, "{}", answer.body);
    let stopped = tokio::time::timeout(Duration::from_secs(3), &mut stopping.task).await;
    stopped.expect("stopped").unwrap().unwrap();
    owner.stop().await;
}

/// Calls whose clients have gone go on, but they do not keep the user out: not from other sessions, and above all
/// not from ending the one that hangs.
#[tokio::test(flavor = "multi_thread")]
async fn calls_that_were_given_up_do_not_shut_the_user_out() {
    let group = Group::new(2).await;
    let (gateway, owner) = (group.start(0).await, group.start(1).await);
    let stuck = owner.open_here(&group.alice).await;
    let other = owner.open_here(&group.alice).await;
    let hang = call("fake_wait", json!({ "ms": 120_000 }));
    let list = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" });
    let ask = async |method: &str, session: &str, body: Option<&Value>| {
        gateway
            .ask(method, &group.alice, Some(session), body)
            .await
            .status
    };
    let becomes = async |status: u16| {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while ask("POST", &other, Some(&list)).await != status {
            assert!(tokio::time::Instant::now() < deadline, "never {status}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    // More than a user may have on their way, which take each place that gets free, until there is none left; then
    // all clients go away.
    let give_up = async || {
        let mut asked = tokio::task::JoinSet::new();
        for _ in 0..40 {
            let headers = [
                format!("Authorization: Bearer {}", group.alice),
                format!("Mcp-Session-Id: {stuck}"),
            ];
            let (at, hang) = (gateway.addr, hang.clone());
            asked.spawn(async move {
                loop {
                    let stream = TcpStream::connect(at).await.unwrap();
                    let _ = exchange(stream, "POST", "/mcp", &headers, Some(&hang)).await;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            });
        }
        becomes(503).await;
        asked.shutdown().await;
    };
    give_up().await;
    becomes(200).await;
    assert!(gateway.forwarded("given_up") > 0);
    give_up().await;
    assert_eq!(ask("DELETE", &stuck, None).await, 204);
    becomes(200).await;
    assert_eq!(ask("POST", &stuck, Some(&list)).await, 404);
    for gateway in [gateway, owner] {
        gateway.stop().await;
    }
}

/// The memory for a call is free when the MCP server has it, or the other gateway: a browser that hangs does not keep
/// it.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_call_that_hangs_does_not_keep_the_memory() {
    let group = Group::new(2).await;
    let (gateway, owner) = (group.start(0).await, group.start(1).await);
    let hang = call(
        "fake_wait",
        json!({ "ms": 120_000, "text": "x".repeat(4_000_000) }),
    );
    for (asked, user) in [(&owner, &group.alice), (&gateway, &group.bob)] {
        let mut hanging = tokio::task::JoinSet::new();
        for _ in 0..3 {
            let session = owner.open_here(user).await;
            let headers = [
                format!("Authorization: Bearer {user}"),
                format!("Mcp-Session-Id: {session}"),
            ];
            let (at, hang) = (asked.addr, hang.clone());
            let started = owner.calls().len();
            hanging.spawn(async move {
                let stream = TcpStream::connect(at).await.unwrap();
                exchange(stream, "POST", "/mcp", &headers, Some(&hang)).await
            });
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            while owner.calls().len() == started {
                assert!(tokio::time::Instant::now() < deadline, "never called");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    for gateway in [gateway, owner] {
        gateway.stop().await;
    }
}

/// A call that has reached the MCP server may have been carried out when that ends. One that has not is lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_that_was_under_way_when_its_session_ended_has_an_unknown_result() {
    let group = Group::new(2).await;
    let (gateway, owner) = (group.start(0).await, group.start(1).await);
    let list = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" });
    let hang = call("fake_wait", json!({ "ms": 60_000 }));
    // Directly, and through the other gateway.
    for asked in [&owner, &gateway] {
        let opened = owner
            .ask_as_peer("POST", &group.alice, None, Some(&initialize()))
            .await;
        let session = opened.session();
        let ask = async |wait: u64, method: &str, body: Option<&Value>| {
            tokio::time::sleep(Duration::from_millis(wait)).await;
            asked.ask(method, &group.alice, Some(session), body).await
        };
        let (under_way, queued, ended) = tokio::join!(
            ask(0, "POST", Some(&hang)),
            ask(500, "POST", Some(&hang)),
            ask(1000, "DELETE", None)
        );
        assert_eq!(ended.status, 204);
        assert_eq!(under_way.status, 200, "{}", under_way.body);
        let result: Value = serde_json::from_str(&under_way.body).unwrap();
        assert_eq!(result["id"], hang["id"]);
        assert_eq!(result["result"]["isError"], true);
        assert!(under_way.body.contains("the result is unknown"));
        assert_eq!(queued.status, 404, "{}", queued.body);
        assert_eq!(ask(0, "POST", Some(&list)).await.status, 404);
    }
    for gateway in [gateway, owner] {
        gateway.stop().await;
    }
}

/// A gateway that does not answer may be the one that knows the user.
#[tokio::test(flavor = "multi_thread")]
async fn a_user_is_refused_only_when_all_gateways_have_answered() {
    let (group, idp) = (Group::new(3).await, Idp::start().await);
    let start = async |n, users: &[&str]| {
        let options = Options {
            oidc: idp.oidc(users),
            ..Options::default()
        };
        group.start_with(n, options).await
    };
    let gateway = start(0, &["alice"]).await;
    let other = start(1, &["alice"]).await;
    let zoe = idp.token("zoe");
    let open = initialize();
    let ask = || gateway.ask("POST", &zoe, None, Some(&open));
    // It is asked, and then left out for a while.
    for _ in 0..2 {
        let answer = ask().await;
        assert_eq!(answer.status, 503, "{}", answer.body);
        assert!(answer.body.contains("retry later"), "{}", answer.body);
    }
    assert_eq!(gateway.forwarded("not_sent"), 1);
    let last = start(2, &["alice", "zoe"]).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while ask().await.status != 200 {
        assert!(tokio::time::Instant::now() < deadline, "never asked again");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(last.started(), 1);
    for gateway in [gateway, other, last] {
        assert_eq!(gateway.refused(), []);
        gateway.stop().await;
    }
}

/// The owner stops in time, and its peer hears what became of the call.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_that_stops_does_not_wait_for_a_peers_call_for_ever() {
    let group = Group::new(2).await;
    let options = Options {
        connections: Some(Limits {
            last: Duration::from_secs(1),
            ..Limits::new(64)
        }),
        ..Options::default()
    };
    let (other, owner) = (group.start(0).await, group.start_with(1, options).await);
    let opened = owner
        .ask_as_peer("POST", &group.alice, None, Some(&initialize()))
        .await;
    let session = opened.session().to_string();
    let other = Arc::new(other);
    let calling = {
        let (other, alice) = (other.clone(), group.alice.clone());
        let wait = call("fake_wait", json!({ "ms": 30_000 }));
        tokio::spawn(async move { other.ask("POST", &alice, Some(&session), Some(&wait)).await })
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    let started = std::time::Instant::now();
    owner.stop().await;
    assert!(started.elapsed() < Duration::from_secs(15));
    let called = calling.await.unwrap();
    assert_eq!(called.status, 200);
    assert!(called.body.contains("the result is unknown"));
    // It did not just break off.
    assert_eq!(other.forwarded("answered"), 1);
    Arc::into_inner(other).unwrap().stop().await;
}

/// The session goes on at its owner, but this gateway will not have the answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_that_was_sent_on_has_an_unknown_result_when_the_gateway_stops() {
    let group = Group::new(2).await;
    let options = Options {
        connections: Some(Limits {
            last: Duration::from_secs(1),
            ..Limits::new(64)
        }),
        ..Options::default()
    };
    let (mut stopping, owner) = (group.start_with(0, options).await, group.start(1).await);
    let opened = owner
        .ask_as_peer("POST", &group.alice, None, Some(&initialize()))
        .await;
    let session = opened.session().to_string();
    let shutdown = stopping.shutdown.take().unwrap();
    let hang = call("fake_wait", json!({ "ms": 60_000 }));
    let (answer, ()) = tokio::join!(
        stopping.ask("POST", &group.alice, Some(&session), Some(&hang)),
        async {
            while owner.calls().is_empty() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let _ = shutdown.send(());
        }
    );
    assert_eq!(answer.status, 200);
    let unknown = answer.body.contains("the result is unknown");
    assert!(unknown, "{}", answer.body);
    let stopped = tokio::time::timeout(Duration::from_secs(10), &mut stopping.task).await;
    stopped.expect("stopped").unwrap().unwrap();
    assert_eq!(stopping.forwarded("lost"), 1);
    let audit = stopping.audit();
    let told = audit
        .iter()
        .filter(|line| line["outcome"] == "result_unknown");
    assert_eq!(told.count(), 1);
    assert!(
        !owner
            .audit()
            .iter()
            .any(|line| line["event"] == "session_end")
    );
    owner.stop().await;
}

/// `DELETE` needs none of the user's places, but one user does not fill this gateway or another one with it.
#[tokio::test(flavor = "multi_thread")]
async fn the_ends_of_sessions_have_a_limit_of_their_own() {
    let group = Group::new(2).await;
    let gateway = group.start(0).await;
    let files = group.ca.write(&gateway.dir.path().join("stub"));
    let done = http("204 No Content", Some("done"), "");
    let at = SocketAddr::new(address(1), group.port);
    let stub = Stub::start(at, Some(&files), vec![(4000, done)]).await;
    let ask = async |method: &str, token: &str, user: &str, wait: u64| {
        tokio::time::sleep(Duration::from_millis(wait)).await;
        let handle = group.handle(1, user);
        let list = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" });
        let body = (method == "POST").then_some(&list);
        gateway.ask(method, token, Some(&handle), body).await.status
    };
    // Their clients are gone, but the other gateway still has them.
    let headers = [
        format!("Authorization: Bearer {}", group.alice),
        format!("Mcp-Session-Id: {}", group.handle(1, "alice")),
    ];
    let mut gone = tokio::task::JoinSet::new();
    for _ in 0..6 {
        let (at, headers) = (gateway.addr, headers.clone());
        gone.spawn(async move {
            let stream = TcpStream::connect(at).await.unwrap();
            exchange(stream, "DELETE", "/mcp", &headers, None).await
        });
    }
    while stub.got().len() < 6 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    gone.shutdown().await;
    let end = || ask("DELETE", &group.alice, "alice", 200);
    let (a, b, c, d, call, bob) = tokio::join!(
        end(),
        end(),
        end(),
        end(),
        ask("POST", &group.alice, "alice", 500),
        ask("DELETE", &group.bob, "bob", 500),
    );
    let mut statuses = [a, b, c, d];
    statuses.sort();
    assert_eq!(statuses, [204, 204, 503, 503]);
    assert_eq!((call, bob), (204, 204));
    // All of it is free again.
    assert_eq!(end().await, 204);
    stub.stop().await;
    gateway.stop().await;
}

/// The same where clients ask: a user whose sessions take long to end leaves places for the others.
#[tokio::test(flavor = "multi_thread")]
async fn the_ends_of_sessions_do_not_take_all_places() {
    let group = Group::new(2).await;
    let options = Options {
        connections: Some(Limits::new(16)),
        ..Options::default()
    };
    let gateway = Arc::new(group.start_with(0, options).await);
    let files = group.ca.write(&gateway.dir.path().join("stub"));
    let done = http("204 No Content", Some("done"), "");
    let at = SocketAddr::new(address(1), group.port);
    let stub = Stub::start(at, Some(&files), vec![(4000, done)]).await;
    let end = |token: &str, user: &str| {
        let (gateway, token, handle) = (gateway.clone(), token.to_string(), group.handle(1, user));
        tokio::spawn(async move {
            let ended = gateway.ask("DELETE", &token, Some(&handle), None).await;
            ended.status
        })
    };
    let ends: Vec<_> = (0..12).map(|_| end(&group.alice, "alice")).collect();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(end(&group.bob, "bob").await.unwrap(), 204);
    let mut statuses = Vec::new();
    for ended in ends {
        statuses.push(ended.await.unwrap());
    }
    statuses.sort();
    // A quarter of the 14 places for requests.
    assert_eq!(statuses, [[204; 3].as_slice(), &[503; 9]].concat());
    stub.stop().await;
    Arc::into_inner(gateway).unwrap().stop().await;
}

/// The beginning of a request with `length` bytes, of which `sent` are there.
async fn begin(at: SocketAddr, token: &str, length: usize, sent: usize) -> TcpStream {
    let mut stream = TcpStream::connect(at).await.unwrap();
    let head = format!(
        "POST /mcp HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {length}\r\nAuthorization: Bearer {token}\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&vec![b' '; sent]).await.unwrap();
    stream
}

/// Anyone at the identity provider can send something. It does not take the memory of the users.
#[tokio::test(flavor = "multi_thread")]
async fn users_whom_the_gateway_does_not_know_get_little_memory() {
    let (group, idp) = (Group::new(2).await, Idp::start().await);
    let options = Options {
        oidc: idp.oidc(&["alice"]),
        ..Options::default()
    };
    let gateway = group.start_with(0, options).await;
    let answer = async |mut stream: TcpStream| {
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        answer
    };
    let large = begin(gateway.addr, &idp.token("eve"), 65_537, 65_537).await;
    assert!(answer(large).await.starts_with("HTTP/1.1 413 "));
    // As much as they all may have.
    let mut stalled = Vec::new();
    for (strangers, sent) in [(0..28, 65_535), (28..33, 1)] {
        for n in strangers {
            let token = idp.token(&format!("stranger{n}"));
            stalled.push(begin(gateway.addr, &token, 65_536, sent).await);
        }
        tokio::time::sleep(Duration::from_millis(1000)).await;
    }
    let ask = async |user: &str| {
        let token = idp.token(user);
        gateway.ask("POST", &token, None, Some(&initialize())).await
    };
    let full = ask("eve").await;
    assert_eq!(full.status, 503);
    assert!(full.body.contains("on this gateway"), "{}", full.body);
    let mut large = initialize();
    large["params"]["text"] = "x".repeat(4_000_000).into();
    let alice = idp.token("alice");
    let opened = gateway.ask("POST", &alice, None, Some(&large)).await;
    assert_eq!(opened.status, 200, "{}", opened.body);
    drop(stalled);
    tokio::time::sleep(Duration::from_millis(500)).await;
    // The other gateway is not there.
    assert!(ask("eve").await.body.contains("retry later"));
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_must_arrive_in_time() {
    let gateway = Gateway::alone().await;
    let started = std::time::Instant::now();
    let mut stalled = begin(gateway.addr, &gateway.alice, 1000, 500).await;
    let mut answer = String::new();
    let read = stalled.read_to_string(&mut answer);
    let read = tokio::time::timeout(Duration::from_secs(35), read).await;
    read.expect("an answer").unwrap();
    assert!(answer.starts_with("HTTP/1.1 408 "), "{answer}");
    assert!(started.elapsed() >= Duration::from_secs(29));
    gateway.stop().await;
}
