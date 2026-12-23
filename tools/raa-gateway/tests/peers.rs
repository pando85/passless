//! Gateways that serve each other: the peers' port, with a fake MCP server as the wrapper.
//!
//! As in `gateway.rs`, the fake server is this test binary itself, run by a small shell script.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use raa_gateway::allowlist::{Allowlists, McpServer};
use raa_gateway::audit::Audit;
use raa_gateway::backoff::{BackoffConfig, TrustedProxies};
use raa_gateway::handle::{EnvKeys, Handles};
use raa_gateway::oidc::Oidc;
use raa_gateway::peer::{CLIENT_HEADER, PATH, PeerFiles, PeerTls, Peers};
use raa_gateway::server::{ServeConfig, serve};
use raa_gateway::session::Wrapper;
use raa_gateway::token::TokenFile;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

/// The name in the peers' certificate.
const NAME: &str = "raa-peers.test";
/// Of the client whose requests a peer passes on.
const CLIENT: &str = "203.0.113.7";

/// Answers every request; `fake_wait` after so many milliseconds. Logs each tool call beside the script.
#[test]
fn fake_mcp_child() {
    if std::env::var("RAA_FAKE_MCP").as_deref() != Ok("1") {
        return;
    }
    let log = std::env::var("RAA_FAKE_CALLS").unwrap();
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
                    std::thread::sleep(Duration::from_millis(wait));
                }
                json!({ "content": [{ "type": "text", "text": format!("did {tool}") }] })
            }
            _ => json!({ "tools": [] }),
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
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec![NAME.to_string()])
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
    files: PeerFiles,
    alice: String,
    bob: String,
    dir: tempfile::TempDir,
    shutdown: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

fn write_fake_wrapper(dir: &Path) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let script = dir.join("fake-passless");
    let text = format!(
        "#!/bin/sh\nexport RAA_FAKE_MCP=1 RAA_FAKE_CALLS=\"$0.calls\"\nexec '{}' fake_mcp_child --exact \
         --nocapture --quiet --test-threads=1\n",
        exe.display()
    );
    std::fs::write(&script, text).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script
}

fn handles(address: &str) -> Handles {
    let key: String = (0..32u8).map(|i| format!("{:02x}", i * 7 + 1)).collect();
    let keys: EnvKeys = [Some(key.into()), None];
    Handles::new(Some(address.parse().unwrap()), &keys).unwrap()
}

/// A port that was free on loopback a moment ago.
async fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

impl Gateway {
    async fn start(ca: &Ca) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let files = ca.write(&dir.path().join("tls"));
        let mut tokens = TokenFile::default();
        let [alice, bob] =
            ["alice", "bob"].map(|name| tokens.create(name, name, "now".into()).unwrap());
        tokens.store(&dir.path().join("tokens.toml")).unwrap();
        let mut tools = McpServer::Playwright.default_tools().to_vec();
        tools.push("fake_wait");
        let tools = tools.iter().map(|tool| tool.to_string()).collect();
        let peer_addr = SocketAddr::new([127, 0, 0, 1].into(), free_port().await);
        let config = ServeConfig {
            tokens: dir.path().join("tokens.toml"),
            oidc: Oidc::default(),
            wrapper: Wrapper {
                program: write_fake_wrapper(dir.path()),
                with_access_tool: false,
                pass_env: Vec::new(),
            },
            handles: handles("10.0.0.7"),
            peers: Some(Peers {
                listen: peer_addr,
                tls: PeerTls::load(files.clone(), NAME).unwrap(),
                reload: Duration::from_millis(50),
            }),
            daemon_socket: dir.path().join("admin.sock"),
            server: McpServer::Playwright,
            idle_timeout: Duration::from_secs(600),
            max_sessions_per_token: 4,
            max_sessions: 32,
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
        let audit = Audit::file(&dir.path().join("audit.jsonl")).unwrap();
        let task = tokio::spawn(serve(config, audit, listener, async move {
            let _ = stopped.await;
        }));
        // Both ports are open once one of them answers a connection: the peers' is bound first.
        while TcpStream::connect(peer_addr).await.is_err() {
            assert!(!task.is_finished());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Self {
            addr,
            peer_addr,
            files,
            alice,
            bob,
            dir,
            shutdown,
            task,
        }
    }

    async fn stop(self) {
        let _ = self.shutdown.send(());
        self.task.await.unwrap().unwrap();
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

    async fn ask_as_client(&self, method: &str, path: &str, headers: &[String]) -> Reply {
        let stream = TcpStream::connect(self.addr).await.unwrap();
        exchange(stream, method, path, headers, None).await.unwrap()
    }

    fn audit(&self) -> Vec<Value> {
        std::fs::read_to_string(self.dir.path().join("audit.jsonl"))
            .unwrap()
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
    tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut raw))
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
    let gateway = Gateway::start(&Ca::new()).await;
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
    let gateway = Gateway::start(&Ca::new()).await;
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
    let ca = Ca::new();
    let gateway = Gateway::start(&ca).await;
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
    let (old, new) = (Ca::new(), Ca::new());
    let gateway = Gateway::start(&old).await;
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
