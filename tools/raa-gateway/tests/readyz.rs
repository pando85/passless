//! `/readyz` over HTTP, with a stand-in for the daemon's administrative socket and one for an identity
//! provider.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use raa_gateway::allowlist::{Allowlists, McpServer};
use raa_gateway::audit::Audit;
use raa_gateway::backoff::{BackoffConfig, TrustedProxies};
use raa_gateway::connections::Limits;
use raa_gateway::drain::Drain;
use raa_gateway::handle::Handles;
use raa_gateway::navigation::LOOKUPS;
use raa_gateway::oidc::{IssuerSettings, Oidc, UserSettings};
use raa_gateway::server::{REPLACE_AFTER, START_LIMIT, ServeConfig, serve};
use raa_gateway::session::Wrapper;
use raa_gateway::starts::Starts;
use raa_gateway::token::TokenFile;
use socket2::{Domain, SockAddr, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const READY: (u16, &str) = (200, "ok\n");
const NOT_READY: (u16, &str) = (503, "not ready\n");
/// Longer than the gateway takes to notice a change.
const SETTLED: Duration = Duration::from_secs(7);

/// A daemon that hangs up on every connection, as one with many sessions does.
struct Daemon {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Daemon {
    fn start(dir: &Path) -> Self {
        let path = dir.join("admin.sock");
        let _ = std::fs::remove_file(&path);
        let socket = Socket::new(Domain::UNIX, Type::SEQPACKET, None).unwrap();
        socket.bind(&SockAddr::unix(&path).unwrap()).unwrap();
        socket.listen(4).unwrap();
        socket.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let thread = std::thread::spawn(move || {
            while !stopped.load(Ordering::SeqCst) {
                drop(socket.accept());
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.thread.take().unwrap().join().unwrap();
    }
}

/// Publishes its keys while `up`, and answers 503 otherwise.
struct Idp {
    url: String,
    up: AtomicBool,
    asked: AtomicUsize,
}

impl Idp {
    async fn start() -> Arc<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let idp = Arc::new(Self {
            url: format!("http://{}", listener.local_addr().unwrap()),
            up: AtomicBool::new(false),
            asked: AtomicUsize::new(0),
        });
        let served = idp.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _ = stream.read(&mut [0; 4096]).await;
                served.asked.fetch_add(1, Ordering::SeqCst);
                let (status, body) = if served.up.load(Ordering::SeqCst) {
                    // The example key of RFC 7517.
                    let key = r#"{"keys":[{"kty":"EC","crv":"P-256","kid":"1",
                        "x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
                        "y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}"#;
                    ("200 OK", key)
                } else {
                    ("503 Service Unavailable", "")
                };
                let answer = format!(
                    "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(answer.as_bytes()).await;
            }
        });
        idp
    }

    fn oidc(&self) -> Oidc {
        Oidc::new(vec![self.settings("idp")]).unwrap()
    }

    fn settings(&self, name: &str) -> IssuerSettings {
        IssuerSettings {
            name: name.into(),
            issuer: self.url.clone(),
            audiences: vec!["mcp".into()],
            sole_audience: false,
            required_scopes: vec!["mcp_passless".into()],
            jwks_url: Some(format!("{}/keys", self.url)),
            resource: None,
            advertised_scopes: Vec::new(),
            unlock_store: false,
            users: vec![UserSettings {
                subject: "alice-id".into(),
                profile: "alice".into(),
                server: None,
                blocked: false,
            }],
            rules: Vec::new(),
        }
    }
}

struct Gateway {
    addr: std::net::SocketAddr,
    dir: tempfile::TempDir,
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<std::io::Result<()>>,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Gateway {
    async fn start(oidc: Oidc) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = ServeConfig {
            tokens: dir.path().join("tokens.toml"),
            oidc,
            wrapper: Wrapper {
                program: "/bin/false".into(),
                with_access_tool: false,
                pass_env: Vec::new(),
            },
            handles: Handles::default(),
            peers: None,
            drain: Some(Drain {
                limit: Duration::from_secs(60),
                idle: Duration::from_secs(60),
                settle: SETTLED + Duration::from_secs(3),
            }),
            cut: Arc::default(),
            follow: None,
            tls: None,
            daemon_socket: dir.path().join("admin.sock"),
            server: McpServer::Playwright,
            idle_timeout: Duration::from_secs(600),
            max_sessions_per_token: 1,
            starts: Starts::default(),
            replace_after: REPLACE_AFTER,
            start_limit: START_LIMIT,
            max_sessions: 1,
            connections: Limits::new(64),
            lookups: LOOKUPS,
            allowlists: Allowlists::default(),
            allowed_origins: Vec::new(),
            trusted_proxies: TrustedProxies::default(),
            backoff: BackoffConfig::default(),
            shutdown_grace: Duration::from_secs(1),
            max_line: 1024,
        };
        let audit = Audit::file(&dir.path().join("audit.jsonl")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown, stopped) = oneshot::channel();
        let task = tokio::spawn(serve(config, audit, listener, async move {
            _ = stopped.await;
        }));
        Self {
            addr,
            dir,
            shutdown: Some(shutdown),
            task,
        }
    }

    fn create_token(&self) {
        let path = self.dir.path().join("tokens.toml");
        let mut file = TokenFile::load(&path).unwrap();
        file.create("bob", "bob", "now".into()).unwrap();
        file.store(&path).unwrap();
    }

    async fn get(&self, path: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(self.addr).await.unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        (head[9..12].parse().unwrap(), body.to_string())
    }

    /// `/readyz` answers `expected` within `limit`.
    async fn becomes(&self, expected: (u16, &str), limit: Duration) {
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            let (status, body) = self.get("/readyz").await;
            if (status, body.as_str()) == expected {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "still {status} {body:?}, not {expected:?}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn stays(&self, expected: (u16, &str)) {
        tokio::time::sleep(SETTLED).await;
        self.becomes(expected, Duration::ZERO).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn follows_the_daemon() {
    let gateway = Gateway::start(Oidc::default()).await;
    gateway.stays(NOT_READY).await;
    let daemon = Daemon::start(gateway.dir.path());
    gateway.becomes(READY, SETTLED).await;
    // Its socket file stays, as after a kill.
    drop(daemon);
    gateway.becomes(NOT_READY, SETTLED).await;
    assert_eq!(gateway.get("/healthz").await.0, 200);
    let _daemon = Daemon::start(gateway.dir.path());
    gateway.becomes(READY, SETTLED).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn waits_for_the_first_keys_only() {
    let idp = Idp::start().await;
    let gateway = Gateway::start(idp.oidc()).await;
    let _daemon = Daemon::start(gateway.dir.path());
    gateway.stays(NOT_READY).await;
    let asked = idp.asked.load(Ordering::SeqCst);
    assert!((2..=5).contains(&asked), "asked {asked} times in 7 s");
    // It comes up: no token is needed to notice.
    idp.up.store(true, Ordering::SeqCst);
    gateway.becomes(READY, Duration::from_secs(12)).await;
    // And goes away again.
    idp.up.store(false, Ordering::SeqCst);
    gateway.stays(READY).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn one_provider_that_is_down_does_not_keep_out_the_others() {
    let (people, cluster) = (Idp::start().await, Idp::start().await);
    let settings = vec![people.settings("people"), cluster.settings("cluster")];
    let gateway = Gateway::start(Oidc::new(settings).unwrap()).await;
    let _daemon = Daemon::start(gateway.dir.path());
    gateway.stays(NOT_READY).await;
    people.up.store(true, Ordering::SeqCst);
    gateway.becomes(READY, Duration::from_secs(12)).await;
    // The other is still asked, until it answers.
    let asked = cluster.asked.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert!(cluster.asked.load(Ordering::SeqCst) > asked);
    gateway.becomes(READY, Duration::ZERO).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn static_tokens_do_not_wait_for_an_identity_provider() {
    let idp = Idp::start().await;
    let gateway = Gateway::start(idp.oidc()).await;
    let _daemon = Daemon::start(gateway.dir.path());
    gateway.stays(NOT_READY).await;
    gateway.create_token();
    gateway.becomes(READY, SETTLED).await;
}

/// Agents go to other gateways, though nothing is wrong with this one.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_that_drains_is_not_ready() {
    let mut gateway = Gateway::start(Oidc::default()).await;
    let _daemon = Daemon::start(gateway.dir.path());
    gateway.becomes(READY, SETTLED).await;
    let _ = gateway.shutdown.take().unwrap().send(());
    gateway.becomes(NOT_READY, Duration::from_secs(1)).await;
    gateway.stays(NOT_READY).await;
    assert_eq!(gateway.get("/healthz").await.0, 200);
}
