//! Several gateways behind one address: the port on which a gateway serves its peers, and the way to them
//! ([`forward`]).
//!
//! A session lives on one gateway, and any gateway may get a request for it. That one sends it on to this
//! port of the other. It has nothing but [`PATH`], and what arrives here is served here or refused, never
//! sent on.
//!
//! - **Mutual TLS** (1.3) on every connection. All peers have the same certificate, from a CA made for them
//!   alone, so that an address that something else got meanwhile is not taken for a peer. The files are read
//!   again when they change.
//! - **A peer is believed only for the client's address** ([`CLIENT_HEADER`]). The user's token comes along
//!   and is checked again.
//! - One request per connection. What is open at once is limited, and so is the time that each step takes; a
//!   request itself may take long, and keep-alive ends it when the peer is gone.

pub mod forward;

use self::forward::Forwards;

use crate::audit::rfc3339_seconds;
use crate::refusals::WINDOW;

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use axum::Router;
use axum::http::StatusCode;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use rustls::RootCertStore;
use rustls::client::danger::ServerCertVerifier;
use rustls::client::{Resumption, WebPkiServerVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::version::TLS13;
use sha2::{Digest, Sha256};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

/// The one path of the peers' port. A change that older gateways would not understand gets a new version.
pub const PATH: &str = "/peer/v1/mcp";
/// The address of the client that sent the request, as the gateway that got it found out.
pub const CLIENT_HEADER: &str = "x-raa-client-address";
/// The port of the peers, unless configured.
pub const DEFAULT_PORT: u16 = 8443;
/// How often the certificate files are looked at.
pub const DEFAULT_RELOAD: Duration = Duration::from_secs(10);

/// To complete a TLS handshake, or to refuse it. A peer waits twice as long for a connection: if all places
/// are taken by connections that say nothing, the next ones still get their turn in time.
const HANDSHAKE_LIMIT: Duration = Duration::from_secs(1);
/// To send the head of a request, and then its body.
const RECEIVE_LIMIT: Duration = Duration::from_secs(10);
/// Connections that are not through the handshake. Further ones wait in the kernel's queue.
const MAX_HANDSHAKES: usize = 256;
/// Connections in the kernel's queue. When it is full, a peer tries again only after a second.
const BACKLOG: u32 = 1024;
/// Requests of peers at once, at least; see [`Limits`]. Further ones are refused with 503, which a peer can
/// tell from a lost gateway.
const MIN_REQUESTS: usize = 256;
/// Requests at once for each session that there may be.
const REQUESTS_PER_SESSION: usize = 8;
/// A silent connection is probed after the first, then at each second one, and is dead at the third: found
/// within 20 s in all.
const KEEPALIVE: [Duration; 3] = [
    Duration::from_secs(5),
    Duration::from_secs(4),
    Duration::from_secs(15),
];

/// The log tells of a certificate that ends this soon, or in the last third of its time if that is shorter,
const EXPIRY_NOTICE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// so often.
const EXPIRY_REPEAT: Duration = Duration::from_secs(24 * 60 * 60);
/// No certificate is followed further than this: 100 years.
const MAX_VALIDITY: u64 = 100 * 365 * 24 * 60 * 60;

/// What a gateway with peers needs, besides the address and the key in [`crate::handle::Handles`].
#[derive(Debug, Clone)]
pub struct Peers {
    /// Where this gateway listens for its peers. They all use the same port.
    pub listen: SocketAddr,
    pub members: Members,
    pub tls: PeerTls,
    /// How often the certificate files are looked at.
    pub reload: Duration,
    pub forwards: Arc<Forwards>,
}

/// Which gateways there are.
#[derive(Debug, Clone)]
pub enum Members {
    /// All that a name stands for: a headless `Service`.
    Name(String),
    Fixed(Vec<IpAddr>),
}

/// How many requests may be on their way between gateways: for peers, and at peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub requests: usize,
    /// Of these, for one user: calls that queue up for one browser do not keep the others out.
    pub per_user: usize,
}

impl Limits {
    pub fn new(max_sessions: usize, max_sessions_per_token: usize) -> Self {
        let requests = max_sessions
            .saturating_mul(REQUESTS_PER_SESSION)
            .clamp(MIN_REQUESTS, Semaphore::MAX_PERMITS);
        Self {
            requests,
            per_user: max_sessions_per_token
                .saturating_mul(REQUESTS_PER_SESSION)
                .min(requests / 2),
        }
    }
}

/// Counts the requests of each user.
#[derive(Debug, Clone)]
pub struct Shares {
    per_user: usize,
    users: Arc<Mutex<HashMap<String, usize>>>,
}

/// One request of a user, until dropped.
#[derive(Debug)]
pub struct Share {
    shares: Shares,
    user: String,
}

impl Shares {
    pub fn new(limits: Limits) -> Self {
        Self {
            per_user: limits.per_user,
            users: Arc::default(),
        }
    }

    /// `None` if `user` has too many requests already.
    pub fn take(&self, user: &str) -> Option<Share> {
        let mut users = self.users.lock().unwrap_or_else(|e| e.into_inner());
        let open = users.entry(user.to_string()).or_default();
        if *open >= self.per_user {
            return None;
        }
        *open += 1;
        Some(Share {
            shares: self.clone(),
            user: user.to_string(),
        })
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut users = self.shares.users.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(open) = users.get_mut(&self.user) {
            *open -= 1;
            if *open == 0 {
                users.remove(&self.user);
            }
        }
    }
}

/// PEM files: the certificate (with its chain) and key of the peers, and the CA that signs nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub ca: PathBuf,
}

/// The peers' certificate, as last read.
#[derive(Clone)]
pub struct PeerTls {
    files: Arc<PeerFiles>,
    /// What the certificate must be for.
    name: ServerName<'static>,
    current: Arc<Mutex<Loaded>>,
}

#[derive(Clone)]
struct Loaded {
    /// Of the files' content, to see a change.
    digest: [u8; 32],
    /// From when and until when peers accept the certificate and its chain.
    valid: (SystemTime, SystemTime),
    server: Arc<rustls::ServerConfig>,
    client: Arc<rustls::ClientConfig>,
}

impl fmt::Debug for PeerTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PeerTls").field(&self.files).finish()
    }
}

impl PeerTls {
    /// Read the files. A certificate that the peers would refuse is an error, at either end of a
    /// connection. They expect `name` in it: the one they are looked up by.
    pub fn load(files: PeerFiles, name: &str) -> Result<Self, String> {
        // In DNS the dot at the end keeps the search list away; a certificate has none.
        let host = name.strip_suffix('.').unwrap_or(name);
        let name = match ServerName::try_from(host.to_string()) {
            Ok(name @ ServerName::DnsName(_)) => name,
            _ => return Err(format!("peer_service: '{host}' is not a host name")),
        };
        let loaded = Loaded::read(&files, &name, None)?.expect("nothing to be equal to");
        Ok(Self {
            files: Arc::new(files),
            name,
            current: Arc::new(Mutex::new(loaded)),
        })
    }

    fn current(&self) -> Loaded {
        let current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        current.clone()
    }

    fn name(&self) -> &ServerName<'static> {
        &self.name
    }

    /// Read the files again. New connections use what changed; an error leaves all as it was.
    pub fn reload(&self) -> Result<bool, String> {
        let before = self.current().digest;
        let Some(loaded) = Loaded::read(&self.files, &self.name, Some(before))? else {
            return Ok(false);
        };
        *self.current.lock().unwrap_or_else(|e| e.into_inner()) = loaded;
        Ok(true)
    }

    /// Until when peers accept the current certificate. It is still shown after that: refusing is up to them.
    pub fn expires(&self) -> SystemTime {
        self.current().valid.1
    }

    /// Keep the certificate current, and tell in the log when it needs a new one.
    pub async fn watch(&self, interval: Duration) {
        let mut problem = None;
        let mut told = None;
        loop {
            tokio::time::sleep(interval).await;
            let tls = self.clone();
            let reloaded = tokio::task::spawn_blocking(move || tls.reload())
                .await
                .unwrap_or_else(|e| Err(e.to_string()));
            match reloaded {
                Ok(changed) => {
                    if changed {
                        log::info!("peers: read the changed certificate files");
                        told = None;
                    }
                    problem = None;
                }
                // Perhaps in the middle of a change: the next look finds the rest.
                Err(e) => {
                    if problem.as_ref() != Some(&e) {
                        log::error!("peers: still using the previous certificate: {e}");
                    }
                    problem = Some(e);
                }
            }
            if let Some((level, notice)) = self.expiry_notice(SystemTime::now())
                && is_due(told, level, Instant::now())
            {
                log::log!(level, "peers: {notice}");
                told = Some((level, Instant::now()));
            }
        }
    }
}

impl PeerTls {
    /// What the log should say at `now` about the end of the certificate.
    fn expiry_notice(&self, now: SystemTime) -> Option<(log::Level, String)> {
        let (begins, expires) = self.current().valid;
        let lifetime = expires.duration_since(begins).unwrap_or_default();
        let (cert, at) = (self.files.cert.display(), rfc3339_seconds(expires));
        if expires <= now {
            let notice = format!("{cert} has expired ({at}), and no peer accepts this gateway");
            Some((log::Level::Error, notice))
        } else if expires <= now + EXPIRY_NOTICE.min(lifetime / 3) {
            Some((log::Level::Warn, format!("{cert} expires soon: {at}")))
        } else {
            None
        }
    }
}

impl Loaded {
    /// `None` if the files' content has the digest `known`.
    fn read(
        files: &PeerFiles,
        name: &ServerName<'static>,
        known: Option<[u8; 32]>,
    ) -> Result<Option<Self>, String> {
        let read = |path: &Path| {
            std::fs::read(path)
                .map(Zeroizing::new)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))
        };
        let (cert, key, ca) = (read(&files.cert)?, read(&files.key)?, read(&files.ca)?);
        let digest = [&cert, &key, &ca]
            .iter()
            .fold(Sha256::new(), |all, content| {
                all.chain_update(Sha256::digest(content.as_slice()))
            })
            .finalize()
            .into();
        if known == Some(digest) {
            return Ok(None);
        }

        let chain = certificates(&files.cert, &cert)?;
        let mut roots = RootCertStore::empty();
        for ca in certificates(&files.ca, &ca)? {
            roots
                .add(ca)
                .map_err(|e| format!("{}: {e}", files.ca.display()))?;
        }
        // The parser's error has a line of the file in it, and with lost line breaks that is the key.
        let key = PrivateKeyDer::from_pem_slice(&key).map_err(|_| {
            format!(
                "{}: no private key in PEM format, with its line breaks",
                files.key.display()
            )
        })?;
        let roots = Arc::new(roots);
        let clients = WebPkiClientVerifier::builder_with_provider(roots.clone(), provider())
            .build()
            .map_err(|e| format!("{}: {e}", files.ca.display()))?;
        let servers = WebPkiServerVerifier::builder_with_provider(roots, provider())
            .build()
            .map_err(|e| format!("{}: {e}", files.ca.display()))?;
        let accepted = |at: u64| {
            let at = UnixTime::since_unix_epoch(Duration::from_secs(at));
            clients.verify_client_cert(&chain[0], &chain[1..], at)?;
            servers.verify_server_cert(&chain[0], &chain[1..], name, &[], at)?;
            Ok(())
        };
        let now = UnixTime::now().as_secs();
        accepted(now).map_err(|e: rustls::Error| {
            format!(
                "{}: peers with the CA of {} refuse it: {e}",
                files.cert.display(),
                files.ca.display()
            )
        })?;
        // Found by asking, so that it is what the peers do, also about the rest of the chain.
        let limit = |mut good: u64, mut bad: u64| {
            while good.abs_diff(bad) > 1 {
                let middle = good.midpoint(bad);
                if accepted(middle).is_ok() {
                    good = middle;
                } else {
                    bad = middle;
                }
            }
            SystemTime::UNIX_EPOCH + Duration::from_secs(good)
        };
        let valid = (limit(now, 0), limit(now, now + MAX_VALIDITY));
        let mut client = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&TLS13])
            .and_then(|config| {
                config
                    .with_webpki_verifier(servers)
                    .with_client_auth_cert(chain.clone(), key.clone_key())
            })
            .map_err(|e| format!("{}: {e}", files.key.display()))?;
        client.resumption = Resumption::disabled();
        let mut server = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&TLS13])
            .and_then(|config| {
                config
                    .with_client_cert_verifier(clients)
                    .with_single_cert(chain, key)
            })
            .map_err(|e| format!("{}: {e}", files.key.display()))?;
        // Every connection shows its certificate: one that was replaced is not good for longer.
        server.session_storage = Arc::new(NoServerSessionStorage {});
        server.send_tls13_tickets = 0;
        Ok(Some(Self {
            digest,
            valid,
            server: Arc::new(server),
            client: Arc::new(client),
        }))
    }
}

/// Whether to say something at `now` that was last said as in `told`.
fn is_due(told: Option<(log::Level, Instant)>, level: log::Level, now: Instant) -> bool {
    told.is_none_or(|(before, at)| before != level || now.duration_since(at) >= EXPIRY_REPEAT)
}

/// Named, since another crate in the process may bring a second one.
fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

/// At least one.
fn certificates(path: &Path, pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, String> {
    let all: Vec<_> = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        // Without its text, as for the key: that may be in the wrong file.
        .unwrap_or_default();
    if all.is_empty() {
        return Err(format!(
            "{}: no certificates in PEM format, with their line breaks",
            path.display()
        ));
    }
    Ok(all)
}

/// Lets a message through once a minute: anyone who reaches the port can cause it.
#[derive(Debug, Default)]
struct Rarely(Mutex<Option<Instant>>);

impl Rarely {
    fn now(&self) -> bool {
        let mut last = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let due = last.is_none_or(|at| at.elapsed() >= WINDOW);
        if due {
            *last = Some(Instant::now());
        }
        due
    }
}

/// Open the port of the peers.
pub fn listen(address: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.bind(address)?;
    socket.listen(BACKLOG)
}

/// Serve `app` to peers until `shutdown` completes, and then the requests that are still open.
pub async fn serve(
    listener: TcpListener,
    tls: PeerTls,
    app: Router,
    limits: Limits,
    shutdown: impl Future<Output = ()>,
) {
    let handshakes = Arc::new(Semaphore::new(MAX_HANDSHAKES));
    let requests = Arc::new(Semaphore::new(limits.requests));
    let refused = Arc::new(Rarely::default());
    let mut connections = JoinSet::new();
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let accepted = async {
            let handshake = handshakes.clone().acquire_owned().await;
            (handshake, listener.accept().await)
        };
        let (handshake, stream) = tokio::select! {
            () = &mut shutdown => break,
            (Ok(handshake), accepted) = accepted => match accepted {
                Ok((stream, _)) => (handshake, stream),
                Err(e) => {
                    log::error!("peers: cannot accept a connection: {e}");
                    // Out of open files, most likely.
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            },
        };
        let acceptor = TlsAcceptor::from(tls.current().server);
        let (app, requests, refused) = (app.clone(), requests.clone(), refused.clone());
        connections.spawn(async move {
            serve_connection(stream, acceptor, app, handshake, requests, &refused).await;
        });
        while connections.try_join_next().is_some() {}
    }
    drop(listener);
    while connections.join_next().await.is_some() {}
}

async fn serve_connection(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    app: Router,
    handshake: OwnedSemaphorePermit,
    requests: Arc<Semaphore>,
    refused: &Rarely,
) {
    let from = match stream.peer_addr() {
        Ok(address) => address.ip(),
        Err(_) => return,
    };
    if let Err(e) = keep_alive(&stream) {
        log::warn!("peers: cannot set up a connection from {from}: {e}");
        return;
    }
    let limit = tokio::time::Instant::now() + HANDSHAKE_LIMIT;
    let accept = acceptor.accept(stream).into_fallible();
    let stream = match tokio::time::timeout_at(limit, accept).await {
        Ok(Ok(stream)) => stream,
        Ok(Err((e, stream))) => {
            let level = if refused.now() {
                log::Level::Warn
            } else {
                log::Level::Debug
            };
            log::log!(level, "peers: refused a connection from {from}: {e}");
            let _ = tokio::time::timeout_at(limit, linger(stream)).await;
            return;
        }
        Err(_) => {
            log::debug!("peers: no handshake from {from}");
            return;
        }
    };
    let (app, _permit) = match requests.try_acquire_owned() {
        Ok(request) => {
            drop(handshake);
            (app, request)
        }
        // Counts as a handshake until it has its answer.
        Err(_) => (
            Router::new().fallback(|| async {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "too many requests of peers\n",
                )
            }),
            handshake,
        ),
    };
    let served = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(RECEIVE_LIMIT)
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), TowerToHyperService::new(app))
        .await;
    if let Err(e) = served {
        log::debug!("peers: a connection from {from} broke off: {e}");
    }
}

/// Let the peer read the alert that says why it is refused. Closing with unread data would discard it.
async fn linger(mut stream: TcpStream) -> std::io::Result<()> {
    stream.shutdown().await?;
    let mut unread = [0; 16 * 1024];
    while stream.read(&mut unread).await? > 0 {}
    Ok(())
}

/// Read what a peer sends within [`RECEIVE_LIMIT`].
pub async fn receive<T>(body: impl Future<Output = T>) -> Result<T, StatusCode> {
    tokio::time::timeout(RECEIVE_LIMIT, body)
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)
}

/// Have the kernel end the connection when the other side no longer answers.
fn keep_alive(stream: &TcpStream) -> std::io::Result<()> {
    let [first, next, dead] = KEEPALIVE;
    let socket = SockRef::from(stream);
    socket.set_tcp_nodelay(true)?;
    socket.set_tcp_keepalive(
        &TcpKeepalive::new()
            .with_time(first)
            .with_interval(next)
            .with_retries(3),
    )?;
    // Also while something sent is not acknowledged, when no probe is sent.
    socket.set_tcp_user_timeout(Some(dead))
}

#[cfg(test)]
mod tests {
    use super::*;

    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };

    fn ca() -> (String, Issuer<'static, KeyPair>) {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let pem = params.self_signed(&key).unwrap().pem();
        (pem, Issuer::new(params, key))
    }

    /// A certificate as `change` makes it, and its key.
    fn signed(
        issuer: &Issuer<'static, KeyPair>,
        change: impl FnOnce(&mut CertificateParams),
    ) -> (String, String) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["peers.test".to_string()]).unwrap();
        change(&mut params);
        let cert = params.signed_by(&key, issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn load(dir: &Path, cert: &str, key: &str, ca: &str) -> Result<PeerTls, String> {
        let file = |name: &str, content: &str| {
            std::fs::write(dir.join(name), content).unwrap();
            dir.join(name)
        };
        let files = PeerFiles {
            cert: file("cert.pem", cert),
            key: file("key.pem", key),
            ca: file("ca.pem", ca),
        };
        PeerTls::load(files, "peers.test.")
    }

    #[test]
    fn files_that_peers_would_refuse_are_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let (ca, issuer) = ca();
        let (cert, key) = signed(&issuer, |_| {});
        load(dir.path(), &cert, &key, &ca).unwrap();
        assert!(
            !load(dir.path(), &cert, &key, &ca)
                .unwrap()
                .reload()
                .unwrap()
        );

        let (_, other_key) = signed(&issuer, |_| {});
        let (expired, expired_key) = signed(&issuer, |params| {
            params.not_after = rcgen::date_time_ymd(2020, 1, 1);
        });
        let (server, server_key) = signed(&issuer, |params| {
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        });
        let (client, client_key) = signed(&issuer, |params| {
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        });
        let (unnamed, unnamed_key) = signed(&issuer, |params| {
            params.subject_alt_names.clear();
        });
        let (other_ca, _) = self::ca();
        for (what, cert, key, ca, expected) in [
            ("no certificate", "", &key, &ca, "cert.pem: no certificates"),
            (
                "no key",
                &cert,
                &String::new(),
                &ca,
                "key.pem: no private key",
            ),
            (
                "no CA",
                &cert,
                &key,
                &String::new(),
                "ca.pem: no certificates",
            ),
            ("another key", &cert, &other_key, &ca, "key.pem"),
            ("another CA", &cert, &key, &other_ca, "peers with the CA of"),
            ("expired", &expired, &expired_key, &ca, "xpired"),
            (
                "not for clients",
                &server,
                &server_key,
                &ca,
                "peers with the CA of",
            ),
            (
                "not for servers",
                &client,
                &client_key,
                &ca,
                "peers with the CA of",
            ),
            (
                "without a name",
                &unnamed,
                &unnamed_key,
                &ca,
                "peers with the CA of",
            ),
        ] {
            let error = load(dir.path(), cert, key, ca).unwrap_err();
            assert!(error.contains(expected), "{what}: {error}");
        }
        let files = PeerFiles {
            cert: dir.path().join("cert.pem"),
            key: dir.path().join("key.pem"),
            ca: dir.path().join("ca.pem"),
        };
        load(dir.path(), &cert, &key, &ca).unwrap();
        let error = PeerTls::load(files.clone(), "other.test").unwrap_err();
        assert!(error.contains("peers with the CA of"), "{error}");
        for name in ["10.0.0.7", "", "a b"] {
            let error = PeerTls::load(files.clone(), name).unwrap_err();
            assert!(error.contains("peer_service: "), "{error}");
            assert!(error.contains("is not a host name"), "{error}");
        }
        std::fs::remove_file(&files.key).unwrap();
        let error = PeerTls::load(files, "peers.test").unwrap_err();
        assert!(error.contains("cannot read"), "{error}");
    }

    /// From an environment variable or a badly quoted secret. The errors end up in the log.
    #[test]
    fn a_key_that_lost_its_line_breaks_is_not_printed() {
        let dir = tempfile::tempdir().unwrap();
        let (ca, issuer) = ca();
        let (cert, key) = signed(&issuer, |_| {});
        let tls = load(dir.path(), &cert, &key, &ca).unwrap();
        for line_break in ["\\n", " ", ""] {
            let broken = key.replace('\n', line_break);
            let path = |name: &str| dir.path().join(name).display().to_string();
            let no_key = format!(
                "{}: no private key in PEM format, with its line breaks",
                path("key.pem")
            );
            let no_certificates = |name: &str| {
                let path = path(name);
                format!("{path}: no certificates in PEM format, with their line breaks")
            };
            let error = load(dir.path(), &cert, &broken, &ca).unwrap_err();
            assert_eq!(error, no_key);
            assert_eq!(tls.reload().unwrap_err(), no_key);
            let error = load(dir.path(), &broken, &key, &ca).unwrap_err();
            assert_eq!(error, no_certificates("cert.pem"));
            let error = load(dir.path(), &cert, &key, &broken).unwrap_err();
            assert_eq!(error, no_certificates("ca.pem"));
        }
    }

    #[test]
    fn the_end_of_a_certificate_is_told_before_it_comes() {
        let dir = tempfile::tempdir().unwrap();
        let (ca, issuer) = ca();
        let end = rcgen::date_time_ymd(2090, 5, 17);
        let (cert, key) = signed(&issuer, |params| params.not_after = end);
        let tls = load(dir.path(), &cert, &key, &ca).unwrap();
        assert_eq!(tls.expires(), SystemTime::from(end));
        let hours = |n: u64| Duration::from_secs(n * 60 * 60);
        let days = |n: u64| hours(24 * n);
        assert_eq!(tls.expiry_notice(SystemTime::now()), None);
        assert_eq!(tls.expiry_notice(tls.expires() - days(8)), None);
        let (level, notice) = tls.expiry_notice(tls.expires() - days(6)).unwrap();
        assert_eq!(level, log::Level::Warn);
        assert!(notice.contains("expires soon: 2090-05-17"), "{notice}");
        let (level, notice) = tls.expiry_notice(tls.expires() + days(1)).unwrap();
        assert_eq!(level, log::Level::Error);
        assert!(notice.contains("has expired (2090-05-17"), "{notice}");

        // One that is renewed every few hours is not always near its end.
        let (begin, end) = (SystemTime::now() - hours(3), SystemTime::now() + hours(21));
        let (cert, key) = signed(&issuer, |params| {
            (params.not_before, params.not_after) = (begin.into(), end.into());
        });
        let tls = load(dir.path(), &cert, &key, &ca).unwrap();
        assert_eq!(tls.expiry_notice(SystemTime::now()), None);
        assert_eq!(tls.expiry_notice(tls.expires() - hours(9)), None);
        assert!(tls.expiry_notice(tls.expires() - hours(7)).is_some());

        let now = Instant::now();
        let (warn, error) = (log::Level::Warn, log::Level::Error);
        assert!(is_due(None, warn, now));
        assert!(!is_due(Some((warn, now)), warn, now + hours(23)));
        assert!(is_due(Some((warn, now)), warn, now + hours(24)));
        // The end itself is not news from yesterday.
        assert!(is_due(Some((warn, now)), error, now));
    }

    #[test]
    fn a_user_has_a_share_of_the_requests() {
        let limits = |sessions, per_token| {
            let limits = Limits::new(sessions, per_token);
            (limits.requests, limits.per_user)
        };
        assert_eq!(limits(32, 4), (256, 32));
        assert_eq!(limits(1, 1), (256, 8));
        assert_eq!(limits(100, 100), (800, 400));
        assert_eq!(limits(usize::MAX, 1), (Semaphore::MAX_PERMITS, 8));

        let shares = Shares::new(Limits::new(1, 1));
        let mut alice: Vec<_> = (0..8).map(|_| shares.take("alice").unwrap()).collect();
        assert!(shares.take("alice").is_none());
        let bob = shares.take("bob").unwrap();
        alice.pop();
        assert!(shares.take("alice").is_some());
        drop((alice, bob));
        assert!(shares.users.lock().unwrap().is_empty());
    }

    /// Too many requests get an answer, so that their sessions do not seem lost.
    #[tokio::test]
    async fn requests_over_the_limit_are_told_so() {
        let dir = tempfile::tempdir().unwrap();
        let (ca, issuer) = ca();
        let (cert, key) = signed(&issuer, |_| {});
        let tls = load(dir.path(), &cert, &key, &ca).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(tls.current().server);
        let handshakes = Arc::new(Semaphore::new(1));
        let handshake = handshakes.clone().try_acquire_owned().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let requests = Arc::new(Semaphore::new(0));
            let app = Router::new().fallback(|| async { "served" });
            serve_connection(
                stream,
                acceptor,
                app,
                handshake,
                requests,
                &Rarely::default(),
            )
            .await;
        });

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(ca.as_bytes()).unwrap())
            .unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                certificates(Path::new("cert"), cert.as_bytes()).unwrap(),
                PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
            )
            .unwrap();
        let mut stream = tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(
                "peers.test".try_into().unwrap(),
                TcpStream::connect(address).await.unwrap(),
            )
            .await
            .unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 503 "), "{answer}");
        // Its place among the handshakes is free again.
        let _ = handshakes.acquire().await.unwrap();
    }
}
