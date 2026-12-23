//! Several gateways behind one address: the port on which a gateway serves its peers.
//!
//! A session lives on one gateway, and any gateway may get a request for it. This port is for the one that
//! got it. It has nothing but [`PATH`], and what arrives here is served here or refused, never sent on.
//!
//! - **Mutual TLS** (1.3) on every connection. All peers have the same certificate, from a CA made for them
//!   alone, so that an address that something else got meanwhile is not taken for a peer. The files are read
//!   again when they change.
//! - **A peer is believed only for the client's address** ([`CLIENT_HEADER`]). The user's token comes along
//!   and is checked again.
//! - One request per connection. What is open at once is limited, and so is the time that each step takes; a
//!   request itself may take long, and keep-alive ends it when the peer is gone.

use crate::refusals::WINDOW;

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::http::StatusCode;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use rustls::RootCertStore;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::version::TLS13;
use sha2::{Digest, Sha256};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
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

/// To complete a TLS handshake. A peer waits as long for a connection.
const HANDSHAKE_LIMIT: Duration = Duration::from_secs(2);
/// To send the head of a request, and then its body.
const RECEIVE_LIMIT: Duration = Duration::from_secs(10);
/// Connections that are not through the handshake. Further ones wait in the kernel's queue.
const MAX_HANDSHAKES: usize = 64;
/// Requests being served. Further ones are refused with 503, which a peer can tell from a lost gateway.
const MAX_REQUESTS: usize = 256;
/// How long a refused connection is drained, so that the peer reads why.
const ALERT_LINGER: Duration = Duration::from_secs(1);
/// A silent connection is probed after the first, then at each second one, and is dead at the third: found
/// within 20 s in all.
const KEEPALIVE: [Duration; 3] = [
    Duration::from_secs(5),
    Duration::from_secs(4),
    Duration::from_secs(15),
];

/// What a gateway with peers needs, besides the address and the key in [`crate::handle::Handles`].
#[derive(Debug, Clone)]
pub struct Peers {
    /// Where this gateway listens for its peers.
    pub listen: SocketAddr,
    pub tls: PeerTls,
    /// How often the certificate files are looked at.
    pub reload: Duration,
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
    current: Arc<Mutex<Loaded>>,
}

#[derive(Clone)]
struct Loaded {
    /// Of the files' content, to see a change.
    digest: [u8; 32],
    server: Arc<rustls::ServerConfig>,
}

impl fmt::Debug for PeerTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PeerTls").field(&self.files).finish()
    }
}

impl PeerTls {
    /// Read the files. A certificate that the peers would refuse is an error.
    pub fn load(files: PeerFiles) -> Result<Self, String> {
        let loaded = Loaded::read(&files, None)?.expect("nothing to be equal to");
        Ok(Self {
            files: Arc::new(files),
            current: Arc::new(Mutex::new(loaded)),
        })
    }

    fn current(&self) -> Loaded {
        let current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        current.clone()
    }

    /// Read the files again. New connections use what changed; an error leaves all as it was.
    pub fn reload(&self) -> Result<bool, String> {
        let before = self.current().digest;
        let Some(loaded) = Loaded::read(&self.files, Some(before))? else {
            return Ok(false);
        };
        *self.current.lock().unwrap_or_else(|e| e.into_inner()) = loaded;
        Ok(true)
    }

    /// Keep the certificate current.
    pub async fn watch(&self, interval: Duration) {
        let mut problem = None;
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
        }
    }
}

impl Loaded {
    /// `None` if the files' content has the digest `known`.
    fn read(files: &PeerFiles, known: Option<[u8; 32]>) -> Result<Option<Self>, String> {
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
        let key = PrivateKeyDer::from_pem_slice(&key)
            .map_err(|e| format!("{}: no private key: {e}", files.key.display()))?;
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .map_err(|e| format!("{}: {e}", files.ca.display()))?;
        verifier
            .verify_client_cert(&chain[0], &chain[1..], UnixTime::now())
            .map_err(|e| {
                format!(
                    "{}: peers with the CA of {} refuse it: {e}",
                    files.cert.display(),
                    files.ca.display()
                )
            })?;
        let mut server = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&TLS13])
            .and_then(|config| {
                config
                    .with_client_cert_verifier(verifier)
                    .with_single_cert(chain, key)
            })
            .map_err(|e| format!("{}: {e}", files.key.display()))?;
        // Every connection shows its certificate: one that was replaced is not good for longer.
        server.session_storage = Arc::new(NoServerSessionStorage {});
        server.send_tls13_tickets = 0;
        Ok(Some(Self {
            digest,
            server: Arc::new(server),
        }))
    }
}

/// Named, since another crate in the process may bring a second one.
fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

/// At least one.
fn certificates(path: &Path, pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, String> {
    let all: Vec<_> = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if all.is_empty() {
        return Err(format!("{}: no certificate in it", path.display()));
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

/// Serve `app` to peers until `shutdown` completes, and then the requests that are still open.
pub async fn serve(
    listener: TcpListener,
    tls: PeerTls,
    app: Router,
    shutdown: impl Future<Output = ()>,
) {
    let handshakes = Arc::new(Semaphore::new(MAX_HANDSHAKES));
    let requests = Arc::new(Semaphore::new(MAX_REQUESTS));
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
    let accept = acceptor.accept(stream).into_fallible();
    let stream = match tokio::time::timeout(HANDSHAKE_LIMIT, accept).await {
        Ok(Ok(stream)) => stream,
        Ok(Err((e, stream))) => {
            let level = if refused.now() {
                log::Level::Warn
            } else {
                log::Level::Debug
            };
            log::log!(level, "peers: refused a connection from {from}: {e}");
            linger(stream).await;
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
async fn linger(mut stream: TcpStream) {
    let drained = async {
        stream.shutdown().await?;
        let mut unread = [0; 1024];
        while stream.read(&mut unread).await? > 0 {}
        std::io::Result::Ok(())
    };
    let _ = tokio::time::timeout(ALERT_LINGER, drained).await;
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
        PeerTls::load(PeerFiles {
            cert: file("cert.pem", cert),
            key: file("key.pem", key),
            ca: file("ca.pem", ca),
        })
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
        let (other_ca, _) = self::ca();
        for (what, cert, key, ca, expected) in [
            ("no certificate", "", &key, &ca, "cert.pem: no certificate"),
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
                "ca.pem: no certificate",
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
        ] {
            let error = load(dir.path(), cert, key, ca).unwrap_err();
            assert!(error.contains(expected), "{what}: {error}");
        }
        std::fs::remove_file(dir.path().join("key.pem")).unwrap();
        let files = PeerFiles {
            cert: dir.path().join("cert.pem"),
            key: dir.path().join("key.pem"),
            ca: dir.path().join("ca.pem"),
        };
        let error = PeerTls::load(files).unwrap_err();
        assert!(error.contains("cannot read"), "{error}");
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
