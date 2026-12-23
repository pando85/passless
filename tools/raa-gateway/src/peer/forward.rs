//! The way to the other gateways: which there are, which of them is a user's, and one request to one of them.
//!
//! Each request has a connection of its own. So it is always clear whether any of it was sent, a changed
//! certificate counts at once, and there is no idle connection that may be dead. The handshake costs about
//! a millisecond, against the tenths of a second of a browser's action.

use super::{
    CLIENT_HEADER, Limits, Members, PATH, PeerTls, Peers, Rarely, Share, Shares, keep_alive,
};

use std::cmp::Reverse;
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, header};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// To connect, the TLS handshake included. A gateway that takes longer counts as gone.
const CONNECT_LIMIT: Duration = Duration::from_secs(2);
/// How long a gateway that could not be reached gets no new sessions.
const SKIP: Duration = Duration::from_secs(10);
/// How long a list of the gateways is good, and how long to wait for one.
const LOOKUP_AGE: Duration = Duration::from_secs(5);
const LOOKUP_LIMIT: Duration = Duration::from_secs(2);
/// For a complete answer. Tools may take long; this only ends the wait for a gateway that is stuck but
/// still there.
const ANSWER_LIMIT: Duration = Duration::from_secs(3600);
/// The largest answer: the largest line of an MCP server, with the snapshots that its gateway puts in.
const MAX_ANSWER_BYTES: usize = 64 * 1024 * 1024;
const WEIGHT_CONTEXT: &[u8] = b"raa-gateway/users-gateway/v1";

/// What goes along with a request, besides the headers of MCP.
const REQUEST_HEADERS: [HeaderName; 3] =
    [header::AUTHORIZATION, header::ACCEPT, header::CONTENT_TYPE];
/// And with its answer.
const ANSWER_HEADERS: [HeaderName; 5] = [
    header::CONTENT_TYPE,
    header::CACHE_CONTROL,
    header::ALLOW,
    header::RETRY_AFTER,
    header::WWW_AUTHENTICATE,
];
const MCP_HEADERS: &str = "mcp-";

/// Why there is no answer from a gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failed {
    /// No connection to it: nothing was sent.
    NotSent,
    /// This gateway has too many requests at others: nothing was sent.
    Busy,
    /// It broke off, or took too long. What became of the request is not known.
    Lost,
    /// It answered, with more than a gateway may send.
    TooLarge,
}

impl Failed {
    fn text(self) -> &'static str {
        match self {
            Self::NotSent => "not_sent",
            Self::Busy => "busy",
            Self::Lost => "lost",
            Self::TooLarge => "too_large",
        }
    }
}

/// How often requests went to other gateways, by how that ended.
#[derive(Debug, Default)]
pub struct Forwards {
    answered: AtomicU64,
    failed: [AtomicU64; 4],
}

impl Forwards {
    const FAILURES: [Failed; 4] = [
        Failed::NotSent,
        Failed::Busy,
        Failed::Lost,
        Failed::TooLarge,
    ];

    fn count<T>(&self, result: &Result<T, Failed>) {
        let counter = match result {
            Ok(_) => &self.answered,
            Err(failed) => &self.failed[*failed as usize],
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Each outcome and its count, all of them from the start on.
    pub fn counts(&self) -> [(&'static str, u64); 5] {
        let failed = |at: usize| {
            let count = self.failed[at].load(Ordering::Relaxed);
            (Self::FAILURES[at].text(), count)
        };
        let answered = self.answered.load(Ordering::Relaxed);
        [
            ("answered", answered),
            failed(0),
            failed(1),
            failed(2),
            failed(3),
        ]
    }
}

/// A request for another gateway.
#[derive(Debug, Clone)]
pub struct Outgoing<'a> {
    /// The external principal, who has a share of the requests that go out.
    pub user: &'a str,
    pub client: IpAddr,
    pub method: Method,
    /// As the client sent them. Only what the other gateway needs goes along.
    pub headers: &'a HeaderMap,
    pub body: Bytes,
}

/// The other gateways, as this one knows them.
#[derive(Debug)]
pub struct Others {
    /// This gateway's own address.
    own: IpAddr,
    port: u16,
    members: Members,
    tls: PeerTls,
    /// The members' addresses when they were last looked up.
    known: Mutex<Option<(Instant, Vec<IpAddr>)>>,
    /// Those that could not be reached, and when.
    unreachable: StdMutex<HashMap<IpAddr, Instant>>,
    open: Arc<Semaphore>,
    shares: Shares,
    forwards: Arc<Forwards>,
    lookup_failed: Rarely,
}

impl Others {
    pub fn new(own: IpAddr, peers: &Peers, limits: Limits) -> Self {
        Self {
            own,
            port: peers.listen.port(),
            members: peers.members.clone(),
            tls: peers.tls.clone(),
            known: Mutex::default(),
            unreachable: StdMutex::default(),
            open: Arc::new(Semaphore::new(limits.requests)),
            shares: Shares::new(limits),
            forwards: peers.forwards.clone(),
            lookup_failed: Rarely::default(),
        }
    }

    pub fn own(&self) -> IpAddr {
        self.own
    }

    /// The gateways for a new session of `user`, the one to ask first at the front. This one is among them,
    /// and those that could not be reached a moment ago are not.
    ///
    /// The order depends only on the user and the addresses (rendezvous hashing), so that all gateways
    /// send a user to the same one, and one that comes or goes changes nothing for the others' users.
    pub async fn in_order(&self, user: &str) -> Vec<IpAddr> {
        let addresses = self.addresses().await;
        let mut unreachable = self.lock_unreachable();
        unreachable.retain(|_, since| since.elapsed() < SKIP);
        let mut all: Vec<_> = addresses
            .iter()
            .map(IpAddr::to_canonical)
            // With two address families each gateway is listed twice.
            .filter(|address| address.is_ipv4() == self.own.is_ipv4() && *address != self.own)
            .filter(|address| !unreachable.contains_key(address))
            .chain([self.own])
            .collect();
        all.sort_by_cached_key(|address| Reverse(weight(user, *address)));
        all.dedup();
        all
    }

    async fn addresses(&self) -> Vec<IpAddr> {
        let name = match &self.members {
            Members::Fixed(addresses) => return addresses.clone(),
            Members::Name(name) => name,
        };
        // Held while looking up: who comes meanwhile waits for the same answer.
        let mut known = self.known.lock().await;
        if let Some((at, addresses)) = &*known
            && at.elapsed() < LOOKUP_AGE
        {
            return addresses.clone();
        }
        let lookup = tokio::net::lookup_host((name.as_str(), self.port));
        let found = match tokio::time::timeout(LOOKUP_LIMIT, lookup).await {
            Ok(Ok(found)) => Ok(found.map(|address| address.ip()).collect()),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("no answer in time".to_string()),
        };
        let addresses: Vec<_> = found.unwrap_or_else(|e| {
            if self.lookup_failed.now() {
                log::warn!("peers: cannot look up {name}, using what was known: {e}");
            }
            known.take().map(|(_, last)| last).unwrap_or_default()
        });
        *known = Some((Instant::now(), addresses.clone()));
        addresses
    }

    fn lock_unreachable(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, Instant>> {
        self.unreachable.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Have the gateway at `to` answer. The request is sent once at most.
    pub async fn forward(
        &self,
        to: IpAddr,
        outgoing: Outgoing<'_>,
    ) -> Result<Response<Body>, Failed> {
        let result = self.send(to, outgoing).await;
        self.forwards.count(&result);
        result
    }

    async fn send(&self, to: IpAddr, outgoing: Outgoing<'_>) -> Result<Response<Body>, Failed> {
        let open = self.open.clone();
        let open = (
            self.shares.take(outgoing.user).ok_or(Failed::Busy)?,
            open.try_acquire_owned().map_err(|_| Failed::Busy)?,
        );
        let stream = match self.connect(to).await {
            Ok(stream) => {
                self.lock_unreachable().remove(&to);
                stream
            }
            Err(e) => {
                log::warn!("peers: cannot reach {to}: {e}");
                self.lock_unreachable().insert(to, Instant::now());
                return Err(Failed::NotSent);
            }
        };
        let mut request = Request::new(http_body_util::Full::new(outgoing.body));
        *request.method_mut() = outgoing.method;
        *request.uri_mut() = hyper::Uri::from_static(PATH);
        copy_headers(outgoing.headers, request.headers_mut(), &REQUEST_HEADERS);
        let host = HeaderValue::from_str(&self.tls.name().to_str()).map_err(|_| Failed::NotSent)?;
        request.headers_mut().insert(header::HOST, host);
        // Set last: a client that sends this header itself is not believed.
        let client = outgoing.client.to_string();
        let client = HeaderValue::from_str(&client).map_err(|_| Failed::NotSent)?;
        request.headers_mut().insert(CLIENT_HEADER, client);

        // From here on something may have been sent.
        let lost = |e: &dyn fmt::Display| {
            log::warn!("peers: no answer from {to}: {e}");
            Failed::Lost
        };
        let deadline = tokio::time::Instant::now() + ANSWER_LIMIT;
        let answer = async {
            let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|e| lost(&e))?;
            // Closed when the client goes away, as its own connection is.
            let connection = AbortOnDrop(tokio::spawn(async move {
                let _ = connection.await;
            }));
            let answer = sender.send_request(request).await.map_err(|e| lost(&e))?;
            let (head, body) = answer.into_parts();
            let body = if is_event_stream(&head.headers) {
                Body::new(Events {
                    body,
                    _open: (connection, open),
                })
            } else {
                // Complete before anything is passed on: a client that gets half of an answer may ask again.
                match Limited::new(body, MAX_ANSWER_BYTES).collect().await {
                    Ok(whole) => Body::from(whole.to_bytes()),
                    Err(e) if e.is::<LengthLimitError>() => return Err(Failed::TooLarge),
                    Err(e) => return Err(lost(&e)),
                }
            };
            let mut answer = Response::new(body);
            *answer.status_mut() = head.status;
            copy_headers(&head.headers, answer.headers_mut(), &ANSWER_HEADERS);
            Ok(answer)
        };
        tokio::time::timeout_at(deadline, answer)
            .await
            .unwrap_or_else(|e| Err(lost(&e)))
    }

    /// A connection to the peer at `to`, which has shown the peers' certificate: whatever else has the
    /// address by now gets nothing, above all not the user's token.
    async fn connect(&self, to: IpAddr) -> Result<TlsStream<TcpStream>, String> {
        let connect = async {
            let stream = TcpStream::connect(SocketAddr::new(to, self.port)).await?;
            keep_alive(&stream)?;
            TlsConnector::from(self.tls.current().client)
                .connect(self.tls.name().clone(), stream)
                .await
        };
        match tokio::time::timeout(CONNECT_LIMIT, connect).await {
            Ok(connected) => connected.map_err(|e| e.to_string()),
            Err(_) => Err("no answer in time".to_string()),
        }
    }
}

fn weight(user: &str, address: IpAddr) -> [u8; 32] {
    let hash = Sha256::new().chain_update(WEIGHT_CONTEXT);
    // The length tells where the user begins.
    let hash = match address {
        IpAddr::V4(address) => hash.chain_update([4]).chain_update(address.octets()),
        IpAddr::V6(address) => hash.chain_update([16]).chain_update(address.octets()),
    };
    hash.chain_update(user).finalize().into()
}

/// Copy `names` and the headers of MCP.
fn copy_headers(from: &HeaderMap, to: &mut HeaderMap, names: &[HeaderName]) {
    for (name, value) in from {
        if names.contains(name) || name.as_str().starts_with(MCP_HEADERS) {
            to.append(name, value.clone());
        }
    }
}

fn is_event_stream(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/event-stream"))
}

/// Ends the task of a connection with whoever waits for it.
#[derive(Debug)]
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A stream of events, passed on as it comes.
struct Events {
    body: Incoming,
    _open: (AbortOnDrop, (Share, OwnedSemaphorePermit)),
}

impl hyper::body::Body for Events {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::super::PeerFiles;

    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

    fn others(own: &str, members: Members) -> Others {
        let dir = tempfile::tempdir().unwrap();
        let mut ca = CertificateParams::new(Vec::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["peers.test".to_string()])
            .unwrap()
            .signed_by(&key, &Issuer::new(ca, ca_key))
            .unwrap();
        let file = |name: &str, content: String| {
            std::fs::write(dir.path().join(name), content).unwrap();
            dir.path().join(name)
        };
        let files = PeerFiles {
            cert: file("cert", cert.pem()),
            key: file("key", key.serialize_pem()),
            ca: file("ca", ca_pem),
        };
        let own: IpAddr = own.parse().unwrap();
        let peers = Peers {
            listen: SocketAddr::new(own, 8443),
            members,
            tls: PeerTls::load(files, "peers.test").unwrap(),
            reload: super::super::DEFAULT_RELOAD,
            forwards: Arc::default(),
        };
        Others::new(own, &peers, Limits::new(1, 1))
    }

    fn fixed(addresses: &[&str]) -> Members {
        Members::Fixed(addresses.iter().map(|a| a.parse().unwrap()).collect())
    }

    #[tokio::test]
    async fn all_gateways_agree_on_a_users_gateway() {
        let addresses = ["10.0.0.1", "10.0.0.2", "10.0.0.3"];
        let one = others("10.0.0.1", fixed(&addresses));
        // In another order, twice, in another spelling, or with this gateway missing.
        let two = others(
            "10.0.0.2",
            fixed(&["10.0.0.3", "::ffff:10.0.0.1", "10.0.0.3", "fd00::1"]),
        );
        let fewer = others("10.0.0.1", fixed(&addresses[..2]));
        let mut first: HashMap<IpAddr, usize> = HashMap::new();
        for n in 0..300 {
            let user = format!("oidc:idp:{n}");
            let order = one.in_order(&user).await;
            assert_eq!(order.len(), 3);
            assert_eq!(order, two.in_order(&user).await);
            *first.entry(order[0]).or_default() += 1;
            // Without the third, only its own users move.
            let mut rest = order.clone();
            rest.retain(|address| address.to_string() != addresses[2]);
            assert_eq!(rest, fewer.in_order(&user).await);
        }
        assert!(first.values().all(|users| *users > 60), "{first:?}");
        // Other versions must agree too.
        let order = one.in_order("oidc:idp:alice").await;
        assert_eq!(order.first().unwrap().to_string(), "10.0.0.3");
    }

    #[tokio::test]
    async fn a_gateway_that_cannot_be_reached_is_skipped_for_new_sessions() {
        let others = others("127.0.0.1", fixed(&["127.0.0.1", "127.0.0.2"]));
        let away: IpAddr = "127.0.0.2".parse().unwrap();
        assert!(others.in_order("u").await.contains(&away));
        let headers = HeaderMap::new();
        let failed = others
            .forward(
                away,
                Outgoing {
                    user: "u",
                    client: others.own,
                    method: Method::POST,
                    headers: &headers,
                    body: Bytes::new(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(failed, Failed::NotSent);
        assert_eq!(others.in_order("u").await, [others.own]);
        let long_ago = Instant::now().checked_sub(SKIP).unwrap();
        others.lock_unreachable().insert(away, long_ago);
        assert!(others.in_order("u").await.contains(&away));
        assert_eq!(others.forwards.counts()[1], ("not_sent", 1));
    }

    #[tokio::test]
    async fn gateways_are_found_by_name() {
        let found = others("127.0.0.9", Members::Name("localhost".to_string()));
        let mut all = found.in_order("u").await;
        all.sort();
        assert_eq!(
            all.iter().map(IpAddr::to_string).collect::<Vec<_>>(),
            ["127.0.0.1", "127.0.0.9"]
        );
        // What was known stays while the name cannot be looked up.
        let long_ago = Instant::now().checked_sub(LOOKUP_AGE).unwrap();
        let last: IpAddr = "127.0.0.7".parse().unwrap();
        let lost = others("127.0.0.9", Members::Name("no such name".to_string()));
        assert_eq!(lost.in_order("u").await, [lost.own]);
        *lost.known.lock().await = Some((long_ago, vec![last]));
        assert!(lost.in_order("u").await.contains(&last));
    }
}
