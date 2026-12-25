//! The way to the other gateways: which there are, which of them is a user's, and one request to one of them.
//!
//! Each request has a connection of its own. So it is always clear whether any of it was sent, a changed
//! certificate counts at once, and there is no idle connection that may be dead. The handshake costs about
//! a millisecond, against the tenths of a second of a browser's action.

use super::{
    CLIENT_HEADER, DONE, Members, PATH, PeerTls, Peers, Rarely, VERDICT_HEADER, keep_alive,
};

use crate::lookup;
use crate::share::{Full, Limits, Share, Shares};

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::convert::Infallible;
use std::fmt;
use std::future::Future;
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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// To connect, the TLS handshake included. A gateway that takes longer counts as gone.
const CONNECT_LIMIT: Duration = Duration::from_secs(2);
/// Between attempts to reach the others at the start.
const RETRY: Duration = Duration::from_secs(1);
/// How long a gateway that could not be reached gets no new sessions.
const SKIP: Duration = Duration::from_secs(10);
/// How long a user is not asked for again whom all gateways refused. Anyone at the identity provider can have
/// a valid token.
const REFUSED: Duration = Duration::from_secs(10);
/// So many such users are remembered.
const MAX_REFUSED: usize = 10_000;
/// How long a list of the gateways is good, and how long to wait for one.
const LOOKUP_AGE: Duration = Duration::from_secs(5);
const LOOKUP_LIMIT: Duration = Duration::from_secs(3);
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
const ANSWER_HEADERS: [HeaderName; 6] = [
    HeaderName::from_static(VERDICT_HEADER),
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
    /// The user has too many requests at others: nothing was sent.
    Busy,
    /// This gateway has too many requests at others, or no file descriptors: nothing was sent, and it says
    /// nothing about the other gateway.
    Overloaded,
    /// It broke off, or took too long. What became of the request is not known.
    Lost,
    /// It answered, with more than a gateway may send.
    TooLarge,
    /// Nobody waits for the answer any more.
    GivenUp,
}

/// How often requests went to other gateways, by how that ended.
#[derive(Debug, Default)]
pub struct Forwards([AtomicU64; Self::OUTCOMES.len()]);

impl Forwards {
    /// The other gateway dealt with it, or said why not; then as in [`Failed`].
    const OUTCOMES: [&str; 8] = [
        "answered",
        "refused",
        "not_sent",
        "busy",
        "overloaded",
        "lost",
        "too_large",
        "given_up",
    ];

    fn count(&self, result: &Result<Response<Body>, Failed>) {
        let outcome = match result {
            Ok(answer) => {
                let verdict = answer.headers().get(VERDICT_HEADER);
                usize::from(verdict.is_none_or(|verdict| verdict != DONE))
            }
            Err(Failed::NotSent) => 2,
            Err(Failed::Busy) => 3,
            Err(Failed::Overloaded) => 4,
            Err(Failed::Lost) => 5,
            Err(Failed::TooLarge) => 6,
            Err(Failed::GivenUp) => 7,
        };
        self.0[outcome].fetch_add(1, Ordering::Relaxed);
    }

    /// Each outcome and its count, all of them from the start on.
    pub fn counts(&self) -> [(&'static str, u64); Self::OUTCOMES.len()] {
        std::array::from_fn(|n| (Self::OUTCOMES[n], self.0[n].load(Ordering::Relaxed)))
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
    /// Ends a stream of events that breaks off. Any other answer is complete, or there is none.
    pub last_event: Bytes,
    /// Whether this version knows a verdict other than [`DONE`]. An answer without one that it knows is as good
    /// as none.
    pub knows: fn(&str) -> bool,
}

/// The other gateways, as this one knows them.
#[derive(Debug)]
pub struct Others {
    /// This gateway's own address.
    own: IpAddr,
    port: u16,
    members: Members,
    tls: PeerTls,
    /// The members' addresses when they were last looked up, and whether that worked.
    known: Mutex<Option<(Instant, Vec<IpAddr>, bool)>>,
    /// Those that could not be reached, and when.
    unreachable: StdMutex<HashMap<IpAddr, Instant>>,
    /// The users whom all gateways refused, and when.
    refused: StdMutex<HashMap<String, Instant>>,
    shares: Shares,
    /// Of the ends of sessions. They have places of their own: a user whose calls hang in a session can still
    /// end it, and the calls with it.
    ends: Shares,
    /// Whether this gateway waits for no answer any more.
    cut_off: watch::Sender<bool>,
    forwards: Arc<Forwards>,
    lookup_failed: Rarely,
    unreachable_told: Rarely,
}

impl Others {
    /// `ends` are a part of the `limits`.
    pub fn new(own: IpAddr, peers: &Peers, limits: Limits, ends: Limits) -> Self {
        let others = Limits {
            all: limits.all.saturating_sub(ends.all),
            ..limits
        };
        Self {
            own,
            port: peers.listen.port(),
            members: peers.members.clone(),
            tls: peers.tls.clone(),
            known: Mutex::default(),
            unreachable: StdMutex::default(),
            refused: StdMutex::default(),
            shares: Shares::new(others),
            ends: Shares::new(ends),
            cut_off: watch::Sender::new(false),
            forwards: peers.forwards.clone(),
            lookup_failed: Rarely::default(),
            unreachable_told: Rarely::default(),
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
    ///
    /// Also returns whether these are all that there are.
    pub async fn in_order(&self, user: &str) -> (Vec<IpAddr>, bool) {
        let (others, mut complete) = self.others().await;
        let mut unreachable = self.lock_unreachable();
        unreachable.retain(|_, since| since.elapsed() < SKIP);
        let mut all: Vec<_> = others
            .into_iter()
            .filter(|address| {
                let skipped = unreachable.contains_key(address);
                complete &= !skipped;
                !skipped
            })
            .chain([self.own])
            .collect();
        all.sort_by_cached_key(|address| Reverse(weight(user, *address)));
        (all, complete)
    }

    /// The addresses of the others, and whether these are surely all.
    async fn others(&self) -> (BTreeSet<IpAddr>, bool) {
        let (addresses, all) = self.addresses().await;
        let others = addresses
            .iter()
            .map(IpAddr::to_canonical)
            // With two address families each gateway is listed twice.
            .filter(|address| address.is_ipv4() == self.own.is_ipv4() && *address != self.own);
        (others.collect(), all)
    }

    /// Wait until this gateway has reached each of the others once, for `limit` at most. A network policy may let it
    /// through only a while after its start, and until then clients would lose the sessions that others have.
    pub async fn reach(&self, limit: Duration) {
        if limit.is_zero() {
            return;
        }
        let mut reached = BTreeSet::new();
        let mut missing = BTreeMap::new();
        let reaching = async {
            loop {
                let (others, all) = self.others().await;
                missing = others
                    .difference(&reached)
                    .map(|to| (*to, "no answer yet".to_string()))
                    .collect();
                let mut attempts = JoinSet::new();
                for to in missing.keys().copied() {
                    let greet = greet(self.tls.clone(), SocketAddr::new(to, self.port));
                    attempts.spawn(async move { (to, greet.await) });
                }
                while let Some(Ok((to, answered))) = attempts.join_next().await {
                    match answered {
                        Ok(()) => {
                            missing.remove(&to);
                            reached.insert(to);
                        }
                        Err(e) => _ = missing.insert(to, e.to_string()),
                    }
                }
                if all && missing.is_empty() {
                    return;
                }
                tokio::time::sleep(RETRY).await;
            }
        };
        if tokio::time::timeout(limit, reaching).await.is_ok() {
            return;
        }
        if missing.is_empty() {
            log::info!(
                "peers: the name of the others cannot be looked up; this may be the first gateway"
            );
        } else {
            let missing: Vec<_> = missing.iter().map(|(to, e)| format!("{to}: {e}")).collect();
            let missing = missing.join("; ");
            log::warn!(
                "peers: could not reach every gateway, clients may lose their sessions: {missing}"
            );
        }
    }

    /// Remember that no gateway knows `user`.
    pub fn refused_by_all(&self, user: &str) {
        let mut refused = self.refused.lock().unwrap_or_else(|e| e.into_inner());
        if refused.len() >= MAX_REFUSED {
            refused.retain(|_, since| since.elapsed() < REFUSED);
        }
        if refused.len() < MAX_REFUSED {
            refused.insert(user.to_string(), Instant::now());
        }
    }

    /// Whether all gateways refused `user` a moment ago.
    pub fn was_refused(&self, user: &str) -> bool {
        let refused = self.refused.lock().unwrap_or_else(|e| e.into_inner());
        refused
            .get(user)
            .is_some_and(|since| since.elapsed() < REFUSED)
    }

    /// The members, and whether these are surely all.
    async fn addresses(&self) -> (Vec<IpAddr>, bool) {
        let name = match &self.members {
            Members::Fixed(addresses) => return (addresses.clone(), true),
            Members::Name(name) => name,
        };
        // Held while looking up: who comes meanwhile waits for the same answer.
        let mut known = self.known.lock().await;
        if let Some((at, addresses, all)) = &*known
            && at.elapsed() < LOOKUP_AGE
        {
            return (addresses.clone(), *all);
        }
        let found = lookup::addresses(name, LOOKUP_LIMIT, || Ok(())).await;
        let all = found.is_ok();
        let addresses = found.unwrap_or_else(|e| {
            if self.lookup_failed.now() {
                log::warn!("peers: cannot look up {name}, using what was known: {e}");
            }
            known.take().map(|(_, last, _)| last).unwrap_or_default()
        });
        *known = Some((Instant::now(), addresses.clone(), all));
        (addresses, all)
    }

    fn lock_unreachable(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, Instant>> {
        self.unreachable.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// This gateway stops: end the requests that are on their way, as if the other gateways had broken off.
    pub fn cut_off(&self) {
        self.cut_off.send_replace(true);
    }

    fn until_cut_off(&self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        let mut cut_off = self.cut_off.subscribe();
        Box::pin(async move {
            let never = cut_off.wait_for(|cut_off| *cut_off).await.is_err();
            if never {
                std::future::pending::<()>().await;
            }
        })
    }

    /// Have the gateway at `to` answer, unless `given_up` completes first. The request is sent once at most.
    pub async fn forward(
        &self,
        to: IpAddr,
        outgoing: Outgoing<'_>,
        given_up: impl Future<Output = ()>,
    ) -> Result<Response<Body>, Failed> {
        let result = tokio::select! {
            result = self.send(to, outgoing) => result,
            () = given_up => Err(Failed::GivenUp),
            () = self.until_cut_off() => Err(Failed::Lost),
        };
        self.forwards.count(&result);
        result
    }

    async fn send(&self, to: IpAddr, outgoing: Outgoing<'_>) -> Result<Response<Body>, Failed> {
        let shares = match outgoing.method {
            Method::DELETE => &self.ends,
            _ => &self.shares,
        };
        let share = shares.take(outgoing.user, 1).map_err(|full| match full {
            Full::User => Failed::Busy,
            Full::All => Failed::Overloaded,
        })?;
        let stream = match connect(self.tls.clone(), SocketAddr::new(to, self.port)).await {
            Ok(stream) => {
                self.lock_unreachable().remove(&to);
                stream
            }
            Err(e) if is_local(&e) => {
                self.tell_unreachable(format_args!("cannot connect to {to}: {e}"));
                return Err(Failed::Overloaded);
            }
            Err(e) => {
                self.tell_unreachable(format_args!("cannot reach {to}: {e}"));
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
            // Closed when nobody waits for the answer.
            let connection = AbortOnDrop(tokio::spawn(async move {
                let _ = connection.await;
            }));
            let answer = match sender.try_send_request(request).await {
                Ok(answer) => answer,
                Err(mut failed) => {
                    let unsent = failed.take_message().is_some();
                    let e = failed.into_error();
                    // In TLS 1.3 this end is through the handshake before the other one has checked it.
                    // Its refusal may arrive before the request has left, or after.
                    if !unsent && !is_refused_handshake(&e) {
                        return Err(lost(&source(&e)));
                    }
                    self.tell_unreachable(format_args!("{to} takes no request: {}", source(&e)));
                    self.lock_unreachable().insert(to, Instant::now());
                    return Err(Failed::NotSent);
                }
            };
            let (head, body) = answer.into_parts();
            let verdict = head.headers.get(VERDICT_HEADER);
            let verdict = verdict.and_then(|verdict| verdict.to_str().ok());
            if !verdict.is_some_and(|verdict| verdict == DONE || (outgoing.knows)(verdict)) {
                return Err(lost(&"this version does not understand what it did"));
            }
            let body = if is_event_stream(&head.headers) {
                let cut_off = self.until_cut_off();
                Body::new(Events {
                    body: Some(body),
                    end: Box::pin(async move {
                        tokio::select! {
                            () = tokio::time::sleep_until(deadline) => {}
                            () = cut_off => {}
                        }
                    }),
                    pending: Vec::new(),
                    last_event: outgoing.last_event,
                    _open: (connection, share),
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

    /// While a gateway is gone, each request for its sessions finds that out again.
    fn tell_unreachable(&self, problem: fmt::Arguments<'_>) {
        let level = if self.unreachable_told.now() {
            log::Level::Warn
        } else {
            log::Level::Debug
        };
        log::log!(level, "peers: {problem}");
    }
}

/// A connection to the peer at `to`, which has shown the peers' certificate: whatever else has the address by
/// now gets nothing, above all not the user's token.
async fn connect(tls: PeerTls, to: SocketAddr) -> std::io::Result<TlsStream<TcpStream>> {
    let connect = async {
        let stream = TcpStream::connect(to).await?;
        keep_alive(&stream)?;
        TlsConnector::from(tls.current().client)
            .connect(tls.name().clone(), stream)
            .await
    };
    tokio::time::timeout(CONNECT_LIMIT, connect)
        .await
        .unwrap_or_else(|_| Err(std::io::Error::other("no answer in time")))
}

/// Get any answer from the peer at `to`. The handshake alone does not show that it takes this gateway's
/// certificate: in TLS 1.3 this end is through before the other one has checked it.
async fn greet(tls: PeerTls, to: SocketAddr) -> std::io::Result<()> {
    let mut stream = connect(tls, to).await?;
    let ask = async {
        let request = b"GET / HTTP/1.1\r\nHost: peer\r\nConnection: close\r\n\r\n";
        stream.write_all(request).await?;
        // Nothing is served there, and 404 is an answer.
        match stream.read(&mut [0; 512]).await? {
            0 => Err(std::io::ErrorKind::UnexpectedEof.into()),
            _ => Ok(()),
        }
    };
    tokio::time::timeout(CONNECT_LIMIT, ask)
        .await
        .unwrap_or_else(|_| Err(std::io::Error::other("no answer in time")))
}

/// Whether this gateway lacks something, so that nothing was found out about the other one.
fn is_local(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(
            libc::EMFILE
                | libc::ENFILE
                | libc::ENOBUFS
                | libc::ENOMEM
                | libc::EADDRNOTAVAIL
                | libc::EAGAIN
        )
    )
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

/// What `error` is about: hyper's own text only says that something failed.
fn source(error: &hyper::Error) -> String {
    std::error::Error::source(error).map_or_else(|| error.to_string(), ToString::to_string)
}

/// Whether the other side ended the TLS handshake with an alert, so that it read nothing of the request.
fn is_refused_handshake(error: &hyper::Error) -> bool {
    use rustls::AlertDescription as Alert;
    let alert = std::error::Error::source(error)
        .and_then(|e| e.downcast_ref::<std::io::Error>()?.get_ref())
        .and_then(|e| e.downcast_ref::<rustls::Error>());
    // Those with which a server refuses a client's certificate.
    matches!(
        alert,
        Some(rustls::Error::AlertReceived(
            Alert::BadCertificate
                | Alert::UnsupportedCertificate
                | Alert::CertificateRevoked
                | Alert::CertificateExpired
                | Alert::CertificateUnknown
                | Alert::CertificateRequired
                | Alert::UnknownCA
                | Alert::AccessDenied
                | Alert::DecryptError
                | Alert::HandshakeFailure
        ))
    )
}

/// Ends the task of a connection with whoever waits for it.
#[derive(Debug)]
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A stream of events, passed on as it comes, one or more whole events at a time. If it breaks off, the rest
/// of an event is dropped and `last_event` follows, so that the client has an answer.
struct Events {
    /// Until it has ended.
    body: Option<Incoming>,
    /// Completes when it has taken too long, or this gateway stops.
    end: Pin<Box<dyn Future<Output = ()> + Send>>,
    /// The beginning of an event.
    pending: Vec<u8>,
    last_event: Bytes,
    _open: (AbortOnDrop, Share),
}

impl hyper::body::Body for Events {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let this = &mut *self;
        while let Some(body) = &mut this.body {
            let frame = match Pin::new(body).poll_frame(cx) {
                Poll::Ready(frame) => frame,
                Poll::Pending if this.end.as_mut().poll(cx).is_pending() => {
                    return Poll::Pending;
                }
                Poll::Pending => {
                    log::warn!("peers: a stream of events takes too long, or this gateway stops");
                    this.body = None;
                    return Poll::Ready(Some(Ok(Frame::data(this.last_event.clone()))));
                }
            };
            match frame {
                Some(Ok(frame)) => {
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    // What was there has no end of an event in it, but perhaps the beginning of one.
                    let looked_at = this.pending.len().saturating_sub(3);
                    this.pending.extend_from_slice(&data);
                    let whole = match end_of_events(&this.pending[looked_at..]) {
                        0 => 0,
                        end => looked_at + end,
                    };
                    if whole > 0 {
                        let rest = this.pending.split_off(whole);
                        let events = std::mem::replace(&mut this.pending, rest);
                        return Poll::Ready(Some(Ok(Frame::data(events.into()))));
                    }
                    if this.pending.len() <= MAX_ANSWER_BYTES {
                        continue;
                    }
                    log::warn!("peers: an event is too large");
                }
                Some(Err(e)) => log::warn!("peers: a stream of events broke off: {}", source(&e)),
                None => {
                    this.body = None;
                    break;
                }
            }
            this.body = None;
            return Poll::Ready(Some(Ok(Frame::data(this.last_event.clone()))));
        }
        Poll::Ready(None)
    }
}

/// Where the last whole event in `text` ends: after an empty line.
fn end_of_events(text: &[u8]) -> usize {
    [&b"\n\n"[..], b"\r\n\r\n", b"\r\r"]
        .iter()
        .filter_map(|end| {
            let at = text.windows(end.len()).rposition(|part| part == *end)?;
            Some(at + end.len())
        })
        .max()
        .unwrap_or(0)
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
            reload: crate::tls::DEFAULT_RELOAD,
            reach: Duration::ZERO,
            forwards: Arc::default(),
        };
        let limits = super::super::limits(1, 1);
        Others::new(own, &peers, limits, super::super::ends(limits, 1))
    }

    fn fixed(addresses: &[&str]) -> Members {
        Members::Fixed(addresses.iter().map(|a| a.parse().unwrap()).collect())
    }

    /// A lookup that fails may hide the others, so it is tried again, but not for ever.
    #[tokio::test]
    async fn waits_for_a_lookup_that_works() {
        let limit = Duration::from_millis(1500);
        let took = async |members| {
            let started = Instant::now();
            others("10.0.0.1", members).reach(limit).await;
            started.elapsed()
        };
        assert!(took(fixed(&["10.0.0.1"])).await < limit);
        // Fails without a question to a name server.
        let failing = took(Members::Name("\0".to_string())).await;
        assert!((limit..limit * 3).contains(&failing), "{failing:?}");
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
            let order = one.in_order(&user).await.0;
            assert_eq!(order.len(), 3);
            assert_eq!(order, two.in_order(&user).await.0);
            *first.entry(order[0]).or_default() += 1;
            // Without the third, only its own users move.
            let mut rest = order.clone();
            rest.retain(|address| address.to_string() != addresses[2]);
            assert_eq!(rest, fewer.in_order(&user).await.0);
        }
        assert!(first.values().all(|users| *users > 60), "{first:?}");
        // Other versions must agree too.
        let order = one.in_order("oidc:idp:alice").await.0;
        assert_eq!(order.first().unwrap().to_string(), "10.0.0.3");
    }

    #[tokio::test]
    async fn a_gateway_that_cannot_be_reached_is_skipped_for_new_sessions() {
        let others = others("127.0.0.1", fixed(&["127.0.0.1", "127.0.0.2"]));
        let away: IpAddr = "127.0.0.2".parse().unwrap();
        assert!(others.in_order("u").await.0.contains(&away));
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
                    last_event: Bytes::new(),
                    knows: |_| false,
                },
                std::future::pending(),
            )
            .await
            .unwrap_err();
        assert_eq!(failed, Failed::NotSent);
        assert_eq!(others.in_order("u").await, (vec![others.own], false));
        let long_ago = Instant::now().checked_sub(SKIP).unwrap();
        others.lock_unreachable().insert(away, long_ago);
        let (all, complete) = others.in_order("u").await;
        assert!(all.contains(&away) && complete);
        assert_eq!(others.forwards.counts()[2], ("not_sent", 1));
    }

    #[test]
    fn a_refused_user_is_remembered_for_a_while() {
        let others = others("127.0.0.1", fixed(&[]));
        assert!(!others.was_refused("a"));
        others.refused_by_all("a");
        assert!(others.was_refused("a") && !others.was_refused("b"));
        let long_ago = Instant::now().checked_sub(REFUSED).unwrap();
        let mut refused = others.refused.lock().unwrap();
        refused.insert("a".to_string(), long_ago);
        refused.extend((0..MAX_REFUSED).map(|n| (n.to_string(), long_ago)));
        drop(refused);
        assert!(!others.was_refused("a"));
        others.refused_by_all("b");
        assert!(others.was_refused("b"));
        assert_eq!(others.refused.lock().unwrap().len(), 1);
    }

    #[test]
    fn only_whole_events_are_passed_on() {
        for (text, end) in [
            ("", 0),
            ("data: 1\n", 0),
            ("data: 1\n\n", 9),
            ("data: 1\n\ndata: 2\n", 9),
            ("data: 1\r\n\r\ndata: 2\r\n\r\n:", 22),
            ("data: 1\r\rd", 9),
        ] {
            assert_eq!(end_of_events(text.as_bytes()), end, "{text:?}");
        }
    }

    #[tokio::test]
    async fn gateways_are_found_by_name() {
        let found = others("127.0.0.9", Members::Name("localhost".to_string()));
        let (mut all, complete) = found.in_order("u").await;
        assert!(complete);
        all.sort();
        assert_eq!(
            all.iter().map(IpAddr::to_string).collect::<Vec<_>>(),
            ["127.0.0.1", "127.0.0.9"]
        );
        // What was known stays while the name cannot be looked up.
        let long_ago = Instant::now().checked_sub(LOOKUP_AGE).unwrap();
        let last: IpAddr = "127.0.0.7".parse().unwrap();
        let lost = others("127.0.0.9", Members::Name("no such name".to_string()));
        assert_eq!(lost.in_order("u").await, (vec![lost.own], false));
        *lost.known.lock().await = Some((long_ago, vec![last], true));
        for _ in 0..2 {
            let (known, complete) = lost.in_order("u").await;
            assert!(known.contains(&last) && !complete);
        }
    }

    /// Run by [`without_descriptors_nothing_is_found_out_about_the_others`] in a process of its own, as it
    /// uses up all file descriptors.
    #[tokio::test]
    async fn without_descriptors_child() {
        if std::env::var_os("RAA_WITHOUT_DESCRIPTORS").is_none() {
            return;
        }
        let others = others("127.0.0.1", fixed(&["127.0.0.1", "127.0.0.2"]));
        let away: IpAddr = "127.0.0.2".parse().unwrap();
        // SAFETY: plain system calls; the limit is a valid struct.
        unsafe {
            let limit = libc::rlimit {
                rlim_cur: 64,
                rlim_max: 64,
            };
            assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
            while libc::dup(0) >= 0 {}
        }
        let headers = HeaderMap::new();
        let outgoing = Outgoing {
            user: "u",
            client: away,
            method: Method::DELETE,
            headers: &headers,
            body: Bytes::new(),
            last_event: Bytes::new(),
            knows: |_| false,
        };
        let result = others.forward(away, outgoing, std::future::pending()).await;
        assert_eq!(result.unwrap_err(), Failed::Overloaded);
        assert!(others.in_order("u").await.0.contains(&away));
        println!("checked");
    }

    #[test]
    fn without_descriptors_nothing_is_found_out_about_the_others() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["without_descriptors_child", "--nocapture"])
            .env("RAA_WITHOUT_DESCRIPTORS", "1")
            .output()
            .unwrap();
        let output = String::from_utf8_lossy(&child.stdout);
        assert!(child.status.success(), "{output}");
        assert!(output.contains("checked"), "{output}");
    }
}
