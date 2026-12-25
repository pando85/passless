//! Serving HTTP to whoever reaches a port, without letting connections use up the open files that sessions
//! need.
//!
//! - Each connection serves one request. A client need not guess whether a kept connection is still open,
//!   and none is left idle.
//! - A request must arrive in time. Serving it may take long, and so may its answer.
//! - A request can be answered before its body has arrived. What still comes is then thrown away for a while:
//!   if the connection were closed at once, the client would see that and not the answer. Such a connection can
//!   be closed for another one.
//! - What is open at once is limited. At the limit, a new connection takes the place of the one that has
//!   waited longest, of those that have not sent an accepted request before those whose body is on its way
//!   ([`Place::receive`]). One that waits for the server, which checks its request ([`Place::check`]) or serves
//!   it, is never closed for another. Some places are kept free of such, so that short requests such as health
//!   checks always get through.
//! - With a certificate ([`ServerTls`]) a connection begins with a TLS handshake. It is one that waits for its request
//!   until then, like any other.
//! - Clients have no share per address: behind a proxy they all have the same. Users have one
//!   ([`Place::hold`]).

use crate::refusals::Rarely;
use crate::share::Share;
use crate::tls::ServerTls;

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::ConnectInfo;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use hyper::body::{Body, Incoming};
use hyper::server::conn::http1;
use hyper::service::{Service, service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::task::JoinSet;
use tokio::time::Sleep;
use tokio_rustls::TlsAcceptor;

/// The fewest connections a gateway works with.
pub const MIN: usize = 16;
/// The most that can be set: Linux lets no process have more files open, unless told to.
pub const MAX: usize = 1024 * 1024;
/// The most without a setting, whatever the open files allow.
const DEFAULT_MAX: usize = 1024;
/// Open files of the gateway itself: listeners, logs, the runtime, identity providers, the daemon.
const OWN_FILES: usize = 64;
/// Open files of a session: two pipes and the handle of its wrapper, and one to spare for what is there for a
/// moment (the commands that open and lock its store, a wrapper that ends while another starts).
const SESSION_FILES: usize = 4;
/// Open files of a request: its connection, and the token file or a name lookup.
const REQUEST_FILES: usize = 2;
/// A request that comes with its connection is read long before. Only one that waits longer makes room, so
/// that many clients at once do not end each other's connections; further ones wait to be accepted.
const PATIENCE: Duration = Duration::from_millis(250);
/// How long the requests under way when the gateway stops may still take to arrive.
const LAST_REQUESTS: Duration = Duration::from_secs(1);
/// What a connection reads at once, about: a head that is much larger gets 431. A large body fills it, and it stays
/// until the answer.
pub const BUFFER: usize = 64 * 1024;
/// What still comes of a request that is answered is read up to here: the largest one that is accepted.
const MAX_THROWN_AWAY: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Connections at once.
    pub connections: usize,
    /// To send the head of a request, and before that to complete a TLS handshake.
    pub head: Duration,
    /// To send its body.
    pub body: Duration,
    /// When a client is gone: it answers no probe, or takes nothing of what it is sent.
    pub dead: Duration,
    /// For the requests that are open when the ports close.
    pub last: Duration,
}

impl Limits {
    pub fn new(connections: usize) -> Self {
        Self {
            connections,
            head: Duration::from_secs(10),
            body: Duration::from_secs(30),
            dead: Duration::from_secs(60),
            last: Duration::from_secs(10),
        }
    }

    /// Requests served at once.
    pub fn requests(&self) -> usize {
        self.connections - (self.connections / 8).clamp(1, 32)
    }
}

/// The connections for which a process with so many open files has room besides `max_sessions` sessions.
/// It may be less than [`MIN`]. `peers` is what other gateways need ([`crate::peer::files`]).
pub fn fitting(open_files: u64, max_sessions: usize, peers: usize) -> usize {
    let sessions = max_sessions.saturating_mul(SESSION_FILES);
    let left = usize::try_from(open_files)
        .unwrap_or(usize::MAX)
        .saturating_sub(OWN_FILES)
        .saturating_sub(sessions)
        .saturating_sub(peers);
    (left / REQUEST_FILES).min(DEFAULT_MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Its request has not arrived, or is refused.
    Silent,
    /// The server decides whether to accept its request.
    Checked,
    /// Its request is accepted, and the body is on its way.
    Receiving,
}

/// A connection whose request is not served yet.
struct Waiter {
    stage: Stage,
    /// When the stage began.
    since: Instant,
    close: oneshot::Sender<()>,
}

/// The connections whose request is not served yet.
#[derive(Default)]
struct Waiting {
    connections: HashMap<u64, Waiter>,
    /// How many of them are [`Stage::Checked`].
    checked: usize,
    next: u64,
    notice: Rarely,
}

impl Waiting {
    /// The connection to close for another one, and since when it waits.
    fn replaceable(&self) -> Option<(u64, Instant)> {
        let oldest = |stage| {
            let connections = self.connections.iter();
            let connections = connections.filter(|(_, waiter)| waiter.stage == stage);
            connections.min_by_key(|(_, waiter)| waiter.since)
        };
        let (id, waiter) = oldest(Stage::Silent).or_else(|| oldest(Stage::Receiving))?;
        Some((*id, waiter.since))
    }

    /// False when the connection is being closed.
    fn enter(&mut self, id: u64, stage: Stage) -> bool {
        let Some(waiter) = self.connections.get_mut(&id) else {
            return false;
        };
        self.checked -= usize::from(waiter.stage == Stage::Checked);
        self.checked += usize::from(stage == Stage::Checked);
        waiter.stage = stage;
        waiter.since = Instant::now();
        true
    }

    fn remove(&mut self, id: u64) -> Option<Waiter> {
        let waiter = self.connections.remove(&id)?;
        self.checked -= usize::from(waiter.stage == Stage::Checked);
        Some(waiter)
    }
}

struct Room {
    places: Arc<Semaphore>,
    limits: Limits,
    waiting: Mutex<Waiting>,
    no_handshake: Rarely,
}

impl Room {
    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place for one more connection.
    async fn place(&self) -> Option<OwnedSemaphorePermit> {
        let permit = || self.places.clone().acquire_owned();
        loop {
            let patience = match self.waiting().replaceable() {
                Some((_, since)) => PATIENCE.saturating_sub(since.elapsed()),
                None => PATIENCE,
            };
            if let Ok(permit) = tokio::time::timeout(patience, permit()).await {
                return permit.ok();
            }
            if self.close_one() {
                return permit().await.ok();
            }
        }
    }

    /// Close a connection for another one, if it has waited long enough.
    fn close_one(&self) -> bool {
        let mut waiting = self.waiting();
        let Some((id, since)) = waiting.replaceable() else {
            return false;
        };
        if since.elapsed() < PATIENCE {
            return false;
        }
        if let Some(waiter) = waiting.remove(id) {
            let _ = waiter.close.send(());
        }
        self.notice(&mut waiting, "closing the ones that wait longest");
        true
    }

    /// Whether one more request can be checked or served.
    fn has_room(&self, waiting: &mut Waiting) -> bool {
        let open = self.limits.connections - self.places.available_permits();
        let replaceable = waiting.connections.len() - waiting.checked;
        let room = open - replaceable < self.limits.requests();
        if !room {
            self.notice(waiting, "refusing requests");
        }
        room
    }

    fn notice(&self, waiting: &mut Waiting, what: &str) {
        if waiting.notice.now() {
            let limit = self.limits.connections;
            log::warn!("at the limit of {limit} connections: {what}");
        }
    }
}

/// A connection's entry in its room; the task of the connection removes it. Requests have it as an extension.
#[derive(Clone)]
pub struct Place {
    room: Arc<Room>,
    id: u64,
    /// Some of the request's body may still come.
    unread: Arc<AtomicBool>,
    held: Arc<Mutex<Held>>,
}

/// What the request takes of its user's share.
#[derive(Default)]
struct Held {
    share: Option<Share>,
    /// The connection has ended.
    ended: bool,
}

impl Place {
    fn new(room: &Arc<Room>) -> (Self, oneshot::Receiver<()>) {
        let (close, closed) = oneshot::channel();
        let mut waiting = room.waiting();
        let id = waiting.next;
        waiting.next += 1;
        let waiter = Waiter {
            stage: Stage::Silent,
            since: Instant::now(),
            close,
        };
        waiting.connections.insert(id, waiter);
        let place = Self {
            room: room.clone(),
            id,
            unread: Arc::default(),
            held: Arc::default(),
        };
        (place, closed)
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keep what the request takes of its user's share until the connection has ended.
    pub fn hold(&self, share: Share) {
        let mut held = self.held();
        if !held.ended {
            held.share = Some(share);
        }
    }

    fn enter(&self, stage: Stage) {
        self.room.waiting().enter(self.id, stage);
    }

    /// Decide with `check` whether to accept the request. The connection is kept until then: it is not the client
    /// that takes its time. An error of `check` is an answer already.
    pub async fn check<T>(
        &self,
        check: impl Future<Output = Result<T, Response>>,
    ) -> Result<T, Response> {
        let room = &self.room;
        let begun = {
            let mut waiting = room.waiting();
            room.has_room(&mut waiting) && waiting.enter(self.id, Stage::Checked)
        };
        if !begun {
            return Err(overloaded("too many requests at once\n"));
        }
        let checked = check.await;
        self.enter(Stage::Silent);
        checked
    }

    /// Receive the rest of an accepted request with `read` in time, and then keep the connection until it is
    /// answered. An error of `read` is an answer already.
    pub async fn receive<T>(
        &self,
        read: impl Future<Output = Result<T, Response>>,
    ) -> Result<T, Response> {
        self.receive_within(self.room.limits.body, read).await
    }

    /// Like [`Self::receive`], with another `limit` if that is shorter.
    pub async fn receive_within<T>(
        &self,
        limit: Duration,
        read: impl Future<Output = Result<T, Response>>,
    ) -> Result<T, Response> {
        self.enter(Stage::Receiving);
        let received = tokio::time::timeout(limit.min(self.room.limits.body), read)
            .await
            .unwrap_or_else(|_| Err(StatusCode::REQUEST_TIMEOUT.into_response()))
            .inspect_err(|_| self.enter(Stage::Silent))?;
        self.unread.store(false, Ordering::SeqCst);
        if self.serve() {
            return Ok(received);
        }
        Err(overloaded("too many requests at once\n"))
    }

    /// Like [`Self::receive`], for a request without a body that is to be served also if its client went away
    /// while it was checked. If it has a body all the same, nothing waits for that: the connection ends with the
    /// answer.
    pub fn accept(&self) -> Result<(), Response> {
        let mut waiting = self.room.waiting();
        if waiting.connections.contains_key(&self.id) && !self.room.has_room(&mut waiting) {
            return Err(overloaded("too many requests at once\n"));
        }
        waiting.remove(self.id);
        self.unread.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// From here on the connection is not closed for another one; false when there is no room for one more
    /// such, or when it is being closed.
    fn serve(&self) -> bool {
        let mut waiting = self.room.waiting();
        self.room.has_room(&mut waiting) && waiting.remove(self.id).is_some()
    }

    fn leave(&self) {
        self.room.waiting().remove(self.id);
        *self.held() = Held {
            share: None,
            ended: true,
        };
    }
}

/// The client may try again soon.
pub fn overloaded(text: &'static str) -> Response {
    let retry = [(header::RETRY_AFTER, "5")];
    (StatusCode::SERVICE_UNAVAILABLE, retry, text).into_response()
}

/// Serve `app` on `listener`, over HTTPS if there is a certificate, until `shutdown` completes, and then the
/// requests that are still open, until `last` does. The connections of those that take longer are returned;
/// dropping them closes them.
///
/// Handlers whose requests may take long, or have a body, need [`Place::receive`] or [`Place::accept`], and before it
/// [`Place::check`] if it takes a while to know whether they are accepted.
pub async fn serve(
    listener: TcpListener,
    tls: Option<ServerTls>,
    limits: Limits,
    app: Router,
    shutdown: impl Future<Output = ()>,
    last: impl Future<Output = ()>,
) -> JoinSet<()> {
    let room = Arc::new(Room {
        places: Arc::new(Semaphore::new(limits.connections)),
        limits,
        waiting: Mutex::default(),
        no_handshake: Rarely::default(),
    });
    let mut connections = JoinSet::new();
    let mut shutdown = std::pin::pin!(shutdown);
    let failed = Rarely::default();
    loop {
        // The end first: accepting may fail again and again.
        let accepted = tokio::select! {
            biased;
            () = &mut shutdown => break,
            accepted = listener.accept() => accepted,
        };
        let (stream, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(e) => {
                if failed.now() {
                    log::error!("cannot accept connections: {e}");
                }
                // Out of open files, most likely.
                tokio::select! {
                    biased;
                    () = &mut shutdown => break,
                    () = tokio::time::sleep(Duration::from_secs(1)) => continue,
                }
            }
        };
        let Some(permit) = room.place().await else {
            break;
        };
        let (place, closed) = Place::new(&room);
        let app = app.clone();
        let tls = tls.as_ref().map(|tls| TlsAcceptor::from(tls.config()));
        connections.spawn(async move {
            tokio::select! {
                Ok(()) = closed => log::debug!("closed a connection from {peer} for another"),
                () = serve_connection(stream, tls, peer, app, place.clone()) => {}
            }
            place.leave();
            drop(permit);
        });
        while connections.try_join_next().is_some() {}
    }
    drop(listener);
    let mut last = std::pin::pin!(last);
    let over = tokio::select! {
        ended = all_end(&mut connections, LAST_REQUESTS) => ended,
        () = &mut last => true,
    };
    if !connections.is_empty() {
        while let Some((id, _)) = {
            let waiting = room.waiting();
            waiting.replaceable()
        } {
            if let Some(waiter) = room.waiting().remove(id) {
                let _ = waiter.close.send(());
            }
        }
    }
    if !over {
        ended_before(&mut connections, last).await;
    }
    connections
}

/// Wait until all `connections` have ended or `last` completes.
pub async fn ended_before(connections: &mut JoinSet<()>, last: impl Future<Output = ()>) {
    let all = async { while connections.join_next().await.is_some() {} };
    tokio::select! {
        () = all => {}
        () = last => {}
    }
}

/// Wait until all `connections` have ended; false if that takes longer than `limit`.
pub async fn all_end(connections: &mut JoinSet<()>, limit: Duration) -> bool {
    let all = async { while connections.join_next().await.is_some() {} };
    tokio::time::timeout(limit, all).await.is_ok()
}

async fn serve_connection(
    stream: TcpStream,
    tls: Option<TlsAcceptor>,
    peer: SocketAddr,
    app: Router,
    place: Place,
) {
    let Limits { head, dead, .. } = place.room.limits;
    if let Err(e) = notice_dead(&stream, dead) {
        log::debug!("cannot set up a connection from {peer}: {e}");
        return;
    }
    let stream = Lingering {
        stream,
        unread: place.unread.clone(),
        limit: place.room.limits.body,
        end: None,
        thrown_away: 0,
    };
    let Some(tls) = tls else {
        return serve_request(stream, peer, app, place).await;
    };
    // What the client still sends when it is refused, so that it sees why.
    place.unread.store(true, Ordering::SeqCst);
    match tokio::time::timeout(head, tls.accept(stream).into_fallible()).await {
        Ok(Ok(stream)) => {
            place.unread.store(false, Ordering::SeqCst);
            serve_request(stream, peer, app, place).await;
        }
        Ok(Err((e, mut stream))) => {
            // Not of one that says nothing, such as a check whether the port is open.
            let says = e.kind() == std::io::ErrorKind::InvalidData && place.room.no_handshake.now();
            let level = if says {
                log::Level::Warn
            } else {
                log::Level::Debug
            };
            log::log!(level, "no TLS handshake with {peer}: {e}");
            let _ = tokio::time::timeout(head, stream.shutdown()).await;
        }
        Err(_) => log::debug!("no TLS handshake with {peer} in time"),
    }
}

async fn serve_request(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    peer: SocketAddr,
    app: Router,
    place: Place,
) {
    let Limits { head, .. } = place.room.limits;
    let app = TowerToHyperService::new(app);
    let service = service_fn(move |mut request: hyper::Request<Incoming>| {
        let unread = !request.body().is_end_stream();
        place.unread.store(unread, Ordering::SeqCst);
        request.extensions_mut().insert(ConnectInfo(peer));
        request.extensions_mut().insert(place.clone());
        app.call(request)
    });
    let served = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(head)
        .max_buf_size(BUFFER)
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), service)
        .await;
    if let Err(e) = served {
        log::debug!("a connection from {peer} broke off: {e}");
    }
}

/// A connection whose end waits for the rest of a request that is already answered. TLS is on top of it: what is
/// thrown away need not be decrypted.
struct Lingering {
    stream: TcpStream,
    unread: Arc<AtomicBool>,
    limit: Duration,
    end: Option<Pin<Box<Sleep>>>,
    thrown_away: usize,
}

impl AsyncRead for Lingering {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Lingering {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        if this.end.is_none() {
            ready!(Pin::new(&mut this.stream).poll_shutdown(cx))?;
            if !this.unread.load(Ordering::SeqCst) {
                return Poll::Ready(Ok(()));
            }
        }
        let limit = this.limit;
        let end = this
            .end
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        let mut bytes = [0; 8 * 1024];
        while this.thrown_away < MAX_THROWN_AWAY && end.as_mut().poll(cx).is_pending() {
            let mut buf = ReadBuf::new(&mut bytes);
            ready!(Pin::new(&mut this.stream).poll_read(cx, &mut buf))?;
            if buf.filled().is_empty() {
                break;
            }
            this.thrown_away += buf.filled().len();
        }
        Poll::Ready(Ok(()))
    }
}

/// Have the kernel end the connection when the client is gone, also when it takes no more of an answer.
fn notice_dead(stream: &TcpStream, dead: Duration) -> std::io::Result<()> {
    let second = Duration::from_secs(1);
    let socket = SockRef::from(stream);
    socket.set_tcp_nodelay(true)?;
    socket.set_tcp_keepalive(
        &TcpKeepalive::new()
            .with_time((dead / 2).max(second))
            .with_interval((dead / 6).max(second)),
    )?;
    socket.set_tcp_user_timeout(Some(dead))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::tls;

    use axum::Extension;
    use axum::body::Bytes;
    use axum::routing::{get, post};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Notify;

    struct Server {
        address: SocketAddr,
        /// Lets the `/slow` requests go on.
        go_on: Arc<Notify>,
        stop: oneshot::Sender<()>,
        /// Returns how many connections were left.
        task: tokio::task::JoinHandle<usize>,
    }

    async fn start(limits: Limits) -> Server {
        start_with(limits, None).await
    }

    async fn start_with(limits: Limits, tls: Option<ServerTls>) -> Server {
        let go_on = Arc::new(Notify::new());
        let waiting = go_on.clone();
        let slow = async move |Extension(place): Extension<Place>, body: axum::body::Body| {
            let read = async {
                let read = axum::body::to_bytes(body, 1024).await;
                read.map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()).into_response())
            };
            let body = place.receive(read).await?;
            waiting.notified().await;
            // Its head and first part are sent before the rest is there.
            let (mut rest, body_of_answer) = tokio::io::duplex(64);
            tokio::spawn(async move {
                rest.write_all(b"first ").await.unwrap();
                waiting.notified().await;
                rest.write_all(&body).await.unwrap();
            });
            Ok::<_, Response>(axum::body::Body::new(Parts(body_of_answer)))
        };
        let large = async |Extension(place): Extension<Place>| {
            place.receive(async { Ok(()) }).await?;
            Ok::<_, Response>(vec![b'x'; 32 * 1024 * 1024])
        };
        let checking = go_on.clone();
        let checked = async move |Extension(place): Extension<Place>, body: axum::body::Body| {
            let check = async {
                checking.notified().await;
                Ok(())
            };
            place.check(check).await?;
            let read = async { Ok(axum::body::to_bytes(body, 1024).await.unwrap()) };
            place.receive(read).await
        };
        let app = Router::new()
            .route("/healthz", get(|| async { "ok\n" }))
            .route("/checked", post(checked))
            .route("/slow", post(slow))
            .route("/large", get(large))
            .route("/refused", post(|| async { StatusCode::UNAUTHORIZED }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            let shutdown = async { _ = stopped.await };
            let last = async { tokio::time::sleep(limits.last).await };
            let left = serve(listener, tls, limits, app, shutdown, last).await;
            left.len()
        });
        Server {
            address,
            go_on,
            stop,
            task,
        }
    }

    /// An answer that is sent as it is written.
    struct Parts(tokio::io::DuplexStream);

    impl hyper::body::Body for Parts {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<std::io::Result<hyper::body::Frame<Bytes>>>> {
            let mut bytes = [0; 64];
            let mut buffer = tokio::io::ReadBuf::new(&mut bytes);
            let pinned = std::pin::Pin::new(&mut self.0);
            std::task::ready!(tokio::io::AsyncRead::poll_read(
                pinned,
                context,
                &mut buffer
            ))?;
            let read = Bytes::copy_from_slice(buffer.filled());
            std::task::Poll::Ready((!read.is_empty()).then_some(Ok(hyper::body::Frame::data(read))))
        }
    }

    impl Server {
        async fn open(&self, sent: &str) -> TcpStream {
            let mut stream = TcpStream::connect(self.address).await.unwrap();
            stream.write_all(sent.as_bytes()).await.unwrap();
            stream
        }

        async fn slow(&self) -> TcpStream {
            self.open("POST /slow HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nrest")
                .await
        }

        async fn healthy(&self) -> bool {
            let mut stream = self.open("GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n").await;
            answer(&mut stream).await.starts_with("HTTP/1.1 200")
        }
    }

    /// What arrives until the connection ends, also by a reset.
    async fn answer(stream: &mut (impl AsyncRead + Unpin)) -> String {
        let mut answer = Vec::new();
        let read = async { while matches!(stream.read_buf(&mut answer).await, Ok(1..)) {} };
        tokio::time::timeout(Duration::from_secs(5), read)
            .await
            .expect("the connection ends");
        String::from_utf8(answer).unwrap()
    }

    /// A server with a certificate, and a client that trusts it.
    async fn start_tls(limits: Limits) -> (Server, tokio_rustls::TlsConnector) {
        let dir = tempfile::tempdir().unwrap();
        let files = tls::tests::issue(dir.path(), |_| {});
        let client = tls::tests::client(&files);
        let tls = ServerTls::load(files).unwrap();
        (start_with(limits, Some(tls)).await, client)
    }

    async fn is_open(stream: &mut TcpStream) -> bool {
        let wait = Duration::from_millis(50);
        tokio::time::timeout(wait, stream.read_u8()).await.is_err()
    }

    async fn settle() {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    #[test]
    fn connections_fit_beside_the_sessions() {
        let peers = crate::peer::files(crate::peer::limits(32, 4));
        for (open_files, max_sessions, peers, expected) in [
            (1024, 8, 0, 464),
            (1024, 32, 0, 416),
            (1024, 120, 0, 240),
            (1024, 32, peers, 32),
            (4096, 32, peers, 1024),
            (1_000_000, 32, 0, 1024),
            (u64::MAX, usize::MAX, usize::MAX, 0),
            (256, 32, 0, 32),
            (128, 32, 0, 0),
        ] {
            assert_eq!(fitting(open_files, max_sessions, peers), expected);
        }
        for connections in [MIN, 448, 1024] {
            let requests = Limits::new(connections).requests();
            assert!(requests < connections && requests > connections / 2);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_connection_takes_the_place_of_the_one_that_waits_longest() {
        let server = start(Limits::new(4)).await;
        let mut waiting = Vec::new();
        for sent in ["", "GET /healthz HTTP/1.1\r\n", ""] {
            waiting.push(server.open(sent).await);
            settle().await;
        }
        // Its request is accepted: it is closed only when there is no other.
        waiting.push(
            server
                .open("POST /slow HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nre")
                .await,
        );
        settle().await;
        assert!(server.healthy().await);
        assert_eq!(answer(&mut waiting.remove(0)).await, "");
        for stream in &mut waiting {
            assert!(is_open(stream).await);
        }
        for _ in 0..20 {
            waiting.push(server.open("").await);
        }
        assert!(server.healthy().await);
        for stream in &mut waiting[..2] {
            assert_eq!(answer(stream).await, "");
        }
        assert!(is_open(&mut waiting[2]).await);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_silent_connection_makes_room_before_one_whose_body_is_on_its_way() {
        let server = start(Limits::new(4)).await;
        let head = "POST /slow HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nre";
        let mut upload = server.open(head).await;
        settle().await;
        let mut silent = Vec::new();
        for _ in 0..10 {
            silent.push(server.open("").await);
        }
        assert!(server.healthy().await);
        assert_eq!(answer(&mut silent[0]).await, "");
        upload.write_all(b"st").await.unwrap();
        // Again and again: the request may not wait yet.
        let go_on = async {
            loop {
                server.go_on.notify_waiters();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::select! {
            answer = answer(&mut upload) => assert!(answer.contains("rest"), "{answer}"),
            () = go_on => {}
        }
        // They keep no place either when there is nothing else to close.
        let mut uploads = Vec::new();
        for _ in 0..4 {
            uploads.push(server.open(head).await);
            // Of two that come together, either can be the first to be accepted.
            settle().await;
        }
        tokio::time::sleep(PATIENCE * 6).await;
        assert!(server.healthy().await);
        let mut open = Vec::new();
        for upload in &mut uploads {
            open.push(is_open(upload).await);
        }
        assert_eq!(open, [false, true, true, true]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_that_is_being_checked_is_not_closed() {
        let server = start(Limits::new(4)).await;
        let request = "POST /checked HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nrest";
        let mut checked = Vec::new();
        for _ in 0..3 {
            checked.push(server.open(request).await);
        }
        tokio::time::sleep(PATIENCE * 2).await;
        let mut idle = Vec::new();
        for _ in 0..5 {
            idle.push(server.open("").await);
        }
        assert!(server.healthy().await);
        // They count: there is a place for a health check.
        let refused = answer(&mut server.open(request).await).await;
        assert!(refused.starts_with("HTTP/1.1 503"), "{refused}");
        assert!(refused.contains("retry-after: 5"), "{refused}");
        server.go_on.notify_waiters();
        for stream in &mut checked {
            let answer = answer(stream).await;
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
            assert!(answer.ends_with("rest"), "{answer}");
        }
        assert!(server.healthy().await);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn many_requests_at_once_are_all_answered() {
        let server = Arc::new(start(Limits::new(4)).await);
        let mut clients = JoinSet::new();
        for _ in 0..200 {
            let server = server.clone();
            clients.spawn(async move { server.healthy().await });
        }
        assert!(clients.join_all().await.into_iter().all(|healthy| healthy));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn requests_are_neither_cut_nor_in_the_way_of_health_checks() {
        let limits = Limits {
            head: Duration::from_millis(300),
            body: Duration::from_millis(300),
            ..Limits::new(4)
        };
        let server = start(limits).await;
        let mut slow = Vec::new();
        for _ in 0..3 {
            slow.push(server.slow().await);
            settle().await;
        }
        for _ in 0..10 {
            let refused = answer(&mut server.slow().await).await;
            assert!(refused.starts_with("HTTP/1.1 503"), "{refused}");
            assert!(refused.contains("retry-after: 5"), "{refused}");
            assert!(server.healthy().await);
        }
        let mut idle = Vec::new();
        for _ in 0..10 {
            idle.push(server.open("").await);
        }
        assert!(server.healthy().await);
        // Longer than a request may take to arrive, before the answer and within it.
        tokio::time::sleep(limits.head * 2).await;
        server.go_on.notify_waiters();
        tokio::time::sleep(limits.head * 2).await;
        server.go_on.notify_waiters();
        for stream in &mut slow {
            let answer = answer(stream).await;
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
            assert!(answer.contains("first ") && answer.contains("rest"));
        }
        // There is room again.
        let mut last = server.slow().await;
        settle().await;
        server.go_on.notify_waiters();
        settle().await;
        server.go_on.notify_waiters();
        assert!(answer(&mut last).await.starts_with("HTTP/1.1 200"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_must_arrive_in_time() {
        let limits = Limits {
            head: Duration::from_millis(300),
            body: Duration::from_millis(300),
            ..Limits::new(16)
        };
        let server = start(limits).await;
        for sent in ["", "GET /healthz HTTP/1.1\r\nHost: x\r\n"] {
            let answer = answer(&mut server.open(sent).await).await;
            assert!(!answer.contains("200"), "{answer}");
        }
        let head = "POST /slow HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nre";
        let late = answer(&mut server.open(head).await).await;
        assert!(late.starts_with("HTTP/1.1 408"), "{late}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_answer_does_not_wait_for_the_body_and_arrives() {
        let limits = Limits {
            body: Duration::from_millis(1500),
            ..Limits::new(16)
        };
        let server = start(limits).await;
        let head = "POST /refused HTTP/1.1\r\nHost: x\r\nContent-Length: 3000000\r\n\r\n";
        let mut early = server.open(head).await;
        let started = Instant::now();
        assert!(answer(&mut early).await.starts_with("HTTP/1.1 401"));
        assert!(started.elapsed() < limits.body / 2);
        // A client that first sends everything, slowly.
        let mut whole = server.open(head).await;
        for _ in 0..3 {
            whole.write_all(&vec![b'x'; 1_000_000]).await.unwrap();
            settle().await;
        }
        assert!(answer(&mut whole).await.starts_with("HTTP/1.1 401"));
        // One that does not end does not stay.
        tokio::time::sleep(limits.body).await;
        early.write_all(b"x").await.unwrap();
        settle().await;
        assert!(early.write_all(b"x").await.is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_that_takes_nothing_does_not_keep_its_place() {
        let limits = Limits {
            dead: Duration::from_secs(2),
            ..Limits::new(2)
        };
        let server = start(limits).await;
        let large = "GET /large HTTP/1.1\r\nHost: x\r\n\r\n";
        let _stuck = server.open(large).await;
        settle().await;
        let refused = answer(&mut server.open(large).await).await;
        assert!(refused.starts_with("HTTP/1.1 503"), "{refused}");
        let mut answered = String::new();
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            answered = answer(&mut server.open(large).await).await;
            if answered.starts_with("HTTP/1.1 200") {
                break;
            }
        }
        assert!(answered.len() > 32 * 1024 * 1024);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stopping_waits_for_requests_only() {
        let server = start(Limits::new(16)).await;
        let _idle = server.open("").await;
        let mut slow = server.slow().await;
        settle().await;
        server.stop.send(()).unwrap();
        tokio::time::sleep(LAST_REQUESTS * 2).await;
        assert!(!server.task.is_finished());
        assert!(TcpStream::connect(server.address).await.is_err());
        server.go_on.notify_waiters();
        settle().await;
        server.go_on.notify_waiters();
        assert!(answer(&mut slow).await.contains("rest"));
        tokio::time::timeout(Duration::from_secs(1), server.task)
            .await
            .expect("no wait for the idle one")
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stopping_does_not_wait_for_ever() {
        let limits = Limits {
            last: LAST_REQUESTS * 2,
            ..Limits::new(16)
        };
        let server = start(limits).await;
        let _slow = server.slow().await;
        settle().await;
        server.stop.send(()).unwrap();
        let left = tokio::time::timeout(limits.last * 2, server.task).await;
        assert_eq!(left.expect("it ends").unwrap(), 1);
    }

    /// A handshake counts as waiting for a request: it has the same time, and makes room like one.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_without_a_handshake_does_not_stay() {
        let limits = Limits {
            head: Duration::from_millis(600),
            ..Limits::new(4)
        };
        let (server, client) = start_tls(limits).await;
        let started = Instant::now();
        assert_eq!(answer(&mut server.open("").await).await, "");
        assert!(started.elapsed() < limits.head * 3);

        let mut silent = Vec::new();
        for _ in 0..10 {
            silent.push(server.open("").await);
        }
        let name = "gateway.test".try_into().unwrap();
        let mut stream = client.connect(name, server.open("").await).await.unwrap();
        let request = b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n";
        stream.write_all(request).await.unwrap();
        assert!(answer(&mut stream).await.starts_with("HTTP/1.1 200"));

        // One that takes it for HTTP gets an alert (21), not an answer without encryption, and it can
        // first send everything.
        let head = "POST /healthz HTTP/1.1\r\nHost: x\r\nContent-Length: 3000000\r\n\r\n";
        let mut plain = server.open(head).await;
        for _ in 0..3 {
            plain.write_all(&vec![b'x'; 1_000_000]).await.unwrap();
            tokio::time::sleep(limits.head / 10).await;
        }
        plain.shutdown().await.unwrap();
        let mut refused = Vec::new();
        plain.read_to_end(&mut refused).await.unwrap();
        assert_eq!(refused.first(), Some(&21), "{refused:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_answer_arrives_over_tls_too() {
        let (server, client) = start_tls(Limits::new(16)).await;
        let name = "gateway.test".try_into().unwrap();
        let mut stream = client.connect(name, server.open("").await).await.unwrap();
        let head = b"POST /refused HTTP/1.1\r\nHost: x\r\nContent-Length: 3000000\r\n\r\n";
        stream.write_all(head).await.unwrap();
        for _ in 0..3 {
            stream.write_all(&vec![b'x'; 1_000_000]).await.unwrap();
            stream.flush().await.unwrap();
            settle().await;
        }
        assert!(answer(&mut stream).await.starts_with("HTTP/1.1 401"));
    }
}
