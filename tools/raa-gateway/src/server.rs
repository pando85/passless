//! MCP Streamable HTTP, request/response subset (no server-initiated stream), bridged to one
//! wrapper process per session.
//!
//! Every `/mcp` request is checked in this order: `Origin` (403), authentication back-off (429),
//! bearer token (401), then the message itself; requests on a session also have their
//! `MCP-Protocol-Version` checked (400).
//!
//! Only the methods a tool-using client needs reach the wrapper: the requests in
//! [`FORWARDED_REQUESTS`] and the notifications in [`FORWARDED_NOTIFICATIONS`]. Client
//! capabilities that would let the server reach back into the client are removed from
//! `initialize` ([`STRIPPED_CAPABILITIES`]).

use crate::allowlist::{Allowlists, McpServer, REFUSED_CODE, error_response};
use crate::audit::{Audit, Event, Extra};
use crate::backoff::{
    Attempt, Backoff, BackoffConfig, ClientKey, Throttled, TrustedProxies, retry_after_secs,
};
use crate::handle::{Handles, Place};
use crate::oidc::{Oidc, Refused};
use crate::peer::forward::{Failed, Others, Outgoing};
use crate::peer::{self, Limits, Peers, Shares};
use crate::ready::Readiness;
use crate::refusals::{NO_CREDENTIALS, WINDOW};
use crate::session::{BridgeError, Session, Wrapper, short};
use crate::snapshot::inline_snapshots;
use crate::token::{Principal, TokenFile};
use crate::unlock::Stores;

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequest, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::map_response_with_state;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

pub const SESSION_HEADER: &str = "mcp-session-id";
pub const PROTOCOL_VERSION_HEADER: &str = "mcp-protocol-version";
/// MCP protocol versions accepted in `MCP-Protocol-Version`: the revisions of the session-based
/// Streamable HTTP transport this gateway implements. A session also accepts the version its
/// MCP server negotiated. Later, sessionless revisions get `400` with a non-JSON-RPC body, on
/// which their clients fall back to `initialize`.
pub const PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2025-06-18", "2025-11-25"];
/// Largest accepted request body.
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
/// Largest wrapper line inspected (screenshots arrive base64-encoded).
pub const DEFAULT_MAX_LINE: usize = 32 * 1024 * 1024;
/// JSON-RPC codes used by the gateway itself.
const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INTERNAL_ERROR: i64 = -32603;
/// The answer for a session that is not there, whatever the reason.
const UNKNOWN_SESSION: &str = "unknown session";

/// Client requests forwarded to the wrapper; any other gets -32601 (`initialize` only opens a
/// session).
pub const FORWARDED_REQUESTS: &[&str] = &["initialize", "ping", "tools/list", "tools/call"];
/// Client notifications forwarded to the wrapper; others are dropped. Not
/// `notifications/cancelled`: a server that honours it sends no response, and the session, which
/// runs one request at a time, would wait for it.
pub const FORWARDED_NOTIFICATIONS: &[&str] = &["notifications/initialized"];
/// Client capabilities removed from `initialize`: the gateway relays no server requests, so the
/// server must not count on file system roots, sampling or elicitation from the client.
pub const STRIPPED_CAPABILITIES: &[&str] = &["roots", "sampling", "elicitation"];

/// Remove [`STRIPPED_CAPABILITIES`] from an `initialize` request, in place.
pub fn strip_client_capabilities(message: &mut Value) {
    if let Some(capabilities) = message
        .pointer_mut("/params/capabilities")
        .and_then(Value::as_object_mut)
    {
        capabilities.retain(|name, _| !STRIPPED_CAPABILITIES.contains(&name.as_str()));
    }
}

#[derive(Debug, Clone)]
pub struct ServeConfig {
    pub tokens: PathBuf,
    /// Identity providers whose access tokens are accepted besides the static tokens.
    pub oidc: Oidc,
    pub wrapper: Wrapper,
    pub handles: Handles,
    /// Other gateways behind the same address, which `handles` then knows of too.
    pub peers: Option<Peers>,
    /// The daemon's administrative socket, watched for `/readyz`.
    pub daemon_socket: PathBuf,
    /// The server of tokens that do not name one.
    pub server: McpServer,
    pub idle_timeout: Duration,
    pub max_sessions_per_token: usize,
    /// Most sessions at once, all tokens together.
    pub max_sessions: usize,
    pub allowlists: Allowlists,
    /// Accepted `Origin` values, normalized (see [`normalize_origin`]). Requests without an
    /// `Origin` header are accepted.
    pub allowed_origins: Vec<String>,
    pub trusted_proxies: TrustedProxies,
    pub backoff: BackoffConfig,
    /// How long a wrapper has to exit after its stdin is closed.
    pub shutdown_grace: Duration,
    pub max_line: usize,
}

/// A session is found only by its user and its handle's ID together, so that another user's handle takes
/// the same path as one that never existed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SessionKey {
    user: String,
    id: String,
}

impl SessionKey {
    fn new(user: &Principal, id: &str) -> Self {
        Self {
            user: user.external(),
            id: id.to_string(),
        }
    }

    fn of(session: &Session) -> Self {
        Self::new(&session.principal, &session.id)
    }
}

/// Why no session was opened.
#[derive(Debug, Clone, Copy)]
enum NotOpened {
    /// The user's sessions are at their limit, and all busy.
    UserLimit,
    GatewayLimit,
    /// The user's passkey store cannot be opened.
    Store,
    Spawn,
}

impl NotOpened {
    /// As audited.
    fn event(self) -> (Event, &'static str) {
        match self {
            Self::UserLimit => (Event::Refusal, "session_limit"),
            Self::GatewayLimit => (Event::Refusal, "gateway_session_limit"),
            Self::Store => (Event::SessionStart, "unlock_failed"),
            Self::Spawn => (Event::SessionStart, "spawn_failed"),
        }
    }

    fn response(self) -> Response {
        match self {
            Self::UserLimit => plain(
                StatusCode::TOO_MANY_REQUESTS,
                "too many sessions for this token",
            ),
            Self::GatewayLimit => plain(
                StatusCode::SERVICE_UNAVAILABLE,
                "too many sessions on this gateway",
            ),
            Self::Store => plain(
                StatusCode::BAD_GATEWAY,
                "your passkey store cannot be opened; ask the operator of this gateway",
            ),
            Self::Spawn => plain(StatusCode::BAD_GATEWAY, "cannot start the MCP server"),
        }
    }
}

/// Who sent a request to this gateway: both with the address of the client.
#[derive(Debug, Clone, Copy)]
enum Sender {
    Client(IpAddr),
    /// Another gateway, for its client.
    Peer(IpAddr),
}

impl Sender {
    fn client(self) -> IpAddr {
        match self {
            Self::Client(address) | Self::Peer(address) => address,
        }
    }
}

/// Why a request is refused before anything else is done.
enum Denied {
    /// The token is valid, but this gateway has no profile for its user. Another one may, while a change
    /// of the configuration is on its way to all of them. Every other refusal is final.
    Unknown(Refused),
    Answered(Response),
}

impl From<Response> for Denied {
    fn from(response: Response) -> Self {
        Self::Answered(response)
    }
}

/// What a request asks for. It is read before a gateway is chosen, as the choice depends on it.
enum Ask {
    /// `POST`
    Message(Message),
    /// `DELETE`: end the session.
    End,
}

/// A JSON-RPC message.
struct Message {
    value: Value,
    method: Option<String>,
    /// Without one it is a notification.
    id: Option<Value>,
}

impl Ask {
    /// The session that it is for.
    fn handle<'a>(&self, headers: &'a HeaderMap) -> Option<&'a str> {
        session_header(headers)
    }

    /// Whether it opens a session, if it is not for one.
    fn opens_session(&self) -> bool {
        matches!(self, Self::Message(Message { method: Some(method), id: Some(_), .. })
            if method == "initialize")
    }
}

struct Gateway {
    config: ServeConfig,
    /// The other gateways, if there are any.
    others: Option<Others>,
    /// Of the requests that peers send on.
    peer_shares: Shares,
    audit: Arc<Audit>,
    backoff: Backoff,
    sessions: Mutex<HashMap<SessionKey, Arc<Session>>>,
    /// Sessions whose wrapper is ending: no request finds them, but the daemon still counts them. Locked
    /// after `sessions` when both are held.
    ending: Mutex<Vec<Arc<Session>>>,
    /// Sessions being started, per token: counted against the limits while their wrapper is
    /// spawned outside the `sessions` lock. Locked after `sessions` when both are held.
    starting: Mutex<HashMap<String, usize>>,
    stores: Stores,
    readiness: Readiness,
    /// When a problem with the token file was last logged: every request finds it again.
    token_file_logged: Mutex<Option<Instant>>,
}

/// A place for a session being started, released when dropped.
struct Reservation<'a> {
    gateway: &'a Gateway,
    token_id: String,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        let mut starting = self.gateway.lock_starting();
        if let Some(count) = starting.get_mut(&self.token_id) {
            *count -= 1;
            if *count == 0 {
                starting.remove(&self.token_id);
            }
        }
    }
}

/// Normalize an origin for comparison: `scheme://host[:port]`, lower case, no trailing slash.
pub fn normalize_origin(origin: &str) -> Result<String, String> {
    let lower = origin.trim().trim_end_matches('/').to_ascii_lowercase();
    let valid = lower.split_once("://").is_some_and(|(scheme, authority)| {
        !scheme.is_empty()
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
            && !authority.is_empty()
            && !authority.contains(['/', '?', '#', ' ', '@'])
    });
    if valid {
        Ok(lower)
    } else {
        Err(format!(
            "invalid origin '{origin}' (expected scheme://host[:port])"
        ))
    }
}

/// Why a session ended, as audited.
#[derive(Debug, Clone, Copy)]
enum EndReason {
    Delete,
    Idle,
    Revoked,
    Exited,
    Replaced,
    InitializeFailed,
    Shutdown,
}

impl EndReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::Delete => "deleted",
            Self::Idle => "idle_timeout",
            Self::Revoked => "token_revoked",
            Self::Exited => "wrapper_exited",
            Self::Replaced => "replaced",
            Self::InitializeFailed => "initialize_failed",
            Self::Shutdown => "gateway_shutdown",
        }
    }
}

/// Serve on `listener` until `shutdown` completes, then end every session.
pub async fn serve(
    config: ServeConfig,
    audit: impl Into<Arc<Audit>>,
    listener: TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let peer_listener = match &config.peers {
        Some(peers) => Some(peer::listen(peers.listen).map_err(|e| {
            let listen = peers.listen;
            std::io::Error::new(
                e.kind(),
                format!("cannot listen on {listen} for peers: {e}"),
            )
        })?),
        None => None,
    };
    let limits = Limits::new(config.max_sessions, config.max_sessions_per_token);
    let others = config
        .handles
        .address()
        .zip(config.peers.as_ref())
        .map(|(own, peers)| Others::new(own, peers, limits));
    let gateway = Arc::new(Gateway {
        others,
        peer_shares: Shares::new(limits),
        backoff: Backoff::new(config.backoff),
        config,
        audit: audit.into(),
        sessions: Mutex::new(HashMap::new()),
        ending: Mutex::default(),
        starting: Mutex::new(HashMap::new()),
        stores: Stores::default(),
        readiness: Readiness::default(),
        token_file_logged: Mutex::default(),
    });
    let reaper = tokio::spawn(reap(gateway.clone()));
    // Not on the first token: until it is ready, the gateway may get none.
    let oidc = gateway.config.oidc.clone();
    let keys = tokio::spawn(async move { oidc.fetch_first_keys().await });
    let watched = gateway.clone();
    let watcher = tokio::spawn(async move { watched.readiness.watch(&watched.config).await });
    let app = Router::new()
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/readyz", get(readyz))
        .route(
            "/mcp",
            get(get_mcp)
                .post(post_mcp)
                .delete(delete_mcp)
                .layer(map_response_with_state(gateway.clone(), count_response)),
        )
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .with_state(gateway.clone());
    let stopping = gateway.clone();
    let (stop_peers, stopped) = oneshot::channel::<()>();
    let clients = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown.await;
        // Now: open requests and sessions take a while to end, and the gateway may be killed before.
        stopping.audit.flush();
        drop(stop_peers);
    });
    let peers = async {
        if let (Some(listener), Some(peers)) = (peer_listener, &gateway.config.peers) {
            let app = peer_app(gateway.clone());
            tokio::select! {
                () = peer::serve(listener, peers.tls.clone(), app, limits, async { _ = stopped.await }) => {}
                () = peers.tls.watch(peers.reload) => {}
            }
        }
    };
    let (result, ()) = tokio::join!(clients, peers);
    reaper.abort();
    keys.abort();
    watcher.abort();
    let mut sessions: Vec<_> = gateway.lock_sessions().values().cloned().collect();
    sessions.extend(gateway.lock_ending().iter().cloned());
    for session in sessions {
        gateway.end(&session, EndReason::Shutdown).await;
    }
    gateway.stores.stop(&gateway.config.wrapper).await;
    gateway.audit.finish();
    result
}

impl Gateway {
    fn lock_sessions(&self) -> std::sync::MutexGuard<'_, HashMap<SessionKey, Arc<Session>>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_ending(&self) -> std::sync::MutexGuard<'_, Vec<Arc<Session>>> {
        self.ending.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_starting(&self) -> std::sync::MutexGuard<'_, HashMap<String, usize>> {
        self.starting.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Hold a place for a new session of `principal`, within both session limits.
    ///
    /// A token at its limit gives up its longest idle session, which the caller must end: a
    /// client that exited without `DELETE` does not lock its token out until the idle timeout.
    fn reserve(
        &self,
        principal: &Principal,
    ) -> Result<(Reservation<'_>, Option<Arc<Session>>), NotOpened> {
        let mut sessions = self.lock_sessions();
        let mut starting = self.lock_starting();
        let mine = sessions
            .values()
            .filter(|session| session.principal.token_id == principal.token_id)
            .count()
            + starting.get(&principal.token_id).copied().unwrap_or(0);
        let full = mine >= self.config.max_sessions_per_token;
        let replaced = full
            .then(|| {
                sessions
                    .values()
                    .filter(|session| session.principal.token_id == principal.token_id)
                    // Not one that is still initializing.
                    .filter(|session| session.protocol_version().is_some())
                    .filter_map(|session| Some((session.idle_for()?, session)))
                    .max_by_key(|(idle, _)| *idle)
                    .map(|(_, session)| SessionKey::of(session))
            })
            .flatten();
        let all =
            sessions.len() + starting.values().sum::<usize>() - usize::from(replaced.is_some());
        if full && replaced.is_none() {
            return Err(NotOpened::UserLimit);
        }
        if all >= self.config.max_sessions {
            return Err(NotOpened::GatewayLimit);
        }
        *starting.entry(principal.token_id.clone()).or_default() += 1;
        let reservation = Reservation {
            gateway: self,
            token_id: principal.token_id.clone(),
        };
        let replaced = replaced.and_then(|key| sessions.remove(&key));
        self.lock_ending().extend(replaced.clone());
        // Released before the reservation can be dropped, which locks `starting`.
        drop(starting);
        Ok((reservation, replaced))
    }

    /// The live session of `user` that `handle` names. A handle that is forged, another user's or whose
    /// session ended is like one that never existed.
    fn find(&self, user: &Principal, handle: &str) -> Option<Arc<Session>> {
        let id = match self.config.handles.locate(user, handle)? {
            Place::Here { id } => id,
            // A peer sent the request here, but no gateway sends on what it got from a peer.
            Place::Peer(_) => return None,
        };
        let session = self
            .lock_sessions()
            .get(&SessionKey::new(user, &id))
            .cloned();
        // The same user with another token, profile or server has other sessions.
        session.filter(|session| session.principal == *user && !session.is_closed())
    }

    async fn load_tokens(&self) -> Result<TokenFile, Response> {
        let path = self.config.tokens.clone();
        let problem = match tokio::task::spawn_blocking(move || TokenFile::load(&path)).await {
            Ok(Ok(file)) => return Ok(file),
            Ok(Err(e)) => e.to_string(),
            Err(e) => format!("token store task failed: {e}"),
        };
        let now = Instant::now();
        let log_it = {
            let mut logged = self
                .token_file_logged
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let due = logged.is_none_or(|at| now.duration_since(at) >= WINDOW);
            if due {
                *logged = Some(now);
            }
            due
        };
        if log_it {
            log::error!("{problem}");
        }
        Err(plain(
            StatusCode::INTERNAL_SERVER_ERROR,
            "token store unavailable",
        ))
    }

    /// End a session once: forget it, audit the end, stop the wrapper, lock the user's store.
    ///
    /// In its own task, so that it is completed when the client that asked for it disconnects.
    async fn end(self: &Arc<Self>, session: &Arc<Session>, reason: EndReason) {
        let (gateway, session) = (self.clone(), session.clone());
        if let Err(e) = tokio::spawn(async move { gateway.finish(&session, reason).await }).await {
            log::error!("cannot end a session: {e}");
        }
    }

    /// Forget a session whose wrapper is about to end.
    fn retire(&self, session: &Session) {
        let mut sessions = self.lock_sessions();
        if let Some(session) = sessions.remove(&SessionKey::of(session)) {
            self.lock_ending().push(session);
        }
    }

    /// Before a new session of `user` starts, wait for their sessions that are ending, if together they
    /// are over the limit: the profile may allow no more either, and would refuse the new browser.
    async fn wait_for_ending(&self, user: &Principal) {
        let mine = |session: &&Arc<Session>| session.principal.token_id == user.token_id;
        let ending: Vec<_> = {
            let sessions = self.lock_sessions();
            let ending: Vec<_> = self.lock_ending().iter().filter(mine).cloned().collect();
            // The new one is among them.
            let starting = self.lock_starting().get(&user.token_id).copied();
            let live = sessions.values().filter(mine).count() + starting.unwrap_or(0);
            if live + ending.len() <= self.config.max_sessions_per_token {
                return;
            }
            ending
        };
        let grace = self.config.shutdown_grace;
        for session in ending {
            session.wait_gone(grace).await;
        }
    }

    async fn finish(&self, session: &Arc<Session>, reason: EndReason) {
        self.retire(session);
        if !session.mark_closed() {
            session.wait_gone(self.config.shutdown_grace).await;
            return;
        }
        self.audit.metrics().session_closed();
        log::info!(
            "session {} of token '{}' ended: {}",
            short(&session.id),
            session.principal.token_id,
            reason.as_str()
        );
        self.audit.log(
            Event::SessionEnd,
            Some(&session.principal.token_id),
            Some(&session.id),
            None,
            None,
            reason.as_str(),
        );
        session.shutdown(self.config.shutdown_grace).await;
        self.lock_ending()
            .retain(|ending| !Arc::ptr_eq(ending, session));
        self.close_store(&session.principal).await;
    }

    /// Lock the user's passkey store unless they have another session.
    async fn close_store(&self, principal: &Principal) {
        if !principal.unlocks_store() {
            return;
        }
        let in_use = || {
            let sessions = self.lock_sessions();
            self.lock_starting().contains_key(&principal.token_id)
                || sessions
                    .values()
                    .any(|session| session.principal.token_id == principal.token_id)
        };
        self.stores
            .lock(&self.config.wrapper, principal, in_use)
            .await;
    }

    /// End the sessions of static tokens that are gone. The request that notices does not wait for it: it
    /// must not show, by its time, whether the session it names exists. Opening a session does
    /// ([`Self::wait_for_ending`]).
    fn end_revoked(self: &Arc<Self>, tokens: &TokenFile) {
        let sessions: Vec<_> = self.lock_sessions().values().cloned().collect();
        for session in sessions {
            if tokens.revoked(&session.principal) {
                // Now: this request may go on to open a session.
                self.retire(&session);
                let gateway = self.clone();
                tokio::spawn(async move { gateway.end(&session, EndReason::Revoked).await });
            }
        }
    }

    /// Open the user's passkey store with the token of this request, if their provider is set to:
    /// always for a new session (`None`), else when it was opened a while ago.
    ///
    /// In its own task, so that a client that disconnects does not leave its state unknown.
    async fn open_store(
        self: &Arc<Self>,
        principal: &Principal,
        token: Option<&str>,
        session: Option<&Arc<Session>>,
    ) -> bool {
        let Some(token) = token.filter(|_| principal.unlocks_store()) else {
            return true;
        };
        let (gateway, principal, token) = (self.clone(), principal.clone(), token.to_string());
        let session = session.cloned();
        let unlocked = tokio::spawn(async move {
            let unlocked = gateway
                .stores
                .unlock(
                    &gateway.config.wrapper,
                    &principal,
                    &token,
                    session.is_none(),
                )
                .await;
            if let Err(e) = &unlocked {
                let user = &principal.token_id;
                log::error!("cannot open the passkey store of '{user}': {e}");
            }
            // Ended meanwhile, perhaps before this opened the store again.
            if session.is_some_and(|session| session.is_closed()) {
                gateway.close_store(&principal).await;
            }
            unlocked.is_ok()
        });
        unlocked.await.unwrap_or(false)
    }

    /// The client a request is attributed to, for the back-off.
    fn client(&self, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
        let forwarded = headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|value| value.to_str().ok());
        self.config.trusted_proxies.client(peer.ip(), forwarded)
    }

    /// `403` unless the request has no `Origin` or an allowed one.
    fn check_origin(&self, headers: &HeaderMap) -> Result<(), Response> {
        let Some(origin) = headers.get(header::ORIGIN) else {
            return Ok(());
        };
        let allowed = origin
            .to_str()
            .ok()
            .and_then(|origin| normalize_origin(origin).ok())
            .is_some_and(|origin| self.config.allowed_origins.contains(&origin));
        if allowed {
            Ok(())
        } else {
            log::debug!("refused a request from origin {origin:?}");
            Err(plain(StatusCode::FORBIDDEN, "origin not allowed"))
        }
    }

    /// Authenticate a request.
    ///
    /// A client in back-off gets `429` without its token being looked at. A wrong bearer token
    /// counts towards the back-off; a missing one (e.g. a client discovering how to authorize)
    /// does not.
    async fn authenticate(
        self: &Arc<Self>,
        client: ClientKey,
        headers: &HeaderMap,
    ) -> Result<Principal, Denied> {
        let client_text = client.to_string();
        // Access tokens stay out of the back-off, in both directions. It slows down guessing, and a
        // signature cannot be guessed; behind an MCP gateway all users share one address, where one
        // client's stale token must not lock out the others.
        if let Some(token) = bearer(headers)
            && let Some(verified) = self.config.oidc.verify(token).await
        {
            return verified.map_err(|refused| match refused {
                Refused::Unassigned { .. } => Denied::Unknown(refused),
                _ => self.refuse_access_token(&refused, client).into(),
            });
        }
        let throttle = |throttled: Throttled| {
            let secs = retry_after_secs(throttled.retry_after);
            if throttled.first {
                self.audit.log_with(
                    Event::AuthBackoff,
                    None,
                    None,
                    None,
                    None,
                    "throttled",
                    Extra {
                        client: Some(&client_text),
                        retry_after_secs: Some(secs),
                        ..Extra::default()
                    },
                );
            }
            too_many_failures(secs)
        };
        // An early refusal, before the token file is read; `attempt` below decides.
        if let Some(throttled) = self.backoff.check(client, Instant::now()) {
            return Err(throttle(throttled).into());
        }
        let tokens = self.load_tokens().await?;
        self.end_revoked(&tokens);
        let presented = bearer(headers);
        // Check, verify and count under one lock: concurrent guesses cannot all pass the check
        // before the first failure is counted. Missing or non-Bearer credentials do not count.
        let delay = match self
            .backoff
            .attempt(client, Instant::now(), presented.is_some(), || {
                presented.and_then(|token| tokens.verify(token))
            }) {
            Attempt::Accepted(principal) => {
                // Such a store belongs to one user of the provider: while they are active, whoever
                // else had a session on the profile could use their passkeys.
                if !self.config.oidc.unlocks_profile(&principal.profile) {
                    return Ok(principal);
                }
                self.audit.log_with(
                    Event::AuthFailure,
                    Some(&principal.token_id),
                    None,
                    None,
                    None,
                    "profile_of_oidc_user",
                    Extra {
                        client: Some(&client_text),
                        ..Extra::default()
                    },
                );
                return Err(plain(
                    StatusCode::FORBIDDEN,
                    "this token's profile belongs to a user of the identity provider",
                )
                .into());
            }
            Attempt::Throttled(throttled) => return Err(throttle(throttled).into()),
            Attempt::Refused { delay } => delay,
        };
        let client_extra = Extra {
            client: Some(&client_text),
            ..Extra::default()
        };
        self.audit.log_with(
            Event::AuthFailure,
            None,
            None,
            None,
            None,
            // Apart: a client that looks for how to authorize must not hide one that guesses.
            if presented.is_some() {
                "unauthorized"
            } else {
                NO_CREDENTIALS
            },
            client_extra.clone(),
        );
        if let Some(delay) = delay {
            let secs = retry_after_secs(delay);
            let written = self.audit.log_with(
                Event::AuthBackoff,
                None,
                None,
                None,
                None,
                "blocked",
                Extra {
                    retry_after_secs: Some(secs),
                    ..client_extra
                },
            );
            if written {
                log::warn!("authentication back-off for {client_text}: {secs} s");
            }
        }
        Err(unauthorized().into())
    }

    /// Audit a refused access token and answer: `401` makes the client get a new one, `403` tells it
    /// that a new one would not help.
    fn refuse_access_token(&self, refused: &Refused, client: ClientKey) -> Response {
        let client = client.to_string();
        let written = self.audit.log_with(
            Event::AuthFailure,
            refused.principal(),
            None,
            None,
            None,
            refused.outcome(),
            Extra {
                client: Some(&client),
                ..Extra::default()
            },
        );
        if written {
            log::warn!("access token refused for {client}: {refused}");
        }
        let (status, challenge, text) = match refused {
            Refused::Invalid(_) => (
                StatusCode::UNAUTHORIZED,
                Some("Bearer error=\"invalid_token\""),
                "invalid or expired access token".to_string(),
            ),
            Refused::Scope { .. } => (
                StatusCode::FORBIDDEN,
                Some("Bearer error=\"insufficient_scope\""),
                refused.to_string(),
            ),
            Refused::Unassigned { .. } | Refused::Unusable { .. } | Refused::Blocked { .. } => {
                (StatusCode::FORBIDDEN, None, refused.to_string())
            }
            Refused::Unavailable(_) => (
                StatusCode::SERVICE_UNAVAILABLE,
                None,
                "the identity provider's keys are unavailable; retry later".to_string(),
            ),
        };
        let mut response = (
            status,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            text,
        )
            .into_response();
        if let Some(challenge) = challenge {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(challenge),
            );
        }
        response
    }

    /// The gate in front of every `/mcp` request but `GET`, before authentication: the origin.
    fn admit(&self, peer: SocketAddr, headers: &HeaderMap) -> Result<Sender, Response> {
        self.check_origin(headers)?;
        Ok(Sender::Client(self.client(peer, headers)))
    }

    /// The caller's session, or `404` if [`Self::find`] knows none; `400` if the
    /// request names a protocol version the session does not speak.
    fn owned_session(
        &self,
        principal: &Principal,
        handle: &str,
        headers: &HeaderMap,
    ) -> Result<Arc<Session>, Response> {
        let session = self
            .find(principal, handle)
            .ok_or_else(|| plain(StatusCode::NOT_FOUND, UNKNOWN_SESSION))?;
        check_protocol_version(headers, session.protocol_version())?;
        Ok(session)
    }

    /// The server a principal's sessions run.
    fn server_of(&self, principal: &Principal) -> McpServer {
        principal.server.unwrap_or(self.config.server)
    }

    /// Open a session for `user`: a place within the limits, their passkey store and a wrapper, which
    /// still needs [`Self::handshake`]. `token` is the user's access token, for the store.
    async fn open(
        self: &Arc<Self>,
        user: &Principal,
        token: Option<&str>,
    ) -> Result<Arc<Session>, NotOpened> {
        let (reservation, replaced) = self.reserve(user)?;
        // Ended first: the daemon limits a profile's sessions too.
        if let Some(replaced) = replaced {
            self.end(&replaced, EndReason::Replaced).await;
        }
        self.wait_for_ending(user).await;
        if !self.open_store(user, token, None).await {
            drop(reservation);
            self.close_store(user).await;
            return Err(NotOpened::Store);
        }
        // Spawned without the sessions lock: other sessions are served meanwhile.
        let spawned = Session::spawn(
            self.config.handles.issue(user),
            user.clone(),
            self.server_of(user),
            &self.config.wrapper,
            self.config.max_line,
        );
        match spawned {
            Ok(session) => {
                let session = Arc::new(session);
                self.audit.metrics().session_opened();
                self.lock_sessions()
                    .insert(SessionKey::of(&session), session.clone());
                drop(reservation);
                Ok(session)
            }
            Err(e) => {
                drop(reservation);
                self.close_store(user).await;
                log::error!(
                    "cannot start {}: {e}",
                    self.config.wrapper.program.display()
                );
                Err(NotOpened::Spawn)
            }
        }
    }

    /// Initialize the wrapper of a new session with `message`, an `initialize` request. The session ends
    /// unless the answer is a result.
    async fn handshake(
        self: &Arc<Self>,
        session: &Arc<Session>,
        mut message: Value,
        id: Value,
    ) -> Result<Value, BridgeError> {
        strip_client_capabilities(&mut message);
        let principal = &session.principal;
        let result = self.forward(session, message, id).await;
        let outcome = match &result {
            Ok(response) if response.get("result").is_some() => "ok",
            Ok(_) => "error",
            Err(BridgeError::TooLarge) => "response_too_large",
            Err(BridgeError::Lost) => "wrapper_exited",
        };
        self.audit.log_with(
            Event::SessionStart,
            Some(&principal.token_id),
            Some(&session.id),
            Some("initialize"),
            None,
            outcome,
            Extra {
                server: Some(session.server.as_str()),
                ..Extra::default()
            },
        );
        match &result {
            Ok(response) if outcome == "ok" => {
                if let Some(version) = response
                    .pointer("/result/protocolVersion")
                    .and_then(Value::as_str)
                {
                    session.set_protocol_version(version);
                }
                log::info!(
                    "session {} started for token '{}' (profile '{}', server {}, pid {:?})",
                    short(&session.id),
                    principal.token_id,
                    principal.profile,
                    session.server,
                    session.pid()
                );
            }
            _ => self.end(session, EndReason::InitializeFailed).await,
        }
        result
    }

    /// A client's `initialize`: open a session and answer with its handle.
    async fn initialize(
        self: &Arc<Self>,
        principal: Principal,
        headers: &HeaderMap,
        message: Value,
        id: Value,
    ) -> Response {
        let session = match self.open(&principal, bearer(headers)).await {
            Ok(session) => session,
            Err(reason) => {
                let (event, outcome) = reason.event();
                self.audit.log(
                    event,
                    Some(&principal.token_id),
                    None,
                    Some("initialize"),
                    None,
                    outcome,
                );
                return reason.response();
            }
        };
        match self.handshake(&session, message, id).await {
            Ok(answer) => {
                let mut response = json_response(StatusCode::OK, &answer);
                if answer.get("result").is_some()
                    && let Ok(value) = HeaderValue::from_str(&session.handle)
                {
                    response.headers_mut().insert(SESSION_HEADER, value);
                }
                response
            }
            Err(_) => plain(StatusCode::BAD_GATEWAY, "the MCP server did not initialize"),
        }
    }

    /// Complete `answer` in its own task, so that the audit and the metrics have it even if the client
    /// disconnects meanwhile. A client that gives up while the browser starts leaves a session that can be
    /// replaced, not one that is initializing for ever. The answer to a peer counts where its client is.
    async fn complete(
        self: &Arc<Self>,
        sender: Sender,
        answer: impl Future<Output = Response> + Send + 'static,
    ) -> Response {
        let gateway = self.clone();
        tokio::spawn(async move {
            let mut response = answer.await;
            let counted = response.extensions().get::<Counted>().is_some();
            if let (Sender::Client(_), false) = (sender, counted) {
                gateway.audit.metrics().response(response.status());
                response.extensions_mut().insert(Counted);
            }
            response
        })
        .await
        .unwrap_or_else(|e| {
            log::error!("a request failed: {e}");
            plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        })
    }

    /// Answer a request that the allowlist permits.
    async fn call(
        self: &Arc<Self>,
        token_id: &str,
        session: &Arc<Session>,
        method: &str,
        tool: Option<&str>,
        message: Value,
        id: Value,
    ) -> Response {
        let audit = |outcome: &'static str| {
            self.audit.log(
                Event::Request,
                Some(token_id),
                Some(&session.id),
                Some(&crate::allowlist::shorten(method)),
                tool,
                outcome,
            );
        };
        match self.forward(session, message, id.clone()).await {
            Ok(mut response) => {
                if method == "tools/call"
                    && session.server == McpServer::Playwright
                    && let Some(workdir) = session.workdir()
                {
                    inline_snapshots(&mut response, &workdir);
                }
                if method == "tools/list" {
                    let allowlist = self.config.allowlists.get(session.server);
                    let removed = allowlist.filter_tools_list(&mut response);
                    if removed > 0 {
                        log::debug!("session {}: hid {removed} tools", short(&session.id));
                    }
                }
                let outcome = if response.get("error").is_some() {
                    "error"
                } else if response
                    .pointer("/result/isError")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    "tool_error"
                } else {
                    "ok"
                };
                audit(outcome);
                json_response(StatusCode::OK, &response)
            }
            Err(BridgeError::TooLarge) => {
                audit("response_too_large");
                jsonrpc_error(
                    StatusCode::OK,
                    &id,
                    INTERNAL_ERROR,
                    "The MCP server's response exceeds the gateway's size limit",
                )
            }
            Err(BridgeError::Lost) => {
                audit("wrapper_exited");
                self.end(session, EndReason::Exited).await;
                plain(StatusCode::NOT_FOUND, "session ended")
            }
        }
    }

    /// Run a request on its session. The exchange runs in its own task: a client that disconnects
    /// does not leave a half-written request or a half-read response in the pipe.
    async fn forward(
        &self,
        session: &Arc<Session>,
        message: Value,
        id: Value,
    ) -> Result<Value, BridgeError> {
        let (session, audit) = (session.clone(), self.audit.clone());
        tokio::spawn(async move {
            let started = Instant::now();
            let result = session.request(&message, &id).await;
            let method = message.get("method").and_then(Value::as_str);
            if let Some(method) = FORWARDED_REQUESTS
                .iter()
                .find(|name| Some(**name) == method)
            {
                audit.metrics().request_took(method, started.elapsed());
            }
            result
        })
        .await
        .unwrap_or(Err(BridgeError::Lost))
    }
}

/// Anyone may ask: it does not say why not.
async fn readyz(State(gateway): State<Arc<Gateway>>) -> Response {
    if gateway.readiness.is_ready(&gateway.config.oidc) {
        plain(StatusCode::OK, "ok\n")
    } else {
        plain(StatusCode::SERVICE_UNAVAILABLE, "not ready\n")
    }
}

/// `401` with the challenge the MCP authorization spec expects.
fn unauthorized() -> Response {
    let mut response = plain(StatusCode::UNAUTHORIZED, "unauthorized");
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

/// `429` for a client in authentication back-off.
fn too_many_failures(retry_after_secs: u64) -> Response {
    let mut response = plain(
        StatusCode::TOO_MANY_REQUESTS,
        "too many authentication failures; retry later",
    );
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(retry_after_secs));
    response
}

/// Accept a missing `MCP-Protocol-Version` (the spec's default applies), a version this gateway
/// supports or the one the session negotiated; `400` for anything else.
fn check_protocol_version(headers: &HeaderMap, negotiated: Option<&str>) -> Result<(), Response> {
    let Some(value) = headers.get(PROTOCOL_VERSION_HEADER) else {
        return Ok(());
    };
    let supported = value
        .to_str()
        .is_ok_and(|version| PROTOCOL_VERSIONS.contains(&version) || negotiated == Some(version));
    if supported {
        Ok(())
    } else {
        Err(plain(
            StatusCode::BAD_REQUEST,
            "unsupported MCP-Protocol-Version",
        ))
    }
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

fn session_header(headers: &HeaderMap) -> Option<&str> {
    headers.get(SESSION_HEADER).and_then(|v| v.to_str().ok())
}

fn plain(status: StatusCode, text: &'static str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        text,
    )
        .into_response()
}

fn json_response(status: StatusCode, value: &Value) -> Response {
    let body = serde_json::to_vec(value).unwrap_or_default();
    (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

fn jsonrpc_error(status: StatusCode, id: &Value, code: i64, message: &str) -> Response {
    json_response(status, &error_response(id, code, message))
}

/// Marks a response that [`Gateway::complete`] has counted.
#[derive(Clone)]
struct Counted;

async fn count_response(State(gateway): State<Arc<Gateway>>, mut response: Response) -> Response {
    if response.extensions_mut().remove::<Counted>().is_none() {
        gateway.audit.metrics().response(response.status());
    }
    response
}

async fn get_mcp(State(gateway): State<Arc<Gateway>>, headers: HeaderMap) -> Response {
    if let Err(response) = gateway.check_origin(&headers) {
        return response;
    }
    let mut response = plain(
        StatusCode::METHOD_NOT_ALLOWED,
        "this gateway has no server-initiated stream",
    );
    response
        .headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("POST, DELETE"));
    response
}

async fn delete_mcp(
    State(gateway): State<Arc<Gateway>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    match gateway.admit(peer, &headers) {
        Ok(sender) => handle(gateway, sender, headers, None).await,
        Err(response) => response,
    }
}

async fn post_mcp(
    State(gateway): State<Arc<Gateway>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match gateway.admit(peer, &headers) {
        Ok(sender) => handle(gateway, sender, headers, Some(body)).await,
        Err(response) => response,
    }
}

/// What peers can ask for. The sessions are found and the users authenticated as for clients.
fn peer_app(gateway: Arc<Gateway>) -> Router {
    let routes = axum::routing::post(peer_post).delete(peer_delete);
    Router::new()
        .route(peer::PATH, routes)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .with_state(gateway)
}

/// The client whose request a peer passes on. A peer's certificate was checked before, and this is all that
/// it is believed.
fn peer_client(headers: &HeaderMap) -> Result<Sender, Response> {
    headers
        .get(peer::CLIENT_HEADER)
        .and_then(|address| address.to_str().ok()?.parse().ok())
        .map(Sender::Peer)
        .ok_or_else(|| plain(StatusCode::BAD_REQUEST, "no client address"))
}

async fn peer_delete(State(gateway): State<Arc<Gateway>>, headers: HeaderMap) -> Response {
    match peer_client(&headers) {
        Ok(sender) => handle(gateway, sender, headers, None).await,
        Err(response) => response,
    }
}

async fn peer_post(State(gateway): State<Arc<Gateway>>, request: Request) -> Response {
    let headers = request.headers().clone();
    let sender = match peer_client(&headers) {
        Ok(sender) => sender,
        Err(response) => return response,
    };
    match peer::receive(Bytes::from_request(request, &())).await {
        Ok(Ok(body)) => handle(gateway, sender, headers, Some(body)).await,
        Ok(Err(refused)) => refused.into_response(),
        Err(status) => status.into_response(),
    }
}

impl Message {
    fn read(body: &[u8]) -> Result<Self, Response> {
        let message = match serde_json::from_slice::<Value>(body) {
            Ok(Value::Object(message)) => message,
            Ok(Value::Array(_)) => {
                return Err(jsonrpc_error(
                    StatusCode::BAD_REQUEST,
                    &Value::Null,
                    INVALID_REQUEST,
                    "JSON-RPC batches are not supported",
                ));
            }
            Ok(_) => {
                return Err(jsonrpc_error(
                    StatusCode::BAD_REQUEST,
                    &Value::Null,
                    INVALID_REQUEST,
                    "expected a JSON-RPC message object",
                ));
            }
            Err(_) => {
                return Err(jsonrpc_error(
                    StatusCode::BAD_REQUEST,
                    &Value::Null,
                    PARSE_ERROR,
                    "invalid JSON",
                ));
            }
        };
        let method = match message.get("method") {
            None => None,
            Some(Value::String(method)) => Some(method.clone()),
            Some(_) => {
                return Err(jsonrpc_error(
                    StatusCode::BAD_REQUEST,
                    &Value::Null,
                    INVALID_REQUEST,
                    "method must be a string",
                ));
            }
        };
        let id = match message.get("id") {
            None => None,
            Some(Value::String(_) | Value::Number(_)) => message.get("id").cloned(),
            Some(_) => {
                return Err(jsonrpc_error(
                    StatusCode::BAD_REQUEST,
                    &Value::Null,
                    INVALID_REQUEST,
                    "id must be a string or a number",
                ));
            }
        };
        Ok(Self {
            value: Value::Object(message),
            method,
            id,
        })
    }
}

/// Answer a request at `/mcp`, or one that a peer sent on: `body` is that of a `POST`, and a `DELETE` has
/// none.
///
/// A client's request goes to the owner of the session that it names, or, if it opens one, to the first of
/// the user's gateways that takes it. One from a peer stays here: so it cannot go round in circles.
async fn handle(
    gateway: Arc<Gateway>,
    sender: Sender,
    headers: HeaderMap,
    body: Option<Bytes>,
) -> Response {
    let client = ClientKey::new(sender.client());
    let others = match sender {
        Sender::Client(_) => gateway.others.as_ref(),
        Sender::Peer(_) => None,
    };
    let user = match gateway.authenticate(client, &headers).await {
        Ok(principal) => Ok(principal),
        Err(Denied::Unknown(refused)) if others.is_some() => Err(refused),
        Err(Denied::Unknown(refused)) => return gateway.refuse_access_token(&refused, client),
        Err(Denied::Answered(response)) => return response,
    };
    let _share = match (sender, &user) {
        (Sender::Peer(_), Ok(principal)) => match gateway.peer_shares.take(&principal.external()) {
            Some(share) => Some(share),
            None => return unanswered(Failed::Busy),
        },
        _ => None,
    };
    let ask = match body.as_deref().map(Message::read) {
        None => Ask::End,
        Some(Ok(message)) => Ask::Message(message),
        Some(Err(response)) => return response,
    };
    if let Some(others) = others {
        let name = match &user {
            Ok(principal) => principal.external(),
            Err(refused) => refused.principal().unwrap_or_default().to_string(),
        };
        match ask.handle(&headers) {
            Some(handle) => {
                let place = gateway.config.handles.locate_for(&name, handle);
                if let Some(Place::Peer(owner)) = place {
                    let method = match ask {
                        Ask::Message(_) => Method::POST,
                        Ask::End => Method::DELETE,
                    };
                    let outgoing = Outgoing {
                        user: &name,
                        client: sender.client(),
                        method,
                        headers: &headers,
                        body: body.unwrap_or_default(),
                    };
                    return others
                        .forward(owner, outgoing)
                        .await
                        .unwrap_or_else(unanswered);
                }
            }
            None if ask.opens_session() => {
                let open = NewSession {
                    user,
                    name,
                    sender,
                    headers,
                    body: body.unwrap_or_default(),
                    ask,
                };
                let asking = gateway.clone();
                let answer = async move { open.route(&asking).await };
                return gateway.complete(sender, answer).await;
            }
            None => {}
        }
    }
    match user {
        Ok(principal) => serve_here(gateway, sender, principal, headers, ask).await,
        Err(refused) => gateway.refuse_access_token(&refused, client),
    }
}

/// The answer to a request that another gateway did not answer.
fn unanswered(failed: Failed) -> Response {
    match failed {
        // The owner is gone, and its sessions with it.
        Failed::NotSent => plain(StatusCode::NOT_FOUND, UNKNOWN_SESSION),
        Failed::Busy => plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many requests on this gateway",
        ),
        Failed::Lost | Failed::TooLarge => plain(
            StatusCode::BAD_GATEWAY,
            "the gateway of this session did not answer; the result is unknown",
        ),
    }
}

/// A client's request for a new session, for the gateways of its user.
struct NewSession {
    /// As this gateway knows them, or why it does not.
    user: Result<Principal, Refused>,
    /// The user's external principal.
    name: String,
    sender: Sender,
    headers: HeaderMap,
    body: Bytes,
    ask: Ask,
}

impl NewSession {
    /// Ask one gateway after the other, always in the same order for a user. The next one is asked only if
    /// nothing was sent to the one before.
    async fn route(self, gateway: &Arc<Gateway>) -> Response {
        let others = gateway.others.as_ref().expect("asked for others");
        for address in others.in_order(&self.name).await {
            if address == others.own() {
                if let Ok(user) = self.user {
                    return serve_here(gateway.clone(), self.sender, user, self.headers, self.ask)
                        .await;
                }
                continue;
            }
            let outgoing = Outgoing {
                user: &self.name,
                client: self.sender.client(),
                method: Method::POST,
                headers: &self.headers,
                body: self.body.clone(),
            };
            match others.forward(address, outgoing).await {
                Ok(answer) => return answer,
                Err(Failed::NotSent) => {}
                Err(failed) => return unanswered(failed),
            }
        }
        match self.user {
            Err(refused) => {
                gateway.refuse_access_token(&refused, ClientKey::new(self.sender.client()))
            }
            // This gateway is one of them.
            Ok(_) => plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
        }
    }
}

/// Answer a request with the sessions of this gateway.
async fn serve_here(
    gateway: Arc<Gateway>,
    sender: Sender,
    principal: Principal,
    headers: HeaderMap,
    ask: Ask,
) -> Response {
    let handle = ask.handle(&headers);
    let Message {
        value: message,
        method,
        id,
    } = match ask {
        Ask::Message(message) => message,
        Ask::End => {
            let Some(handle) = handle else {
                return plain(StatusCode::BAD_REQUEST, "Mcp-Session-Id header required");
            };
            return match gateway.owned_session(&principal, handle, &headers) {
                Ok(session) => {
                    let ending = gateway.clone();
                    let end = async move {
                        ending.end(&session, EndReason::Delete).await;
                        StatusCode::NO_CONTENT.into_response()
                    };
                    gateway.complete(sender, end).await
                }
                Err(response) => response,
            };
        }
    };

    let Some(handle) = handle else {
        return match (method.as_deref(), id) {
            (Some("initialize"), Some(id)) => {
                let starting = gateway.clone();
                let start =
                    async move { starting.initialize(principal, &headers, message, id).await };
                gateway.complete(sender, start).await
            }
            _ => plain(
                StatusCode::BAD_REQUEST,
                "Mcp-Session-Id header required (send initialize first)",
            ),
        };
    };
    let session = match gateway.owned_session(&principal, handle, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    // Kept open while the user is active. A failure is logged; the store stays open until the last
    // unlock ends, and the session goes on.
    gateway
        .open_store(&principal, bearer(&headers), Some(&session))
        .await;
    let allowlist = gateway.config.allowlists.get(session.server);
    let refuse = |method: Option<&str>, outcome: &'static str| {
        gateway.audit.log(
            Event::Refusal,
            Some(&principal.token_id),
            Some(&session.id),
            method.map(crate::allowlist::shorten).as_deref(),
            None,
            outcome,
        );
    };

    let Some(method) = method else {
        // A response or an error from the client: the gateway relays no server requests, so
        // there is nothing it could answer.
        refuse(None, "no_method");
        return jsonrpc_error(
            StatusCode::BAD_REQUEST,
            &Value::Null,
            INVALID_REQUEST,
            "The MCP gateway accepts only requests and notifications",
        );
    };
    let Some(id) = id else {
        if !FORWARDED_NOTIFICATIONS.contains(&method.as_str()) {
            refuse(Some(&method), "notification_dropped");
            return StatusCode::ACCEPTED.into_response();
        }
        // Nothing to wait for.
        return match session.notify(&message).await {
            Ok(()) => StatusCode::ACCEPTED.into_response(),
            Err(_) => {
                gateway.end(&session, EndReason::Exited).await;
                plain(StatusCode::NOT_FOUND, "session ended")
            }
        };
    };
    if method == "initialize" {
        refuse(Some(&method), "already_initialized");
        return jsonrpc_error(
            StatusCode::OK,
            &id,
            INVALID_REQUEST,
            "The session is already initialized",
        );
    }
    if !FORWARDED_REQUESTS.contains(&method.as_str()) {
        refuse(Some(&method), "method_not_allowed");
        return jsonrpc_error(
            StatusCode::OK,
            &id,
            METHOD_NOT_FOUND,
            "Method not available through this gateway",
        );
    }

    let mut tool = None;
    if method == "tools/call" {
        match allowlist.check_call_resolved(message.get("params")).await {
            Ok(name) => tool = Some(name),
            Err(refusal) => {
                gateway.audit.log(
                    Event::Refusal,
                    Some(&principal.token_id),
                    Some(&session.id),
                    Some(&crate::allowlist::shorten(&method)),
                    refusal.tool.as_deref(),
                    refusal.outcome,
                );
                return jsonrpc_error(StatusCode::OK, &id, REFUSED_CODE, &refusal.message);
            }
        }
    }

    let calling = gateway.clone();
    let call = async move {
        calling
            .call(
                &principal.token_id,
                &session,
                &method,
                tool.as_deref(),
                message,
                id,
            )
            .await
    };
    gateway.complete(sender, call).await
}

/// End idle sessions, sessions of revoked tokens and sessions whose wrapper exited.
async fn reap(gateway: Arc<Gateway>) {
    let tick =
        (gateway.config.idle_timeout / 4).clamp(Duration::from_millis(100), Duration::from_secs(5));
    loop {
        tokio::time::sleep(tick).await;
        gateway.backoff.prune(Instant::now());
        gateway.audit.flush_due();
        let tokens = gateway.load_tokens().await.ok();
        let sessions: Vec<_> = gateway.lock_sessions().values().cloned().collect();
        for session in sessions {
            let revoked = tokens
                .as_ref()
                .is_some_and(|tokens| tokens.revoked(&session.principal));
            let reason = if revoked {
                EndReason::Revoked
            } else if session.has_exited() {
                EndReason::Exited
            } else if session.is_idle(gateway.config.idle_timeout) {
                EndReason::Idle
            } else {
                continue;
            };
            let gateway = gateway.clone();
            tokio::spawn(async move { gateway.end(&session, reason).await });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bearer() {
        let mut headers = HeaderMap::new();
        assert_eq!(bearer(&headers), None);
        for (value, expected) in [
            ("Bearer abc", Some("abc")),
            ("bearer  abc ", Some("abc")),
            ("Basic abc", None),
            ("Bearer", None),
            ("Bearer ", None),
        ] {
            headers.insert(header::AUTHORIZATION, HeaderValue::from_static(value));
            assert_eq!(bearer(&headers), expected, "{value}");
        }
    }

    #[test]
    fn normalizes_origins() {
        assert_eq!(
            normalize_origin("HTTPS://Claude.AI/").unwrap(),
            "https://claude.ai"
        );
        assert_eq!(
            normalize_origin("http://127.0.0.1:6274").unwrap(),
            "http://127.0.0.1:6274"
        );
        for bad in [
            "",
            "null",
            "claude.ai",
            "https://",
            "https://a/b",
            "https://a?x",
            "://a",
            "https://u@a",
        ] {
            assert!(normalize_origin(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn checks_protocol_versions() {
        let mut headers = HeaderMap::new();
        assert!(check_protocol_version(&headers, None).is_ok());
        for version in PROTOCOL_VERSIONS {
            headers.insert(PROTOCOL_VERSION_HEADER, HeaderValue::from_static(version));
            assert!(check_protocol_version(&headers, None).is_ok(), "{version}");
        }
        headers.insert(
            PROTOCOL_VERSION_HEADER,
            HeaderValue::from_static("2024-11-05"),
        );
        let refused = check_protocol_version(&headers, None).unwrap_err();
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        // Not JSON-RPC: a sessionless client takes this as "fall back to initialize".
        assert!(
            refused.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("text/plain")
        );
        // The version the session negotiated is accepted.
        assert!(check_protocol_version(&headers, Some("2024-11-05")).is_ok());
        assert!(check_protocol_version(&headers, Some("2025-06-18")).is_err());
    }

    #[test]
    fn strips_client_capabilities() {
        let mut message = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": "2025-06-18", "capabilities": {
                "roots": { "listChanged": true }, "sampling": {}, "elicitation": {},
                "experimental": { "x": {} } } } });
        strip_client_capabilities(&mut message);
        assert_eq!(
            message["params"]["capabilities"],
            serde_json::json!({ "experimental": { "x": {} } })
        );
        // Anything else is left alone.
        for mut odd in [
            serde_json::json!({ "method": "initialize" }),
            serde_json::json!({ "params": { "capabilities": "none" } }),
        ] {
            let before = odd.clone();
            strip_client_capabilities(&mut odd);
            assert_eq!(odd, before);
        }
    }

    #[test]
    fn throttle_response_has_retry_after() {
        let response = too_many_failures(7);
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[header::RETRY_AFTER], "7");
    }
}
