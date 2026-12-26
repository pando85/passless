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
use crate::config::FollowedFile;
use crate::connections::{self, Place as Connection, all_end};
use crate::drain::Drain;
use crate::handle::{Handles, Place};
use crate::oidc::{Oidc, Refused};
use crate::peer::forward::{Failed, Others, Outgoing};
use crate::peer::{self, Peers};
use crate::ready::Readiness;
use crate::refusals::{NO_CREDENTIALS, WINDOW};
use crate::resource;
use crate::session::{BridgeError, Purpose, Session, Wrapper, longest_end, short};
use crate::share::{Full, Limits, Share, Shares};
use crate::snapshot::inline_snapshots;
use crate::starts::{Starts, TooMany};
use crate::temp_files::{self, FullVolume};
use crate::tls::ServerTls;
use crate::token::{Principal, TokenFile};
use crate::unlock::Stores;

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::map_response_with_state;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Router};
use http_body_util::BodyExt;
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinSet;

mod follow;
mod stateless;
mod sync;

pub use follow::warn_of_shared_profiles;

pub const SESSION_HEADER: &str = "mcp-session-id";
pub const PROTOCOL_VERSION_HEADER: &str = "mcp-protocol-version";
/// MCP protocol versions accepted in `MCP-Protocol-Version`: the revisions of the session-based
/// Streamable HTTP transport this gateway implements. A session also accepts the version its
/// MCP server negotiated. The later ones, without sessions, are in [`stateless`].
pub const PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2025-06-18", "2025-11-25"];
/// Largest accepted request body.
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
/// Longest accepted `id` of a message. It stays in memory until the answer, when the rest of the body is gone.
const MAX_ID_BYTES: usize = 1024;
/// What a request takes of the memory besides its body: the task that serves it, and small buffers.
const REQUEST_BYTES: usize = 16 * 1024;
/// The buffers that a large body fills, and that stay until the answer: of its connection
/// ([`connections::BUFFER`], [`peer::BUFFER`]), and of TLS.
const BUFFERS: usize = 128 * 1024;
/// The bytes of requests at once: a body until the MCP server or another gateway has it, the rest until the answer.
/// Parsed, a body can need 16 times as much.
const BODIES: Limits = Limits {
    all: 32 * 1024 * 1024,
    per_user: 8 * 1024 * 1024,
};
/// The same for users whom this gateway does not know. Anyone at the identity provider can be one, and all that
/// they can ask for is a session at another gateway, which takes a short message.
const STRANGERS: Limits = Limits {
    all: 4 * 1024 * 1024,
    per_user: 192 * 1024,
};
/// Largest request body accepted from them.
const MAX_STRANGERS_REQUEST_BYTES: usize = 64 * 1024;
/// How long a request at another gateway goes on when the client is gone: long enough to have been sent, and
/// for most answers. The other gateway deals with it in any case. Not in revisions without sessions: there, to
/// go away is to cancel.
const GIVEN_UP: Duration = Duration::from_secs(5);
/// Requests of a user at once for each session they may have: calls that they queue up for one browser do not
/// keep the others out.
const REQUESTS_PER_SESSION: usize = 8;
/// For the answers to the requests whose sessions ended because the gateway stops.
const LAST_ANSWERS: Duration = Duration::from_secs(1);
/// How often a gateway that stops looks for sessions.
const STOP_CHECK: Duration = Duration::from_millis(100);
/// Largest wrapper line inspected (screenshots arrive base64-encoded).
pub const DEFAULT_MAX_LINE: usize = 32 * 1024 * 1024;
/// Added to the first result in a session that a client opened. When a session ends, clients open the next one
/// without a word to the agent, which then looks for the page that it had.
///
/// The gateway does not know whether the sessions of a profile share a browser (`browser_scope`).
const NEW_SESSION: &str = "Note from the gateway: this is a new session. If you had one before, it \
    has ended, and its page and sign-ins may be gone: look at what is open before you go on. Your passkeys are \
    kept: if you have to sign in again, use them, and do not register new ones.";
/// For a call that is repeated because its answer was lost.
const NOT_REPEATED: &str = "This call was not carried out: the same one went to the browser before, but its answer was lost. \
    Take a snapshot to see the state of the page, then go on. If you want the call a second time, make it again.";
/// How long a browser that agents name in their calls is left alone before a new one may take its place: the
/// agent decides when to open one, and must not end what another one works with.
pub const REPLACE_AFTER: Duration = Duration::from_secs(5 * 60);
/// For an MCP server to start, and to list its tools. One that hangs would keep the user's place for ever.
pub const START_LIMIT: Duration = Duration::from_secs(120);
/// JSON-RPC codes used by the gateway itself.
const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INTERNAL_ERROR: i64 = -32603;
/// Instead of the result of a request whose gateway or MCP server broke off.
const RESULT_UNKNOWN: &str = "The browser session broke off during the request, so the result is unknown: it \
    may have been carried out or not. Look before you repeat it.";
const TOO_LARGE: &str = "The MCP server's response exceeds the gateway's size limit";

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
    /// Let sessions go on when the gateway stops. For gateways with peers: new ones start there meanwhile.
    pub drain: Option<Drain>,
    /// Notified to end sessions and requests at once that may still go on when the gateway stops.
    pub cut: Arc<Notify>,
    /// The config file, if the changes of its users and rules are applied.
    pub follow: Option<FollowedFile>,
    /// The certificate of the port for clients; without it, that port speaks plain HTTP.
    pub tls: Option<ServerTls>,
    /// The daemon's administrative socket, watched for `/readyz`.
    pub daemon_socket: PathBuf,
    /// The server of tokens that do not name one.
    pub server: McpServer,
    pub idle_timeout: Duration,
    pub max_sessions_per_token: usize,
    pub starts: Starts,
    /// See [`START_LIMIT`].
    pub start_limit: Duration,
    /// See [`REPLACE_AFTER`].
    pub replace_after: Duration,
    /// Most sessions at once, all tokens together.
    pub max_sessions: usize,
    pub connections: connections::Limits,
    /// The questions at once about the names of sites.
    pub lookups: Limits,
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
    /// The user started too many in the last hour.
    StartLimit(TooMany),
    GatewayLimit,
    /// The gateway is stopping: it takes no new sessions.
    Draining,
    /// The user's passkey store cannot be opened.
    Store,
    Spawn,
    /// The configuration changed while the session was opened, and the user has no access any more, or another profile.
    AccessChanged,
}

impl NotOpened {
    /// As audited.
    fn event(self) -> (Event, &'static str) {
        match self {
            Self::UserLimit => (Event::Refusal, "session_limit"),
            Self::StartLimit(_) => (Event::Refusal, "start_limit"),
            Self::GatewayLimit => (Event::Refusal, "gateway_session_limit"),
            Self::Draining => (Event::Refusal, "gateway_stopping"),
            Self::Store => (Event::SessionStart, "unlock_failed"),
            Self::Spawn => (Event::SessionStart, "spawn_failed"),
            Self::AccessChanged => (Event::Refusal, "access_changed"),
        }
    }

    fn response(self) -> Response {
        match self {
            Self::UserLimit => plain(
                StatusCode::TOO_MANY_REQUESTS,
                "too many sessions for this token",
            ),
            Self::StartLimit(TooMany { after, failed }) => {
                // Clients try again after 503, which is what they got during the outage, but not all of them
                // after 429.
                let (status, text) = if failed {
                    let text = "your last sessions could not be started; try again later";
                    (StatusCode::SERVICE_UNAVAILABLE, text)
                } else {
                    let text = "too many new sessions for this token; try again later";
                    (StatusCode::TOO_MANY_REQUESTS, text)
                };
                let after = [(header::RETRY_AFTER, after.to_string())];
                (after, plain(status, text)).into_response()
            }
            Self::GatewayLimit => plain(
                StatusCode::SERVICE_UNAVAILABLE,
                "too many sessions on this gateway",
            ),
            Self::Draining => plain(StatusCode::SERVICE_UNAVAILABLE, "this gateway is stopping"),
            Self::Store => plain(
                StatusCode::BAD_GATEWAY,
                "your passkey store cannot be opened; ask the operator of this gateway",
            ),
            Self::Spawn => plain(StatusCode::BAD_GATEWAY, "cannot start the MCP server"),
            Self::AccessChanged => plain(
                StatusCode::FORBIDDEN,
                "your access was changed meanwhile; ask again",
            ),
        }
    }
}

/// Who sent a request to this gateway: both with the address of the client.
enum Sender {
    Client(IpAddr, Connection),
    /// Another gateway, for its client.
    Peer(IpAddr),
}

impl Sender {
    fn client(&self) -> IpAddr {
        match self {
            Self::Client(address, _) | Self::Peer(address) => *address,
        }
    }

    /// A client gets its answer in the `form` of its request. A peer knows that itself.
    fn answer(
        &self,
        served: Result<Response, Unserved>,
        form: Option<&stateless::Form>,
    ) -> Result<Response, Unserved> {
        match self {
            Self::Client(..) => Ok(served.unwrap_or_else(|reason| refuse(reason, form))),
            Self::Peer(_) => served,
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
    /// The same in a revision without sessions.
    Stateless(stateless::Request),
    /// `DELETE`: end the session.
    End,
}

/// A JSON-RPC message.
struct Message {
    value: Value,
    method: Option<String>,
    /// Without one it is a notification.
    id: Option<Value>,
    /// What the body takes of the memory for requests.
    memory: Option<Share>,
}

impl Ask {
    /// The body of a `POST`, and what it takes of the `memory`. An error is the answer.
    fn read(headers: &HeaderMap, body: &[u8], memory: Option<Share>) -> Result<Self, Response> {
        let request = stateless::read(headers, Message::read(body, memory)?)?;
        Ok(request.map_or_else(Self::Message, Self::Stateless))
    }

    /// How its refusal looks, if that depends on the request.
    fn form(&self) -> Option<stateless::Form> {
        match self {
            Self::Stateless(request) => Some(request.form()),
            Self::Message(_) | Self::End => None,
        }
    }

    /// Whether it opens a session, if it is not for one.
    fn opens_session(&self) -> bool {
        matches!(self, Self::Message(Message { method: Some(method), id: Some(_), .. })
            if method == "initialize")
    }

    /// What remains to be known when the request goes to another gateway. The message itself does not
    /// remain: it can take many times the memory of its text. The share is for that text.
    fn into_outline(self) -> (Outline, Option<Share>) {
        let message = match self {
            Self::Message(message) => message,
            Self::Stateless(request) => return request.into_outline(),
            Self::End => return Default::default(),
        };
        let is_call = message.method.as_deref() == Some("tools/call");
        let tool = message.value.pointer("/params/name");
        let tool = tool.and_then(Value::as_str).filter(|_| is_call);
        let outline = Outline {
            tool: tool.map(crate::allowlist::shorten),
            method: message.method.as_deref().map(crate::allowlist::shorten),
            id: message.id,
            form: None,
        };
        (outline, message.memory)
    }
}

/// The answer to a tool call whose result is not known: a complete result, which no client repeats by itself, and
/// the agent reads it.
fn call_unknown(id: &Value) -> Value {
    call_failed(id, RESULT_UNKNOWN)
}

fn call_failed(id: &Value, text: &str) -> Value {
    serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {
        "content": [{ "type": "text", "text": text }], "isError": true } })
}

/// What two calls have in common if one repeats the other. None for a call that may be repeated.
fn call_key(server: McpServer, message: &Value) -> Option<u64> {
    let params = message.get("params")?;
    let tool = params.get("name")?.as_str()?;
    if server.is_read_only(tool) {
        return None;
    }
    let arguments = params.get("arguments").map(Value::to_string);
    let mut hasher = DefaultHasher::new();
    (tool, arguments).hash(&mut hasher);
    Some(hasher.finish())
}

/// Of a JSON-RPC message, or of none.
#[derive(Default)]
struct Outline {
    /// As audited: a client can send one as large as the body.
    method: Option<String>,
    /// The tool that it calls, as audited.
    tool: Option<String>,
    id: Option<Value>,
    form: Option<stateless::Form>,
}

impl Outline {
    /// What to answer when the result is not known, if it is a JSON-RPC request.
    fn result_unknown(&self) -> Option<Value> {
        let id = self.id.as_ref()?;
        if self.method.as_deref() != Some("tools/call") {
            return Some(error_response(id, INTERNAL_ERROR, RESULT_UNKNOWN));
        }
        let mut answer = call_unknown(id);
        if self.form.is_some() {
            stateless::complete(&mut answer);
        }
        Some(answer)
    }
}

/// Why a gateway did not serve a request. Nothing was started for it, unless its session ended meanwhile.
/// A tool call that may have begun is served ([`call_unknown`]).
/// Another gateway gets this as a verdict ([`peer::VERDICT_HEADER`]), and a client as [`Self::response`].
#[derive(Debug, Clone, Copy)]
enum Unserved {
    UnknownSession,
    /// The session ended during the request.
    SessionEnded,
    NotOpened(NotOpened),
    /// It has too many requests, or lacks something else.
    Overloaded,
    /// The user has too many requests, or too large ones.
    Busy,
    /// The token is valid, but the gateway does not know its user.
    UnknownUser,
    /// There is no connection to it.
    Unreachable,
}

impl From<Full> for Unserved {
    fn from(full: Full) -> Self {
        match full {
            Full::User => Self::Busy,
            Full::All => Self::Overloaded,
        }
    }
}

impl Unserved {
    /// What peers tell each other. A new one is not understood by older gateways: they take it for an
    /// unknown result.
    const VERDICTS: [(&str, Self); 12] = [
        ("unknown_session", Self::UnknownSession),
        ("session_ended", Self::SessionEnded),
        ("draining", Self::NotOpened(NotOpened::Draining)),
        ("pod_full", Self::NotOpened(NotOpened::GatewayLimit)),
        ("unknown_user", Self::UnknownUser),
        ("user_limit", Self::NotOpened(NotOpened::UserLimit)),
        ("start_limit", Self::start_limit(false)),
        ("start_limit_failed", Self::start_limit(true)),
        ("store_closed", Self::NotOpened(NotOpened::Store)),
        ("not_started", Self::NotOpened(NotOpened::Spawn)),
        (peer::OVERLOADED, Self::Overloaded),
        ("busy", Self::Busy),
    ];

    /// Of another gateway, which does not say how long the user has to wait: see [`Self::waiting`].
    const fn start_limit(failed: bool) -> Self {
        Self::NotOpened(NotOpened::StartLimit(TooMany { after: 60, failed }))
    }

    /// With the longest time that the user has to wait at a gateway with the same limit.
    fn waiting(self, starts: &Starts) -> Self {
        match self {
            Self::NotOpened(NotOpened::StartLimit(TooMany { after, failed })) => {
                let after = starts.longest_wait().unwrap_or(after);
                Self::NotOpened(NotOpened::StartLimit(TooMany { after, failed }))
            }
            other => other,
        }
    }

    fn known(verdict: &str) -> Option<Self> {
        let known = Self::VERDICTS.iter().find(|(text, _)| *text == verdict);
        known.map(|(_, reason)| *reason)
    }

    fn verdict(self) -> &'static str {
        match self {
            Self::UnknownSession => "unknown_session",
            Self::SessionEnded => "session_ended",
            Self::NotOpened(NotOpened::Draining) => "draining",
            Self::NotOpened(NotOpened::GatewayLimit) => "pod_full",
            Self::UnknownUser => "unknown_user",
            Self::NotOpened(NotOpened::UserLimit) => "user_limit",
            Self::NotOpened(NotOpened::StartLimit(TooMany { failed: false, .. })) => "start_limit",
            Self::NotOpened(NotOpened::StartLimit(_)) => "start_limit_failed",
            Self::NotOpened(NotOpened::Store) => "store_closed",
            // Without one of its own, for older gateways.
            Self::NotOpened(NotOpened::Spawn | NotOpened::AccessChanged) => "not_started",
            Self::Overloaded => peer::OVERLOADED,
            Self::Busy => "busy",
            // Nobody can say this of itself.
            Self::Unreachable => "unreachable",
        }
    }

    /// Whether the next gateway is asked for a new session. Not when the user is at a limit of their own
    /// or their store cannot be opened: that would multiply the limit, or the outage.
    fn try_next(self) -> bool {
        match self {
            Self::NotOpened(NotOpened::Draining | NotOpened::GatewayLimit)
            | Self::Overloaded
            | Self::UnknownUser
            | Self::Unreachable => true,
            Self::UnknownSession
            | Self::SessionEnded
            | Self::Busy
            | Self::NotOpened(
                NotOpened::UserLimit
                | NotOpened::StartLimit(_)
                | NotOpened::Store
                | NotOpened::Spawn
                | NotOpened::AccessChanged,
            ) => false,
        }
    }

    /// For a client.
    fn response(self) -> Response {
        match self {
            // The owner is gone, and its sessions with it.
            Self::UnknownSession | Self::Unreachable => {
                plain(StatusCode::NOT_FOUND, "unknown session")
            }
            Self::SessionEnded => plain(StatusCode::NOT_FOUND, "session ended"),
            Self::NotOpened(reason) => reason.response(),
            Self::Overloaded => connections::overloaded("too many requests on this gateway"),
            Self::Busy => {
                connections::overloaded("too many or too large requests of this user at once")
            }
            Self::UnknownUser => plain(
                StatusCode::FORBIDDEN,
                "signed in, but the gateway of this session has no Passless profile for you",
            ),
        }
    }
}

struct Gateway {
    config: ServeConfig,
    /// The other gateways, if there are any.
    others: Option<Others>,
    /// Of the requests that peers send on.
    peer_shares: Shares,
    /// Of those of clients.
    requests: Shares,
    /// The ends of sessions of clients, which do not count among their requests.
    ends: Shares,
    /// The bytes of request bodies in memory.
    bodies: Shares,
    /// Those of users whom this gateway does not know.
    strangers: Shares,
    lookups: Shares,
    full_volume: FullVolume,
    audit: Arc<Audit>,
    backoff: Backoff,
    sessions: Mutex<HashMap<SessionKey, Arc<Session>>>,
    /// Sessions whose wrapper is ending: no request finds them, but the daemon still counts them. Locked
    /// after `sessions` when both are held.
    ending: Mutex<Vec<Arc<Session>>>,
    /// Sessions being started, per token: counted against the limits while their wrapper is
    /// spawned outside the `sessions` lock. Locked after `sessions` when both are held.
    starting: Mutex<HashMap<Starting, usize>>,
    /// The tools of each MCP server, for clients without sessions.
    tools: BTreeMap<McpServer, stateless::Tools>,
    stores: Stores,
    sync: sync::Requests,
    readiness: Readiness,
    /// No session opens any more. Set before the sessions are looked at, and read with `sessions` locked: so
    /// none is missed.
    stopping: AtomicBool,
    /// When a problem with the token file was last logged: every request finds it again.
    token_file_logged: Mutex<Option<Instant>>,
}

/// A place for a session being started, released when dropped.
struct Reservation<'a> {
    gateway: &'a Gateway,
    starting: Starting,
}

/// Whose session is being started.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Starting {
    token_id: String,
    profile: String,
    /// It lists the tools, and takes no place from others.
    is_list: bool,
}

impl Starting {
    /// One that takes a place.
    fn of(principal: &Principal) -> Self {
        Self {
            token_id: principal.token_id.clone(),
            profile: principal.profile.clone(),
            is_list: false,
        }
    }
}

/// How many sessions of `user` are being started that take a place. Their limit counts all profiles that they
/// have had.
fn started_by(user: &Principal, starting: &HashMap<Starting, usize>) -> usize {
    let mine = starting
        .iter()
        .filter(|(starting, _)| starting.token_id == user.token_id && !starting.is_list);
    mine.map(|(_, count)| count).sum()
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        let mut starting = self.gateway.lock_starting();
        if let Some(count) = starting.get_mut(&self.starting) {
            *count -= 1;
            if *count == 0 {
                starting.remove(&self.starting);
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
    /// The configuration changed, and its user has no access any more, or another profile.
    AccessChanged,
    /// It was idle while the gateway drained.
    Drained,
    /// Whoever asked for the browser was gone before it was open.
    Abandoned,
    /// It was only there for the list of tools.
    Listed,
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
            Self::AccessChanged => "access_changed",
            Self::Drained => "drained",
            Self::Abandoned => "abandoned",
            Self::Listed => "tools_listed",
            Self::Shutdown => "gateway_shutdown",
        }
    }
}

/// What of [`serve`] has come to its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stage {
    /// Both ports are open, also while the gateway drains.
    Open,
    /// They take no more connections, but serve those that they have.
    Closed,
    /// The time of the requests that are still open is over.
    Over,
}

/// Serve on `listener` until `shutdown` completes, then end every session: at once, or after a while
/// ([`crate::drain`]).
pub async fn serve(
    mut config: ServeConfig,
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
    // Those places are never given to others.
    let waiting = (config.connections.connections / 8).max(1);
    config.oidc = config.oidc.with_waiting(waiting);
    let limits = peer::limits(config.max_sessions, config.max_sessions_per_token);
    let ends = peer::ends(limits, config.max_sessions_per_token);
    let others = config
        .handles
        .address()
        .zip(config.peers.as_ref())
        .map(|(own, peers)| Others::new(own, peers, limits, ends));
    let gateway = Arc::new(Gateway {
        others,
        peer_shares: Shares::new(limits),
        requests: Shares::new(request_limits(
            &config.connections,
            config.max_sessions_per_token,
        )),
        ends: Shares::new(end_limits(
            &config.connections,
            config.max_sessions_per_token,
        )),
        bodies: Shares::new(BODIES),
        strangers: Shares::new(STRANGERS),
        lookups: Shares::new(config.lookups),
        full_volume: FullVolume::default(),
        backoff: Backoff::new(config.backoff),
        config,
        audit: audit.into(),
        sessions: Mutex::new(HashMap::new()),
        ending: Mutex::default(),
        starting: Mutex::new(HashMap::new()),
        tools: McpServer::ALL
            .map(|server| (server, stateless::Tools::default()))
            .into(),
        stores: Stores::default(),
        sync: sync::Requests::default(),
        readiness: Readiness::default(),
        stopping: AtomicBool::new(false),
        token_file_logged: Mutex::default(),
    });
    let reaper = tokio::spawn(reap(gateway.clone()));
    // Not on the first token: until it is ready, the gateway may get none.
    let oidc = gateway.config.oidc.clone();
    let keys = tokio::spawn(async move { oidc.fetch_first_keys().await });
    let watched = gateway.clone();
    let watcher = tokio::spawn(async move {
        let (config, readiness) = (&watched.config, &watched.readiness);
        let reach = async {
            if let (Some(others), Some(peers)) = (&watched.others, &config.peers) {
                let reached = others.reach(peers.reach);
                readiness.wait_for_peers(&config.oidc, reached).await;
            }
        };
        // In this order: it is not ready before it knows what to wait for.
        tokio::join!(biased; reach, readiness.watch(config));
    });
    let follower = gateway
        .config
        .follow
        .clone()
        .map(|file| tokio::spawn(follow::follow(gateway.clone(), file)));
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
        .merge(sync::routes(&gateway.config.oidc))
        .with_state(gateway.clone())
        .merge(resource::routes(gateway.config.oidc.resource()));
    let (stop, stage) = watch::channel(Stage::Open);
    let reached = |least| {
        let mut stage = stage.clone();
        async move { _ = stage.wait_for(|stage| *stage >= least).await }
    };
    let (closed, over) = (|| reached(Stage::Closed), || reached(Stage::Over));
    let limits_of_clients = gateway.config.connections;
    let tls = gateway.config.tls.clone();
    let certificate = tls
        .clone()
        .map(|tls| tokio::spawn(async move { tls.watch().await }));
    let clients = connections::serve(listener, tls, limits_of_clients, app, closed(), over());
    let peers = async {
        let (Some(listener), Some(peers)) = (peer_listener, &gateway.config.peers) else {
            return JoinSet::new();
        };
        let app = peer_app(gateway.clone());
        tokio::select! {
            left = peer::serve(listener, peers.tls.clone(), app, limits, closed(), over()) => left,
            () = peers.tls.watch(peers.reload) => JoinSet::new(),
        }
    };
    let stopping = async {
        shutdown.await;
        // Now: open requests and sessions take a while to end, and the gateway may be killed before.
        gateway.audit.flush();
        let until = gateway.drain().await;
        stop.send_replace(Stage::Closed);
        tokio::select! {
            () = tokio::time::sleep_until(until.into()) => {}
            () = gateway.config.cut.notified() => {}
        }
        stop.send_replace(Stage::Over);
        std::future::pending().await
    };
    let (mut left, mut left_peers) = tokio::select! {
        left = async { tokio::join!(clients, peers) } => left,
        never = stopping => never,
    };
    reaper.abort();
    keys.abort();
    watcher.abort();
    if let Some(follower) = follower {
        follower.abort();
    }
    if let Some(certificate) = certificate {
        certificate.abort();
    }
    gateway.stores.open_no_more();
    // What is still open gets its answer from here on: that the result is unknown.
    if let Some(others) = &gateway.others {
        others.cut_off();
    }
    gateway.end_all().await;
    // Their requests have an answer now.
    tokio::join!(
        all_end(&mut left, LAST_ANSWERS),
        all_end(&mut left_peers, LAST_ANSWERS)
    );
    gateway.stores.stop(&gateway.config.wrapper).await;
    gateway.audit.finish();
    Ok(())
}

/// How many requests may be open at once, for each user: at most half of what the connections allow, which
/// limit them all together.
fn request_limits(connections: &connections::Limits, max_sessions_per_token: usize) -> Limits {
    Limits {
        all: usize::MAX,
        per_user: max_sessions_per_token
            .saturating_mul(REQUESTS_PER_SESSION)
            .min(connections.requests() / 2),
    }
}

/// How many sessions each user may end at once: at most a quarter of what the connections allow.
fn end_limits(connections: &connections::Limits, max_sessions_per_token: usize) -> Limits {
    Limits {
        all: usize::MAX,
        per_user: max_sessions_per_token
            .max(peer::MIN_ENDS)
            .min(connections.requests() / 4),
    }
}

impl Gateway {
    fn lock_sessions(&self) -> std::sync::MutexGuard<'_, HashMap<SessionKey, Arc<Session>>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_ending(&self) -> std::sync::MutexGuard<'_, Vec<Arc<Session>>> {
        self.ending.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_starting(&self) -> std::sync::MutexGuard<'_, HashMap<Starting, usize>> {
        self.starting.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Hold a place for a new session of `principal`, within both session limits.
    ///
    /// A token at its limit gives up its longest idle session, which the caller must end: a
    /// client that exited without `DELETE` does not lock its token out until the idle timeout. Where agents
    /// open browsers, or have, only one that was not used for [`REPLACE_AFTER`]. The session that lists the tools
    /// gets a place in any case: there is one at a time for each server, it ends at once, and a client whose first
    /// list fails goes on without the tools.
    fn reserve(
        &self,
        principal: &Principal,
        purpose: Purpose,
    ) -> Result<(Reservation<'_>, Option<Arc<Session>>), NotOpened> {
        let mut sessions = self.lock_sessions();
        if self.stopping.load(Ordering::SeqCst) {
            return Err(NotOpened::Draining);
        }
        let mut starting = self.lock_starting();
        let mine = sessions
            .values()
            .filter(|session| session.principal.token_id == principal.token_id)
            .filter(|session| session.purpose != Purpose::List)
            .count()
            + started_by(principal, &starting);
        let is_limited = purpose != Purpose::List;
        let full = is_limited && mine >= self.most_sessions(principal);
        let may_go = |session: &Session, idle: Duration| match (purpose, session.purpose) {
            (Purpose::Client, Purpose::Client) => true,
            _ => idle >= self.config.replace_after,
        };
        let replaced = full
            .then(|| {
                sessions
                    .values()
                    .filter(|session| session.principal.token_id == principal.token_id)
                    // Not one that is still initializing.
                    .filter(|session| session.protocol_version().is_some())
                    .filter(|session| session.purpose != Purpose::List)
                    .filter_map(|session| Some((session.idle_for()?, session)))
                    .filter(|(idle, session)| may_go(session, *idle))
                    .max_by_key(|(idle, _)| *idle)
                    .map(|(_, session)| SessionKey::of(session))
            })
            .flatten();
        let live = sessions.values().filter(|s| s.purpose != Purpose::List);
        let begun = starting.iter().filter(|(starting, _)| !starting.is_list);
        let all = live.count() + begun.map(|(_, count)| count).sum::<usize>()
            - usize::from(replaced.is_some());
        if full && replaced.is_none() {
            return Err(NotOpened::UserLimit);
        }
        if is_limited && all >= self.config.max_sessions {
            return Err(NotOpened::GatewayLimit);
        }
        // Last: nothing counts that is refused anyway.
        let started = self.config.starts.take(&principal.token_id, Instant::now());
        started.map_err(NotOpened::StartLimit)?;
        let key = Starting {
            is_list: !is_limited,
            ..Starting::of(principal)
        };
        *starting.entry(key.clone()).or_default() += 1;
        let reservation = Reservation {
            gateway: self,
            starting: key,
        };
        let replaced = replaced.and_then(|key| sessions.remove(&key));
        self.lock_ending().extend(replaced.clone());
        // Released before the reservation can be dropped, which locks `starting`.
        drop(starting);
        Ok((reservation, replaced))
    }

    /// How many live sessions this user may have.
    fn most_sessions(&self, user: &Principal) -> usize {
        let most = self.config.max_sessions_per_token;
        user.max_sessions.map_or(most, |mine| mine.min(most))
    }

    /// The live session of `user` that `handle` names. A handle that is forged, another user's or whose
    /// session ended is like one that never existed.
    fn find(&self, user: &Principal, handle: &str) -> Option<Arc<Session>> {
        let id = match self.config.handles.locate(user, handle)? {
            Place::Here { id } => id,
            // A peer sent the request here, but no gateway sends on what it got from a peer.
            Place::Peer { .. } => return None,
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
        self.wait_for_user_before(user).await;
        let mine = |session: &&Arc<Session>| session.principal.token_id == user.token_id;
        let ending: Vec<_> = {
            let sessions = self.lock_sessions();
            let mut ending: Vec<_> = self.lock_ending().iter().filter(mine).cloned().collect();
            let (lists, live): (Vec<_>, Vec<_>) = sessions
                .values()
                .filter(mine)
                .partition(|session| session.purpose == Purpose::List);
            // The daemon counts those too, and they end soon.
            ending.extend(lists.into_iter().cloned());
            // The new one is among them.
            let live = live.len() + started_by(user, &self.lock_starting());
            if live + ending.len() <= self.most_sessions(user) {
                return;
            }
            ending
        };
        let grace = self.config.shutdown_grace;
        for session in ending {
            session.wait_gone(grace).await;
        }
    }

    /// Wait until no session is left of whoever had the profile of `user` before a change of the configuration.
    /// An open store serves its profile, so sessions of two users must not overlap. Other profiles may be shared.
    async fn wait_for_user_before(&self, user: &Principal) {
        if !user.unlocks_store() {
            return;
        }
        let before = |session: &&Arc<Session>| {
            session.principal.profile == user.profile && session.principal.token_id != user.token_id
        };
        let (mut ending, live): (Vec<_>, Vec<_>) = {
            let sessions = self.lock_sessions();
            let ending = self.lock_ending().iter().filter(before).cloned().collect();
            (ending, sessions.values().filter(before).cloned().collect())
        };
        // Those that the change is about to end.
        let ends = |session: &Arc<Session>| !self.config.oidc.keeps(&session.principal);
        ending.extend(live.into_iter().filter(ends));
        for session in ending {
            session.wait_gone(self.config.shutdown_grace).await;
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

    /// Lock the user's passkey store unless they have another session on this profile.
    async fn close_store(&self, principal: &Principal) {
        if !principal.unlocks_store() {
            return;
        }
        let in_use = || {
            let sessions = self.lock_sessions();
            self.lock_starting().contains_key(&Starting::of(principal))
                || sessions
                    .values()
                    .filter(|session| session.purpose != Purpose::List)
                    .map(|session| &session.principal)
                    .any(|other| {
                        other.token_id == principal.token_id && other.profile == principal.profile
                    })
        };
        self.stores
            .lock(&self.config.wrapper, principal, in_use)
            .await;
    }

    /// Let sessions go on, if the gateway drains, until none is left. Returns until when the requests that are
    /// open then may go on.
    async fn drain(&self) -> Instant {
        self.stopping.store(true, Ordering::SeqCst);
        let started = Instant::now();
        let last = self.config.connections.last;
        let Some(drain) = &self.config.drain else {
            return started + last;
        };
        self.audit.metrics().drain_started();
        log::info!(
            "draining: {} sessions may go on for up to {} s; new ones start on the peers",
            self.lock_sessions().len(),
            drain.limit.as_secs()
        );
        let drained = async {
            tokio::time::sleep(drain.settle).await;
            while !self.is_empty() {
                tokio::time::sleep(STOP_CHECK).await;
            }
        };
        tokio::select! {
            () = drained => {
                log::info!("drained after {} s", started.elapsed().as_secs());
                // They are for sessions of the peers.
                (started + drain.limit).max(Instant::now() + last)
            }
            () = tokio::time::sleep(drain.limit) => {
                let left = self.lock_sessions().len();
                log::warn!("the time to drain is over: ending {left} sessions that are in use");
                Instant::now()
            }
            () = self.config.cut.notified() => {
                log::info!("not draining any longer: ending {} sessions", self.lock_sessions().len());
                Instant::now()
            }
        }
    }

    /// Whether there is no session: none open, none that starts and none that ends.
    fn is_empty(&self) -> bool {
        let sessions = self.lock_sessions();
        sessions.is_empty() && self.lock_starting().is_empty() && self.lock_ending().is_empty()
    }

    /// End all sessions, at the same time. New ones do not open any more, but some may be starting.
    ///
    /// With the open requests before ([`connections::Limits::last`]), the stores after and then the daemon, all
    /// of it has to fit into the time that the container has to stop: 45 s in `charts/` and `contrib/raa/`, and as
    /// much more as the gateway may drain.
    async fn end_all(self: &Arc<Self>) {
        let ended = async {
            while !self.is_empty() {
                let mut sessions: Vec<_> = self.lock_sessions().values().cloned().collect();
                sessions.extend(self.lock_ending().iter().cloned());
                if sessions.is_empty() {
                    tokio::time::sleep(STOP_CHECK).await;
                }
                let mut ending = JoinSet::new();
                for session in sessions {
                    let gateway = self.clone();
                    ending.spawn(async move { gateway.end(&session, EndReason::Shutdown).await });
                }
                while ending.join_next().await.is_some() {}
            }
        };
        let limit = longest_end(self.config.shutdown_grace) + Duration::from_secs(1);
        if tokio::time::timeout(limit, ended).await.is_err() {
            log::warn!("some sessions did not end in time");
        }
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

    /// End the sessions of users who would not get them any more with the configuration of now. How many.
    fn end_changed(self: &Arc<Self>) -> usize {
        let sessions: Vec<_> = self.lock_sessions().values().cloned().collect();
        let mut ended = 0;
        for session in sessions {
            if !self.config.oidc.keeps(&session.principal) {
                self.retire(&session);
                let gateway = self.clone();
                tokio::spawn(async move { gateway.end(&session, EndReason::AccessChanged).await });
                ended += 1;
            }
        }
        ended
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
                    || gateway.config.oidc.keeps(&principal),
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
                // Whoever else had a session on the profile could use this user's passkeys.
                if !self.config.oidc.is_personal(&principal.profile) {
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
        let mut response = plain(StatusCode::UNAUTHORIZED, "unauthorized");
        let challenge = resource::challenge(self.config.oidc.resource(), None);
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, challenge);
        Err(response.into())
    }

    fn audit_access_token(&self, refused: &Refused, client: ClientKey, method: Option<&str>) {
        let client = client.to_string();
        let written = self.audit.log_with(
            Event::AuthFailure,
            refused.principal(),
            None,
            method,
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
    }

    /// Audit a refused access token and answer: `401` makes the client get a new one, `403` tells it
    /// that a new one would not help.
    fn refuse_access_token(&self, refused: &Refused, client: ClientKey) -> Response {
        self.audit_access_token(refused, client, None);
        let (status, error, text) = match refused {
            Refused::Invalid(_) => (
                StatusCode::UNAUTHORIZED,
                Some("invalid_token"),
                "invalid or expired access token".to_string(),
            ),
            Refused::Scope { .. } => (
                StatusCode::FORBIDDEN,
                Some("insufficient_scope"),
                refused.to_string(),
            ),
            Refused::Unassigned { .. }
            | Refused::Unusable { .. }
            | Refused::Blocked { .. }
            | Refused::ForSync { .. }
            | Refused::MixedScopes { .. }
            | Refused::SharedProfile { .. } => (StatusCode::FORBIDDEN, None, refused.to_string()),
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
        if error.is_some() {
            let challenge = resource::challenge(self.config.oidc.resource(), error);
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, challenge);
        }
        if let Refused::Unavailable(_) = refused {
            let after = HeaderValue::from_static("5");
            response.headers_mut().insert(header::RETRY_AFTER, after);
        }
        response
    }

    /// The gate in front of every `/mcp` request but `GET`, before authentication: the origin.
    fn admit(
        &self,
        peer: SocketAddr,
        headers: &HeaderMap,
        connection: Connection,
    ) -> Result<Sender, Response> {
        self.check_origin(headers)?;
        // The connection takes somewhat more, and the owner of the session may not.
        if head_size(headers) > connections::BUFFER {
            return Err(plain(
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                "the headers are too large",
            ));
        }
        Ok(Sender::Client(self.client(peer, headers), connection))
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
        purpose: Purpose,
    ) -> Result<Arc<Session>, NotOpened> {
        let opened = self.try_open(user, token, purpose).await;
        if let Err(reason) = &opened {
            if let NotOpened::Store | NotOpened::Spawn = reason {
                self.config.starts.went(&user.token_id, false);
            }
            let (event, outcome) = reason.event();
            let (method, tool) = opened_by(purpose);
            let user = Some(user.token_id.as_str());
            self.audit
                .log(event, user, None, Some(method), tool, outcome);
        }
        opened
    }

    async fn try_open(
        self: &Arc<Self>,
        user: &Principal,
        token: Option<&str>,
        purpose: Purpose,
    ) -> Result<Arc<Session>, NotOpened> {
        let (reservation, replaced) = self.reserve(user, purpose)?;
        // Ended first: the daemon limits a profile's sessions too.
        if let Some(replaced) = replaced {
            self.end(&replaced, EndReason::Replaced).await;
        }
        self.wait_for_ending(user).await;
        // It takes no passkey to list the tools.
        let needs_store = purpose != Purpose::List;
        if needs_store && !self.open_store(user, token, None).await {
            drop(reservation);
            self.close_store(user).await;
            return Err(if self.config.oidc.keeps(user) {
                NotOpened::Store
            } else {
                NotOpened::AccessChanged
            });
        }
        let server = self.server_of(user);
        // Spawned without the sessions lock: other sessions are served meanwhile.
        let spawned = Session::spawn(
            self.config.handles.issue(user),
            user.clone(),
            server,
            purpose,
            &self.config.wrapper,
            self.config.allowlists.get(server),
            self.config.max_line,
        );
        match spawned {
            Ok(session) => {
                let session = Arc::new(session);
                self.audit.metrics().session_opened();
                self.lock_sessions()
                    .insert(SessionKey::of(&session), session.clone());
                drop(reservation);
                // After it can be seen: a change from now on ends it like all others.
                if !self.config.oidc.keeps(user) {
                    self.end(&session, EndReason::AccessChanged).await;
                    return Err(NotOpened::AccessChanged);
                }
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
        memory: Option<Share>,
    ) -> Option<Value> {
        strip_client_capabilities(&mut message);
        let principal = &session.principal;
        let result = self.forward(session, message, id, None, memory);
        let result = tokio::time::timeout(self.config.start_limit, result).await;
        let outcome = match &result {
            Ok(Ok(response)) if response.get("result").is_some() => "ok",
            Ok(Ok(_)) => "error",
            Ok(Err(BridgeError::TooLarge)) => "response_too_large",
            // Or, very rarely, there is no room for the text of the message.
            Ok(Err(_)) => "wrapper_exited",
            Err(_) => "timeout",
        };
        let answer = result.ok().and_then(Result::ok);
        let starts = &self.config.starts;
        starts.went(&principal.token_id, outcome == "ok");
        let (method, tool) = opened_by(session.purpose);
        self.audit.log_with(
            Event::SessionStart,
            Some(&principal.token_id),
            Some(&session.id),
            Some(method),
            tool,
            outcome,
            Extra {
                server: Some(session.server.as_str()),
                ..Extra::default()
            },
        );
        match &answer {
            Some(response) if outcome == "ok" => {
                if let Some(version) = response
                    .pointer("/result/protocolVersion")
                    .and_then(Value::as_str)
                {
                    session.set_protocol_version(version);
                }
                log::info!(
                    "session {} started for token '{}' (profile '{}'{}, server {}, pid {:?})",
                    short(&session.id),
                    principal.token_id,
                    principal.profile,
                    principal.chosen_by(),
                    session.server,
                    session.pid()
                );
            }
            _ => self.end(session, EndReason::InitializeFailed).await,
        }
        answer
    }

    /// A client's `initialize`: open a session and answer with its handle.
    async fn initialize(
        self: &Arc<Self>,
        principal: Principal,
        headers: &HeaderMap,
        message: Value,
        id: Value,
        memory: Option<Share>,
    ) -> Result<Response, Unserved> {
        let session = self.open(&principal, bearer(headers), Purpose::Client);
        let session = session.await.map_err(Unserved::NotOpened)?;
        Ok(match self.handshake(&session, message, id, memory).await {
            Some(answer) => {
                let mut response = json_response(StatusCode::OK, &answer);
                if answer.get("result").is_some()
                    && let Ok(value) = HeaderValue::from_str(&session.handle)
                {
                    response.headers_mut().insert(SESSION_HEADER, value);
                }
                response
            }
            None => plain(StatusCode::BAD_GATEWAY, "the MCP server did not initialize"),
        })
    }

    /// Run a request on its session. The exchange runs in its own task: a client that disconnects
    /// does not leave a half-written request or a half-read response in the pipe. If there is a `waiter`, the
    /// request is dropped when they are gone before its turn comes, and a call is not repeated when they were gone
    /// before its answer: to repeat it then is what clients without sessions must do.
    async fn forward(
        &self,
        session: &Arc<Session>,
        message: Value,
        id: Value,
        waiter: Option<&Waiter>,
        memory: Option<Share>,
    ) -> Result<Value, BridgeError> {
        let (session, audit) = (session.clone(), self.audit.clone());
        let key = waiter.and_then(|_| call_key(session.server, &message));
        let waiter = waiter.cloned();
        tokio::spawn(async move {
            let given_up = async {
                match waiter {
                    Some(waiter) => waiter.closed().await,
                    None => std::future::pending().await,
                }
            };
            let started = Instant::now();
            let method = message.get("method").and_then(Value::as_str);
            let method = FORWARDED_REQUESTS
                .iter()
                .find(|name| Some(**name) == method);
            let result = session.request(message, &id, memory, key, given_up).await;
            let sent = !matches!(
                result,
                Err(BridgeError::Full(_) | BridgeError::GivenUp | BridgeError::Repeated)
            );
            if let Some(method) = method.filter(|_| sent) {
                audit.metrics().request_took(method, started.elapsed());
            }
            result
        })
        .await
        .unwrap_or(Err(BridgeError::BrokeOff))
    }

    /// Run a request, `method` with an `id`, on its session, if its tool is allowed. Returns the JSON-RPC answer.
    async fn exchange(
        self: &Arc<Self>,
        session: &Arc<Session>,
        method: &str,
        message: Value,
        id: Value,
        waiter: Option<&Waiter>,
        memory: Option<Share>,
    ) -> Result<Value, Unserved> {
        let allowlist = self.config.allowlists.get(session.server);
        let audit = |event, tool: Option<&str>, outcome: &'static str| {
            self.audit.log(
                event,
                Some(&session.principal.token_id),
                Some(&session.id),
                Some(&crate::allowlist::shorten(method)),
                tool,
                outcome,
            );
        };

        let mut tool = None;
        if method == "tools/call" {
            let place = || self.lookups.take(&session.principal.external(), 1);
            let checked = allowlist.check_call_resolved(message.get("params"), place);
            match checked.await {
                Ok(name) => tool = Some(name),
                Err(refusal) => {
                    audit(Event::Refusal, refusal.tool.as_deref(), refusal.outcome);
                    return Ok(error_response(&id, REFUSED_CODE, &refusal.message));
                }
            }
        }

        let forwarded = self.forward(session, message, id.clone(), waiter, memory);
        let mut answer = forwarded.await;
        if method == "tools/call"
            && let Some(workdir) = session.workdir()
        {
            if let Ok(response) = &mut answer {
                if session.server == McpServer::Playwright {
                    inline_snapshots(response, &workdir);
                }
                self.full_volume.explain(response);
            }
            // Not before the snapshot is in the answer.
            let _ = tokio::task::spawn_blocking(move || temp_files::trim(&workdir)).await;
        }
        match answer {
            Ok(mut response) => {
                if tool
                    .as_deref()
                    .is_some_and(|tool| !session.server.answers_in_json(tool))
                    && let Some(Value::Array(content)) = response.pointer_mut("/result/content")
                    && session.introduce()
                {
                    content.push(serde_json::json!({ "type": "text", "text": NEW_SESSION }));
                }
                if method == "tools/list" {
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
                audit(Event::Request, tool.as_deref(), outcome);
                Ok(response)
            }
            Err(BridgeError::TooLarge) => {
                audit(Event::Request, tool.as_deref(), "response_too_large");
                Ok(error_response(&id, INTERNAL_ERROR, TOO_LARGE))
            }
            Err(BridgeError::Full(full)) => Err(full.into()),
            Err(BridgeError::GivenUp) => {
                audit(Event::Refusal, tool.as_deref(), "cancelled");
                Ok(error_response(
                    &id,
                    INTERNAL_ERROR,
                    "The request was cancelled",
                ))
            }
            Err(BridgeError::Repeated) => {
                audit(Event::Refusal, tool.as_deref(), "repeated");
                Ok(call_failed(&id, NOT_REPEATED))
            }
            Err(lost @ (BridgeError::Lost | BridgeError::BrokeOff)) => {
                audit(Event::Request, tool.as_deref(), "wrapper_exited");
                self.end(session, EndReason::Exited).await;
                // The next request finds out that the session has ended.
                if tool.is_some() && matches!(lost, BridgeError::BrokeOff) {
                    return Ok(call_unknown(&id));
                }
                Err(Unserved::SessionEnded)
            }
        }
    }
}

/// The method and the tool by which a session is opened, as audited.
fn opened_by(purpose: Purpose) -> (&'static str, Option<&'static str>) {
    match purpose {
        Purpose::Client => ("initialize", None),
        Purpose::Browser => ("tools/call", Some(stateless::OPEN_TOOL)),
        Purpose::List => ("tools/list", None),
    }
}

/// Anyone may ask: it does not say why not.
async fn readyz(State(gateway): State<Arc<Gateway>>) -> Response {
    let stopping = gateway.stopping.load(Ordering::SeqCst);
    if !stopping && gateway.readiness.is_ready(&gateway.config.oidc) {
        plain(StatusCode::OK, "ok\n")
    } else {
        plain(StatusCode::SERVICE_UNAVAILABLE, "not ready\n")
    }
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

/// Marks a response that [`to_client`] has counted.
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
    Extension(connection): Extension<Connection>,
    headers: HeaderMap,
) -> Response {
    let sender = gateway.admit(peer, &headers, connection);
    serve_mcp(gateway, sender, headers, None, to_client, false).await
}

/// A request that is not read yet.
struct Unread {
    /// The size of what came before the body. It stays in memory as long as the headers do.
    head: usize,
    body: Body,
}

fn head_size(headers: &HeaderMap) -> usize {
    let headers = headers.iter();
    headers
        .map(|(name, value)| name.as_str().len() + value.len())
        .sum()
}

impl From<Request> for Unread {
    fn from(request: Request) -> Self {
        let target = request
            .uri()
            .path_and_query()
            .map_or(0, |t| t.as_str().len());
        Self {
            head: target + head_size(request.headers()),
            body: request.into_body(),
        }
    }
}

async fn post_mcp(
    State(gateway): State<Arc<Gateway>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(connection): Extension<Connection>,
    request: Request,
) -> Response {
    let headers = request.headers().clone();
    let sender = gateway.admit(peer, &headers, connection);
    serve_mcp(
        gateway,
        sender,
        headers,
        Some(request.into()),
        to_client,
        false,
    )
    .await
}

fn refuse(reason: Unserved, form: Option<&stateless::Form>) -> Response {
    match form {
        Some(form) => form.refuse(reason),
        None => reason.response(),
    }
}

fn for_client(served: Result<Response, Unserved>) -> Response {
    served.unwrap_or_else(Unserved::response)
}

/// Counted here, also if the client is gone.
fn to_client(gateway: &Gateway, served: Result<Response, Unserved>) -> Response {
    let mut response = for_client(served);
    gateway.audit.metrics().response(response.status());
    response.extensions_mut().insert(Counted);
    response
}

/// With the verdict: the gateway that got the request knows from it what to do. It also counts the answer.
fn to_peer(_: &Gateway, served: Result<Response, Unserved>) -> Response {
    let verdict = served.as_ref().err().map_or(peer::DONE, |e| e.verdict());
    let mut response = for_client(served);
    let verdict = HeaderValue::from_static(verdict);
    response.headers_mut().insert(peer::VERDICT_HEADER, verdict);
    response
}

/// What peers can ask for. The sessions are found and the users authenticated as for clients.
fn peer_app(gateway: Arc<Gateway>) -> Router {
    let routes = axum::routing::post(peer_post).delete(peer_delete);
    Router::new().route(peer::PATH, routes).with_state(gateway)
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
    let sender = peer_client(&headers);
    serve_mcp(gateway, sender, headers, None, to_peer, true).await
}

async fn peer_post(State(gateway): State<Arc<Gateway>>, request: Request) -> Response {
    let headers = request.headers().clone();
    let sender = peer_client(&headers);
    serve_mcp(
        gateway,
        sender,
        headers,
        Some(request.into()),
        to_peer,
        true,
    )
    .await
}

/// Answer the request of `sender`, or say why it is refused, in the form that `answer` gives it.
///
/// In a task of its own, to the end also if the sender goes away: the audit and the metrics have what became of
/// the request, it keeps its share of the memory for as long as it needs it, and a client that gives up while the
/// browser starts leaves a session that can be replaced, not one that is initializing for ever. Its place among
/// the user's requests is free as soon as nobody waits: many calls to a browser that hangs do not shut the user
/// out.
///
/// If it `drains`, what still comes of a request that is refused is read before the answer. For clients the
/// connection does that after it ([`connections`]).
async fn serve_mcp(
    gateway: Arc<Gateway>,
    sender: Result<Sender, Response>,
    headers: HeaderMap,
    mut unread: Option<Unread>,
    answer: fn(&Gateway, Result<Response, Unserved>) -> Response,
    drains: bool,
) -> Response {
    // Dropped with this future, and then `waiter` is closed.
    let (waiter, _place) = mpsc::channel(1);
    let serving = gateway.clone();
    let serving = async move {
        let served = match sender {
            Ok(sender) => handle(serving.clone(), sender, headers, &mut unread, waiter).await,
            Err(response) => Ok(response),
        };
        let response = answer(&serving, served);
        if let Some(unread) = unread.filter(|_| drains) {
            peer::drain(unread.body).await;
        }
        response
    };
    tokio::spawn(serving).await.unwrap_or_else(|e| {
        log::error!("a request failed: {e}");
        let response = plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        answer(&gateway, Ok(response))
    })
}

/// Read what a message holds, `most` bytes. `user` has a share of the memory for the request, which grows as the
/// body arrives: what is only announced takes nothing from others. What is refused stays in `unread`.
async fn read_body(
    memory: &Shares,
    most: usize,
    user: &str,
    unread: &mut Unread,
) -> Result<Result<(Bytes, Share), Response>, Unserved> {
    let too_large = || plain(StatusCode::PAYLOAD_TOO_LARGE, "the request is too large");
    let Unread { head, body } = unread;
    let length = body.size_hint().lower();
    let length = usize::try_from(length).unwrap_or(usize::MAX);
    if length > most {
        return Ok(Err(too_large()));
    }
    let besides = *head + REQUEST_BYTES;
    let mut share = memory.take(user, besides)?;
    let mut read = Vec::new();
    while let Some(frame) = body.frame().await {
        let Ok(frame) = frame else {
            let response = plain(StatusCode::BAD_REQUEST, "the request broke off");
            return Ok(Err(response));
        };
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if read.len() + data.len() > most {
            return Ok(Err(too_large()));
        }
        let length = read.len() + data.len();
        share.grow_to(besides + length.min(BUFFERS) + length)?;
        read.extend_from_slice(&data);
    }
    // It grew in steps.
    read.shrink_to_fit();
    Ok(Ok((read.into(), share)))
}

impl Message {
    fn read(body: &[u8], memory: Option<Share>) -> Result<Self, Response> {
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
            Some(Value::String(id)) if id.len() > MAX_ID_BYTES => {
                return Err(jsonrpc_error(
                    StatusCode::BAD_REQUEST,
                    &Value::Null,
                    INVALID_REQUEST,
                    "id is too long",
                ));
            }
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
            memory,
        })
    }
}

/// Whoever waits for an answer: closed when they are gone. A share that they are given is theirs until then.
type Waiter = mpsc::Sender<Share>;

/// Answer a request at `/mcp`, or one that a peer sent on. `unread` has the body of a `POST`; it is read only for
/// users who are known, or may be elsewhere. A `DELETE` has none.
///
/// A client's request goes to the owner of the session that it names, or, if it opens one, to the first of
/// the user's gateways that takes it. One from a peer stays here: so it cannot go round in circles.
async fn handle(
    gateway: Arc<Gateway>,
    sender: Sender,
    headers: HeaderMap,
    unread: &mut Option<Unread>,
    waiter: Waiter,
) -> Result<Response, Unserved> {
    let client = ClientKey::new(sender.client());
    let others = match sender {
        Sender::Client(..) => gateway.others.as_ref(),
        Sender::Peer(_) => None,
    };
    let authenticate = gateway.authenticate(client, &headers);
    let user = match &sender {
        Sender::Client(_, connection) => {
            match connection.check(async { Ok(authenticate.await) }).await {
                Ok(user) => user,
                Err(response) => return Ok(response),
            }
        }
        Sender::Peer(_) => authenticate.await,
    };
    let user = match user {
        Ok(principal) => Ok(principal),
        Err(Denied::Unknown(refused)) if others.is_some() => Err(refused),
        Err(Denied::Unknown(refused)) => {
            return match sender {
                Sender::Client(..) => Ok(gateway.refuse_access_token(&refused, client)),
                // The one that sent it on may find who serves them, and writes it down if nobody does.
                Sender::Peer(_) => Err(Unserved::UnknownUser),
            };
        }
        Err(Denied::Answered(response)) => return Ok(response),
    };
    let name = match &user {
        Ok(principal) => principal.external(),
        Err(refused) => refused.principal().unwrap_or_default().to_string(),
    };
    let locate = |handle: &str| gateway.config.handles.locate_for(&name, handle);
    let mut owner = session_header(&headers)
        // A revision without sessions ignores it.
        .filter(|_| others.is_some() && !stateless::is_declared(&headers))
        .map(locate);
    let mut memory = (&gateway.bodies, MAX_REQUEST_BYTES);
    // Whoever has another gateway's handle was known there.
    if let (Err(refused), Some(others)) = (&user, others)
        && !matches!(owner, Some(Some(Place::Peer { .. })))
    {
        // All that is left is to open a session elsewhere, or to name one in the message, which is not read yet.
        if owner.is_some() || unread.is_none() || others.was_refused(&name) {
            return Ok(gateway.refuse_access_token(refused, client));
        }
        memory = (&gateway.strangers, MAX_STRANGERS_REQUEST_BYTES);
    }
    // The end of a session does not count among the requests: it also ends the calls that wait there.
    match (&sender, unread.is_some()) {
        (Sender::Client(_, connection), true) => {
            connection.hold(gateway.requests.take(&name, 1)?);
        }
        (Sender::Client(_, connection), false) => connection.hold(gateway.ends.take(&name, 1)?),
        (Sender::Peer(_), true) => {
            let share = gateway.peer_shares.take(&name, 1)?;
            // Or they are gone already.
            let _ = waiter.try_send(share);
        }
        (Sender::Peer(_), false) => {}
    }
    // Of what is in memory until the answer.
    let mut _besides = None;
    let (ask, body) = match unread {
        None => {
            // Many clients do not wait for the answer: their session ends all the same.
            if let Sender::Client(_, connection) = &sender
                && let Err(response) = connection.accept()
            {
                return Ok(response);
            }
            (Ask::End, Bytes::new())
        }
        Some(request) => {
            let (memory, most) = memory;
            let read = read_body(memory, most, &name, request);
            let read = match &sender {
                Sender::Client(_, connection) => {
                    let read = async { read.await.unwrap_or_else(|e| Err(e.response())) };
                    connection.receive(read).await
                }
                Sender::Peer(_) => match tokio::time::timeout(peer::RECEIVE_LIMIT, read).await {
                    Ok(read) => read?,
                    Err(_) => {
                        // Nothing more is waited for.
                        *unread = None;
                        return Ok(StatusCode::REQUEST_TIMEOUT.into_response());
                    }
                },
            };
            let (body, mut memory) = match read {
                Ok(read) => read,
                Err(response) => return Ok(response),
            };
            *unread = None;
            match Ask::read(&headers, &body, Some(memory.split_off(body.len()))) {
                Ok(ask) => {
                    _besides = Some(memory);
                    (ask, body)
                }
                Err(response) => return Ok(response),
            }
        }
    };
    let form = ask.form();
    if others.is_some() {
        let mut opens = ask.opens_session();
        if let Ask::Stateless(request) = &ask {
            owner = request.handle().map(locate);
            // One that is wrong says nothing about who knows the user.
            owner = owner.filter(|place| place.is_some() || user.is_ok());
            let here = |user: &Principal| request.needs_no_browser(&gateway, user);
            opens = !user.as_ref().is_ok_and(here);
        }
        let place = match owner {
            Some(Some(Place::Peer { address, id })) => Some((address, id)),
            None if opens => None,
            // For a session of this gateway, for none that there is, or without one.
            Some(_) | None => {
                drop(body);
                let served = serve_known(gateway, user, client, headers, ask, &waiter).await;
                return sender.answer(served, form.as_ref());
            }
        };
        let (ask, memory) = ask.into_outline();
        let request = Routed {
            user,
            name,
            client: sender.client(),
            headers,
            body: Bytes::from_owner(CountedBody {
                body,
                _memory: memory,
            }),
            ask,
            waiter,
        };
        return Ok(match place {
            Some((address, id)) => request.ask_owner(&gateway, address, &id).await,
            None => request.ask_users_gateway(&gateway).await,
        });
    }
    drop(body);
    let served = serve_known(gateway, user, client, headers, ask, &waiter).await;
    sender.answer(served, form.as_ref())
}

/// Answer with the sessions of this gateway, if it knows the user.
async fn serve_known(
    gateway: Arc<Gateway>,
    user: Result<Principal, Refused>,
    client: ClientKey,
    headers: HeaderMap,
    ask: Ask,
    waiter: &Waiter,
) -> Result<Response, Unserved> {
    match user {
        Ok(principal) => serve_here(gateway, principal, headers, ask, waiter).await,
        Err(refused) => Ok(gateway.refuse_access_token(&refused, client)),
    }
}

/// A client's request on its way to another gateway, or to the one that takes it.
struct Routed {
    /// As this gateway knows them, or why it does not.
    user: Result<Principal, Refused>,
    /// The user's external principal.
    name: String,
    client: IpAddr,
    headers: HeaderMap,
    body: Bytes,
    ask: Outline,
    waiter: Waiter,
}

/// The body of a request with its share of the memory: both are free when the last copy of the [`Bytes`] is gone.
struct CountedBody {
    body: Bytes,
    _memory: Option<Share>,
}

impl AsRef<[u8]> for CountedBody {
    fn as_ref(&self) -> &[u8] {
        &self.body
    }
}

impl Routed {
    /// Have the gateway at `address` answer, which has the session `id`.
    async fn ask_owner(mut self, gateway: &Gateway, address: IpAddr, id: &str) -> Response {
        // It is sent only once, and the answer may take long.
        let body = std::mem::take(&mut self.body);
        let served = self.send(gateway, address, Some(id), body).await;
        match (served, &self.user) {
            (Err(Unserved::UnknownUser), Err(refused)) => self.refuse(gateway, refused),
            (Err(reason @ Unserved::UnknownUser), Ok(user)) => {
                let client = ClientKey::new(self.client).to_string();
                gateway.audit.log_with(
                    Event::AuthFailure,
                    Some(&user.token_id),
                    Some(id),
                    None,
                    None,
                    "unassigned_subject",
                    Extra {
                        client: Some(&client),
                        ..Extra::default()
                    },
                );
                reason.response()
            }
            (served, _) => self.answer(served),
        }
    }

    fn answer(&self, served: Result<Response, Unserved>) -> Response {
        served.unwrap_or_else(|reason| refuse(reason, self.ask.form.as_ref()))
    }

    /// Open a session: ask one gateway after the other, always in the same order for a user. The next one is
    /// asked only if the one before says that it did not begin.
    async fn ask_users_gateway(self, gateway: &Arc<Gateway>) -> Response {
        let others = gateway.others.as_ref().expect("routed only with others");
        // Of a gateway that would have taken the user.
        let mut refusal = None;
        let (addresses, mut all_asked) = others.in_order(&self.name).await;
        for address in addresses {
            let served = if address != others.own() {
                self.send(gateway, address, None, self.body.clone()).await
            } else if let Ok(user) = &self.user {
                match Ask::read(&self.headers, &self.body, None) {
                    Ok(ask) => {
                        let (user, headers) = (user.clone(), self.headers.clone());
                        serve_here(gateway.clone(), user, headers, ask, &self.waiter).await
                    }
                    Err(response) => Ok(response),
                }
            } else {
                Err(Unserved::UnknownUser)
            };
            match served {
                Err(Unserved::UnknownUser) => {}
                Err(Unserved::Unreachable) => all_asked = false,
                // It is about to go, and the user with it: perhaps they were removed.
                Err(Unserved::NotOpened(NotOpened::Draining)) if self.user.is_err() => {}
                Err(reason) if reason.try_next() => {
                    refusal.get_or_insert(reason);
                }
                served => return self.answer(served),
            }
        }
        match (refusal, &self.user) {
            (None, Err(refused)) if !all_asked => {
                log::debug!("not every gateway could be asked: {refused}");
                plain(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "signed in, but the gateways that may know you cannot be reached; retry later",
                )
            }
            (None, Err(refused)) => {
                others.refused_by_all(&self.name);
                self.refuse(gateway, refused)
            }
            (reason, _) => self.answer(Err(reason.unwrap_or(Unserved::Overloaded))),
        }
    }

    fn refuse(&self, gateway: &Gateway, refused: &Refused) -> Response {
        gateway.refuse_access_token(refused, ClientKey::new(self.client))
    }

    /// Send the request to the gateway at `to`, once. When it may have begun, the answer is the client's.
    async fn send(
        &self,
        gateway: &Gateway,
        to: IpAddr,
        session: Option<&str>,
        body: Bytes,
    ) -> Result<Response, Unserved> {
        let others = gateway.others.as_ref().expect("routed only with others");
        let method = match body.is_empty() {
            true => Method::DELETE,
            false => Method::POST,
        };
        let unknown = self.ask.result_unknown();
        let last_event = unknown
            .as_ref()
            .map(|answer| Bytes::from(format!("event: message\ndata: {answer}\n\n")))
            .unwrap_or_default();
        let outgoing = Outgoing {
            user: &self.name,
            client: self.client,
            method,
            headers: &self.headers,
            body,
            last_event,
            knows: |verdict| Unserved::known(verdict).is_some(),
        };
        let given_up = async {
            self.waiter.closed().await;
            if self.ask.form.is_none() {
                tokio::time::sleep(GIVEN_UP).await;
            }
        };
        let failed = match others.forward(to, outgoing, given_up).await {
            Ok(mut answer) => {
                let verdict = answer.headers_mut().remove(peer::VERDICT_HEADER);
                let verdict = verdict.as_ref().and_then(|text| text.to_str().ok());
                // The rest is done: no other verdict gets here.
                let reason = verdict.and_then(Unserved::known);
                return reason.map_or(Ok(answer), |reason| {
                    Err(reason.waiting(&gateway.config.starts))
                });
            }
            Err(failed) => failed,
        };
        let (outcome, answer) = match failed {
            Failed::NotSent => return Err(Unserved::Unreachable),
            Failed::Busy => return Err(Unserved::Busy),
            Failed::Overloaded => return Err(Unserved::Overloaded),
            // Nobody gets this, and the other gateway has the result.
            Failed::GivenUp => return Ok(plain(StatusCode::BAD_GATEWAY, RESULT_UNKNOWN)),
            Failed::Lost => ("result_unknown", unknown),
            Failed::TooLarge => (
                "response_too_large",
                unknown.map(|answer| error_response(&answer["id"], INTERNAL_ERROR, TOO_LARGE)),
            ),
        };
        // The other gateway audits what it does, but it may be gone.
        let token_id = self.user.as_ref().map_or(&self.name, |user| &user.token_id);
        gateway.audit.log(
            Event::Request,
            Some(token_id),
            session,
            self.ask.method.as_deref(),
            self.ask.tool.as_deref(),
            outcome,
        );
        Ok(match answer {
            Some(answer) => json_response(StatusCode::OK, &answer),
            None => plain(StatusCode::BAD_GATEWAY, RESULT_UNKNOWN),
        })
    }
}

/// Answer a request with the sessions of this gateway.
async fn serve_here(
    gateway: Arc<Gateway>,
    principal: Principal,
    headers: HeaderMap,
    ask: Ask,
    waiter: &Waiter,
) -> Result<Response, Unserved> {
    let handle = session_header(&headers);
    let Message {
        value: message,
        method,
        id,
        memory,
    } = match ask {
        Ask::Message(message) => message,
        Ask::Stateless(request) => {
            return stateless::serve(&gateway, principal, &headers, request, waiter).await;
        }
        Ask::End => {
            let Some(handle) = handle else {
                return Ok(plain(
                    StatusCode::BAD_REQUEST,
                    "Mcp-Session-Id header required",
                ));
            };
            let session = gateway.find(&principal, handle);
            let session = session.ok_or(Unserved::UnknownSession)?;
            if let Err(refused) = check_protocol_version(&headers, session.protocol_version()) {
                return Ok(refused);
            }
            gateway.end(&session, EndReason::Delete).await;
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
    };

    let Some(handle) = handle else {
        return match (method.as_deref(), id) {
            (Some("initialize"), Some(id)) => {
                gateway
                    .initialize(principal, &headers, message, id, memory)
                    .await
            }
            _ => Ok(plain(
                StatusCode::BAD_REQUEST,
                "Mcp-Session-Id header required (send initialize first)",
            )),
        };
    };
    let session = gateway.find(&principal, handle);
    let session = session.ok_or(Unserved::UnknownSession)?;
    if let Err(refused) = check_protocol_version(&headers, session.protocol_version()) {
        return Ok(refused);
    }
    // Kept open while the user is active. A failure is logged; the store stays open until the last
    // unlock ends, and the session goes on.
    gateway
        .open_store(&principal, bearer(&headers), Some(&session))
        .await;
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
        return Ok(jsonrpc_error(
            StatusCode::BAD_REQUEST,
            &Value::Null,
            INVALID_REQUEST,
            "The MCP gateway accepts only requests and notifications",
        ));
    };
    let Some(id) = id else {
        if !FORWARDED_NOTIFICATIONS.contains(&method.as_str()) {
            refuse(Some(&method), "notification_dropped");
            return Ok(StatusCode::ACCEPTED.into_response());
        }
        // Nothing to wait for.
        return match session.notify(message).await {
            Ok(()) => Ok(StatusCode::ACCEPTED.into_response()),
            Err(_) => {
                gateway.end(&session, EndReason::Exited).await;
                Err(Unserved::SessionEnded)
            }
        };
    };
    if method == "initialize" {
        refuse(Some(&method), "already_initialized");
        return Ok(jsonrpc_error(
            StatusCode::OK,
            &id,
            INVALID_REQUEST,
            "The session is already initialized",
        ));
    }
    if !FORWARDED_REQUESTS.contains(&method.as_str()) {
        refuse(Some(&method), "method_not_allowed");
        return Ok(jsonrpc_error(
            StatusCode::OK,
            &id,
            METHOD_NOT_FOUND,
            "Method not available through this gateway",
        ));
    }

    let answer = gateway
        .exchange(&session, &method, message, id, None, memory)
        .await?;
    Ok(json_response(StatusCode::OK, &answer))
}

/// How often to look for the directories of sessions that nobody uses any more.
const LEFTOVERS_EVERY: Duration = Duration::from_secs(60);

/// End idle sessions, sessions of revoked tokens and sessions whose wrapper exited. Also delete what killed
/// gateways left.
async fn reap(gateway: Arc<Gateway>) {
    let idle = gateway.config.idle_timeout;
    let drain_idle = gateway.config.drain.as_ref().map(|drain| drain.idle);
    let shortest = drain_idle.map_or(idle, |drain_idle| drain_idle.min(idle));
    let tick = (shortest / 4).clamp(Duration::from_millis(100), Duration::from_secs(5));
    let mut looked_for_leftovers = None::<Instant>;
    loop {
        // At the start too, before any session needs the space.
        if looked_for_leftovers.is_none_or(|at| at.elapsed() >= LEFTOVERS_EVERY) {
            looked_for_leftovers = Some(Instant::now());
            let _ = tokio::task::spawn_blocking(temp_files::remove_leftovers).await;
        }
        tokio::time::sleep(tick).await;
        gateway.backoff.prune(Instant::now());
        gateway.audit.flush_due();
        let tokens = gateway.load_tokens().await.ok();
        let drain_idle = drain_idle.filter(|_| gateway.stopping.load(Ordering::SeqCst));
        let sessions: Vec<_> = gateway.lock_sessions().values().cloned().collect();
        for session in sessions {
            let revoked = tokens
                .as_ref()
                .is_some_and(|tokens| tokens.revoked(&session.principal));
            let reason = if revoked {
                EndReason::Revoked
            } else if session.has_exited() {
                EndReason::Exited
            } else if session.is_idle(idle) {
                EndReason::Idle
            } else if drain_idle.is_some_and(|idle| session.is_idle(idle)) {
                EndReason::Drained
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
    fn peers_understand_each_verdict() {
        for (text, unserved) in Unserved::VERDICTS {
            assert_eq!(unserved.verdict(), text);
            assert_ne!(text, peer::DONE);
        }
    }

    /// An outline stays until another gateway answers, when the body is gone and no longer counts.
    #[test]
    fn into_outline_keeps_no_long_name() {
        let method = "x".repeat(10_000);
        let value = |text: &str| HeaderValue::from_str(text).unwrap();
        let mut stateless = HeaderMap::new();
        stateless.insert(PROTOCOL_VERSION_HEADER, value(stateless::VERSION));
        stateless.insert("mcp-method", value(&method));
        for headers in [HeaderMap::new(), stateless] {
            let mut body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": { "_meta": {
                "io.modelcontextprotocol/protocolVersion": stateless::VERSION,
                "io.modelcontextprotocol/clientCapabilities": {} } } });
            if headers.is_empty() {
                body["params"] = Value::Null;
            }
            let ask = Ask::read(&headers, body.to_string().as_bytes(), None);
            let ask = ask.unwrap_or_else(|refused| panic!("{}", refused.status()));
            assert_eq!(ask.form().is_some(), !headers.is_empty());
            let (outline, _) = ask.into_outline();
            assert!(outline.method.unwrap().len() < 1000);
        }
    }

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
