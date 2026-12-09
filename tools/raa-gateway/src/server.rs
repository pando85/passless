//! MCP Streamable HTTP, request/response subset (no server-initiated stream), bridged to one
//! wrapper process per session.

use crate::allowlist::{Allowlist, REFUSED_CODE, error_response};
use crate::audit::{Audit, Event};
use crate::session::{BridgeError, Session, Wrapper, short};
use crate::token::{Principal, TokenFile};

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use rand::rngs::OsRng;
use serde_json::Value;
use tokio::net::TcpListener;

pub const SESSION_HEADER: &str = "mcp-session-id";
/// Random bytes in a session ID.
const SESSION_ID_BYTES: usize = 32;
/// Session IDs carry at least 128 random bits.
const _: () = assert!(SESSION_ID_BYTES * 8 >= 128);
/// Largest accepted request body.
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
/// Largest wrapper line inspected (screenshots arrive base64-encoded).
pub const DEFAULT_MAX_LINE: usize = 32 * 1024 * 1024;
/// JSON-RPC codes used by the gateway itself.
const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const INTERNAL_ERROR: i64 = -32603;

#[derive(Debug, Clone)]
pub struct ServeConfig {
    pub tokens: PathBuf,
    pub wrapper: Wrapper,
    pub idle_timeout: Duration,
    pub max_sessions_per_token: usize,
    pub allowlist: Allowlist,
    /// How long a wrapper has to exit after its stdin is closed.
    pub shutdown_grace: Duration,
    pub max_line: usize,
}

struct Gateway {
    config: ServeConfig,
    audit: Audit,
    sessions: Mutex<HashMap<String, Arc<Session>>>,
}

/// Why a session ended, as audited.
#[derive(Debug, Clone, Copy)]
enum EndReason {
    Delete,
    Idle,
    Revoked,
    Exited,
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
            Self::InitializeFailed => "initialize_failed",
            Self::Shutdown => "gateway_shutdown",
        }
    }
}

/// Serve on `listener` until `shutdown` completes, then end every session.
pub async fn serve(
    config: ServeConfig,
    audit: Audit,
    listener: TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let gateway = Arc::new(Gateway {
        config,
        audit,
        sessions: Mutex::new(HashMap::new()),
    });
    let reaper = tokio::spawn(reap(gateway.clone()));
    let app = Router::new()
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/mcp", get(get_mcp).post(post_mcp).delete(delete_mcp))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .with_state(gateway.clone());
    let result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await;
    reaper.abort();
    let sessions: Vec<_> = gateway.lock_sessions().values().cloned().collect();
    for session in sessions {
        gateway.end(&session, EndReason::Shutdown).await;
    }
    result
}

impl Gateway {
    fn lock_sessions(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<Session>>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn find(&self, id: &str) -> Option<Arc<Session>> {
        self.lock_sessions().get(id).cloned()
    }

    async fn load_tokens(&self) -> Result<TokenFile, Response> {
        let path = self.config.tokens.clone();
        let loaded = tokio::task::spawn_blocking(move || TokenFile::load(&path)).await;
        match loaded {
            Ok(Ok(file)) => Ok(file),
            Ok(Err(e)) => {
                log::error!("{e}");
                Err(plain(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "token store unavailable",
                ))
            }
            Err(e) => {
                log::error!("token store task failed: {e}");
                Err(plain(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "token store unavailable",
                ))
            }
        }
    }

    /// End a session once: forget it, audit the end, stop the wrapper.
    async fn end(&self, session: &Arc<Session>, reason: EndReason) {
        {
            let mut sessions = self.lock_sessions();
            if sessions
                .get(&session.id)
                .is_some_and(|known| Arc::ptr_eq(known, session))
            {
                sessions.remove(&session.id);
            }
        }
        if !session.mark_closed() {
            return;
        }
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
    }

    /// Authenticate a request. A session named in the request whose token has been revoked is
    /// ended first, whoever sends the request.
    async fn authenticate(
        &self,
        headers: &HeaderMap,
        session_id: Option<&str>,
    ) -> Result<Principal, Response> {
        let tokens = self.load_tokens().await?;
        if let Some(session) = session_id.and_then(|id| self.find(id))
            && !tokens.contains(&session.principal.token_id, &session.principal.sha256)
        {
            self.end(&session, EndReason::Revoked).await;
        }
        match bearer(headers).and_then(|token| tokens.verify(token)) {
            Some(principal) => Ok(principal),
            None => {
                self.audit
                    .log(Event::AuthFailure, None, None, None, None, "unauthorized");
                Err(unauthorized())
            }
        }
    }

    /// The caller's session, or `404` if it is unknown or belongs to another token.
    fn owned_session(
        &self,
        principal: &Principal,
        session_id: &str,
    ) -> Result<Arc<Session>, Response> {
        match self.find(session_id) {
            Some(session) if session.principal == *principal && !session.is_closed() => Ok(session),
            _ => Err(plain(StatusCode::NOT_FOUND, "unknown session")),
        }
    }

    async fn initialize(
        self: &Arc<Self>,
        principal: Principal,
        message: Value,
        id: Value,
    ) -> Response {
        let session = {
            let mut sessions = self.lock_sessions();
            let live = sessions
                .values()
                .filter(|session| session.principal.token_id == principal.token_id)
                .count();
            if live >= self.config.max_sessions_per_token {
                drop(sessions);
                self.audit.log(
                    Event::Refusal,
                    Some(&principal.token_id),
                    None,
                    Some("initialize"),
                    None,
                    "session_limit",
                );
                return plain(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many sessions for this token",
                );
            }
            let id = new_session_id();
            match Session::spawn(
                id.clone(),
                principal.clone(),
                &self.config.wrapper,
                self.config.max_line,
            ) {
                Ok(session) => {
                    let session = Arc::new(session);
                    sessions.insert(id, session.clone());
                    session
                }
                Err(e) => {
                    drop(sessions);
                    log::error!(
                        "cannot start {}: {e}",
                        self.config.wrapper.program.display()
                    );
                    self.audit.log(
                        Event::SessionStart,
                        Some(&principal.token_id),
                        None,
                        Some("initialize"),
                        None,
                        "spawn_failed",
                    );
                    return plain(StatusCode::BAD_GATEWAY, "cannot start the MCP server");
                }
            }
        };
        let result = self.forward(&session, message, id).await;
        let outcome = match &result {
            Ok(response) if response.get("result").is_some() => "ok",
            Ok(_) => "error",
            Err(BridgeError::TooLarge) => "response_too_large",
            Err(BridgeError::Lost) => "wrapper_exited",
        };
        self.audit.log(
            Event::SessionStart,
            Some(&principal.token_id),
            Some(&session.id),
            Some("initialize"),
            None,
            outcome,
        );
        match result {
            Ok(response) if outcome == "ok" => {
                log::info!(
                    "session {} started for token '{}' (profile '{}', pid {:?})",
                    short(&session.id),
                    principal.token_id,
                    principal.profile,
                    session.pid()
                );
                let mut response = json_response(StatusCode::OK, &response);
                if let Ok(value) = HeaderValue::from_str(&session.id) {
                    response.headers_mut().insert(SESSION_HEADER, value);
                }
                response
            }
            Ok(response) => {
                self.end(&session, EndReason::InitializeFailed).await;
                json_response(StatusCode::OK, &response)
            }
            Err(_) => {
                self.end(&session, EndReason::InitializeFailed).await;
                plain(StatusCode::BAD_GATEWAY, "the MCP server did not initialize")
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
        let session = session.clone();
        tokio::spawn(async move { session.request(&message, &id).await })
            .await
            .unwrap_or(Err(BridgeError::Lost))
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

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

fn session_header(headers: &HeaderMap) -> Option<&str> {
    headers.get(SESSION_HEADER).and_then(|v| v.to_str().ok())
}

fn new_session_id() -> String {
    let mut bytes = [0u8; SESSION_ID_BYTES];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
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

async fn get_mcp() -> Response {
    let mut response = plain(
        StatusCode::METHOD_NOT_ALLOWED,
        "this gateway has no server-initiated stream",
    );
    response
        .headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("POST, DELETE"));
    response
}

async fn delete_mcp(State(gateway): State<Arc<Gateway>>, headers: HeaderMap) -> Response {
    let session_id = session_header(&headers);
    let principal = match gateway.authenticate(&headers, session_id).await {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let Some(session_id) = session_id else {
        return plain(StatusCode::BAD_REQUEST, "Mcp-Session-Id header required");
    };
    match gateway.owned_session(&principal, session_id) {
        Ok(session) => {
            gateway.end(&session, EndReason::Delete).await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(response) => response,
    }
}

async fn post_mcp(
    State(gateway): State<Arc<Gateway>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let session_id = session_header(&headers);
    let principal = match gateway.authenticate(&headers, session_id).await {
        Ok(principal) => principal,
        Err(response) => return response,
    };

    let message = match serde_json::from_slice::<Value>(&body) {
        Ok(Value::Object(message)) => message,
        Ok(Value::Array(_)) => {
            return jsonrpc_error(
                StatusCode::BAD_REQUEST,
                &Value::Null,
                INVALID_REQUEST,
                "JSON-RPC batches are not supported",
            );
        }
        Ok(_) => {
            return jsonrpc_error(
                StatusCode::BAD_REQUEST,
                &Value::Null,
                INVALID_REQUEST,
                "expected a JSON-RPC message object",
            );
        }
        Err(_) => {
            return jsonrpc_error(
                StatusCode::BAD_REQUEST,
                &Value::Null,
                PARSE_ERROR,
                "invalid JSON",
            );
        }
    };
    let method = message
        .get("method")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let id = match message.get("id") {
        None => None,
        Some(Value::String(_) | Value::Number(_)) => message.get("id").cloned(),
        Some(_) => {
            return jsonrpc_error(
                StatusCode::BAD_REQUEST,
                &Value::Null,
                INVALID_REQUEST,
                "id must be a string or a number",
            );
        }
    };
    let message = Value::Object(message);

    let Some(session_id) = session_id else {
        return match (method.as_deref(), id) {
            (Some("initialize"), Some(id)) => gateway.initialize(principal, message, id).await,
            _ => plain(
                StatusCode::BAD_REQUEST,
                "Mcp-Session-Id header required (send initialize first)",
            ),
        };
    };
    let session = match gateway.owned_session(&principal, session_id) {
        Ok(session) => session,
        Err(response) => return response,
    };

    let (Some(method), Some(id)) = (method, id) else {
        // A notification, or a response from the client: forward, nothing to wait for.
        return match session.notify(&message).await {
            Ok(()) => StatusCode::ACCEPTED.into_response(),
            Err(_) => {
                gateway.end(&session, EndReason::Exited).await;
                plain(StatusCode::NOT_FOUND, "session ended")
            }
        };
    };

    let audit = |event, tool: Option<&str>, outcome: &str| {
        gateway.audit.log(
            event,
            Some(&principal.token_id),
            Some(&session.id),
            Some(&crate::allowlist::shorten(&method)),
            tool,
            outcome,
        );
    };

    let mut tool = None;
    if method == "tools/call" {
        match gateway.config.allowlist.check_call(message.get("params")) {
            Ok(name) => tool = Some(name),
            Err(refusal) => {
                audit(Event::Refusal, refusal.tool.as_deref(), "refused");
                return jsonrpc_error(StatusCode::OK, &id, REFUSED_CODE, &refusal.message);
            }
        }
    }

    match gateway.forward(&session, message, id.clone()).await {
        Ok(mut response) => {
            if method == "tools/list" {
                let removed = gateway.config.allowlist.filter_tools_list(&mut response);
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
            json_response(StatusCode::OK, &response)
        }
        Err(BridgeError::TooLarge) => {
            audit(Event::Request, tool.as_deref(), "response_too_large");
            jsonrpc_error(
                StatusCode::OK,
                &id,
                INTERNAL_ERROR,
                "The MCP server's response exceeds the gateway's size limit",
            )
        }
        Err(BridgeError::Lost) => {
            audit(Event::Request, tool.as_deref(), "wrapper_exited");
            gateway.end(&session, EndReason::Exited).await;
            plain(StatusCode::NOT_FOUND, "session ended")
        }
    }
}

/// End idle sessions, sessions of revoked tokens and sessions whose wrapper exited.
async fn reap(gateway: Arc<Gateway>) {
    let tick =
        (gateway.config.idle_timeout / 4).clamp(Duration::from_millis(100), Duration::from_secs(5));
    loop {
        tokio::time::sleep(tick).await;
        let tokens = gateway.load_tokens().await.ok();
        let sessions: Vec<_> = gateway.lock_sessions().values().cloned().collect();
        for session in sessions {
            let revoked = tokens.as_ref().is_some_and(|tokens| {
                !tokens.contains(&session.principal.token_id, &session.principal.sha256)
            });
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
    fn session_ids_are_long_and_random() {
        let id = new_session_id();
        assert_eq!(URL_SAFE_NO_PAD.decode(&id).unwrap().len(), SESSION_ID_BYTES);
        assert_ne!(id, new_session_id());
        assert!(HeaderValue::from_str(&id).is_ok());
    }
}
