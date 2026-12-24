//! `/sync/v1`: users' own passless instances send their passkeys, sealed for the daemon
//! ([`passless_core::sync`]). Off without `[sync]`.
//!
//! - Whose passkeys they are, the profile that they go to and the token that opens its store all come from the one
//!   token of the request, once it is verified ([`crate::oidc::Oidc::verify_sync`]). Nothing else in the request
//!   names a user.
//! - The order: `Origin`, token, the user's limits, and only then the body.
//! - The daemon does the work, as `passless agent-admin sync`. It gets the token and the request on standard input.
//! - Every answer is JSON; the name in `{"error": ..}` is what a client decides by.
//! - The gateway that gets a request answers it: there is nothing here that another one would not know.
//! - The audit has the user, the kind of request and its outcome. Nothing has the token, a passkey's ID or its site.

use super::{Connection, Extra, Gateway, Unread, bearer, read_body};

use crate::audit::Event;
use crate::backoff::{ClientKey, retry_after_secs};
use crate::oidc::{Oidc, Refused, SyncUser};
use crate::refusals::{NO_CREDENTIALS, Rarely};
use crate::resource;
use crate::share::{Limits, Shares};
use crate::unlock::{admin, last_line};

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Router};
use passless_core::sync::{
    DeleteBody, Info, MAX_BODY_LEN, PasskeyList, PutBody, PutResult, SyncError, VERSION, decode_id,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const PASSKEYS: &str = "/sync/v1/passkeys";
/// Longer than the daemon takes at most (10 s), so that it has ended when its user may ask again. Clients wait 15 s.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(12);
/// Each of all requests at once is a process here, and the daemon answers no more than these.
const RUNNING: usize = 8;
/// Requests that a user can send at once, after a pause. One a second is added.
const BURST: u32 = 20;
/// What a request waits for is over soon.
const BUSY: Duration = Duration::from_secs(1);
const UNAVAILABLE: Duration = Duration::from_secs(5);

/// What users ask for, and how often.
pub(super) struct Requests {
    /// Of each user, from when their token is known until the daemon has answered: one.
    users: Shares,
    /// Those that the daemon has.
    running: Shares,
    rates: Rates,
    log: Rarely,
}

impl Default for Requests {
    fn default() -> Self {
        let one_each = |all| Shares::new(Limits { all, per_user: 1 });
        Self {
            users: one_each(usize::MAX),
            running: one_each(RUNNING),
            rates: Rates::default(),
            log: Rarely::default(),
        }
    }
}

/// How often each user may ask: only listed users have an entry.
#[derive(Default)]
struct Rates(Mutex<HashMap<String, Bucket>>);

struct Bucket {
    /// Requests that are left, as of `at`.
    left: f64,
    at: Instant,
}

impl Rates {
    /// Count a request of `user`; the error is how long to wait for the next one.
    fn take(&self, user: &str, now: Instant) -> Result<(), Duration> {
        let mut users = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let most = f64::from(BURST);
        let bucket = users.entry(user.to_string()).or_insert(Bucket {
            left: most,
            at: now,
        });
        let added = now.saturating_duration_since(bucket.at).as_secs_f64();
        bucket.left = (bucket.left + added).min(most);
        bucket.at = now;
        if bucket.left < 1.0 {
            return Err(Duration::from_secs_f64(1.0 - bucket.left));
        }
        bucket.left -= 1.0;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
enum Action {
    Info,
    List,
    Put,
    Delete,
}

impl Action {
    /// As the daemon's command calls it.
    fn name(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::List => "list",
            Self::Put => "put",
            Self::Delete => "delete",
        }
    }

    /// As audited.
    fn method(self) -> &'static str {
        match self {
            Self::Info => "sync/info",
            Self::List => "sync/list",
            Self::Put => "sync/put",
            Self::Delete => "sync/delete",
        }
    }
}

/// An error as clients get it.
#[derive(Debug)]
struct Failed {
    status: StatusCode,
    name: &'static str,
    /// When trying again makes sense.
    retry_after: Option<Duration>,
    /// The server's clock, if the client's is the problem.
    time: Option<u64>,
}

impl Failed {
    fn new(status: StatusCode, name: &'static str) -> Self {
        Self {
            status,
            name,
            retry_after: None,
            time: None,
        }
    }

    fn later(status: StatusCode, name: &'static str, after: Duration) -> Self {
        Self {
            retry_after: Some(after),
            ..Self::new(status, name)
        }
    }

    fn unavailable() -> Self {
        SyncError::Unavailable.into()
    }

    /// An answer of the connection or of [`read_body`], which have texts for people.
    fn from_text(response: &Response) -> Self {
        match response.status() {
            StatusCode::REQUEST_TIMEOUT => Self::new(StatusCode::REQUEST_TIMEOUT, "timeout"),
            StatusCode::PAYLOAD_TOO_LARGE => SyncError::TooLarge.into(),
            StatusCode::BAD_REQUEST => SyncError::Malformed.into(),
            _ => Self::unavailable(),
        }
    }
}

impl From<SyncError> for Failed {
    fn from(error: SyncError) -> Self {
        use StatusCode as Code;
        let (status, name) = match error {
            SyncError::Malformed => (Code::BAD_REQUEST, "malformed"),
            SyncError::Version => (Code::BAD_REQUEST, "version"),
            SyncError::TooLarge => (Code::PAYLOAD_TOO_LARGE, "too_large"),
            SyncError::TooMany => (Code::CONFLICT, "too_many"),
            SyncError::Expired => (Code::UNAUTHORIZED, "expired"),
            SyncError::Unauthorized => (Code::UNAUTHORIZED, "unauthorized"),
            SyncError::NoOwnStore => (Code::FORBIDDEN, "no_own_store"),
            SyncError::Off => (Code::FORBIDDEN, "off"),
            SyncError::CannotOpen => (Code::UNPROCESSABLE_ENTITY, "cannot_open"),
            SyncError::DifferentKey => (Code::CONFLICT, "different_key"),
            SyncError::DeletedInVault => (Code::CONFLICT, "deleted_in_vault"),
            SyncError::UnknownKey => (Code::CONFLICT, "unknown_key"),
            SyncError::CounterMode => (Code::CONFLICT, "counter_mode"),
            SyncError::NotSynced => (Code::CONFLICT, "not_synced"),
            SyncError::Clock => (Code::CONFLICT, "clock"),
            SyncError::Busy => return Self::later(Code::TOO_MANY_REQUESTS, "busy", BUSY),
            SyncError::Unavailable => {
                return Self::later(Code::SERVICE_UNAVAILABLE, "unavailable", UNAVAILABLE);
            }
        };
        Self::new(status, name)
    }
}

impl From<&Refused> for Failed {
    fn from(refused: &Refused) -> Self {
        let name = match refused {
            Refused::Invalid("expired_token") => return SyncError::Expired.into(),
            Refused::Invalid(_) => return SyncError::Unauthorized.into(),
            Refused::Unavailable(_) => return Self::unavailable(),
            Refused::Scope { .. } => "insufficient_scope",
            Refused::Unassigned { .. } | Refused::Unusable { .. } => "not_listed",
            Refused::Blocked { .. } => "blocked",
            Refused::SharedProfile { .. } => "shared_profile",
            Refused::MixedScopes { .. } | Refused::ForSync { .. } => "mixed_scopes",
        };
        Self::new(StatusCode::FORBIDDEN, name)
    }
}

impl IntoResponse for Failed {
    fn into_response(self) -> Response {
        let mut body = json!({ "error": self.name });
        if let Some(time) = self.time {
            body["time"] = time.into();
        }
        let mut response = answer_json(self.status, &body);
        let headers = response.headers_mut();
        if let Some(after) = self.retry_after {
            let secs = HeaderValue::from(retry_after_secs(after));
            headers.insert(header::RETRY_AFTER, secs);
        }
        if self.status == StatusCode::UNAUTHORIZED {
            // Not where the metadata is: that is about `/mcp` and what agents ask for.
            let challenge = resource::challenge(None, Some("invalid_token"));
            headers.insert(header::WWW_AUTHENTICATE, challenge);
        }
        response
    }
}

fn answer_json(status: StatusCode, body: &impl Serialize) -> Response {
    let headers = [
        (header::CONTENT_TYPE, "application/json"),
        (header::CACHE_CONTROL, "no-store"),
    ];
    let body = serde_json::to_vec(body).unwrap_or_default();
    (status, headers, body).into_response()
}

/// None without `[sync]`.
pub(super) fn routes(oidc: &Oidc) -> Router<Arc<Gateway>> {
    if !oidc.has_sync() {
        return Router::new();
    }
    let on = |action| {
        async move |State(gateway): State<Arc<Gateway>>,
                    ConnectInfo(peer): ConnectInfo<SocketAddr>,
                    Extension(connection): Extension<Connection>,
                    request: Request| {
            // To the end also if the client goes away: until then the daemon takes nothing else of this user.
            let answer = answer(gateway, peer, connection, request, action);
            let answer = tokio::spawn(answer).await.unwrap_or_else(|e| {
                log::error!("a request for the sync failed: {e}");
                Err(Failed::unavailable())
            });
            answer.unwrap_or_else(Failed::into_response)
        }
    };
    Router::new()
        .route("/sync/v1/info", get(on(Action::Info)))
        .route(PASSKEYS, get(on(Action::List)))
        .route(
            &format!("{PASSKEYS}/{{id}}"),
            axum::routing::put(on(Action::Put)).delete(on(Action::Delete)),
        )
}

async fn answer(
    gateway: Arc<Gateway>,
    peer: SocketAddr,
    connection: Connection,
    request: Request,
    action: Action,
) -> Result<Response, Failed> {
    let headers = request.headers();
    if gateway.check_origin(headers).is_err() {
        return Err(Failed::new(StatusCode::FORBIDDEN, "origin_not_allowed"));
    }
    let client = ClientKey::new(gateway.client(peer, headers));
    let user = gateway.sync_user(&connection, client, headers, action);
    let user = user.await?;
    let audit = |event, outcome| {
        let user = Some(user.principal.as_str());
        let method = Some(action.method());
        gateway.audit.log(event, user, None, method, None, outcome);
    };
    // Each reason once, whether the daemon was asked or not.
    let refuse = |failed: Failed| {
        audit(Event::Refusal, failed.name);
        failed
    };
    let place = gateway.sync.users.take(&user.principal, 1);
    let _place = place.map_err(|_| refuse(SyncError::Busy.into()))?;
    // Together with what the user's agents have open.
    let share = gateway.requests.take(&user.principal, 1);
    connection.hold(share.map_err(|_| refuse(SyncError::Busy.into()))?);
    let counted = gateway.sync.rates.take(&user.principal, Instant::now());
    counted.map_err(|wait| {
        let status = StatusCode::TOO_MANY_REQUESTS;
        refuse(Failed::later(status, "too_many_requests", wait))
    })?;
    let input = gateway.sync_input(&connection, &user, request, action);
    let input = input.await.map_err(refuse)?;
    let running = gateway.sync.running.take(&user.principal, 1);
    let _running = running.map_err(|_| refuse(SyncError::Busy.into()))?;

    let answer = gateway.ask_daemon(&user, action, &input).await;
    audit(
        Event::Sync,
        match &answer {
            Ok((_, outcome)) => outcome,
            Err(failed) => failed.name,
        },
    );
    answer.map(|(body, _)| answer_json(StatusCode::OK, &body))
}

impl Gateway {
    /// Who sent the request.
    async fn sync_user(
        &self,
        connection: &Connection,
        client: ClientKey,
        headers: &HeaderMap,
        action: Action,
    ) -> Result<SyncUser, Failed> {
        let method = Some(action.method());
        let Some(token) = bearer(headers) else {
            let client = client.to_string();
            let extra = Extra {
                client: Some(&client),
                ..Extra::default()
            };
            let event = Event::AuthFailure;
            self.audit
                .log_with(event, None, None, method, None, NO_CREDENTIALS, extra);
            return Err(SyncError::Unauthorized.into());
        };
        let verified = async { Ok(self.config.oidc.verify_sync(token).await) };
        let verified = connection.check(verified).await;
        let verified = verified.map_err(|full| Failed::from_text(&full))?;
        verified.map_err(|refused| {
            self.audit_access_token(&refused, client, method);
            Failed::from(&refused)
        })
    }

    /// What the daemon's command reads: the token, and in the next line the request.
    async fn sync_input(
        &self,
        connection: &Connection,
        user: &SyncUser,
        request: Request,
        action: Action,
    ) -> Result<String, Failed> {
        let uri = request.uri().clone();
        let request = match action {
            Action::Info | Action::List => {
                let accepted = connection.accept();
                accepted.map_err(|full| Failed::from_text(&full))?;
                match (action, uri.query()) {
                    (Action::List, Some(query)) => {
                        let after = query.strip_prefix("after=").ok_or(SyncError::Malformed)?;
                        decode_id(after)?;
                        json!({ "after": after })
                    }
                    _ => json!({}),
                }
            }
            Action::Put | Action::Delete => {
                let mut unread = Unread::from(request);
                let read = read_body(&self.bodies, MAX_BODY_LEN, &user.principal, &mut unread);
                let read = async { read.await.unwrap_or_else(|full| Err(full.response())) };
                let read = connection.receive(read).await;
                let (body, _memory) = read.map_err(|refused| Failed::from_text(&refused))?;
                let id = uri.path().rsplit('/').next().unwrap_or_default();
                decode_id(id)?;
                let body = match action {
                    Action::Put => json!(parse::<PutBody>(&body)?),
                    _ => json!(parse::<DeleteBody>(&body)?),
                };
                json!({ "id": id, "body": body })
            }
        };
        Ok(format!("{}\n{request}", user.token))
    }

    /// The daemon's answer, and its outcome for the audit.
    async fn ask_daemon(
        &self,
        user: &SyncUser,
        action: Action,
        input: &str,
    ) -> Result<(Value, &'static str), Failed> {
        let args = [
            "sync",
            action.name(),
            &user.profile,
            "--external-principal",
            &user.principal,
        ];
        let output = admin(&self.config.wrapper, &args, Some(input), COMMAND_TIMEOUT).await;
        let problem = match output {
            Err(e) => e.to_string(),
            Ok(output) => match read_answer(action, &output.stdout) {
                Some(answer) => return answer,
                None => format!("{}: {}", output.status, last_line(&output.stderr)),
            },
        };
        if self.sync.log.now() {
            log::error!("the daemon did not answer a request for the sync: {problem}");
        }
        Err(Failed::unavailable())
    }
}

/// A body of this version.
fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, SyncError> {
    let body: Value = serde_json::from_slice(body).map_err(|_| SyncError::Malformed)?;
    // Another version may have other fields.
    let version = body["v"].as_u64();
    if version.is_some_and(|version| version != u64::from(VERSION)) {
        return Err(SyncError::Version);
    }
    serde_json::from_value(body).map_err(|_| SyncError::Malformed)
}

/// The line that the daemon's command wrote. Only what is known to be in an answer goes on to the client.
fn read_answer(action: Action, line: &[u8]) -> Option<Result<(Value, &'static str), Failed>> {
    #[derive(Deserialize)]
    struct Error {
        error: SyncError,
        time: Option<u64>,
    }
    #[derive(Deserialize)]
    struct Put {
        result: PutResult,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Deleted {
        Deleted,
    }
    #[derive(Deserialize)]
    struct Delete {
        #[serde(rename = "result")]
        _result: Deleted,
    }

    if let Ok(Error { error, time }) = serde_json::from_slice(line) {
        return Some(Err(Failed {
            time,
            ..error.into()
        }));
    }
    Some(Ok(match action {
        Action::Info => (json!(serde_json::from_slice::<Info>(line).ok()?), "ok"),
        Action::List => {
            let list: PasskeyList = serde_json::from_slice(line).ok()?;
            (json!(list), "ok")
        }
        Action::Put => {
            let outcome = match serde_json::from_slice::<Put>(line).ok()?.result {
                PutResult::Created => "created",
                PutResult::Updated => "updated",
                PutResult::Unchanged => "unchanged",
            };
            (json!({ "result": outcome }), outcome)
        }
        Action::Delete => {
            serde_json::from_slice::<Delete>(line).ok()?;
            (json!({ "result": "deleted" }), "deleted")
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_user_can_ask_once_a_second_and_a_few_times_at_once() {
        let (rates, start) = (Rates::default(), Instant::now());
        // A client that logs in: some requests at once, then one each second, not quite evenly.
        for _ in 0..10 {
            rates.take("alice", start).unwrap();
        }
        for second in 1..=300 {
            let early = Duration::from_millis(if second % 2 == 0 { 400 } else { 0 });
            let now = start + Duration::from_secs(second) - early;
            rates.take("alice", now).unwrap();
        }

        let within_a_minute = |user| {
            let asked = (0..600).map(|tenth| start + Duration::from_millis(tenth * 100));
            asked.filter(|now| rates.take(user, *now).is_ok()).count()
        };
        assert_eq!(within_a_minute("bob"), 20 + 59);
        assert_eq!(within_a_minute("carol"), 20 + 59, "each has their own");
    }

    #[test]
    fn the_wait_for_the_next_request_is_enough() {
        let (rates, start) = (Rates::default(), Instant::now());
        while rates.take("alice", start).is_ok() {}
        let now = start + Duration::from_millis(100);
        let wait = rates.take("alice", now).unwrap_err();
        assert!(wait > Duration::from_millis(890) && wait < Duration::from_millis(910));
        let after = Duration::from_secs(retry_after_secs(wait));
        assert!(rates.take("alice", now + after).is_ok());
    }

    #[test]
    fn only_a_known_answer_goes_on() {
        let info = r#"{"version":1,"store":"vault:a","key":{"id":"k","public":"p"},"counter":"clock","x":1}"#;
        let (body, _) = read_answer(Action::Info, info.as_bytes()).unwrap().unwrap();
        assert_eq!((&body["store"], body.get("x")), (&json!("vault:a"), None));
        for line in [
            "",
            "{}",
            "null",
            r#"{"error":"new_one"}"#,
            r#"{"result":"gone"}"#,
        ] {
            for action in [Action::Info, Action::List, Action::Put, Action::Delete] {
                assert!(read_answer(action, line.as_bytes()).is_none(), "{line}");
            }
        }
        let clock = read_answer(Action::Put, br#"{"error":"busy","time":7}"#).unwrap();
        assert_eq!(clock.unwrap_err().time, Some(7));
    }
}
