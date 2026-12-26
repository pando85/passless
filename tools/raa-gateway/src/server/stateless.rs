//! The MCP revisions without sessions (2026-07-28), on the same endpoint as the older ones.
//!
//! They have no `initialize` and no `Mcp-Session-Id`: each request stands for itself, and an agent names its
//! browser in every call. So the gateway adds a tool that opens one, [`OPEN_TOOL`], and to every other tool the
//! argument [`BROWSER`]. The browser's MCP server does not know this revision. The gateway opens its session
//! ([`Gateway::handshake`]) and translates calls and results.

use super::*;

use crate::allowlist::shorten;

use std::sync::OnceLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::json;

pub const VERSION: &str = "2026-07-28";
/// Opens a browser. Every allow-list has it.
pub const OPEN_TOOL: &str = "passless_open_browser";
/// The argument of all other tools that names the browser.
pub const BROWSER: &str = "browser";
/// Of the session with the MCP server of a browser.
const SESSION_VERSION: &str = "2025-11-25";

const METHOD_HEADER: &str = "mcp-method";
const NAME_HEADER: &str = "mcp-name";
const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
/// What `_meta` has for this gateway only.
const META: [&str; 4] = [
    META_VERSION,
    META_CAPABILITIES,
    "io.modelcontextprotocol/clientInfo",
    "io.modelcontextprotocol/logLevel",
];

const HEADER_MISMATCH: i64 = -32020;
const UNSUPPORTED_VERSION: i64 = -32022;
const INVALID_PARAMS: i64 = -32602;

/// How long clients may keep the list of tools and what the gateway is.
const FRESH: Duration = Duration::from_secs(5 * 60);

/// The tools of an MCP server, as this revision has them. They are the same for all users of the server, and as
/// long as the gateway runs.
#[derive(Default)]
pub struct Tools {
    list: OnceLock<Value>,
    /// Held while they are read.
    reading: tokio::sync::Mutex<()>,
}

/// A request under the rules of this revision.
pub struct Request {
    message: Value,
    id: Value,
    asks: Asks,
    /// What the body takes of the memory for requests.
    memory: Option<Share>,
}

enum Asks {
    Discover,
    ListTools,
    OpenBrowser,
    /// A call of another tool, with the handle of a browser if it names one.
    Call(Option<String>),
    /// Notifications: over HTTP the revision has none that matter here.
    Nothing,
    Unknown,
}

/// What an answer needs of its request.
#[derive(Clone)]
pub struct Form {
    id: Value,
    is_call: bool,
}

/// Whether a request that does not open a session is one of this revision, as far as its headers tell.
pub fn is_declared(headers: &HeaderMap) -> bool {
    let version = headers.get(PROTOCOL_VERSION_HEADER);
    version
        .and_then(|version| version.to_str().ok())
        .is_some_and(is_stateless)
}

/// Revisions are dates.
fn is_stateless(version: &str) -> bool {
    let is_date = version.len() == VERSION.len()
        && version.bytes().zip(VERSION.bytes()).all(|(a, b)| match b {
            b'-' => a == b'-',
            _ => a.is_ascii_digit(),
        });
    is_date && version >= VERSION
}

fn meta<'a>(message: &'a Value, key: &str) -> Option<&'a Value> {
    message.get("params")?.get("_meta")?.get(key)
}

/// `message` as a request of this revision, or `Ok(Err(message))` if it is one of an older one. An error is the
/// answer.
pub fn read(headers: &HeaderMap, message: Message) -> Result<Result<Request, Message>, Response> {
    // `_meta` alone says nothing: MCP gateways add an empty one to the requests of any revision.
    let is_stateless = is_declared(headers) || meta(&message.value, META_VERSION).is_some();
    if !is_stateless || message.method.as_deref() == Some("initialize") {
        return Ok(Err(message));
    }
    let Message {
        value,
        method,
        id,
        memory,
    } = message;
    let Some(method) = method else {
        return Err(jsonrpc_error(
            StatusCode::BAD_REQUEST,
            &Value::Null,
            INVALID_REQUEST,
            "The MCP gateway accepts only requests",
        ));
    };
    let Some(id) = id else {
        return Ok(Ok(Request {
            message: value,
            id: Value::Null,
            asks: Asks::Nothing,
            memory,
        }));
    };
    check(headers, &value, &method, &id)?;
    let argument = |name| value.pointer("/params/arguments")?.get(name)?.as_str();
    let asks = match (method.as_str(), tool(&value)) {
        ("server/discover", _) => Asks::Discover,
        ("tools/list", _) => Asks::ListTools,
        ("tools/call", Some(OPEN_TOOL)) => Asks::OpenBrowser,
        ("tools/call", _) => Asks::Call(argument(BROWSER).map(str::to_string)),
        _ => Asks::Unknown,
    };
    Ok(Ok(Request {
        message: value,
        id,
        asks,
        memory,
    }))
}

fn tool(message: &Value) -> Option<&str> {
    message.pointer("/params/name")?.as_str()
}

/// What a client must send with each request. What is in front of the gateway may decide by the headers, so they
/// have to say the same as the body.
fn check(headers: &HeaderMap, message: &Value, method: &str, id: &Value) -> Result<(), Response> {
    let invalid = |code, text: String| {
        let answer = error_response(id, code, &text);
        json_response(StatusCode::BAD_REQUEST, &answer)
    };
    let mismatch = |name: &str| {
        let text = format!("Header mismatch: {name} is missing, repeated or not as in the body");
        invalid(HEADER_MISMATCH, text)
    };
    let missing = |key| invalid(INVALID_PARAMS, format!("_meta needs {key}"));
    let version = meta(message, META_VERSION).and_then(Value::as_str);
    let version = version.ok_or_else(|| missing(META_VERSION))?;
    if header(headers, PROTOCOL_VERSION_HEADER) != Some(version) {
        return Err(mismatch("MCP-Protocol-Version"));
    }
    if version != VERSION {
        let mut answer = error_response(id, UNSUPPORTED_VERSION, "Unsupported protocol version");
        answer["error"]["data"] = json!({ "supported": versions(), "requested": version });
        return Err(json_response(StatusCode::BAD_REQUEST, &answer));
    }
    if header(headers, METHOD_HEADER) != Some(method) {
        return Err(mismatch("Mcp-Method"));
    }
    if !meta(message, META_CAPABILITIES).is_some_and(Value::is_object) {
        return Err(missing(META_CAPABILITIES));
    }
    if method == "tools/call" {
        let tool = tool(message).ok_or_else(|| {
            let text = "tools/call requires a tool name".to_string();
            invalid(INVALID_PARAMS, text)
        })?;
        let named = header(headers, NAME_HEADER).and_then(decode);
        if named.as_deref() != Some(tool) {
            return Err(mismatch("Mcp-Name"));
        }
    }
    Ok(())
}

/// Of a header that is there once.
fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

/// A header's value that may be encoded, since it can hold more than headers can.
fn decode(value: &str) -> Option<String> {
    let encoded = value
        .strip_prefix("=?base64?")
        .and_then(|rest| rest.strip_suffix("?="));
    match encoded {
        Some(encoded) => String::from_utf8(STANDARD.decode(encoded).ok()?).ok(),
        None => Some(value.to_string()),
    }
}

/// All that `/mcp` speaks. A client that knows none of the first takes one of the others, with `initialize`.
fn versions() -> Vec<&'static str> {
    let older = PROTOCOL_VERSIONS.iter().rev().copied();
    std::iter::once(VERSION).chain(older).collect()
}

/// Make `answer`, a JSON-RPC answer, one of this revision. Errors are the same in all.
pub fn complete(answer: &mut Value) {
    let Some(result) = answer.get_mut("result").and_then(Value::as_object_mut) else {
        return;
    };
    result.insert("resultType".into(), "complete".into());
    let meta = result.entry("_meta").or_insert_with(|| json!({}));
    if let Some(meta) = meta.as_object_mut() {
        let server = json!({ "name": "passless-raa", "version": env!("CARGO_PKG_VERSION") });
        meta.insert("io.modelcontextprotocol/serverInfo".into(), server);
    }
}

fn answer(id: &Value, result: Value) -> Response {
    let mut answer = json!({ "jsonrpc": "2.0", "id": id, "result": result });
    complete(&mut answer);
    json_response(StatusCode::OK, &answer)
}

/// The result of a call, as text for the agent.
fn told(id: &Value, text: &str, is_error: bool) -> Response {
    let content = json!([{ "type": "text", "text": text }]);
    answer(id, json!({ "content": content, "isError": is_error }))
}

impl Form {
    /// What a client gets when no gateway served its request. An agent reads the result of a call, and can go on;
    /// it does not see a status.
    pub fn refuse(&self, reason: Unserved) -> Response {
        if let Unserved::UnknownUser = reason {
            return reason.response();
        }
        let text = match reason {
            Unserved::UnknownSession | Unserved::SessionEnded | Unserved::Unreachable => {
                return told(
                    &self.id,
                    &no_browser("This browser does not exist or has ended"),
                    true,
                );
            }
            Unserved::NotOpened(NotOpened::UserLimit) => {
                "You have as many browsers as you may, and all were used in the last minutes. Go on with one of \
                 them, or try again later."
            }
            Unserved::NotOpened(NotOpened::StartLimit(TooMany { after, failed })) => {
                let why = if failed {
                    "Your last browsers could not be started"
                } else {
                    "You opened too many browsers in a short time"
                };
                return self.busy(&format!("{why}. Try again in {after} seconds."), after);
            }
            Unserved::NotOpened(NotOpened::GatewayLimit | NotOpened::Draining)
            | Unserved::Overloaded
            | Unserved::Busy => "The gateway is busy, and nothing was done. Try again in a moment.",
            Unserved::NotOpened(NotOpened::Store) => {
                "Your passkey store cannot be opened, so there is no browser. The operator of this gateway has to \
                 look at it."
            }
            Unserved::NotOpened(NotOpened::Spawn) => {
                "The browser cannot be started. The operator of this gateway has to look at it."
            }
            Unserved::NotOpened(NotOpened::AccessChanged) => {
                "Your access was changed just now, so there is no browser. Try again."
            }
            Unserved::UnknownUser => unreachable!("answered above"),
        };
        self.busy(text, 5)
    }

    /// That nothing was done, and after how many seconds to try again.
    fn busy(&self, text: &str, after: u64) -> Response {
        if self.is_call {
            return told(&self.id, text, true);
        }
        let mut response = jsonrpc_error(
            StatusCode::SERVICE_UNAVAILABLE,
            &self.id,
            INTERNAL_ERROR,
            text,
        );
        let after = HeaderValue::from(after);
        response.headers_mut().insert(header::RETRY_AFTER, after);
        response
    }
}

fn no_browser(what: &str) -> String {
    format!(
        "{what}. Open one with {OPEN_TOOL}, and pass the handle that it returns as '{BROWSER}' in every call. The page \
         and the sign-ins that you had may be gone: look at what is open first."
    )
}

impl Request {
    /// The browser that it is for.
    pub fn handle(&self) -> Option<&str> {
        match &self.asks {
            Asks::Call(handle) => handle.as_deref(),
            _ => None,
        }
    }

    /// Whether this gateway can answer it for `user` without opening a session.
    pub fn needs_no_browser(&self, gateway: &Gateway, user: &Principal) -> bool {
        match &self.asks {
            Asks::Discover | Asks::Call(None) | Asks::Nothing | Asks::Unknown => true,
            // Else the user's gateway is asked, or the next one that has room.
            Asks::ListTools => gateway.tools[&gateway.server_of(user)].list.get().is_some(),
            Asks::OpenBrowser | Asks::Call(Some(_)) => false,
        }
    }

    pub fn form(&self) -> Form {
        Form {
            id: self.id.clone(),
            is_call: matches!(self.asks, Asks::OpenBrowser | Asks::Call(_)),
        }
    }

    pub fn into_outline(self) -> (Outline, Option<Share>) {
        let form = self.form();
        let method = self.message["method"].as_str().map(shorten);
        let outline = Outline {
            method,
            tool: tool(&self.message).filter(|_| form.is_call).map(shorten),
            id: Some(self.id),
            form: Some(form),
        };
        (outline, self.memory)
    }

    /// The call without what only the gateway understands. MCP servers refuse arguments that they do not know.
    fn for_server(mut self) -> (Value, Value, Option<Share>) {
        if let Some(params) = self.message["params"].as_object_mut() {
            if let Some(Value::Object(arguments)) = params.get_mut("arguments") {
                arguments.remove(BROWSER);
            }
            if let Some(Value::Object(meta)) = params.get_mut("_meta") {
                meta.retain(|key, _| !META.contains(&key.as_str()));
                if meta.is_empty() {
                    params.remove("_meta");
                }
            }
        }
        (self.message, self.id, self.memory)
    }
}

/// Answer `request` with the browsers of this gateway.
pub async fn serve(
    gateway: &Arc<Gateway>,
    user: Principal,
    headers: &HeaderMap,
    mut request: Request,
    waiter: &Waiter,
) -> Result<Response, Unserved> {
    if matches!(request.asks, Asks::ListTools | Asks::OpenBrowser) {
        // The rest says nothing, and an MCP server takes a while to start.
        (request.message, request.memory) = (Value::Null, None);
    }
    let id = &request.id;
    let refused = |outcome| {
        let method = request.message["method"].as_str().map(shorten);
        let user = Some(user.token_id.as_str());
        gateway
            .audit
            .log(Event::Refusal, user, None, method.as_deref(), None, outcome);
    };
    let handle = match &request.asks {
        Asks::Discover => {
            return Ok(answer(
                id,
                json!({
                    "supportedVersions": versions(),
                    "capabilities": { "tools": {} },
                    "instructions": format!("Browsers in which passkeys sign you in. Open one with {OPEN_TOOL} \
                        first, and pass its handle as '{BROWSER}' to every other tool."),
                    "ttlMs": FRESH.as_millis() as u64,
                    "cacheScope": "private",
                }),
            ));
        }
        Asks::ListTools => {
            let tools = gateway.tools(&user, bearer(headers), waiter).await?;
            // Private: the user decides which MCP server it is.
            let result = json!({ "tools": tools, "ttlMs": FRESH.as_millis() as u64, "cacheScope": "private" });
            return Ok(answer(id, result));
        }
        Asks::OpenBrowser => {
            let session = gateway.start(&user, bearer(headers), Purpose::Browser);
            let session = session.await.map_err(Unserved::NotOpened)?;
            // Nobody has its handle: it would only take the place of another.
            if waiter.is_closed() {
                gateway.end(&session, EndReason::Abandoned).await;
            }
            // Nothing else: what an agent copies is then the handle.
            return Ok(told(id, &session.handle, false));
        }
        Asks::Call(None) => {
            let text = no_browser("This call does not name a browser");
            return Ok(told(id, &text, true));
        }
        Asks::Nothing => {
            refused("notification_dropped");
            return Ok(StatusCode::ACCEPTED.into_response());
        }
        Asks::Unknown => {
            refused("method_not_allowed");
            let text = "Method not available through this gateway";
            return Ok(jsonrpc_error(
                StatusCode::NOT_FOUND,
                id,
                METHOD_NOT_FOUND,
                text,
            ));
        }
        Asks::Call(Some(handle)) => handle,
    };
    let session = gateway.find(&user, handle);
    let session = session.ok_or(Unserved::UnknownSession)?;
    gateway
        .open_store(&user, bearer(headers), Some(&session))
        .await;
    let (message, id, memory) = request.for_server();
    let mut answer = gateway
        .exchange(&session, "tools/call", message, id, Some(waiter), memory)
        .await?;
    complete(&mut answer);
    Ok(json_response(StatusCode::OK, &answer))
}

impl Gateway {
    /// Open a session without a client's `initialize`.
    async fn start(
        self: &Arc<Self>,
        user: &Principal,
        token: Option<&str>,
        purpose: Purpose,
    ) -> Result<Arc<Session>, NotOpened> {
        let session = self.open(user, token, purpose).await?;
        let id = json!("initialize");
        let client = json!({ "name": "raa-gateway", "version": env!("CARGO_PKG_VERSION") });
        let message = json!({ "jsonrpc": "2.0", "id": id, "method": "initialize", "params": {
            "protocolVersion": SESSION_VERSION, "capabilities": {}, "clientInfo": client } });
        let answer = self.handshake(&session, message, id, None).await;
        if !answer.is_some_and(|answer| answer.get("result").is_some()) {
            return Err(self.not_started());
        }
        let initialized = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        if session.notify(initialized).await.is_err() {
            self.end(&session, EndReason::Exited).await;
            return Err(self.not_started());
        }
        Ok(session)
    }

    fn not_started(&self) -> NotOpened {
        if self.stopping.load(Ordering::SeqCst) {
            NotOpened::Draining
        } else {
            NotOpened::Spawn
        }
    }

    /// The tools of the user's MCP server.
    async fn tools(
        self: &Arc<Self>,
        user: &Principal,
        token: Option<&str>,
        waiter: &Waiter,
    ) -> Result<&Value, Unserved> {
        let tools = &self.tools[&self.server_of(user)];
        if let Some(list) = tools.list.get() {
            return Ok(list);
        }
        let _reading = tokio::select! {
            biased;
            // Nobody gets this. Whoever waits keeps memory from others.
            () = waiter.closed() => return Err(Unserved::Overloaded),
            reading = tools.reading.lock() => reading,
        };
        if let Some(list) = tools.list.get() {
            return Ok(list);
        }
        let list = self.read_tools(user, token).await;
        let list = list.map_err(Unserved::NotOpened)?;
        Ok(tools.list.get_or_init(|| list))
    }

    /// Always from a session of its own: a page that is open in a browser can offer tools too.
    async fn read_tools(
        self: &Arc<Self>,
        user: &Principal,
        token: Option<&str>,
    ) -> Result<Value, NotOpened> {
        let session = self.start(user, token, Purpose::List).await?;
        let id = json!("tools");
        let message = json!({ "jsonrpc": "2.0", "id": id, "method": "tools/list" });
        let list = self.exchange(&session, "tools/list", message, id, None, None);
        let list = tokio::time::timeout(self.config.start_limit, list).await;
        let mut list = match list {
            Ok(Ok(list)) if list.pointer("/result/tools").is_some_and(Value::is_array) => list,
            _ => {
                log::error!("the MCP server did not list its tools");
                // Before the next one starts.
                self.end(&session, EndReason::Listed).await;
                return Err(self.not_started());
            }
        };
        // Its end can take a while, and the list is there.
        let gateway = self.clone();
        tokio::spawn(async move { gateway.end(&session, EndReason::Listed).await });
        if list.pointer("/result/nextCursor").is_some() {
            log::warn!(
                "the MCP server has more tools than it listed at once: the others are left out"
            );
        }
        let mut tools = vec![open_tool(self.config.idle_timeout)];
        if let Some(Value::Array(listed)) = list.pointer_mut("/result/tools").map(Value::take) {
            tools.extend(listed.into_iter().map(with_browser));
        }
        Ok(tools.into())
    }
}

fn open_tool(idle_timeout: Duration) -> Value {
    let idle = match idle_timeout.as_secs() {
        secs @ ..120 => format!("{secs} seconds"),
        secs => format!("{} minutes", secs / 60),
    };
    let description = format!(
        "Open a browser of your own and get its handle. Do this once before you use the other tools, and pass the \
         handle as '{BROWSER}' in each of their calls. The browser keeps its page and its sign-ins between calls, and \
         ends after {idle} without one, or sooner if a newer one needs its place. A subagent that works at the same time opens its own."
    );
    json!({ "name": OPEN_TOOL, "description": description,
        "inputSchema": { "type": "object", "additionalProperties": false } })
}

/// `tool` with the argument [`BROWSER`].
fn with_browser(mut tool: Value) -> Value {
    if !tool["inputSchema"].is_object() {
        tool["inputSchema"] = json!({ "type": "object" });
    }
    let schema = &mut tool["inputSchema"];
    if !schema["properties"].is_object() {
        schema["properties"] = json!({});
    }
    schema["properties"][BROWSER] = json!({ "type": "string",
        "description": format!("The handle that {OPEN_TOOL} returned") });
    match &mut schema["required"] {
        Value::Array(required) => required.insert(0, BROWSER.into()),
        required => *required = json!([BROWSER]),
    }
    tool
}
