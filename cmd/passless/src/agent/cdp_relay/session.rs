//! One client of the relay, apart from any socket: what it may send to the browser and what it gets
//! back. Every message of either direction goes through the extension filter here
//! ([`ClientSession::client_message`], [`ClientSession::browser_message`]).
//!
//! The client has a browser session of its own (`Target.attachToBrowserTarget`), which it takes for
//! the root one: its ID is added to what the client sends there and removed from what comes back.
//! So the daemon's own commands, which run on the real root session, and what an earlier client left
//! behind, never mix with this client's messages.

use crate::agent::cdp_filter::{
    ExtensionCdpFilter, Inspected, LookedUp, NO_TARGET, RequestVerdict, SESSION_DENIED,
    TARGET_DENIED,
};

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};

/// How many requests may wait for the lookup of their targets. The relay reads no more of the
/// client meanwhile.
pub(super) const MAX_WAITING: usize = 256;
/// How many requests may be without an answer. A page's promise may never settle, so this bounds
/// memory and not the pace: a request beyond it is refused.
const MAX_IN_FLIGHT: usize = 4096;
/// How long a target's lookup may take before the request that needs it is refused.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);
/// How much memory a message may take once it is parsed ([`measure`]). An answer over it, such as the
/// accessibility tree of a large page, is passed on as it is.
const MAX_REQUEST_MEMORY: usize = 32 * 1024 * 1024;
pub(super) const MAX_EVENT_MEMORY: usize = 128 * 1024 * 1024;
/// How deep a message may be nested. Chromium itself stops at 300.
const MAX_DEPTH: usize = 512;
/// The longest reason in a refusal: it may quote a name the client sent.
const MAX_REASON_CHARS: usize = 512;
/// The error code of Chromium for a message on a session that is gone.
const SESSION_NOT_FOUND: i64 = -32001;
/// The longest method name in a log or an audit record.
const MAX_METHOD_CHARS: usize = 64;

pub(super) const SUSPENDED: &str = "the browser's WebAuthn interception is degraded: its passless extension \
     worker is not attached, so the browser takes no commands until it is";
const LOOKUP_LATE: &str = "the target could not be checked in time";
const TOO_COMPLEX: &str = "the request has too many parts for the CDP relay";

/// A request that waits until the browser said what its targets are.
#[derive(Debug)]
struct Waiting {
    request: Value,
    memory: usize,
    /// The lookups not answered yet, by their ID.
    lookups: Vec<u64>,
    /// Why it is not forwarded, once a lookup said so.
    refused: Option<&'static str>,
    since: Instant,
}

impl Waiting {
    fn id(&self) -> Option<u64> {
        self.request.get("id").and_then(Value::as_u64)
    }
}

/// What the session wants done, collected by the relay after every call.
#[derive(Debug, Default)]
pub(super) struct Output {
    /// Messages for the browser, in order.
    pub browser: Vec<String>,
    /// Messages for the client, in order.
    pub client: Vec<String>,
    /// The methods of refused requests, safe to log.
    pub refused: Vec<String>,
}

#[derive(Debug)]
pub(super) struct ClientSession {
    /// The client's own browser session.
    session: String,
    filter: ExtensionCdpFilter,
    /// Checked requests in the order they came. Only the first one is forwarded, so the browser
    /// gets them in that order.
    waiting: VecDeque<Waiting>,
    waiting_memory: usize,
    /// The filter's lookups that wait for an answer: their target, by ID.
    lookups: HashMap<u64, String>,
    /// The client's requests without an answer: their session by their ID (`None`: the root one).
    in_flight: HashMap<u64, Option<String>>,
    /// The daemon cannot confirm the browser's WebAuthn interception: requests are refused.
    pub suspended: bool,
    pub output: Output,
}

impl ClientSession {
    pub fn new(session: String, filter: ExtensionCdpFilter) -> Self {
        Self {
            session,
            filter,
            waiting: VecDeque::new(),
            waiting_memory: 0,
            lookups: HashMap::new(),
            in_flight: HashMap::new(),
            suspended: false,
            output: Output::default(),
        }
    }

    pub fn filter(&self) -> &ExtensionCdpFilter {
        &self.filter
    }

    pub fn waiting(&self) -> usize {
        self.waiting.len()
    }

    pub fn waiting_memory(&self) -> usize {
        self.waiting_memory
    }

    /// A message of the client. A request the filter refuses is answered with an error; nothing of
    /// a message that cannot be read reaches the browser.
    pub fn client_message(&mut self, text: &str, now: Instant) {
        let (mut message, memory) = match parse(text, MAX_REQUEST_MEMORY) {
            Parsed::Message(Value::Object(message), memory) => (message, memory),
            // Only a message of the browser is a large answer.
            Parsed::TooComplex(request) | Parsed::LargeAnswer(request, _) => {
                return self.refuse(&request, TOO_COMPLEX);
            }
            Parsed::Message(..) | Parsed::NotJson => {
                let error = json!({"code": -32700, "message": "the message is not a JSON object"});
                self.output
                    .client
                    .push(json!({ "error": error }).to_string());
                return;
            }
        };
        // Only what CDP knows goes on.
        let mut request = Map::new();
        for key in ["id", "method", "params", "sessionId"] {
            if let Some(value) = message.remove(key) {
                request.insert(key.to_string(), value);
            }
        }
        let mut request = Value::Object(request);
        dispose_context_on_detach(&mut request);
        match self.admit(&request) {
            Ok(lookups) => {
                self.waiting_memory += memory;
                self.waiting.push_back(Waiting {
                    request,
                    memory,
                    lookups,
                    refused: None,
                    since: now,
                });
            }
            Err(reason) => self.refuse(&request, &reason),
        }
        self.forward_ready(now);
    }

    /// Check `request` and ask the browser what its targets are: the IDs of these lookups.
    fn admit(&mut self, request: &Value) -> Result<Vec<u64>, String> {
        if !request.get("method").is_some_and(Value::is_string) {
            return Err("the request has no method".to_string());
        }
        if self.suspended {
            return Err(SUSPENDED.to_string());
        }
        let targets = match self.filter.check_request(request) {
            RequestVerdict::Forward => Vec::new(),
            RequestVerdict::LookupTargets(targets) => targets,
            RequestVerdict::Deny(reason) => return Err(reason),
        };
        let Some(id) = request.get("id").and_then(Value::as_u64) else {
            return Err("the request has no ID".to_string());
        };
        if self.in_flight.len() >= MAX_IN_FLIGHT {
            return Err("too many requests have no answer yet".to_string());
        }
        if self.in_flight.contains_key(&id) {
            return Err("the request ID is that of a request without an answer".to_string());
        }
        let session = request.get("sessionId").and_then(Value::as_str);
        self.in_flight.insert(id, session.map(str::to_string));
        let mut lookups = Vec::new();
        for target in targets {
            let (lookup, command) = self.filter.lookup_command(&target);
            self.lookups.insert(lookup, target);
            lookups.push(lookup);
            self.send_to_browser(&command);
        }
        Ok(lookups)
    }

    /// Forward the requests whose targets are known, in order, and refuse those that waited too
    /// long.
    pub fn forward_ready(&mut self, now: Instant) {
        while let Some(first) = self.waiting.front() {
            let late = now.saturating_duration_since(first.since) >= LOOKUP_TIMEOUT;
            if !first.lookups.is_empty() && !late {
                break;
            }
            let Some(ready) = self.waiting.pop_front() else {
                break;
            };
            self.waiting_memory -= ready.memory;
            let verdict = if let Some(reason) = ready.refused {
                Err(reason)
            } else if !ready.lookups.is_empty() {
                Err(LOOKUP_LATE)
            } else if self.suspended {
                Err(SUSPENDED)
            } else {
                self.filter.check_again(&ready.request)
            };
            match verdict {
                Ok(()) => {
                    self.filter.note_forwarded(&ready.request);
                    self.send_value_to_browser(ready.request);
                }
                Err(reason) => {
                    if let Some(id) = ready.id() {
                        self.in_flight.remove(&id);
                    }
                    self.refuse(&ready.request, reason);
                }
            }
        }
    }

    /// A message of the browser that is not an answer to one of the relay's own commands. What does
    /// not belong to this client is dropped.
    pub fn browser_message(&mut self, message: Value, now: Instant) {
        self.message_of_browser(message, None, now);
    }

    /// A large answer ([`Parsed::LargeAnswer`]) comes from the browser.
    pub fn large_answer(&mut self, answer: Value, result: &RawValue, now: Instant) {
        self.message_of_browser(answer, Some(result), now);
    }

    /// `result` is what `message` has besides, if it was not parsed.
    fn message_of_browser(&mut self, mut message: Value, result: Option<&RawValue>, now: Instant) {
        let id = message.get("id").and_then(Value::as_u64);
        if let Some(target) = id.and_then(|id| self.lookups.remove(&id)) {
            let refused = match self.filter.lookup_result(&target, &message) {
                LookedUp::WebContent => None,
                LookedUp::Hostile => Some(TARGET_DENIED),
                LookedUp::Unknown => Some(NO_TARGET),
            };
            for waiting in &mut self.waiting {
                let before = waiting.lookups.len();
                waiting.lookups.retain(|lookup| Some(*lookup) != id);
                if waiting.lookups.len() != before {
                    waiting.refused = waiting.refused.or(refused);
                }
            }
        } else if self.is_mine(id, &mut message) {
            let ends_sessions = matches!(
                message.get("method").and_then(Value::as_str),
                Some("Target.detachedFromTarget" | "Target.targetDestroyed")
            );
            let hidden = self.filter.inspect(&mut message) == Inspected::Drop;
            if !hidden {
                let mut text = message.to_string();
                if let Some(result) = result {
                    text.pop();
                    text += ",\"result\":";
                    text += result.get();
                    text.push('}');
                }
                self.output.client.push(text);
            }
            if ends_sessions {
                self.end_requests(hidden);
            }
        }
        for command in self.filter.take_commands() {
            self.send_to_browser(&command);
        }
        self.forward_ready(now);
    }

    /// Let go of the requests on sessions that are gone: the browser answers them no more. A client
    /// that was not told (`hidden`) would wait for ever, so it gets an error for each.
    fn end_requests(&mut self, hidden: bool) {
        let ended: Vec<(u64, String)> = self
            .in_flight
            .iter()
            .filter_map(|(id, session)| Some((*id, session.clone()?)))
            .filter(|(_, session)| !self.filter.session_is_live(session))
            .collect();
        for (id, session) in ended {
            self.in_flight.remove(&id);
            let waiting = self
                .waiting
                .iter()
                .position(|waiting| waiting.id() == Some(id))
                .and_then(|index| self.waiting.remove(index));
            if let Some(waiting) = &waiting {
                self.waiting_memory -= waiting.memory;
            }
            match waiting {
                _ if !hidden => {}
                Some(waiting) => self.refuse(&waiting.request, SESSION_DENIED),
                None => self.output.client.push(
                    json!({"id": id, "sessionId": session,
                           "error": {"code": -32000, "message": SESSION_DENIED}})
                    .to_string(),
                ),
            }
        }
    }

    /// Whether `message` is for this client; the ID of its browser session is taken out.
    fn is_mine(&mut self, id: Option<u64>, message: &mut Value) -> bool {
        let on_own_root = message.get("sessionId").and_then(Value::as_str) == Some(&self.session);
        let on_no_session = message.get("sessionId").is_none();
        if on_own_root && let Some(object) = message.as_object_mut() {
            object.remove("sessionId");
        }
        if message.get("id").is_some() {
            // An answer belongs to a request with its ID on its session: IDs alone repeat, in what
            // was asked before this client came. Only an error may come without a session, as for one
            // that is gone, and only for a request that the browser has.
            let failed = on_no_session
                && message.get("error").is_some()
                && !self.waiting.iter().any(|waiting| waiting.id() == id);
            let answered = |asked: &Option<String>| match asked {
                _ if failed => true,
                None => on_own_root,
                Some(asked) => {
                    message.get("sessionId").and_then(Value::as_str) == Some(asked.as_str())
                }
            };
            let Some(id) = id.filter(|id| self.in_flight.get(id).is_some_and(answered)) else {
                return false;
            };
            // The client looks for its request on the session it was sent on.
            if let Some(Some(asked)) = self.in_flight.remove(&id) {
                message["sessionId"] = Value::String(asked);
            }
            return true;
        }
        on_own_root
            || message
                .get("sessionId")
                .and_then(Value::as_str)
                .is_some_and(|session| self.filter.tracks_session(session))
    }

    /// Answer `request` with an error. Its size does not depend on what the client sent: a session
    /// ID is repeated only if it is one of the browser's, also after its page was refused. For any
    /// other the answer is Chromium's own, which names no session.
    fn refuse(&mut self, request: &Value, reason: &str) {
        let reason: String = reason.chars().take(MAX_REASON_CHARS).collect();
        let mut answer = json!({"error": {"code": -32000, "message": reason}});
        if let Some(id) = request.get("id").filter(|id| id.is_u64()) {
            answer["id"] = id.clone();
        }
        if let Some(session) = request.get("sessionId") {
            if session
                .as_str()
                .is_some_and(|session| self.filter.knows_session(session))
            {
                answer["sessionId"] = session.clone();
            } else {
                answer["error"]["code"] = json!(SESSION_NOT_FOUND);
            }
        }
        self.output.client.push(answer.to_string());
        self.output.refused.push(method_for_log(request));
    }

    /// A command of the filter's own.
    fn send_to_browser(&mut self, command: &str) {
        if let Ok(command) = serde_json::from_str(command) {
            self.send_value_to_browser(command);
        }
    }

    fn send_value_to_browser(&mut self, mut command: Value) {
        if let Some(object) = command.as_object_mut() {
            object
                .entry("sessionId")
                .or_insert_with(|| Value::String(self.session.clone()));
        }
        self.output.browser.push(command.to_string());
    }
}

/// A browser context the client creates ends with its session. Otherwise Chromium keeps it, with its
/// pages and cookies, and the next client would find it.
fn dispose_context_on_detach(request: &mut Value) {
    if request.get("method").and_then(Value::as_str) == Some("Target.createBrowserContext")
        && let Some(request) = request.as_object_mut()
        && let Some(params) = request
            .entry("params")
            .or_insert_with(|| json!({}))
            .as_object_mut()
    {
        params.insert("disposeOnDetach".to_string(), Value::Bool(true));
    }
}

/// The method of `request` for a log or an audit record: a CDP method is letters and a dot, and
/// anything else may be a secret that was put there.
fn method_for_log(request: &Value) -> String {
    request
        .get("method")
        .and_then(Value::as_str)
        .filter(|method| {
            method.len() <= MAX_METHOD_CHARS
                && method
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.')
        })
        .unwrap_or("<unknown>")
        .to_string()
}

/// What [`parse`] makes of a CDP message.
#[derive(Debug)]
pub(super) enum Parsed {
    /// The message and how much memory it takes.
    Message(Value, usize),
    /// An answer that would take too much memory: what identifies it, and its result as the browser
    /// wrote it. The result names no target and no session at its top, where the filter looks.
    LargeAnswer(Value, Box<RawValue>),
    /// It would take too much memory: only its `id`, `method` and `sessionId`, to answer it.
    TooComplex(Value),
    NotJson,
}

/// A message of the browser. An answer has what the client asked for, so it may be large.
pub(super) fn parse_from_browser(text: &str) -> Parsed {
    match parse(text, MAX_EVENT_MEMORY) {
        Parsed::TooComplex(message) if message.get("id").is_some() => match opaque_result(text) {
            Some(result) => Parsed::LargeAnswer(message, result.to_owned()),
            None => Parsed::TooComplex(message),
        },
        parsed => parsed,
    }
}

/// The result of the answer `text`, unless it has something that the filter must see.
fn opaque_result(text: &str) -> Option<&RawValue> {
    #[derive(Deserialize)]
    struct Answer<'a> {
        #[serde(borrow)]
        result: &'a RawValue,
        error: Option<IgnoredAny>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Seen {
        session_id: Option<IgnoredAny>,
        target_info: Option<IgnoredAny>,
        target_infos: Option<IgnoredAny>,
    }
    let answer: Answer = serde_json::from_str(text).ok()?;
    let result = answer.result.get();
    if answer.error.is_some() || !result.starts_with('{') {
        return None;
    }
    let seen: Seen = serde_json::from_str(result).ok()?;
    let is_opaque =
        seen.session_id.is_none() && seen.target_info.is_none() && seen.target_infos.is_none();
    is_opaque.then_some(answer.result)
}

/// A CDP message as JSON that takes at most `most` bytes. Chromium and JavaScript write half of a
/// surrogate pair as an escape (`\ud800`), which is no text: it becomes U+FFFD, so that a page cannot
/// make the message that carries it disappear.
fn parse(text: &str, most: usize) -> Parsed {
    let (depth, memory) = measure(text);
    if depth > MAX_DEPTH {
        return Parsed::NotJson;
    }
    if memory > most {
        return Parsed::TooComplex(envelope(text));
    }
    let read = |text: &str| {
        let mut reader = serde_json::Deserializer::from_str(text);
        reader.disable_recursion_limit();
        let value = <Value as serde::Deserialize>::deserialize(&mut reader).ok()?;
        reader.end().ok()?;
        Some(value)
    };
    read(text)
        .or_else(|| read(&replace_lone_surrogates(text)?))
        .map_or(Parsed::NotJson, |message| Parsed::Message(message, memory))
}

/// What identifies the message `text`, read without the rest of it.
fn envelope(text: &str) -> Value {
    #[derive(Default, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Envelope {
        id: Option<u64>,
        method: Option<String>,
        session_id: Option<String>,
    }
    let envelope: Envelope = serde_json::from_str(text).unwrap_or_default();
    let mut message = Map::new();
    let mut insert = |key: &str, value: Option<Value>| {
        if let Some(value) = value {
            message.insert(key.to_string(), value);
        }
    };
    insert("id", envelope.id.map(Value::from));
    insert("method", envelope.method.map(Value::from));
    insert("sessionId", envelope.session_id.map(Value::from));
    Value::Object(message)
}

/// How deep the arrays and objects of `text` are nested, up to one more than [`MAX_DEPTH`], and
/// about how much memory its [`Value`] takes at most.
fn measure(text: &str) -> (usize, usize) {
    /// A map allocates a node for 11 entries, and later ones may be half full. A list allocates 4
    /// items and then doubles.
    const FIRST_ENTRIES: usize = 640;
    const NEXT_ENTRY: usize = 128;
    const FIRST_ITEMS: usize = 4 * size_of::<Value>();
    const NEXT_ITEM: usize = 2 * size_of::<Value>();
    /// The allocation of a string, besides its text.
    const STRING: usize = 32;
    let mut memory = text.len();
    // Whether each value around this place is an object.
    let mut around = Vec::new();
    let mut deepest = 0usize;
    let (mut in_string, mut escaped) = (false, false);
    for byte in text.bytes() {
        if escaped {
            escaped = false;
        } else if in_string {
            match byte {
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
        } else {
            match byte {
                b'"' => {
                    in_string = true;
                    memory += STRING;
                }
                b'{' | b'[' => {
                    let object = byte == b'{';
                    memory += if object { FIRST_ENTRIES } else { FIRST_ITEMS };
                    around.push(object);
                    deepest = deepest.max(around.len());
                    if deepest > MAX_DEPTH {
                        break;
                    }
                }
                b'}' | b']' => {
                    around.pop();
                }
                b',' => {
                    let object = around.last().is_some_and(|object| *object);
                    memory += if object { NEXT_ENTRY } else { NEXT_ITEM };
                }
                _ => {}
            }
        }
    }
    (deepest, memory)
}

/// `text` with every `\uD800` to `\uDFFF` escape that is not half of a pair as `\ufffd`; `None` when
/// there is none.
fn replace_lone_surrogates(text: &str) -> Option<String> {
    let escape = |at: usize| -> Option<u32> {
        let digits = text.get(at..at + 6)?.strip_prefix("\\u")?;
        digits
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
            .then(|| u32::from_str_radix(digits, 16).ok())
            .flatten()
    };
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut copied, mut at) = (0, 0);
    while let Some(&byte) = bytes.get(at) {
        if byte != b'\\' {
            at += 1;
            continue;
        }
        match escape(at) {
            Some(0xD800..=0xDBFF) if matches!(escape(at + 6), Some(0xDC00..=0xDFFF)) => at += 12,
            Some(0xD800..=0xDFFF) => {
                out.push_str(text.get(copied..at)?);
                out.push_str("\\ufffd");
                at += 6;
                copied = at;
            }
            Some(_) => at += 6,
            None => at += 2,
        }
    }
    if copied == 0 {
        return None;
    }
    out.push_str(text.get(copied..)?);
    Some(out)
}

#[cfg(test)]
mod tests;
