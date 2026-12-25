//! The extension filter of pipe mode (ADR 0014 sections 4.3 and 11, review M3): `browser-control`
//! and the relay that serves the MCP servers (`cdp_relay.rs`) pass every message through it.
//!
//! In pipe mode every CDP command of the agent goes through the daemon, so the daemon keeps the
//! agent away from the Passless extension: the extension's service worker holds the daemon bearer
//! and reports request origins, and a CDP session on it could read the bearer, forge request
//! details or detach the WebAuthn proxy. The filter
//!
//! - denies the `Extensions` domain, `Target.exposeDevToolsProtocol` (it would hand page script an
//!   unfiltered CDP channel to the browser), `Target.sendMessageToTarget` and
//!   `Target.attachToBrowserTarget` (the agent already holds the browser session),
//!   `Target.openDevTools`, `Target.setRemoteLocations` and `Browser.executeBrowserCommand`
//!   (they open privileged UI or targets), and the
//!   `ServiceWorker` commands that inspect or stop workers by version (`inspectWorker`,
//!   `stopWorker`, `stopAllWorkers`), which cannot be attributed to a worker without tracking
//!   every registration;
//! - allows only flat sessions: `Target.attachToTarget` and `Target.setAutoAttach` must say
//!   `flatten: true`, so every session's traffic is a top-level message the filter sees (a
//!   non-flat session would tunnel commands through a JSON string, review H1);
//! - denies a command whose `targetId` names a hostile target, or whose session is on one (the
//!   extension's own targets, and browser-internal ones: see below). The
//!   daemon asks the browser with its own `Target.getTargetInfo` before it forwards a command that
//!   names a target, or that runs on a session (the session's target is looked up, so a target
//!   that turned into an extension page since it was attached is caught, review H2). A session the
//!   filter never saw being created is refused;
//! - reads every URL parameter (a top-level `url`, `urls`, `...Url` or `...URL`, and
//!   `manifestId`) as the browser does, with a WHATWG parser, and forwards the command only when
//!   the URL is on a scheme of web content: [`url_is_web_content`]. What does not parse and what
//!   is on any other scheme is refused, so a scheme the filter does not know is not forwarded.
//!   [`NAME_PARAMETERS`] lists the parameters that are a name or a pattern and not a URL;
//! - denies a command whose parameters name an extension (`chrome-extension:`, the extension ID)
//!   or a browser-internal page (`chrome:`, `chrome-untrusted:`, `chrome-search:`, `devtools:`,
//!   `chrome-devtools:`, `chrome-error:`, and `about:` except `about:blank` and `about:srcdoc`, since
//!   `about:inspect` is `chrome://inspect`). Strings are matched after the normalization a URL
//!   parser applies (tabs and newlines dropped, `\uXXXX`/`\xHH` and percent escapes decoded once,
//!   lowercase), and a string that is itself JSON is searched too. This search covers the
//!   parameters that are not known to be URLs;
//! - hides hostile targets from the agent: every response's `targetInfos` lose them, a
//!   `targetInfo` of one becomes an error, and target events about them are dropped. When a target
//!   is found to be hostile, every session on it is refused and detached by the daemon (resuming
//!   the target first if an auto-attach left it waiting for a debugger). A target is hostile when
//!   it is the extension's (its URL holds the extension ID), when its `type` is browser chrome
//!   ([`HOSTILE_TARGET_TYPES`]: `browser`, `browser_ui`, `background_page`, `app`, `webview`) or
//!   when its URL is not on a scheme of web content, read as the URL parameters are (a target
//!   whose URL is empty stays visible). Those are the browser's own pages, a `devtools://` page
//!   that `Target.getTargets` lists or an `openDevTools` created, and the like: attaching to one
//!   would hand the agent the browser's privileges. `chrome-error:` pages stay visible (see
//!   [`INTERNAL_SCHEMES`]);
//! - answers `Target.getTargetInfo` without a target on the root session, which asks about the
//!   browser itself and which Playwright sends first: the agent gets the target's ID and type and
//!   nothing else, and that target stays hostile.
//!
//! The filter never forwards an agent command with an ID in the daemon's range (from
//! [`AGENT_ID_LIMIT`]), swallows the responses to its own commands and drops a browser message it
//! cannot parse. The caller forwards the request it checked, re-serialized, never the raw text.
//!
//! Port mode exposes Chromium's DevTools listener directly and is not filtered (ADR 0014
//! section 15).

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Value, json};
use url::Url;

/// Agent request IDs must stay below this. The daemon's own CDP commands use IDs from here up
/// (`START_URL_CDP_ID` and the filter's lookups).
pub const AGENT_ID_LIMIT: u64 = 2_000_000_000;
/// The filter's own commands (target lookups, detaches) use IDs in this range. CDP IDs are 32-bit
/// signed integers in Chromium.
const INTERNAL_ID_BASE: u64 = 2_100_000_000;
const INTERNAL_ID_MAX: u64 = i32::MAX as u64;
/// How many extension targets and refused sessions the filter remembers. A session that was
/// detached is dead in the browser, so forgetting the oldest one does not reopen it.
const MAX_TRACKED: usize = 256;
/// How many live sessions (session to target) the filter tracks. A command on a session it no
/// longer tracks is refused, so the bound fails closed.
const MAX_SESSIONS: usize = 4096;
/// How many forwarded `Target.attachToTarget` requests may await their response. Beyond it a new
/// attach is refused (an unmapped session would be refused anyway).
const MAX_PENDING_ATTACHES: usize = 64;
/// How deep a JSON document inside a string is searched.
const MAX_NESTED_JSON_DEPTH: usize = 4;

pub const SESSION_DENIED: &str =
    "the session belongs to the Passless extension or a browser-internal target";
/// Also the text `browser.rs` gives when a lookup finds the target hostile.
pub const TARGET_DENIED: &str = "the target is the Passless extension or a browser-internal target";

/// Chromium's own words for a target it does not know.
pub const NO_TARGET: &str = "No target with given id found";

const DENIED_METHODS: &[&str] = &[
    "Target.exposeDevToolsProtocol",
    "Target.sendMessageToTarget",
    "Target.attachToBrowserTarget",
    // Open privileged UI or targets: a `devtools://` page on any page, a browser-side listener
    // that connects out to chosen hosts and exposes what it finds as targets, and the browser's
    // own UI commands (`openTabSearch` and the like).
    "Target.openDevTools",
    "Target.setRemoteLocations",
    "Browser.executeBrowserCommand",
    "ServiceWorker.inspectWorker",
    "ServiceWorker.stopWorker",
    "ServiceWorker.stopAllWorkers",
];

/// Commands that open sessions: allowed only with `flatten: true`.
const FLAT_ONLY_METHODS: &[&str] = &["Target.attachToTarget", "Target.setAutoAttach"];

/// `TargetInfo.type` values of browser chrome and of targets that are not web content. Chromium
/// reports `page`, `iframe`, `worker`, `shared_worker`, `service_worker`, `tab`, `other` and the
/// worklet and assistive-technology types for web content, which stay visible (a `tab` takes the
/// URL of its page and `other` covers DevTools windows, both caught by their URL below):
///
/// - `browser`: the browser itself;
/// - `browser_ui`: browser windows and their UI (tab strip, toolbar, `chrome://` WebUI hosts);
/// - `background_page`, `app`: extension background pages and packaged apps;
/// - `webview`: a `<webview>` guest, which only the browser's own WebUI embeds.
const HOSTILE_TARGET_TYPES: &[&str] =
    &["browser", "browser_ui", "background_page", "app", "webview"];

/// Parameters whose name looks like a URL's ([`is_url_parameter`]) and that are a script name or a
/// pattern: the browser compares them and loads nothing from them.
const NAME_PARAMETERS: &[(&str, &str)] = &[
    ("DOMDebugger.removeXHRBreakpoint", "url"),
    ("DOMDebugger.setXHRBreakpoint", "url"),
    ("Debugger.setBreakpointByUrl", "url"),
    ("Network.setBlockedURLs", "urls"),
    ("Runtime.compileScript", "sourceURL"),
];

/// How many `view-source:`, `blob:` and `filesystem:` prefixes a URL may have.
const MAX_NESTED_URLS: usize = 4;

/// URL schemes of browser-internal pages (from which the extension could be inspected,
/// disabled or driven), searched for in every string of a request. A URL parameter and a target's
/// URL are not compared with this list: they must be web content ([`url_is_web_content`]).
/// `chrome-error:` is refused in a request and allowed as a target's URL: see [`url_is_internal`].
const INTERNAL_SCHEMES: &[&str] = &[
    "chrome:",
    "chrome-untrusted:",
    "chrome-search:",
    "chrome-devtools:",
    "devtools:",
    "chrome-error:",
];

/// Why a target is hidden from the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hostile {
    /// The Passless extension's own page or worker.
    Extension,
    /// Browser chrome, an internal page or another extension: [`HOSTILE_TARGET_TYPES`] and
    /// [`url_is_internal`].
    Internal,
}

/// What to do with an agent's CDP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestVerdict {
    Forward,
    /// The request names targets (directly, or through its session) that must be looked up
    /// first ([`ExtensionCdpFilter::lookup_command`], [`ExtensionCdpFilter::lookup_result`]).
    LookupTargets(Vec<String>),
    Deny(String),
}

/// What to do with a message from the browser. Daemon commands it gave rise to are collected
/// with [`ExtensionCdpFilter::take_commands`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inbound {
    Deliver(String),
    /// Hide the message from the agent.
    Drop,
}

/// What the browser said a target is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookedUp {
    WebContent,
    /// The extension's or a browser-internal one.
    Hostile,
    /// It did not say, for example because the target is gone: nothing that names it is forwarded.
    Unknown,
}

#[derive(Debug, Default)]
struct BoundedSet {
    order: VecDeque<String>,
    members: HashSet<String>,
}

impl BoundedSet {
    fn insert(&mut self, value: &str) {
        if self.members.contains(value) {
            return;
        }
        if self.order.len() >= MAX_TRACKED
            && let Some(oldest) = self.order.pop_front()
        {
            self.members.remove(&oldest);
        }
        self.order.push_back(value.to_string());
        self.members.insert(value.to_string());
    }

    fn contains(&self, value: &str) -> bool {
        self.members.contains(value)
    }
}

/// A live session: its target and the session it was attached through (`None`: the root).
#[derive(Debug, Clone)]
struct SessionInfo {
    target: String,
    parent: Option<String>,
}

/// What [`ExtensionCdpFilter::inspect`] decided about a message from the browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inspected {
    /// Deliver it as it came.
    Unchanged,
    /// Deliver it as it is now: something was taken out.
    Rewritten,
    /// Hide it from the agent.
    Drop,
}

/// A forwarded `Target.attachToTarget` request without an answer.
#[derive(Debug)]
struct PendingAttach {
    id: u64,
    target: String,
    /// The session it was sent on.
    parent: Option<String>,
    /// The session it opens is detached: see [`ExtensionCdpFilter::message_missed`].
    refused: bool,
}

/// Per-lease state of the filter (see the module documentation).
#[derive(Debug)]
pub struct ExtensionCdpFilter {
    /// The extension ID, lowercase.
    extension_id: String,
    /// Targets known to be hostile (the extension's or browser-internal).
    targets: BoundedSet,
    /// Sessions refused (on a hostile target).
    denied_sessions: BoundedSet,
    /// Live sessions, oldest first for eviction.
    sessions: HashMap<String, SessionInfo>,
    session_order: VecDeque<String>,
    pending_attaches: VecDeque<PendingAttach>,
    /// Forwarded `Target.getTargetInfo` requests about the browser itself, by ID.
    pending_browser_info: VecDeque<u64>,
    /// Daemon commands to send to the browser (detaches).
    outbox: Vec<String>,
    next_internal: u64,
}

impl ExtensionCdpFilter {
    pub fn new(extension_id: &str) -> Self {
        Self {
            extension_id: extension_id.to_ascii_lowercase(),
            targets: BoundedSet::default(),
            denied_sessions: BoundedSet::default(),
            sessions: HashMap::new(),
            session_order: VecDeque::new(),
            pending_attaches: VecDeque::new(),
            pending_browser_info: VecDeque::new(),
            outbox: Vec::new(),
            next_internal: INTERNAL_ID_BASE,
        }
    }

    /// The filter of the relay's next client: it knows the hostile targets, and no session.
    pub fn for_next_client(&self) -> Self {
        let mut next = Self::new(&self.extension_id);
        for target in &self.targets.order {
            next.targets.insert(target);
        }
        next.next_internal = self.next_internal;
        next
    }

    /// Whether `session` is one the filter saw being created and still tracks.
    pub fn tracks_session(&self, session: &str) -> bool {
        self.sessions.contains_key(session)
    }

    /// Whether `session` is tracked or was refused: the client may still use one whose end was hidden
    /// from it.
    pub fn knows_session(&self, session: &str) -> bool {
        self.tracks_session(session) || self.denied_sessions.contains(session)
    }

    /// Whether `session` and the sessions it was attached through are all tracked: the browser ends
    /// a session together with the one it hangs on, and does not say so for each.
    pub fn session_is_live(&self, session: &str) -> bool {
        let mut session = session;
        // No chain is longer than the sessions there are, so a loop ends too.
        for _ in 0..=self.sessions.len() {
            let Some(info) = self.sessions.get(session) else {
                return false;
            };
            match info.parent.as_deref() {
                None => return true,
                Some(parent) => session = parent,
            }
        }
        false
    }

    /// The tracked sessions that were attached through the root session.
    pub fn root_sessions(&self) -> Vec<String> {
        self.sessions
            .iter()
            .filter(|(_, info)| info.parent.is_none())
            .map(|(session, _)| session.clone())
            .collect()
    }

    /// Check again, just before it is forwarded, a request that [`Self::check_request`] passed and
    /// whose targets were looked up: what the filter learnt meanwhile may refuse it.
    pub fn check_again(&self, request: &Value) -> Result<(), &'static str> {
        if let Some(session) = request.get("sessionId").and_then(Value::as_str) {
            let hostile = self.denied_sessions.contains(session)
                || self
                    .sessions
                    .get(session)
                    .is_none_or(|info| self.targets.contains(&info.target));
            if hostile {
                return Err(SESSION_DENIED);
            }
        }
        let named = |pointer: &str| request.pointer(pointer).and_then(Value::as_str);
        if named("/params/sessionId").is_some_and(|session| self.denied_sessions.contains(session))
        {
            return Err(SESSION_DENIED);
        }
        if named("/params/targetId").is_some_and(|target| self.targets.contains(target)) {
            return Err(TARGET_DENIED);
        }
        Ok(())
    }

    /// Check an agent request (already validated as a CDP request object).
    pub fn check_request(&self, request: &Value) -> RequestVerdict {
        let deny = |reason: &str| RequestVerdict::Deny(reason.to_string());
        let Some(object) = request.as_object() else {
            return deny("the request is not a JSON object");
        };
        match object.get("id").and_then(Value::as_u64) {
            Some(id) if id < AGENT_ID_LIMIT => {}
            _ => {
                return deny(
                    "the request ID must be an integer below 2000000000 (higher ones are the \
                     daemon's)",
                );
            }
        }
        let method = object.get("method").and_then(Value::as_str).unwrap_or("");
        if method.starts_with("Extensions.") || DENIED_METHODS.contains(&method) {
            return RequestVerdict::Deny(format!("{method} is not available to agents"));
        }
        let params = object.get("params").unwrap_or(&Value::Null);
        if FLAT_ONLY_METHODS.contains(&method) && params.get("flatten") != Some(&Value::Bool(true))
        {
            return RequestVerdict::Deny(format!(
                "{method} is available to agents only with flatten: true"
            ));
        }
        if method == "Target.attachToTarget" && self.pending_attaches.len() >= MAX_PENDING_ATTACHES
        {
            return deny("too many attaches await their response");
        }

        let mut lookups = Vec::new();
        if let Some(session) = object.get("sessionId") {
            let Some(session) = session.as_str() else {
                return deny("the session ID is not a string");
            };
            if self.denied_sessions.contains(session) {
                return deny(SESSION_DENIED);
            }
            let Some(info) = self.sessions.get(session) else {
                return deny("the session is not one that was attached here");
            };
            if self.targets.contains(&info.target) {
                return deny(SESSION_DENIED);
            }
            lookups.push(info.target.clone());
        }
        if params
            .get("sessionId")
            .and_then(Value::as_str)
            .is_some_and(|session| self.denied_sessions.contains(session))
        {
            return deny(SESSION_DENIED);
        }
        if let Some(reason) = self.forbidden_reference(params) {
            return deny(reason);
        }
        if let Some(name) = forbidden_url(method, params) {
            return RequestVerdict::Deny(format!(
                "{name} is not a URL of web content (http:, https:, file:, data:, blob:, filesystem:, \
                 about:blank or about:srcdoc, also behind view-source:)"
            ));
        }
        match params.get("targetId").and_then(Value::as_str) {
            Some(target) if self.targets.contains(target) => {
                return deny(TARGET_DENIED);
            }
            Some(target) if !lookups.iter().any(|known| known == target) => {
                lookups.push(target.to_string());
            }
            _ => {}
        }
        if lookups.is_empty() {
            RequestVerdict::Forward
        } else {
            RequestVerdict::LookupTargets(lookups)
        }
    }

    /// Remember a forwarded agent request whose response opens a session, or describes the browser
    /// itself (a `Target.getTargetInfo` on the root session that names no target).
    pub fn note_forwarded(&mut self, request: &Value) {
        match request.get("method").and_then(Value::as_str) {
            Some("Target.attachToTarget") => {}
            Some("Target.getTargetInfo") => {
                if request.get("sessionId").is_none()
                    && request.pointer("/params/targetId").is_none()
                    && let Some(id) = request.get("id").and_then(Value::as_u64)
                {
                    // Forgetting the oldest one turns its answer into an error: fails closed.
                    if self.pending_browser_info.len() >= MAX_PENDING_ATTACHES {
                        self.pending_browser_info.pop_front();
                    }
                    self.pending_browser_info.push_back(id);
                }
                return;
            }
            _ => return,
        }
        let (Some(id), Some(target)) = (
            request.get("id").and_then(Value::as_u64),
            request.pointer("/params/targetId").and_then(Value::as_str),
        ) else {
            return;
        };
        let parent = request
            .get("sessionId")
            .and_then(Value::as_str)
            .map(str::to_string);
        if self.pending_attaches.len() < MAX_PENDING_ATTACHES {
            self.pending_attaches.push_back(PendingAttach {
                id,
                target: target.to_string(),
                parent,
                refused: false,
            });
        }
    }

    /// The daemon-issued lookup of `target_id`: its request ID and its frame.
    pub fn lookup_command(&mut self, target_id: &str) -> (u64, String) {
        self.internal_command(
            "Target.getTargetInfo",
            json!({ "targetId": target_id }),
            None,
        )
    }

    /// Record the lookup's response. The sessions of a hostile target are then refused and detached
    /// ([`Self::take_commands`]).
    pub fn lookup_result(&mut self, target_id: &str, response: &Value) -> LookedUp {
        let Some(info) = response.pointer("/result/targetInfo") else {
            return LookedUp::Unknown;
        };
        match self.hostile_kind(info) {
            Some(kind) => {
                self.mark_hostile_target(target_id, kind);
                LookedUp::Hostile
            }
            None => LookedUp::WebContent,
        }
    }

    /// The daemon commands the filter decided on since the last call (detaches), to be written
    /// to the browser.
    pub fn take_commands(&mut self) -> Vec<String> {
        std::mem::take(&mut self.outbox)
    }

    /// The ID of a response to one of the filter's own commands.
    pub fn is_internal_id(id: u64) -> bool {
        id >= INTERNAL_ID_BASE
    }

    /// Filter a message from the browser before the agent sees it.
    pub fn inbound(&mut self, raw: &str) -> Inbound {
        let Ok(mut message) = serde_json::from_str::<Value>(raw) else {
            // Never relay what the filter could not inspect.
            return Inbound::Drop;
        };
        match self.inspect(&mut message) {
            Inspected::Unchanged => Inbound::Deliver(raw.to_string()),
            Inspected::Rewritten => Inbound::Deliver(message.to_string()),
            Inspected::Drop => Inbound::Drop,
        }
    }

    /// [`Self::inbound`] on a parsed message, which it may rewrite.
    pub fn inspect(&mut self, message: &mut Value) -> Inspected {
        if let Some(id) = message.get("id").and_then(Value::as_u64) {
            if Self::is_internal_id(id) {
                return Inspected::Drop;
            }
            self.note_attach_response(id, message);
            return if self.rewrite_response(id, message) {
                Inspected::Rewritten
            } else {
                Inspected::Unchanged
            };
        }
        if message
            .get("sessionId")
            .and_then(Value::as_str)
            .is_some_and(|session| self.denied_sessions.contains(session))
        {
            return Inspected::Drop;
        }
        let method = message
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let params = message.get("params").unwrap_or(&Value::Null);
        let target_info = params.get("targetInfo");
        let info_target = target_info
            .and_then(|info| info.get("targetId"))
            .and_then(Value::as_str);
        match method.as_str() {
            // Non-flat sessions are refused, so nothing legitimate arrives this way.
            "Target.receivedMessageFromTarget" => return Inspected::Drop,
            "Target.attachedToTarget" => {
                let session = params.get("sessionId").and_then(Value::as_str);
                let kind = target_info.and_then(|info| self.hostile_kind(info));
                let hostile = kind.is_some()
                    || info_target.is_some_and(|target| self.targets.contains(target));
                // Resume first, then detach (the detach is queued when the session is marked).
                if hostile
                    && let Some(session) = session
                    && params.get("waitingForDebugger") == Some(&Value::Bool(true))
                {
                    let resume = self
                        .internal_command(
                            "Runtime.runIfWaitingForDebugger",
                            json!({}),
                            Some(session),
                        )
                        .1;
                    self.outbox.push(resume);
                }
                if let (Some(session), Some(target)) = (session, info_target) {
                    let parent = message.get("sessionId").and_then(Value::as_str);
                    self.track_session(session, target, parent);
                }
                if hostile {
                    match (info_target, session) {
                        (Some(target), _) => {
                            self.mark_hostile_target(target, kind.unwrap_or(Hostile::Internal));
                        }
                        (None, Some(session)) => {
                            let parent = message.get("sessionId").and_then(Value::as_str);
                            self.deny_session(session, parent);
                        }
                        (None, None) => {}
                    }
                    return Inspected::Drop;
                }
            }
            "Target.targetCreated" | "Target.targetInfoChanged" => {
                if let Some(info) = target_info
                    && let Some(kind) = self.hostile_kind(info)
                {
                    if let Some(target) = info_target {
                        self.mark_hostile_target(target, kind);
                    }
                    return Inspected::Drop;
                }
            }
            "Target.targetDestroyed" | "Target.targetCrashed" => {
                if let Some(target) = params.get("targetId").and_then(Value::as_str) {
                    self.forget_target_sessions(target);
                    if self.targets.contains(target) {
                        return Inspected::Drop;
                    }
                }
            }
            "Target.detachedFromTarget" => {
                let session = params.get("sessionId").and_then(Value::as_str);
                let target = params.get("targetId").and_then(Value::as_str);
                if let Some(session) = session {
                    self.forget_session(session);
                }
                if session.is_some_and(|s| self.denied_sessions.contains(s))
                    || target.is_some_and(|t| self.targets.contains(t))
                {
                    return Inspected::Drop;
                }
            }
            _ => {}
        }
        // Any other event that names the extension (service worker registrations, for example).
        if mentions(params, &self.extension_id) {
            return Inspected::Drop;
        }
        Inspected::Unchanged
    }

    /// Whether the filter does not need a message that starts with `text`: an answer, which has only
    /// what the call asked for, or an event outside the `Target` domain, the only one that says what
    /// a target is and which sessions there are. Chromium writes the `id` or the `method` first.
    pub fn can_miss(text: &[u8]) -> bool {
        if let Some(rest) = text.strip_prefix(b"{\"id\":") {
            let digits = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
            return digits > 0 && rest.get(digits) == Some(&b',');
        }
        let Some(rest) = text.strip_prefix(b"{\"method\":\"") else {
            return false;
        };
        let is_in_name = |byte: &&u8| byte.is_ascii_alphanumeric() || **byte == b'.';
        let (name, rest) = rest.split_at(rest.iter().take_while(is_in_name).count());
        name.contains(&b'.') && !name.starts_with(b"Target.") && rest.starts_with(b"\",")
    }

    /// A message of the browser was not read. It may have said that a target is hostile now, so every
    /// session is refused and detached, also those that are being opened.
    pub fn message_missed(&mut self) {
        for (session, info) in std::mem::take(&mut self.sessions) {
            self.deny_session(&session, info.parent.as_deref());
        }
        self.session_order.clear();
        for attach in &mut self.pending_attaches {
            attach.refused = true;
        }
    }

    /// `target` is a hostile target: remember it, and refuse and detach every session on it.
    fn mark_hostile_target(&mut self, target: &str, kind: Hostile) {
        self.remember_hostile_target(target, kind);
        self.refuse_target_sessions(target);
    }

    /// Refuse and detach every live session on `target`.
    pub fn refuse_target_sessions(&mut self, target: &str) {
        let sessions: Vec<(String, Option<String>)> = self
            .sessions
            .iter()
            .filter(|(session, info)| {
                info.target == target && !self.denied_sessions.contains(session)
            })
            .map(|(session, info)| (session.clone(), info.parent.clone()))
            .collect();
        for (session, parent) in sessions {
            self.deny_session(&session, parent.as_deref());
        }
    }

    /// Remember `target` as hostile. Logged at debug level (the target ID is not a secret: the
    /// filter refuses every command that names it). The `hid extension target` line is only for
    /// the extension's own targets: the E2E harness reads the worker's ID from the first one.
    fn remember_hostile_target(&mut self, target: &str, kind: Hostile) {
        if !self.targets.contains(target) {
            match kind {
                Hostile::Extension => log::debug!("cdp filter: hid extension target {target}"),
                Hostile::Internal => {
                    log::debug!("cdp filter: hid browser-internal target {target}");
                }
            }
        }
        self.targets.insert(target);
    }

    /// Refuse `session` from now on and detach it (on its parent session, or the root).
    fn deny_session(&mut self, session: &str, parent: Option<&str>) {
        self.denied_sessions.insert(session);
        let detach = self
            .internal_command(
                "Target.detachFromTarget",
                json!({ "sessionId": session }),
                parent,
            )
            .1;
        self.outbox.push(detach);
    }

    fn track_session(&mut self, session: &str, target: &str, parent: Option<&str>) {
        if !self.sessions.contains_key(session) {
            if self.session_order.len() >= MAX_SESSIONS
                && let Some(oldest) = self.session_order.pop_front()
            {
                self.sessions.remove(&oldest);
            }
            self.session_order.push_back(session.to_string());
        }
        self.sessions.insert(
            session.to_string(),
            SessionInfo {
                target: target.to_string(),
                parent: parent.map(str::to_string),
            },
        );
        if self.targets.contains(target) {
            self.refuse_target_sessions(target);
        }
    }

    fn forget_session(&mut self, session: &str) {
        if self.sessions.remove(session).is_some() {
            self.session_order.retain(|known| known != session);
        }
    }

    fn forget_target_sessions(&mut self, target: &str) {
        let gone: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, info)| info.target == target)
            .map(|(session, _)| session.clone())
            .collect();
        for session in gone {
            self.forget_session(&session);
        }
    }

    /// Map the session a forwarded `Target.attachToTarget` opened to its target.
    fn note_attach_response(&mut self, id: u64, message: &Value) {
        let Some(index) = self
            .pending_attaches
            .iter()
            .position(|pending| pending.id == id)
        else {
            return;
        };
        let Some(attach) = self.pending_attaches.remove(index) else {
            return;
        };
        if let Some(session) = message.pointer("/result/sessionId").and_then(Value::as_str) {
            if attach.refused {
                self.deny_session(session, attach.parent.as_deref());
            } else {
                self.track_session(session, &attach.target, attach.parent.as_deref());
            }
        }
    }

    /// Hide hostile targets in any response: `targetInfos` lose them and a `targetInfo` of one
    /// becomes an error, unless it is the answer about the browser itself, of which the ID and the
    /// type are left. True when the message changed. Applied to every response, whatever command it
    /// answers, so no bookkeeping can be outrun.
    fn rewrite_response(&mut self, id: u64, message: &mut Value) -> bool {
        let about_browser = match self.pending_browser_info.iter().position(|p| *p == id) {
            Some(index) => self.pending_browser_info.remove(index).is_some(),
            None => false,
        };
        let mut hidden = Vec::new();
        let mut changed = false;
        if let Some(infos) = message
            .pointer_mut("/result/targetInfos")
            .and_then(Value::as_array_mut)
        {
            let extension_id = self.extension_id.as_str();
            infos.retain(|info| {
                let Some(kind) = classify_target(info, extension_id) else {
                    return true;
                };
                if let Some(target) = info.get("targetId").and_then(Value::as_str) {
                    hidden.push((target.to_string(), kind));
                }
                changed = true;
                false
            });
        }
        if let Some(info) = message.pointer("/result/targetInfo")
            && let Some(kind) = self.hostile_kind(info)
        {
            if let Some(target) = info.get("targetId").and_then(Value::as_str) {
                hidden.push((target.to_string(), kind));
            }
            *message =
                if about_browser && info.get("type").and_then(Value::as_str) == Some("browser") {
                    json!({
                        "id": id,
                        "result": {"targetInfo": {
                            "targetId": info.get("targetId").and_then(Value::as_str).unwrap_or(""),
                            "type": "browser",
                            "title": "",
                            "url": "",
                            "attached": true,
                            "canAccessOpener": false,
                        }},
                    })
                } else {
                    json!({
                        "id": id,
                        "error": {"code": -32000, "message": NO_TARGET},
                    })
                };
            changed = true;
        }
        for (target, kind) in hidden {
            self.mark_hostile_target(&target, kind);
        }
        changed
    }

    fn internal_command(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
    ) -> (u64, String) {
        let id = self.next_internal;
        self.next_internal = if id >= INTERNAL_ID_MAX {
            INTERNAL_ID_BASE
        } else {
            id + 1
        };
        let mut command = json!({ "id": id, "method": method, "params": params });
        if let (Some(session), Some(object)) = (session, command.as_object_mut()) {
            object.insert("sessionId".to_string(), Value::String(session.to_string()));
        }
        (id, command.to_string())
    }

    fn hostile_kind(&self, info: &Value) -> Option<Hostile> {
        classify_target(info, &self.extension_id)
    }

    /// Why `params` may not be forwarded, if a string in it names an extension or a
    /// browser-internal page.
    fn forbidden_reference(&self, params: &Value) -> Option<&'static str> {
        let mut found = None;
        visit_strings(params, 0, &mut |text| {
            if found.is_some() {
                return;
            }
            let text = normalize(text);
            if text.contains(&self.extension_id) || text.contains("chrome-extension:") {
                found = Some("the request names an extension");
            } else if INTERNAL_SCHEMES
                .iter()
                .any(|scheme| names_scheme(&text, scheme))
                || names_internal_about_page(&text)
            {
                found = Some("the request names a browser-internal page");
            }
        });
        found
    }
}

/// Why the target `info` (a `TargetInfo`) must be hidden from the agent, if it must: it is the
/// extension's (its URL holds the extension ID), its `type` is browser chrome
/// ([`HOSTILE_TARGET_TYPES`]) or its URL is internal ([`url_is_internal`]).
fn classify_target(info: &Value, extension_id: &str) -> Option<Hostile> {
    let url = info.get("url").and_then(Value::as_str);
    if url.is_some_and(|url| normalize(url).contains(extension_id)) {
        return Some(Hostile::Extension);
    }
    let hostile_type = info
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|kind| {
            HOSTILE_TARGET_TYPES
                .iter()
                .any(|hostile| kind.eq_ignore_ascii_case(hostile))
        });
    (hostile_type || url.is_some_and(url_is_internal)).then_some(Hostile::Internal)
}

/// The first parameter of `method` that carries a URL the browser must not be given: one that is
/// not web content ([`url_is_web_content`]), or that is not a string or a list of strings. An
/// empty URL is `about:blank` for the browser. Only top-level parameters are read: deeper ones are
/// the agent's own data (the arguments of a script).
fn forbidden_url<'a>(method: &str, params: &'a Value) -> Option<&'a str> {
    let allowed = |value: &Value| {
        value
            .as_str()
            .is_some_and(|url| is_empty_url(url) || url_is_web_content(url))
    };
    params
        .as_object()?
        .iter()
        .filter(|(name, _)| {
            is_url_parameter(name) && !NAME_PARAMETERS.contains(&(method, name.as_str()))
        })
        .find(|(_, value)| match value {
            Value::Null => false,
            Value::Array(items) => !items.iter().all(allowed),
            value => !allowed(value),
        })
        .map(|(name, _)| name.as_str())
}

/// A parameter that carries a URL by its name: `url`, `urls`, `scopeURL`, `installUrlOrBundleUrl`
/// and the like, and the `manifestId` of the `PWA` domain.
fn is_url_parameter(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.ends_with("url") || name.ends_with("urls") || name == "manifestid"
}

/// A URL parser strips control characters and spaces from both ends.
fn is_empty_url(url: &str) -> bool {
    url.chars().all(|c| c <= ' ')
}

/// `url`, parsed as the browser parses it, is on a scheme of web content: `http:`, `https:`,
/// `file:`, `data:`, `about:blank`, `about:srcdoc`, and a `blob:` or `filesystem:` URL of a web
/// origin, each also behind `view-source:`. Everything else is not, whether the scheme is internal
/// (`chrome:`, and the names other browsers give it), hands the URL to another program or is
/// unknown; neither is a URL that does not parse.
fn url_is_web_content(url: &str) -> bool {
    let mut text = url.to_string();
    for _ in 0..=MAX_NESTED_URLS {
        let Ok(url) = Url::parse(&text) else {
            return false;
        };
        match url.scheme() {
            "http" | "https" | "file" | "data" => return true,
            "about" => return matches!(url.path(), "blank" | "srcdoc"),
            // The URL of a document without an origin: `blob:null/<uuid>`.
            "blob" if url.path().starts_with("null/") => return true,
            "blob" | "filesystem" | "view-source" => {
                let Some((_, inner)) = url.as_str().split_once(':') else {
                    return false;
                };
                text = inner.to_string();
            }
            _ => return false,
        }
    }
    false
}

/// The URL of a target that is not web content ([`url_is_web_content`]). A target has no URL
/// before its first navigation, and a popup that a page opens on the scheme of another program
/// (`mailto:`) never gets that URL: Chromium reports an empty one until it shows a page. Chromium
/// reports `chrome-error://chromewebdata/` as the URL of a page whose navigation failed, and an
/// agent retries after a network error on that very page, so such a target stays visible; a request
/// that names a `chrome-error:` URL is still refused. The browser reports URLs it has parsed, so
/// one that starts with `http://` or `https://` is a web page, also when this parser refuses its
/// host.
fn url_is_internal(url: &str) -> bool {
    !(is_empty_url(url)
        || url.starts_with("http://")
        || url.starts_with("https://")
        || url_is_web_content(url)
        || Url::parse(url).is_ok_and(|url| url.scheme() == "chrome-error"))
}

/// Every string in `value`, object keys included. A string that is itself a JSON object or
/// array is searched as well, up to [`MAX_NESTED_JSON_DEPTH`] levels.
fn visit_strings(value: &Value, depth: usize, visit: &mut dyn FnMut(&str)) {
    match value {
        Value::String(text) => {
            visit(text);
            visit_nested_json(text, depth, visit);
        }
        Value::Array(items) => items
            .iter()
            .for_each(|item| visit_strings(item, depth, visit)),
        Value::Object(map) => {
            for (key, item) in map {
                visit(key);
                visit_nested_json(key, depth, visit);
                visit_strings(item, depth, visit);
            }
        }
        _ => {}
    }
}

fn visit_nested_json(text: &str, depth: usize, visit: &mut dyn FnMut(&str)) {
    if depth >= MAX_NESTED_JSON_DEPTH {
        return;
    }
    let trimmed = text.trim_start();
    if !(trimmed.starts_with('{') || trimmed.starts_with('[') || trimmed.starts_with('"')) {
        return;
    }
    let nested = NestedStrings {
        depth: depth + 1,
        visit,
    };
    // Text that turns out not to be JSON was searched up to there.
    let _ = nested.deserialize(&mut serde_json::Deserializer::from_str(trimmed));
}

/// [`visit_strings`] for JSON text, which is read as a stream.
struct NestedStrings<'a> {
    depth: usize,
    visit: &'a mut dyn FnMut(&str),
}

impl NestedStrings<'_> {
    fn reborrow(&mut self) -> NestedStrings<'_> {
        NestedStrings {
            depth: self.depth,
            visit: &mut *self.visit,
        }
    }
}

impl<'de> DeserializeSeed<'de> for NestedStrings<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for NestedStrings<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }

    fn visit_str<E>(self, text: &str) -> Result<(), E> {
        (self.visit)(text);
        visit_nested_json(text, self.depth, self.visit);
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut items: A) -> Result<(), A::Error> {
        while items.next_element_seed(self.reborrow())?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut entries: A) -> Result<(), A::Error> {
        while entries.next_key_seed(self.reborrow())?.is_some() {
            entries.next_value_seed(self.reborrow())?;
        }
        Ok(())
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
}

fn mentions(value: &Value, needle: &str) -> bool {
    let mut found = false;
    visit_strings(value, 0, &mut |text| {
        found = found || normalize(text).contains(needle);
    });
    found
}

/// `scheme` used as a URL scheme somewhere in `text` (already normalized): followed by a slash,
/// a backslash or a letter (`chrome://extensions`, `chrome:extensions`).
fn names_scheme(text: &str, scheme: &str) -> bool {
    text.match_indices(scheme).any(|(at, _)| {
        text.get(at + scheme.len()..)
            .and_then(|rest| rest.chars().next())
            .is_some_and(|next| next == '/' || next == '\\' || next.is_ascii_alphabetic())
    })
}

/// An `about:` URL other than `about:blank` and `about:srcdoc` (Chromium maps the others, such as
/// `about:inspect` and `about:extensions`, to `chrome://` pages).
fn names_internal_about_page(text: &str) -> bool {
    text.match_indices("about:")
        .any(|(at, scheme)| about_page_is_internal(text.get(at + scheme.len()..).unwrap_or("")))
}

/// `rest` follows `about:`: a page other than `blank` and `srcdoc`.
fn about_page_is_internal(rest: &str) -> bool {
    let rest = rest.trim_start_matches(['/', '\\']);
    let page: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    !page.is_empty() && page != "blank" && page != "srcdoc"
}

/// What a URL parser and a script would do before a scheme or a host is compared: ASCII tabs and
/// newlines are dropped, `\uXXXX` and `\xHH` escapes and then percent escapes are decoded once,
/// and the result is lowercased.
fn normalize(text: &str) -> String {
    let stripped: String = text
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let unescaped = decode_backslash_escapes(&stripped);
    drop(stripped);
    let bytes = unescaped.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        let escaped = (byte == b'%')
            .then(|| {
                let high = char::from(*bytes.get(index + 1)?).to_digit(16)?;
                let low = char::from(*bytes.get(index + 2)?).to_digit(16)?;
                u8::try_from(high * 16 + low).ok()
            })
            .flatten();
        match escaped {
            Some(value) => {
                decoded.push(value);
                index += 3;
            }
            None => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    drop(unescaped);
    let mut normalized = String::from_utf8(decoded)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    normalized.make_ascii_lowercase();
    normalized
}

/// Decode `\uXXXX` and `\xHH` escapes once (JSON and JavaScript spell characters this way inside
/// strings); anything else is kept as it is.
fn decode_backslash_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('\\') {
        out.push_str(before);
        let digits = match after.as_bytes().first() {
            Some(b'u') => 4,
            Some(b'x') => 2,
            _ => 0,
        };
        let decoded = after
            .get(1..=digits)
            .filter(|hex| !hex.is_empty() && hex.bytes().all(|h| h.is_ascii_hexdigit()))
            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
            .and_then(char::from_u32);
        rest = match decoded {
            Some(decoded) => {
                out.push(decoded);
                after.get(1 + digits..).unwrap_or_default()
            }
            None => {
                out.push('\\');
                after
            }
        };
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "lfbahamapdlbimlffmhiomfdemnjhjkc";
    const WORKER_URL: &str = "chrome-extension://lfbahamapdlbimlffmhiomfdemnjhjkc/worker.js";

    fn filter() -> ExtensionCdpFilter {
        ExtensionCdpFilter::new(ID)
    }

    fn denied(filter: &ExtensionCdpFilter, request: Value) -> bool {
        matches!(filter.check_request(&request), RequestVerdict::Deny(_))
    }

    fn worker_info(target: &str) -> Value {
        json!({"targetId": target, "type": "service_worker", "title": "", "url": WORKER_URL,
               "attached": false, "canAccessOpener": false})
    }

    fn page_info(target: &str) -> Value {
        json!({"targetId": target, "type": "page", "title": "", "url": "https://rp.test/",
               "attached": false, "canAccessOpener": false})
    }

    fn parse(message: &str) -> Value {
        serde_json::from_str(message).unwrap()
    }

    /// A filter that saw page target `P` attached as flat session `S` (an auto-attach).
    fn filter_with_page_session() -> ExtensionCdpFilter {
        let mut f = filter();
        let attached = json!({"method": "Target.attachedToTarget", "params": {
            "sessionId": "S", "targetInfo": page_info("P"), "waitingForDebugger": false}});
        assert!(matches!(
            f.inbound(&attached.to_string()),
            Inbound::Deliver(_)
        ));
        f
    }

    #[test]
    fn ordinary_automation_is_forwarded() {
        let f = filter();
        for request in [
            json!({"id": 1, "method": "Page.navigate", "params": {"url": "https://rp.test/"}}),
            json!({"id": 3, "method": "Target.setAutoAttach",
                   "params": {"autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true}}),
            json!({"id": 4, "method": "Target.setDiscoverTargets", "params": {"discover": true}}),
            json!({"id": 5, "method": "Target.getTargets"}),
            json!({"id": 6, "method": "Target.createTarget", "params": {"url": "about:blank"}}),
            json!({"id": 7, "method": "Runtime.evaluate",
                   "params": {"expression": "navigator.userAgent.includes('Chrome')"}}),
            json!({"id": 8, "method": "Runtime.evaluate",
                   "params": {"expression": "document.write('about: us'); location = 'about:srcdoc'"}}),
        ] {
            assert_eq!(
                f.check_request(&request),
                RequestVerdict::Forward,
                "{request}"
            );
        }
        // A command on a session is forwarded after its target was looked up.
        let f = filter_with_page_session();
        assert_eq!(
            f.check_request(&json!({"id": 2, "method": "Runtime.evaluate",
                                    "params": {"expression": "1 + 1"}, "sessionId": "S"})),
            RequestVerdict::LookupTargets(vec!["P".to_string()])
        );
    }

    #[test]
    fn a_target_command_is_looked_up_unless_the_target_is_known() {
        let mut f = filter();
        let attach = json!({"id": 1, "method": "Target.attachToTarget",
                            "params": {"targetId": "W", "flatten": true}});
        assert_eq!(
            f.check_request(&attach),
            RequestVerdict::LookupTargets(vec!["W".to_string()])
        );
        let (id, command) = f.lookup_command("W");
        assert!(ExtensionCdpFilter::is_internal_id(id));
        let command = parse(&command);
        assert_eq!(command["method"], "Target.getTargetInfo");
        assert_eq!(command["params"]["targetId"], "W");
        assert_eq!(
            f.lookup_result(
                "W",
                &json!({"id": id, "result": {"targetInfo": worker_info("W")}})
            ),
            LookedUp::Hostile
        );
        // Known now: every targeted command on it is denied without another lookup.
        for method in [
            "Target.attachToTarget",
            "Target.closeTarget",
            "Target.activateTarget",
            "Target.autoAttachRelated",
            "Target.openDevTools",
            "Target.getTargetInfo",
        ] {
            assert!(
                denied(
                    &f,
                    json!({"id": 2, "method": method, "params": {"targetId": "W", "flatten": true}})
                ),
                "{method}"
            );
        }
        // A page target passes its lookup.
        let (id, _) = f.lookup_command("P");
        assert_eq!(
            f.lookup_result(
                "P",
                &json!({"id": id, "result": {"targetInfo": page_info("P")}})
            ),
            LookedUp::WebContent
        );
        // What the browser does not know or does not describe cannot be checked, so the request does
        // not reach the browser either.
        for answer in [
            json!({"id": id, "error": {"code": -32602, "message": NO_TARGET}}),
            json!({"id": id, "result": {}}),
        ] {
            assert_eq!(f.lookup_result("X", &answer), LookedUp::Unknown);
        }
    }

    #[test]
    fn extension_domains_tunnels_and_worker_controls_are_denied() {
        let f = filter();
        for method in [
            "Extensions.loadUnpacked",
            "Extensions.getStorageItems",
            "Extensions.uninstall",
            "Target.exposeDevToolsProtocol",
            "Target.sendMessageToTarget",
            "Target.attachToBrowserTarget",
            "ServiceWorker.inspectWorker",
            "ServiceWorker.stopWorker",
            "ServiceWorker.stopAllWorkers",
        ] {
            assert!(denied(&f, json!({"id": 1, "method": method})), "{method}");
        }
    }

    #[test]
    fn non_flat_sessions_are_refused() {
        // Review H1: `flatten` defaults to false, which gives a session whose traffic is tunnelled
        // through `Target.sendMessageToTarget` strings.
        let f = filter();
        for request in [
            json!({"id": 1, "method": "Target.attachToTarget", "params": {"targetId": "P"}}),
            json!({"id": 1, "method": "Target.attachToTarget",
                   "params": {"targetId": "P", "flatten": false}}),
            json!({"id": 1, "method": "Target.attachToTarget",
                   "params": {"targetId": "P", "flatten": "true"}}),
            json!({"id": 1, "method": "Target.setAutoAttach",
                   "params": {"autoAttach": true, "waitForDebuggerOnStart": false}}),
        ] {
            assert!(denied(&f, request.clone()), "{request}");
        }
    }

    #[test]
    fn the_review_tunnel_payload_is_denied() {
        // Review H1: the non-flat session's command, with the URL spelled in `\u` escapes inside
        // the tunnelled JSON string. The method is refused outright, and its nested JSON would be
        // caught as well.
        let f = filter_with_page_session();
        let raw = r#"{"id":5,"method":"Target.sendMessageToTarget","params":{"sessionId":"S","message":"{\"id\":1,\"method\":\"Page.navigate\",\"params\":{\"url\":\"\\u0063hrome-extension://lfbahamapdlbimlffmhiomfdemnjhjkc/worker.js\"}}"}}"#;
        assert!(denied(&f, parse(raw)));
        let nested = json!({"message": "{\"params\":{\"url\":\"\\u0063hrome-extension://x/\"}}"});
        assert!(f.forbidden_reference(&nested).is_some());
        // Escapes a script would decode are decoded too.
        assert!(denied(
            &f,
            json!({"id": 6, "method": "Runtime.evaluate",
                   "params": {"expression": "location = '\\u0063hrome://extensions'"}})
        ));
        assert!(denied(
            &f,
            json!({"id": 6, "method": "Runtime.evaluate",
                   "params": {"expression": "open('\\x63hrome-extension://lfbahamapdlbimlffmhiomfdemnjhjkc/')"}})
        ));
        // The JSON-escaped spelling of the raw request is decoded by the parser before the check.
        let escaped =
            r#"{"id":7,"method":"Page.navigate","params":{"url":"\u0063hrome://extensions"}}"#;
        assert!(denied(&f, parse(escaped)));
    }

    #[test]
    fn strings_of_nested_json_are_searched_at_every_level() {
        let nest = |text: &str, levels: usize| {
            (0..levels).fold(text.to_string(), |text, _| json!([{"k": text}]).to_string())
        };
        // Escaped so often that only the parsed string holds it.
        let spelled = "\\u005cu0063hrome-extension:";
        assert!(!mentions(&json!(spelled), "chrome-extension:"));
        for levels in 1..=MAX_NESTED_JSON_DEPTH {
            let mut deepest = Vec::new();
            visit_strings(&json!(nest("needle", levels)), 0, &mut |text| {
                deepest.push(text.to_string())
            });
            assert_eq!(deepest.last().map(String::as_str), Some("needle"));
        }
        for nested in [
            r#"{"\u005cu0063hrome-extension:": 1}"#,
            r#"[null, true, -1, 1.5, {"a": ["\u005cu0063hrome-extension:"]}]"#,
            r#""\u005cu0063hrome-extension:""#,
            // Searched up to where it stops being JSON.
            r#"["\u005cu0063hrome-extension:", oops"#,
        ] {
            assert!(
                mentions(&json!({"message": nested}), "chrome-extension:"),
                "{nested}"
            );
        }
    }

    #[test]
    fn escapes_are_decoded_once() {
        for (text, decoded) in [
            ("a\\u0062c\\x64", "abcd"),
            ("\\\\u0062", "\\b"),
            ("\\u00g2 \\x6 \\u \\", "\\u00g2 \\x6 \\u \\"),
            ("\\ud800\\u00e9\\xé1", "\\ud800é\\xé1"),
            ("\\n\\u005cu0063", "\\n\\u0063"),
        ] {
            assert_eq!(decode_backslash_escapes(text), decoded, "{text}");
        }
    }

    /// The peak memory of this process, in kB.
    fn peak() -> u64 {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
        line.split_whitespace().nth(1).unwrap().parse().unwrap()
    }

    /// In a process of its own: the other tests use memory too.
    #[test]
    fn json_in_a_string_is_read_as_a_stream() {
        const CHILD: &str = "PASSLESS_TEST_FILTER_MEMORY";
        const NAME: &str = "agent::cdp_filter::tests::json_in_a_string_is_read_as_a_stream";
        const SIZE: usize = 8 * 1024 * 1024;
        if std::env::var_os(CHILD).is_none() {
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([NAME, "--exact", "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&child.stdout).into_owned();
            assert!(
                child.status.success() && text.contains("1 passed"),
                "{text}"
            );
            return;
        }
        let item = r#"{"":0},"#;
        let nested = format!("[{}0]", item.repeat(SIZE / item.len()));
        let event = json!({"method": "Runtime.consoleAPICalled",
                           "params": {"args": [{"type": "string", "value": nested}]}});
        let event = event.to_string();
        drop(nested);
        let before = peak();
        assert!(matches!(filter().inbound(&event), Inbound::Deliver(_)));
        let after = peak();
        println!("{before} kB, then {after} kB");
        assert!(after - before < 64 * 1024, "{before} kB, then {after} kB");
    }

    #[test]
    fn inbound_tunnel_messages_and_unparsable_messages_are_dropped() {
        let mut f = filter();
        let tunnelled = json!({"method": "Target.receivedMessageFromTarget",
            "params": {"sessionId": "N", "message": "{\"id\":1,\"result\":{}}"}});
        assert_eq!(f.inbound(&tunnelled.to_string()), Inbound::Drop);
        assert_eq!(f.inbound("not json"), Inbound::Drop);
        assert_eq!(f.inbound(r#"{"id":1,"result":"#), Inbound::Drop);
    }

    #[test]
    fn requests_naming_the_extension_or_internal_pages_are_denied_in_any_spelling() {
        let f = filter();
        for url in [
            WORKER_URL,
            "CHROME-EXTENSION://LFBAHAMAPDLBIMLFFMHIOMFDEMNJHJKC/worker.js",
            "chrome-extension://%6cfbahamapdlbimlffmhiomfdemnjhjkc/worker.js",
            "chrome-ext\tension://lfbahamapdlbimlffmhiomfdemnjhjkc/",
            "chrome-extension://someotherextensionidxxxxxxxxxxxx/",
            "chrome://extensions",
            "chrome:extensions",
            "Chrome://inspect/#service-workers",
            "chrome://serviceworker-internals",
            "devtools://devtools/bundled/inspector.html",
            "chrome-devtools://devtools/bundled/inspector.html",
            "view-source:chrome://extensions",
            // Review M-a.
            "about:inspect",
            "ABOUT:extensions",
            "about://inspect",
            "about:serviceworker-internals",
            "chrome-untrusted://print/",
            "chrome-search://local-ntp/",
            // What a URL parser makes of these is `chrome://extensions/`.
            "chrome:@extensions",
            "chrome:\u{ff45}xtensions",
            "chrome:\\u0020@extensions",
            " \u{1}chrome:@extensions",
            "view-source:chrome:@extensions",
            "view-source: view-source:chrome:@extensions",
            // Internal pages under the names of other browsers, and unknown schemes.
            "edge://extensions",
            "brave://extensions",
            "chrome-native://x",
            "chrome-distiller://x/",
            "isolated-app://x/",
            "blob:edge://extensions/1",
            "filesystem:edge://extensions/temporary/x",
            "javascript:1",
            "mailto:user@rp.test",
            "unknown:x",
            // No URL.
            "rp.test",
            "https://",
            "about:",
            "about:1",
        ] {
            assert!(
                denied(
                    &f,
                    json!({"id": 1, "method": "Page.navigate", "params": {"url": url}})
                ),
                "{url}"
            );
            assert!(
                denied(
                    &f,
                    json!({"id": 1, "method": "Target.createTarget", "params": {"url": url}})
                ),
                "{url}"
            );
        }
        for url in [
            "",
            " ",
            "about:blank",
            "about:blank#top",
            "about:srcdoc",
            "https://rp.test/",
            " HTTPS://rp.test/?a=b#c",
            "http://127.0.0.1:8080/",
            "http://[::1]/",
            "https://\u{fc}ber.test/",
            "view-source:https://rp.test/",
            "data:text/html,<p>a page",
            "blob:https://rp.test/0b3c6c1e-0000-4000-8000-000000000000",
            "blob:null/0b3c6c1e-0000-4000-8000-000000000000",
            "file:///tmp/page.html",
        ] {
            assert_eq!(
                f.check_request(
                    &json!({"id": 1, "method": "Target.createTarget", "params": {"url": url}})
                ),
                RequestVerdict::Forward,
                "{url}"
            );
        }
        // The ID anywhere in the parameters, even outside a URL, and in an object key.
        assert!(denied(
            &f,
            json!({"id": 1, "method": "Storage.getStorageKey", "params": {"origin": ID}})
        ));
        assert!(denied(
            &f,
            json!({"id": 1, "method": "Runtime.evaluate", "params": {"x": {(ID): 1}}})
        ));
    }

    #[test]
    fn every_url_parameter_is_read_as_a_url() {
        let f = filter();
        for (method, params) in [
            (
                "Network.loadNetworkResource",
                json!({"url": "edge://version"}),
            ),
            (
                "Fetch.continueRequest",
                json!({"requestId": "1", "url": "edge://version"}),
            ),
            (
                "Page.getResourceContent",
                json!({"frameId": "F", "url": "edge://version"}),
            ),
            (
                "PWA.install",
                json!({"manifestId": "https://rp.test/", "installUrlOrBundleUrl": "x://y"}),
            ),
            ("PWA.launch", json!({"manifestId": "isolated-app://x/"})),
            ("ServiceWorker.unregister", json!({"scopeURL": "edge://x/"})),
            (
                "Network.getCookies",
                json!({"urls": ["https://rp.test/", "edge://x/"]}),
            ),
            // A command and a parameter the filter does not know.
            ("New.open", json!({"targetUrl": "edge://version"})),
            ("Page.navigate", json!({"url": {"href": "edge://version"}})),
            ("Page.navigate", json!({"url": 1})),
            ("Page.navigate", json!({"url": [["edge://version"]]})),
        ] {
            let request = json!({"id": 1, "method": method, "params": params});
            assert!(denied(&f, request.clone()), "{request}");
        }
        for (method, params) in [
            (
                "Network.getCookies",
                json!({"urls": ["https://rp.test/", "about:blank"]}),
            ),
            (
                "Fetch.continueRequest",
                json!({"requestId": "1", "url": "https://rp.test/"}),
            ),
            // Names and patterns, and the agent's own data.
            ("DOMDebugger.setXHRBreakpoint", json!({"url": "/api/login"})),
            (
                "DOMDebugger.removeXHRBreakpoint",
                json!({"url": "/api/login"}),
            ),
            ("Network.setBlockedURLs", json!({"urls": ["*.png"]})),
            (
                "Debugger.setBreakpointByUrl",
                json!({"lineNumber": 1, "url": "app.js"}),
            ),
            (
                "Runtime.compileScript",
                json!({"expression": "1", "sourceURL": "", "persistScript": false}),
            ),
            (
                "Runtime.callFunctionOn",
                json!({"functionDeclaration": "f", "arguments": [{"value": {"url": "next"}}]}),
            ),
        ] {
            let request = json!({"id": 1, "method": method, "params": params});
            assert_eq!(
                f.check_request(&request),
                RequestVerdict::Forward,
                "{request}"
            );
        }
    }

    /// Prefixes, schemes, separators and hosts put together at random: a URL that is forwarded is
    /// web content for a URL parser, and a target on any other URL is hidden.
    #[test]
    fn random_urls_are_forwarded_only_when_they_are_web_content() {
        let f = filter();
        let mut random = 0x9E37_79B9_7F4A_7C15u64;
        let mut pick = |items: &[&'static str]| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            items[usize::try_from(random % items.len() as u64).unwrap()]
        };
        let (mut forwarded, mut refused) = (0, 0);
        for _ in 0..50_000 {
            let text = [
                pick(&["", "", " ", "\t", "\u{0}", "\u{a0}"]),
                pick(&[
                    "",
                    "",
                    "view-source:",
                    "View-Source: ",
                    "blob:",
                    "filesystem:",
                ]),
                pick(&[
                    "http",
                    "HTTPS",
                    "data",
                    "file",
                    "about",
                    "chrome",
                    "chr\tome",
                    "Chrome",
                    "\\u0063hrome",
                    "%63hrome",
                    "edge",
                    "devtools",
                    "chrome-extension",
                    "x",
                    "",
                ]),
                pick(&[":", ":", ":", ":\n", "%3a", ""]),
                pick(&[
                    "", "/", "//", "\\", "\\\\", "@", "//@", "1", "%20", "\\u0020", "?", "#", ":",
                ]),
                pick(&[
                    "blank",
                    "extensions",
                    "\u{ff45}xtensions",
                    "%65xtensions",
                    "rp.test",
                    "1",
                ]),
                pick(&["", "/", "#top", "?a=chrome", "@extensions"]),
            ]
            .concat();
            // The scheme of the innermost URL, by a parser and not by the filter.
            let mut inner = Url::parse(&text);
            while let Ok(url) = &inner
                && ["view-source", "blob", "filesystem"].contains(&url.scheme())
            {
                inner = Url::parse(url.path());
            }
            let web = inner.is_ok_and(|url| {
                ["http", "https", "data", "file"].contains(&url.scheme())
                    || url.scheme() == "about" && url.path() == "blank"
            });
            for method in ["Page.navigate", "Target.createTarget", "New.open"] {
                let request = json!({"id": 1, "method": method, "params": {"url": text}});
                if f.check_request(&request) == RequestVerdict::Forward {
                    assert!(web, "{text:?} was forwarded");
                    forwarded += 1;
                } else {
                    refused += 1;
                }
            }
            let web = web || text.starts_with("https://") || text.starts_with("http://");
            assert_eq!(url_is_internal(&text), !web, "{text:?}");
        }
        assert!(
            forwarded > 5_000 && refused > 5_000,
            "{forwarded} {refused}"
        );
    }

    #[test]
    fn sessions_are_checked_against_their_target() {
        let mut f = filter_with_page_session();
        // A session the filter never saw being created is refused.
        assert!(denied(
            &f,
            json!({"id": 1, "method": "Runtime.evaluate", "params": {"expression": "1"},
                   "sessionId": "FORGED"})
        ));
        // A session opened by a flat attach is mapped from the response.
        let attach = json!({"id": 2, "method": "Target.attachToTarget",
                            "params": {"targetId": "P2", "flatten": true}});
        f.note_forwarded(&attach);
        let response = json!({"id": 2, "result": {"sessionId": "S2"}}).to_string();
        assert_eq!(f.inbound(&response), Inbound::Deliver(response.clone()));
        assert_eq!(
            f.check_request(&json!({"id": 3, "method": "Page.reload", "sessionId": "S2"})),
            RequestVerdict::LookupTargets(vec!["P2".to_string()])
        );
        // A detached session is forgotten, so it is refused afterwards.
        let detached = json!({"method": "Target.detachedFromTarget",
                              "params": {"sessionId": "S2", "targetId": "P2"}})
        .to_string();
        assert_eq!(f.inbound(&detached), Inbound::Deliver(detached.clone()));
        assert!(denied(
            &f,
            json!({"id": 4, "method": "Page.reload", "sessionId": "S2"})
        ));
    }

    #[test]
    fn only_answers_and_events_of_other_domains_can_be_missed() {
        for text in [
            r#"{"id":12,"result":{"#,
            r#"{"method":"Runtime.consoleAPICalled","params":{"#,
            r#"{"method":"Page.frameNavigated","params":{"#,
        ] {
            assert!(ExtensionCdpFilter::can_miss(text.as_bytes()), "{text}");
        }
        for text in [
            r#"{"method":"Target.targetInfoChanged","params":{"#,
            r#"{"method":"Target.attachedToTarget","params":{"#,
            r#"{"method":"\u0054arget.targetCreated","params":{"#,
            r#"{"method": "Runtime.consoleAPICalled","params":{"#,
            r#"{"method":"Runtime.consoleAPICalled"#,
            r#"{"method":"","params":{"#,
            r#"{"params":{"id":1},"method":"Runtime.consoleAPICalled"}"#,
            r#"{"id":"12","result":{"#,
            r#"{"id":12"#,
            r#"{"id":,"#,
            "",
        ] {
            assert!(!ExtensionCdpFilter::can_miss(text.as_bytes()), "{text}");
        }
    }

    #[test]
    fn a_missed_message_detaches_every_session() {
        let mut f = filter_with_page_session();
        let nested = json!({"method": "Target.attachedToTarget", "sessionId": "S", "params": {
            "sessionId": "T", "targetInfo": page_info("P2")}});
        f.inbound(&nested.to_string());
        f.note_forwarded(&json!({"id": 1, "method": "Target.attachToTarget",
                                 "params": {"targetId": "P3", "flatten": true}}));
        let detached = |f: &mut ExtensionCdpFilter| {
            let mut detached: Vec<(String, Value)> = f
                .take_commands()
                .iter()
                .map(|command| {
                    let command = parse(command);
                    assert_eq!(command["method"], "Target.detachFromTarget");
                    let session = command["params"]["sessionId"].as_str().unwrap();
                    (session.to_string(), command["sessionId"].clone())
                })
                .collect();
            detached.sort_by(|a, b| a.0.cmp(&b.0));
            detached
        };

        f.message_missed();
        let expected = [
            ("S".to_string(), Value::Null),
            ("T".to_string(), json!("S")),
        ];
        assert_eq!(detached(&mut f), expected);
        // One that was being opened then goes too, and later ones stay.
        f.inbound(&json!({"id": 1, "result": {"sessionId": "U"}}).to_string());
        assert_eq!(detached(&mut f), [("U".to_string(), Value::Null)]);
        for session in ["S", "T", "U"] {
            let request = json!({"id": 2, "method": "Page.reload", "sessionId": session});
            assert!(denied(&f, request), "{session}");
            let event =
                json!({"method": "Runtime.consoleAPICalled", "params": {}, "sessionId": session});
            assert_eq!(f.inbound(&event.to_string()), Inbound::Drop, "{session}");
        }
        f.note_forwarded(&json!({"id": 3, "method": "Target.attachToTarget",
                                 "params": {"targetId": "P", "flatten": true}}));
        f.inbound(&json!({"id": 3, "result": {"sessionId": "V"}}).to_string());
        assert_eq!(
            f.check_request(&json!({"id": 4, "method": "Page.reload", "sessionId": "V"})),
            RequestVerdict::LookupTargets(vec!["P".to_string()])
        );
    }

    #[test]
    fn a_session_on_a_target_that_becomes_an_extension_target_is_refused_and_detached() {
        // Review H2: page `P` is attached as session `S`, then turns into an extension page.
        let mut f = filter_with_page_session();
        let changed = json!({"method": "Target.targetInfoChanged", "params": {"targetInfo": {
            "targetId": "P", "type": "page", "title": "", "url": WORKER_URL, "attached": true}}});
        assert_eq!(f.inbound(&changed.to_string()), Inbound::Drop);
        let commands: Vec<Value> = f.take_commands().iter().map(|c| parse(c)).collect();
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0]["method"], "Target.detachFromTarget");
        assert_eq!(commands[0]["params"]["sessionId"], "S");
        assert!(denied(
            &f,
            json!({"id": 1, "method": "Runtime.evaluate", "params": {"expression": "1"},
                   "sessionId": "S"})
        ));
        let event = json!({"method": "Runtime.consoleAPICalled", "params": {}, "sessionId": "S"});
        assert_eq!(f.inbound(&event.to_string()), Inbound::Drop);

        // Without any event: the per-command lookup of the session's target finds it.
        let mut f = filter_with_page_session();
        let request = json!({"id": 2, "method": "Runtime.evaluate",
                             "params": {"expression": "1"}, "sessionId": "S"});
        let RequestVerdict::LookupTargets(targets) = f.check_request(&request) else {
            panic!("a session command is looked up");
        };
        assert_eq!(targets, vec!["P".to_string()]);
        let (id, _) = f.lookup_command("P");
        let mut became = page_info("P");
        became["url"] = Value::String(WORKER_URL.to_string());
        assert_eq!(
            f.lookup_result("P", &json!({"id": id, "result": {"targetInfo": became}})),
            LookedUp::Hostile
        );
        assert_eq!(f.take_commands().len(), 1, "the session is detached");
        assert!(denied(&f, request));
    }

    #[test]
    fn daemon_request_ids_are_reserved() {
        let f = filter();
        assert!(denied(
            &f,
            json!({"id": AGENT_ID_LIMIT, "method": "Page.reload"})
        ));
        assert!(denied(
            &f,
            json!({"id": 2_100_000_000u64, "method": "Page.reload"})
        ));
        assert_eq!(
            f.check_request(&json!({"id": AGENT_ID_LIMIT - 1, "method": "Page.reload"})),
            RequestVerdict::Forward
        );
    }

    #[test]
    fn an_auto_attach_to_the_worker_is_hidden_and_detached() {
        let mut f = filter();
        let event = json!({"method": "Target.attachedToTarget", "params": {
            "sessionId": "S", "targetInfo": worker_info("W"), "waitingForDebugger": true}});
        assert_eq!(f.inbound(&event.to_string()), Inbound::Drop);
        let commands: Vec<Value> = f.take_commands().iter().map(|c| parse(c)).collect();
        assert_eq!(commands.len(), 2);
        assert_eq!(commands[0]["method"], "Runtime.runIfWaitingForDebugger");
        assert_eq!(commands[0]["sessionId"], "S");
        assert_eq!(commands[1]["method"], "Target.detachFromTarget");
        assert_eq!(commands[1]["params"]["sessionId"], "S");
        assert!(
            commands[1].get("sessionId").is_none(),
            "sent on the root session"
        );
        for command in &commands {
            assert!(ExtensionCdpFilter::is_internal_id(
                command["id"].as_u64().unwrap()
            ));
        }
        // The session and the target are now refused, and their traffic is hidden.
        assert!(denied(
            &f,
            json!({"id": 1, "method": "Runtime.evaluate", "params": {"expression": "1"},
                   "sessionId": "S"})
        ));
        assert!(denied(
            &f,
            json!({"id": 1, "method": "Target.detachFromTarget", "params": {"sessionId": "S"}})
        ));
        assert!(denied(
            &f,
            json!({"id": 1, "method": "Target.closeTarget", "params": {"targetId": "W"}})
        ));
        for hidden in [
            json!({"method": "Runtime.consoleAPICalled", "params": {}, "sessionId": "S"}),
            json!({"method": "Target.detachedFromTarget", "params": {"sessionId": "S"}}),
            json!({"method": "Target.targetDestroyed", "params": {"targetId": "W"}}),
            json!({"id": commands[1]["id"], "result": {}}),
        ] {
            assert_eq!(f.inbound(&hidden.to_string()), Inbound::Drop, "{hidden}");
        }
    }

    #[test]
    fn a_nested_auto_attach_is_detached_on_its_parent_session() {
        let mut f = filter();
        let event = json!({"method": "Target.attachedToTarget", "sessionId": "PARENT",
            "params": {"sessionId": "S", "targetInfo": worker_info("W"), "waitingForDebugger": false}});
        assert_eq!(f.inbound(&event.to_string()), Inbound::Drop);
        let commands = f.take_commands();
        assert_eq!(commands.len(), 1, "no resume when nothing waits");
        assert_eq!(parse(&commands[0])["sessionId"], "PARENT");
    }

    #[test]
    fn target_lists_and_events_hide_the_extension() {
        let mut f = filter();
        // Every response is rewritten, with no bookkeeping of the request that it answers
        // (review low: a bounded pending list could be outrun).
        let response =
            json!({"id": 7, "result": {"targetInfos": [page_info("P"), worker_info("W")]}});
        let Inbound::Deliver(delivered) = f.inbound(&response.to_string()) else {
            panic!("the response was dropped");
        };
        let delivered = parse(&delivered);
        let infos = delivered["result"]["targetInfos"].as_array().unwrap();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0]["targetId"], "P");
        // The hidden worker is known now.
        assert!(denied(
            &f,
            json!({"id": 8, "method": "Target.attachToTarget",
                   "params": {"targetId": "W", "flatten": true}})
        ));

        let info = json!({"id": 9, "result": {"targetInfo": worker_info("W")}});
        let Inbound::Deliver(delivered) = f.inbound(&info.to_string()) else {
            panic!("dropped");
        };
        let delivered = parse(&delivered);
        assert_eq!(delivered["id"], 9);
        assert!(delivered.get("result").is_none());
        assert!(delivered["error"].is_object());

        for event in [
            json!({"method": "Target.targetCreated", "params": {"targetInfo": worker_info("W2")}}),
            json!({"method": "Target.targetInfoChanged", "params": {"targetInfo": worker_info("W2")}}),
            json!({"method": "ServiceWorker.workerRegistrationUpdated", "params": {"registrations": [
                {"registrationId": "1", "scopeURL": "chrome-extension://lfbahamapdlbimlffmhiomfdemnjhjkc/",
                 "isDeleted": false}]}}),
        ] {
            assert_eq!(f.inbound(&event.to_string()), Inbound::Drop, "{event}");
        }
        // Ordinary events and responses pass untouched.
        let page_event =
            json!({"method": "Target.targetCreated", "params": {"targetInfo": page_info("P2")}})
                .to_string();
        assert_eq!(f.inbound(&page_event), Inbound::Deliver(page_event.clone()));
        let response = json!({"id": 10, "result": {"frameId": "F"}}).to_string();
        assert_eq!(f.inbound(&response), Inbound::Deliver(response.clone()));
    }

    fn browser_ui_info(target: &str) -> Value {
        json!({"targetId": target, "type": "browser_ui", "title": "", "url": "chrome://tab-strip/",
               "attached": false, "canAccessOpener": false})
    }

    fn devtools_info(target: &str) -> Value {
        json!({"targetId": target, "type": "page", "title": "DevTools",
               "url": "devtools://devtools/bundled/devtools_app.html?remoteBase=x",
               "attached": false, "canAccessOpener": false})
    }

    fn attach_request(target: &str) -> Value {
        json!({"id": 8, "method": "Target.attachToTarget",
               "params": {"targetId": target, "flatten": true}})
    }

    #[test]
    fn browser_ui_and_devtools_targets_are_hidden_from_lists_and_refused_on_attach() {
        let mut f = filter();
        let response = json!({"id": 7, "result": {"targetInfos": [
            page_info("P"), browser_ui_info("UI"), devtools_info("DT"),
            json!({"targetId": "B", "type": "browser", "title": "", "url": "",
                   "attached": true, "canAccessOpener": false}),
            json!({"targetId": "BG", "type": "background_page", "title": "",
                   "url": "https://rp.test/_generated_background_page.html"}),
            json!({"targetId": "A", "type": "app", "title": "", "url": "https://rp.test/"}),
            json!({"targetId": "WV", "type": "webview", "title": "", "url": "https://rp.test/"}),
            json!({"targetId": "VS", "type": "page", "title": "",
                   "url": "view-source:chrome://extensions"}),
            json!({"targetId": "ABOUT", "type": "page", "title": "", "url": "about:inspect"}),
            json!({"targetId": "OTHER", "type": "chrome-extension", "title": "",
                   "url": "chrome-extension://someotherextensionidxxxxxxxxxxxx/page.html"}),
            json!({"targetId": "BLANK", "type": "page", "title": "", "url": "about:blank"}),
            json!({"targetId": "SRCDOC", "type": "iframe", "title": "", "url": "about:srcdoc"}),
        ]}});
        let Inbound::Deliver(delivered) = f.inbound(&response.to_string()) else {
            panic!("the response was dropped");
        };
        let delivered = parse(&delivered);
        let visible: Vec<&str> = delivered["result"]["targetInfos"]
            .as_array()
            .unwrap()
            .iter()
            .map(|info| info["targetId"].as_str().unwrap())
            .collect();
        assert_eq!(visible, ["P", "BLANK", "SRCDOC"]);
        // Every hidden target is refused on attach, by ID, without any lookup.
        for hidden in ["UI", "DT", "B", "BG", "A", "WV", "VS", "ABOUT", "OTHER"] {
            assert!(denied(&f, attach_request(hidden)), "{hidden}");
        }
        assert_eq!(
            f.check_request(&attach_request("P")),
            RequestVerdict::LookupTargets(vec!["P".to_string()])
        );

        // A target the filter never listed is refused after the per-command lookup.
        let mut f = filter();
        for (target, info) in [
            ("UI2", browser_ui_info("UI2")),
            ("DT2", devtools_info("DT2")),
        ] {
            let RequestVerdict::LookupTargets(targets) = f.check_request(&attach_request(target))
            else {
                panic!("an unknown target is looked up");
            };
            assert_eq!(targets, [target]);
            let (id, _) = f.lookup_command(target);
            assert_eq!(
                f.lookup_result(target, &json!({"id": id, "result": {"targetInfo": info}})),
                LookedUp::Hostile
            );
            assert!(denied(&f, attach_request(target)), "{target}");
        }
        // `Target.getTargetInfo` of one is an error.
        let info = json!({"id": 9, "result": {"targetInfo": devtools_info("DT3")}});
        let Inbound::Deliver(delivered) = f.inbound(&info.to_string()) else {
            panic!("dropped");
        };
        assert!(parse(&delivered)["error"].is_object());

        // An auto-attach, a target event and a changed target are hidden and detached as well.
        for (session, info) in [("S1", browser_ui_info("UI4")), ("S2", devtools_info("DT4"))] {
            let attached = json!({"method": "Target.attachedToTarget", "params": {
                "sessionId": session, "targetInfo": info, "waitingForDebugger": false}});
            assert_eq!(f.inbound(&attached.to_string()), Inbound::Drop);
            let commands: Vec<Value> = f.take_commands().iter().map(|c| parse(c)).collect();
            assert_eq!(commands.len(), 1);
            assert_eq!(commands[0]["method"], "Target.detachFromTarget");
            assert_eq!(commands[0]["params"]["sessionId"], session);
        }
        for event in [
            json!({"method": "Target.targetCreated", "params": {"targetInfo": devtools_info("DT5")}}),
            json!({"method": "Target.targetInfoChanged",
                   "params": {"targetInfo": browser_ui_info("UI5")}}),
        ] {
            assert_eq!(f.inbound(&event.to_string()), Inbound::Drop, "{event}");
        }
    }

    #[test]
    fn a_page_that_changes_its_url_to_an_internal_page_is_refused_and_detached() {
        let mut f = filter_with_page_session();
        let mut changed = page_info("P");
        changed["url"] = Value::String("chrome://extensions".to_string());
        let event =
            json!({"method": "Target.targetInfoChanged", "params": {"targetInfo": changed}});
        assert_eq!(f.inbound(&event.to_string()), Inbound::Drop);
        let commands: Vec<Value> = f.take_commands().iter().map(|c| parse(c)).collect();
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0]["method"], "Target.detachFromTarget");
        assert_eq!(commands[0]["params"]["sessionId"], "S");
        assert!(denied(
            &f,
            json!({"id": 1, "method": "Runtime.evaluate", "params": {"expression": "1"},
                   "sessionId": "S"})
        ));
        assert!(denied(&f, attach_request("P")));

        // The same through the per-command lookup, with no event.
        let mut f = filter_with_page_session();
        let (id, _) = f.lookup_command("P");
        assert_eq!(
            f.lookup_result("P", &json!({"id": id, "result": {"targetInfo": changed}})),
            LookedUp::Hostile
        );
        assert_eq!(f.take_commands().len(), 1, "the session is detached");
    }

    #[test]
    fn a_popup_without_a_url_stays_visible_and_usable() {
        // What Chromium reports for `window.open('mailto:...')` and a navigation after it.
        let mut f = filter();
        let info = |url: &str| {
            let mut info = page_info("P");
            info["url"] = json!(url);
            info
        };
        let messages = [
            json!({"method": "Target.targetCreated", "params": {"targetInfo": info("")}}),
            json!({"method": "Target.attachedToTarget", "params": {
                "sessionId": "S", "targetInfo": info(""), "waitingForDebugger": false}}),
            json!({"method": "Target.targetInfoChanged",
                   "params": {"targetInfo": info("https://rp.test/")}}),
        ];
        for message in messages {
            let message = message.to_string();
            assert_eq!(f.inbound(&message), Inbound::Deliver(message.clone()));
        }
        assert!(f.take_commands().is_empty());
        assert_eq!(
            f.check_request(&json!({"id": 1, "method": "Page.reload", "sessionId": "S"})),
            RequestVerdict::LookupTargets(vec!["P".to_string()])
        );
    }

    #[test]
    fn a_page_showing_the_chrome_error_page_is_not_detached() {
        // Chromium reports `chrome-error://chromewebdata/` as the URL of a page whose navigation
        // failed. The agent retries on that page, so it stays attached and visible.
        let mut f = filter_with_page_session();
        let mut failed = page_info("P");
        failed["url"] = Value::String("chrome-error://chromewebdata/".to_string());
        let event = json!({"method": "Target.targetInfoChanged", "params": {"targetInfo": failed}})
            .to_string();
        assert_eq!(f.inbound(&event), Inbound::Deliver(event.clone()));
        assert!(f.take_commands().is_empty(), "nothing is detached");
        let request = json!({"id": 1, "method": "Page.navigate",
                             "params": {"url": "https://rp.test/"}, "sessionId": "S"});
        assert_eq!(
            f.check_request(&request),
            RequestVerdict::LookupTargets(vec!["P".to_string()])
        );
        let (id, _) = f.lookup_command("P");
        assert_eq!(
            f.lookup_result("P", &json!({"id": id, "result": {"targetInfo": failed}})),
            LookedUp::WebContent
        );
        let list = json!({"id": 2, "result": {"targetInfos": [failed]}}).to_string();
        assert_eq!(f.inbound(&list), Inbound::Deliver(list.clone()));
        assert!(f.take_commands().is_empty());
        // A request that names a chrome-error URL is still refused.
        assert!(denied(
            &f,
            json!({"id": 3, "method": "Page.navigate",
                   "params": {"url": "chrome-error://chromewebdata/"}})
        ));
    }

    #[test]
    fn methods_that_open_privileged_ui_or_targets_are_denied() {
        let f = filter();
        for method in [
            "Target.openDevTools",
            "Target.setRemoteLocations",
            "Browser.executeBrowserCommand",
        ] {
            assert!(
                denied(
                    &f,
                    json!({"id": 1, "method": method, "params": {"targetId": "P"}})
                ),
                "{method}"
            );
        }
    }

    #[test]
    fn hostile_targets_are_classified_by_why_they_are_hostile() {
        let mut f = filter();
        for (target, kind) in [("W", Hostile::Extension), ("UI", Hostile::Internal)] {
            assert!(!f.targets.contains(target));
            f.remember_hostile_target(target, kind);
            assert!(f.targets.contains(target));
        }
        assert_eq!(
            classify_target(&worker_info("W"), ID),
            Some(Hostile::Extension)
        );
        assert_eq!(
            classify_target(&browser_ui_info("UI"), ID),
            Some(Hostile::Internal)
        );
        assert_eq!(classify_target(&page_info("P"), ID), None);
    }

    #[test]
    fn internal_target_urls_are_read_as_a_url_parser_would() {
        for url in [
            "chrome://extensions",
            "CHROME://extensions",
            "  chrome://extensions",
            "chrome:extensions",
            "chrome-untrusted://print/",
            "chrome-search://local-ntp/",
            "devtools://devtools/bundled/inspector.html",
            "chrome-devtools://devtools/bundled/inspector.html",
            "view-source:chrome://extensions",
            "view-source:view-source:devtools://x",
            "about:inspect",
            "about://extensions",
            "chro\tme://extensions",
            "\\u0063hrome://extensions",
            "chrome:@extensions",
            "edge://extensions/",
            "brave://extensions/",
            "view-source:edge://extensions",
            "isolated-app://x/",
            "unknown:x",
            "chrome-extension://someotherextensionidxxxxxxxxxxxx/",
        ] {
            assert!(url_is_internal(url), "{url}");
        }
        for url in [
            "",
            "https://rp.test/",
            "https://rp.test/?next=chrome://extensions",
            "about:blank",
            "about:blank#top",
            "about:srcdoc",
            "view-source:https://rp.test/",
            "chrome-error://chromewebdata/",
            "about:blank#blocked",
            "https://a host of another parser/",
            "file:///tmp/page.html",
            "blob:https://rp.test/0b3c6c1e-0000-4000-8000-000000000000",
            "data:text/html,chrome://extensions",
        ] {
            assert!(!url_is_internal(url), "{url}");
        }
    }

    #[test]
    fn the_browser_answers_about_itself_only_when_asked_without_a_target() {
        let about = |id: u64| {
            json!({"id": id, "result": {"targetInfo": {"targetId": "B", "type": "browser",
                "title": "secret title", "url": "chrome://newtab", "attached": true,
                "canAccessOpener": false}}})
            .to_string()
        };
        let mut f = filter();
        let ask = json!({"id": 1, "method": "Target.getTargetInfo"});
        assert_eq!(f.check_request(&ask), RequestVerdict::Forward);
        f.note_forwarded(&ask);
        let Inbound::Deliver(answer) = f.inbound(&about(1)) else {
            panic!("the answer was dropped");
        };
        // The ID and the type, nothing else of it.
        assert_eq!(
            parse(&answer)["result"]["targetInfo"],
            json!({"targetId": "B", "type": "browser", "title": "", "url": "", "attached": true,
                   "canAccessOpener": false})
        );
        // Knowing the ID is of no use: the target is refused without a lookup.
        assert!(denied(&f, attach_request("B")));
        assert!(denied(
            &f,
            json!({"id": 2, "method": "Target.getTargetInfo", "params": {"targetId": "B"}})
        ));
        // Asked once, answered once.
        let Inbound::Deliver(answer) = f.inbound(&about(1)) else {
            panic!("the answer was dropped");
        };
        assert!(parse(&answer)["error"].is_object(), "{answer}");
        // A request that names a target, or runs on a session, gets no browser target.
        let mut f = filter_with_page_session();
        f.note_forwarded(
            &json!({"id": 3, "method": "Target.getTargetInfo", "params": {"targetId": "P"}}),
        );
        f.note_forwarded(&json!({"id": 4, "method": "Target.getTargetInfo", "sessionId": "S"}));
        for id in [3, 4] {
            let Inbound::Deliver(answer) = f.inbound(&about(id)) else {
                panic!("the answer was dropped");
            };
            assert!(parse(&answer)["error"].is_object(), "{answer}");
        }
        // And no other hostile target passes as the browser.
        let mut f = filter();
        f.note_forwarded(&ask);
        let worker = json!({"id": 1, "result": {"targetInfo": worker_info("W")}});
        let Inbound::Deliver(answer) = f.inbound(&worker.to_string()) else {
            panic!("the answer was dropped");
        };
        assert!(parse(&answer)["error"].is_object(), "{answer}");
    }

    #[test]
    fn the_next_client_knows_the_hostile_targets_and_no_session() {
        let mut f = filter_with_page_session();
        f.lookup_result("W", &json!({"result": {"targetInfo": worker_info("W")}}));
        assert!(f.tracks_session("S"));
        assert_eq!(f.root_sessions(), ["S"]);
        let next = f.for_next_client();
        assert!(!next.tracks_session("S"));
        assert!(denied(
            &next,
            json!({"id": 1, "method": "Runtime.evaluate", "sessionId": "S"})
        ));
        assert!(denied(&next, attach_request("W")));
    }

    #[test]
    fn a_request_is_refused_when_its_target_turned_hostile_while_it_waited() {
        let mut f = filter_with_page_session();
        let on_session = json!({"id": 1, "method": "Runtime.evaluate", "sessionId": "S"});
        let on_target = attach_request("P");
        let unknown = json!({"id": 1, "method": "Runtime.evaluate", "sessionId": "X"});
        assert_eq!(f.check_again(&on_session), Ok(()));
        assert_eq!(f.check_again(&on_target), Ok(()));
        assert!(f.check_again(&unknown).is_err());
        f.lookup_result("P", &json!({"result": {"targetInfo": worker_info("P")}}));
        assert!(f.check_again(&on_session).is_err());
        assert!(f.check_again(&on_target).is_err());
    }

    #[test]
    fn internal_ids_stay_in_the_daemon_range_and_wrap() {
        let mut f = filter();
        f.next_internal = INTERNAL_ID_MAX;
        let (first, _) = f.lookup_command("A");
        let (second, _) = f.lookup_command("B");
        assert_eq!(first, INTERNAL_ID_MAX);
        assert_eq!(second, INTERNAL_ID_BASE);
        assert!(ExtensionCdpFilter::is_internal_id(second));
        assert!(!ExtensionCdpFilter::is_internal_id(AGENT_ID_LIMIT + 1));
    }

    #[test]
    fn tracking_is_bounded_and_fails_closed() {
        let mut f = filter();
        for i in 0..(MAX_TRACKED + 10) {
            f.denied_sessions.insert(&format!("S{i}"));
        }
        assert_eq!(f.denied_sessions.order.len(), MAX_TRACKED);
        for i in 0..(MAX_SESSIONS + 3) {
            f.track_session(&format!("L{i}"), "P", None);
        }
        assert_eq!(f.sessions.len(), MAX_SESSIONS);
        // An evicted session is unknown, so it is refused.
        assert!(denied(
            &f,
            json!({"id": 1, "method": "Page.reload", "sessionId": "L0"})
        ));
        // Attaches beyond the pending bound are refused, never left unmapped.
        for i in 0..MAX_PENDING_ATTACHES {
            f.note_forwarded(&json!({"id": i, "method": "Target.attachToTarget",
                                     "params": {"targetId": "P", "flatten": true}}));
        }
        assert!(denied(
            &f,
            json!({"id": 999, "method": "Target.attachToTarget",
                   "params": {"targetId": "P", "flatten": true}})
        ));
    }

    #[test]
    fn normalization_decodes_once_and_drops_url_whitespace() {
        assert_eq!(normalize("A%42c\td"), "abcd");
        assert_eq!(normalize("%2"), "%2");
        assert_eq!(normalize("%zz"), "%zz");
        assert_eq!(normalize("%2541"), "%41", "decoded once, like a URL parser");
        assert_eq!(normalize("\\u0063h\\x72ome"), "chrome");
        assert_eq!(normalize("\\u00zz\\x"), "\\u00zz\\x");
        assert!(names_scheme("chrome://x", "chrome:"));
        assert!(names_scheme("x chrome:extensions", "chrome:"));
        assert!(!names_scheme("chrome: 1", "chrome:"));
        assert!(!names_scheme("chrome:", "chrome:"));
        assert!(names_internal_about_page("about:inspect"));
        assert!(!names_internal_about_page("about:blank"));
        assert!(!names_internal_about_page("read about: this"));
    }
}
