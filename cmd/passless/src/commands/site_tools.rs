//! The tools of `--with-site-tools`, which the stdio relay ([`super::mcp_relay`]) answers:
//! [`LIST_SITES`] tells an agent at which sites its profile may sign in, and [`SIGN_IN`] opens a page of one
//! and says what became of the sign-in there.
//!
//! The daemon decides, for the principal session that asks. A sign-in is a normal one: the page asks for a
//! passkey, and the daemon applies the same rules, prompts, limits and audit as without the tool. The tool only
//! opens the page and then asks the daemon for the result. What the tools say besides the names of sites are the
//! fixed texts below, so nothing that a page wrote gets into an answer.

use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant};

use passless_core::McpAdapterKind;
use passless_core::agent::config::validate_rp_id;
use passless_core::agent::protocol::{
    ErrorCode, ProtocolError, RecommendedAction, SignInState, SignInStatus, SiteAccess, SiteList,
};
use passless_core::agent::{PrincipalRequest, PrincipalResponse};

use serde_json::{Value, json};
use url::Url;

pub const LIST_SITES: &str = "passless_list_sites";
pub const SIGN_IN: &str = "passless_sign_in";

/// The longest URL that [`SIGN_IN`] opens.
const MAX_URL_BYTES: usize = 4096;

/// Asks the daemon over a principal session.
pub trait AsksDaemon: Send + Sync + 'static {
    fn ask(&self, request: PrincipalRequest) -> Result<PrincipalResponse, ProtocolError>;
}

/// Calls a tool of the MCP server behind the relay.
pub trait CallsServer: Send + Sync {
    /// Whether it succeeded. What the server answered besides that is text of a page.
    fn call(&self, tool: &str, arguments: Value, timeout: Duration) -> bool;
}

/// The requests of these tools: a holder passes on no other.
pub fn is_allowed(request: &PrincipalRequest) -> bool {
    matches!(
        request,
        PrincipalRequest::Sites
            | PrincipalRequest::AwaitSignIn { .. }
            | PrincipalRequest::SignInResult { .. }
    )
}

/// How long a sign-in may take.
#[derive(Clone, Copy)]
struct Limits {
    /// To load the page.
    open: Duration,
    /// Until the page asks for a passkey, once it is loaded.
    begin: Duration,
    /// Until there is a result, once the page is loaded.
    end: Duration,
    /// Between two questions to the daemon.
    poll: Duration,
}

const LIMITS: Limits = Limits {
    open: Duration::from_secs(60),
    begin: Duration::from_secs(10),
    end: Duration::from_secs(30),
    poll: Duration::from_millis(500),
};

pub struct SiteTools {
    daemon: Arc<dyn AsksDaemon>,
    server: McpAdapterKind,
    limits: Limits,
    /// Held by a sign-in: they share one browser.
    signing_in: Mutex<()>,
}

/// The arguments of [`SIGN_IN`].
#[derive(Debug, PartialEq)]
struct SignInCall {
    site: String,
    url: Url,
    open: bool,
}

impl SiteTools {
    pub fn new(daemon: impl AsksDaemon, server: McpAdapterKind) -> Self {
        Self {
            daemon: Arc::new(daemon),
            server,
            limits: LIMITS,
            signing_in: Mutex::default(),
        }
    }

    pub fn has(name: &str) -> bool {
        matches!(name, LIST_SITES | SIGN_IN)
    }

    pub fn definitions() -> Vec<Value> {
        vec![
            json!({
                "name": LIST_SITES,
                "description": "List the sites where you may sign in with a passkey. Call it before you sign in \
                    somewhere, or when a sign-in was refused. It says what the rules allow, not where an account exists.",
                "inputSchema": { "type": "object", "additionalProperties": false },
                "annotations": { "readOnlyHint": true },
            }),
            json!({
                "name": SIGN_IN,
                "description": "Sign in at a site with a passkey, or learn why it failed. It opens the page in the \
                    browser and waits until the site asked for a passkey. If the site has a sign-in button, press it \
                    with the browser tools, then call this again with open = false for the result.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "site": { "type": "string", "maxLength": 253, "description": "The site's domain, such as example.com" },
                        "url": { "type": "string", "maxLength": MAX_URL_BYTES, "description": "Its sign-in page: https, on the site or a subdomain. Default: https://<site>/" },
                        "open": { "type": "boolean", "default": true, "description": "false: open nothing, only wait for the result of a sign-in that you started on the page after a call with open = true" },
                    },
                    "required": ["site"],
                    "additionalProperties": false,
                },
            }),
        ]
    }

    /// The text of the result of the tool `name`, or of its error.
    pub fn call(
        &self,
        name: &str,
        arguments: &Value,
        server: &dyn CallsServer,
    ) -> Result<String, String> {
        let answer = if name == SIGN_IN {
            parse_sign_in(arguments).and_then(|call| self.sign_in(&call, server))
        } else {
            self.list_sites(arguments)
        };
        answer
            .map(|answer| answer.to_string())
            .map_err(|error| serde_json::to_string(&error).unwrap_or_else(|_| "{}".to_string()))
    }

    fn list_sites(&self, arguments: &Value) -> Result<Value, ProtocolError> {
        if !arguments.is_null() && !arguments.as_object().is_some_and(|given| given.is_empty()) {
            return Err(bad_request(format!("{LIST_SITES} takes no arguments")));
        }
        match self.daemon.ask(PrincipalRequest::Sites)? {
            PrincipalResponse::Sites(list) => Ok(sites_answer(&list)),
            _ => Err(unexpected("Sites")),
        }
    }

    fn sign_in(&self, call: &SignInCall, server: &dyn CallsServer) -> Result<Value, ProtocolError> {
        let _one = match self.signing_in.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                return Err(ProtocolError::new(
                    ErrorCode::Busy,
                    "another sign-in of this browser is waiting; call again when it has ended",
                    RecommendedAction::RetryWithBackoff,
                ));
            }
        };
        let rp_id = || call.site.clone();
        if call.open {
            let refused = self.ask_state(PrincipalRequest::AwaitSignIn { rp_id: rp_id() })?;
            if refused.state != SignInState::NoRequest {
                return Ok(sign_in_answer(&call.site, refused.state, refused.reason));
            }
            let (tool, arguments) = match self.server {
                McpAdapterKind::Playwright => {
                    ("browser_navigate", json!({ "url": call.url.as_str() }))
                }
                // A page of its own: `navigate_page` would need the ID of one.
                McpAdapterKind::ChromeDevtools => ("new_page", json!({ "url": call.url.as_str() })),
            };
            if !server.call(tool, arguments, self.limits.open) {
                // The page may have asked for a passkey nevertheless.
                let status = self.ask_state(PrincipalRequest::SignInResult { rp_id: rp_id() })?;
                if status.state == SignInState::NoRequest {
                    let reason = Some("navigation_failed".to_string());
                    return Ok(sign_in_answer(&call.site, SignInState::Failed, reason));
                }
                return Ok(sign_in_answer(&call.site, status.state, status.reason));
            }
        }
        let start = Instant::now();
        loop {
            let status = self.ask_state(PrincipalRequest::SignInResult { rp_id: rp_id() })?;
            let limit = match status.state {
                SignInState::NoRequest => self.limits.begin,
                SignInState::InProgress | SignInState::WaitingForApproval => self.limits.end,
                SignInState::NotAwaited if !call.open => {
                    return Err(bad_request(format!(
                        "call {SIGN_IN} with open = true for this site first: only a sign-in after that counts"
                    )));
                }
                state => return Ok(sign_in_answer(&call.site, state, status.reason)),
            };
            if start.elapsed() >= limit {
                return Ok(sign_in_answer(&call.site, status.state, None));
            }
            std::thread::sleep(self.limits.poll);
        }
    }

    fn ask_state(&self, request: PrincipalRequest) -> Result<SignInStatus, ProtocolError> {
        match self.daemon.ask(request)? {
            PrincipalResponse::SignIn(status) => Ok(status),
            _ => Err(unexpected("SignIn")),
        }
    }
}

fn bad_request(message: impl Into<String>) -> ProtocolError {
    ProtocolError::new(
        ErrorCode::BadRequest,
        message,
        RecommendedAction::FixRequest,
    )
}

fn unexpected(request: &str) -> ProtocolError {
    ProtocolError::new(
        ErrorCode::Internal,
        format!("the daemon returned an unexpected {request} response"),
        RecommendedAction::Retry,
    )
}

fn parse_sign_in(arguments: &Value) -> Result<SignInCall, ProtocolError> {
    let given = arguments.as_object();
    let given = given.ok_or_else(|| bad_request("the arguments must be an object"))?;
    let known = |name: &String| matches!(name.as_str(), "site" | "url" | "open");
    if given.keys().any(|name| !known(name)) {
        return Err(bad_request(format!("{SIGN_IN} takes site, url and open")));
    }
    let site = given.get("site").and_then(Value::as_str);
    let site = site.ok_or_else(|| bad_request("site must be a domain, such as example.com"))?;
    let site = validate_rp_id(site).map_err(|e| bad_request(format!("invalid site: {e}")))?;
    let url = match given.get("url") {
        None => format!("https://{site}/"),
        Some(Value::String(url)) if url.len() <= MAX_URL_BYTES => url.clone(),
        Some(_) => return Err(bad_request("url must be a string of at most 4096 bytes")),
    };
    let url = Url::parse(&url).map_err(|_| bad_request("url is not a valid URL"))?;
    let host = url.host_str().unwrap_or_default();
    let on_site = host == site
        || host
            .strip_suffix(&site)
            .is_some_and(|sub| sub.ends_with('.'));
    if url.scheme() != "https" || !on_site {
        return Err(bad_request(
            "url must be an https URL on the site or one of its subdomains",
        ));
    }
    let open = match given.get("open") {
        None => true,
        Some(Value::Bool(open)) => *open,
        Some(_) => return Err(bad_request("open must be true or false")),
    };
    Ok(SignInCall { site, url, open })
}

/// `reason` is a name from the audit log.
fn sign_in_answer(site: &str, state: SignInState, reason: Option<String>) -> Value {
    let (state, message) = match state {
        SignInState::PasskeyUsed => (
            "passkey_used",
            "The passkey was used at the site. The site may still refuse the sign-in: look at the page (a snapshot) \
             to see whether you are signed in.",
        ),
        SignInState::PolicyDenied => (
            "policy_denied",
            "The rules or a person refused the sign-in. Do not try again: tell the user the site and the reason.",
        ),
        SignInState::Failed => (
            "failed",
            "The sign-in did not work. The reason says why. Look at the page (a snapshot) before you try again.",
        ),
        SignInState::WaitingForApproval => (
            "waiting_for_approval",
            "A person has to approve this sign-in. Tell them, leave the page open, and call this again with \
             open = false.",
        ),
        SignInState::InProgress => (
            "in_progress",
            "The sign-in goes on. Call this again with open = false.",
        ),
        SignInState::NoRequest | SignInState::NotAwaited => (
            "no_passkey_request",
            "The site did not ask for a passkey. You may be signed in already: look at the page (a snapshot). If not, \
             press its sign-in button with the browser tools and call this again with open = false.",
        ),
    };
    let mut answer = json!({ "site": site, "state": state, "message": message });
    if let Some(reason) = reason {
        answer["reason"] = json!(reason);
    }
    answer
}

fn sites_answer(list: &SiteList) -> Value {
    let others = match list.other_sites {
        SiteAccess::Allowed => {
            "You may sign in at every site except those in not_allowed. This does not say where you have a \
             passkey: a site without one fails."
        }
        SiteAccess::AsksAPerson => {
            "You may also sign in at every other site except those in not_allowed, if a person approves it. This \
             does not say where you have a passkey: a site without one fails."
        }
        SiteAccess::NotAllowed => {
            "You may sign in only at the sites listed in sites. This does not say where you have a passkey: a site \
             without one fails."
        }
    };
    let mut note = others.to_string();
    if list.more_exist {
        note += " More sites exist than are listed here: a site that is not listed may have a rule too.";
    }
    json!({
        "sites": list.sites,
        "not_allowed": list.not_allowed,
        "other_sites": list.other_sites,
        "more_exist": list.more_exist,
        "note": note,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use passless_core::agent::protocol::Site;

    use std::collections::VecDeque;

    type Answer = Result<PrincipalResponse, ProtocolError>;

    /// Answers from a script, whose last entry it repeats, and records the requests.
    #[derive(Clone)]
    struct Script(Arc<Mutex<(VecDeque<Answer>, Vec<String>)>>);

    impl Script {
        fn new(answers: impl IntoIterator<Item = Answer>) -> Self {
            Self(Arc::new(Mutex::new((
                answers.into_iter().collect(),
                Vec::new(),
            ))))
        }

        fn states(states: &[SignInState]) -> Self {
            Self::new(states.iter().map(|state| status(*state, None)))
        }

        fn asked(&self) -> Vec<String> {
            self.0.lock().unwrap().1.clone()
        }

        fn tools(&self, server: McpAdapterKind) -> SiteTools {
            let limits = Limits {
                open: Duration::ZERO,
                begin: Duration::from_millis(40),
                end: Duration::from_millis(80),
                poll: Duration::from_millis(5),
            };
            SiteTools {
                limits,
                ..SiteTools::new(self.clone(), server)
            }
        }
    }

    fn status(state: SignInState, reason: Option<&str>) -> Answer {
        Ok(PrincipalResponse::SignIn(SignInStatus {
            rp_id: "a.test".to_string(),
            state,
            reason: reason.map(ToOwned::to_owned),
        }))
    }

    impl AsksDaemon for Script {
        fn ask(&self, request: PrincipalRequest) -> Answer {
            assert!(is_allowed(&request));
            let mut script = self.0.lock().unwrap();
            script.1.push(match request {
                PrincipalRequest::AwaitSignIn { rp_id } => format!("await {rp_id}"),
                PrincipalRequest::SignInResult { rp_id } => format!("result {rp_id}"),
                _ => "sites".to_string(),
            });
            match script.0.len() {
                1 => script.0[0].clone(),
                _ => script.0.pop_front().unwrap(),
            }
        }
    }

    /// The MCP server: whether the page loads, and the calls it got.
    struct Server(bool, Mutex<Vec<(String, Value)>>);

    impl Server {
        fn new(loads: bool) -> Self {
            Self(loads, Mutex::default())
        }

        fn calls(&self) -> Vec<(String, Value)> {
            self.1.lock().unwrap().clone()
        }
    }

    impl CallsServer for Server {
        fn call(&self, tool: &str, arguments: Value, _timeout: Duration) -> bool {
            self.1.lock().unwrap().push((tool.to_string(), arguments));
            self.0
        }
    }

    fn sign_in(script: &Script, server: &Server, arguments: Value) -> Result<Value, String> {
        let tools = script.tools(McpAdapterKind::Playwright);
        let answer = tools.call(SIGN_IN, &arguments, server)?;
        Ok(serde_json::from_str(&answer).unwrap())
    }

    fn list(other_sites: SiteAccess, more_exist: bool) -> Value {
        let list = SiteList {
            sites: vec![Site {
                site: "a.test".to_string(),
                sign_in: SiteAccess::AsksAPerson,
            }],
            not_allowed: vec!["b.test".to_string()],
            other_sites,
            more_exist,
        };
        let tools = Script::new([Ok(PrincipalResponse::Sites(list))]);
        let tools = tools.tools(McpAdapterKind::Playwright);
        let answer = tools.call(LIST_SITES, &json!({}), &Server::new(true));
        serde_json::from_str(&answer.unwrap()).unwrap()
    }

    #[test]
    fn the_answer_says_plainly_what_holds_for_the_other_sites() {
        let answer = list(SiteAccess::Allowed, false);
        assert_eq!(
            answer["sites"],
            json!([{ "site": "a.test", "sign_in": "asks_a_person" }])
        );
        assert_eq!(answer["not_allowed"], json!(["b.test"]));
        assert_eq!(answer["other_sites"], "allowed");
        let note = |answer: &Value| answer["note"].as_str().unwrap().to_string();
        assert!(note(&answer).starts_with("You may sign in at every site except"));
        assert!(!note(&answer).contains("More sites exist"));

        let answer = list(SiteAccess::NotAllowed, true);
        assert!(note(&answer).starts_with("You may sign in only at the sites listed"));
        assert!(note(&answer).contains("More sites exist"));
        assert_eq!(answer["more_exist"], true);
        let answer = list(SiteAccess::AsksAPerson, false);
        assert!(note(&answer).contains("if a person approves it"));
    }

    #[test]
    fn a_refusal_and_wrong_arguments_are_errors() {
        let refused = ProtocolError::new(
            ErrorCode::Unauthorized,
            "no session",
            RecommendedAction::Abort,
        );
        let server = Server::new(true);
        let list = |answer: Answer, arguments| {
            let tools = Script::new([answer]).tools(McpAdapterKind::Playwright);
            tools.call(LIST_SITES, &arguments, &server).unwrap_err()
        };
        assert!(list(Err(refused.clone()), Value::Null).contains("no session"));
        let error = list(Err(refused), json!({ "profile": "other" }));
        assert!(error.contains("takes no arguments"), "{error}");
        assert!(list(Ok(PrincipalResponse::Pong), json!({})).contains("unexpected"));
    }

    #[test]
    fn it_opens_the_page_and_waits_for_the_daemons_result() {
        use SignInState::{InProgress, NoRequest, PasskeyUsed};
        for (server, tool) in [
            (McpAdapterKind::Playwright, "browser_navigate"),
            (McpAdapterKind::ChromeDevtools, "new_page"),
        ] {
            let states = [NoRequest, NoRequest, InProgress, PasskeyUsed];
            let script = Script::states(&states);
            let browser = Server::new(true);
            let url = "https://login.a.test/in?x=1";
            let arguments = json!({ "site": "A.test", "url": url });
            let answer = script.tools(server).call(SIGN_IN, &arguments, &browser);
            let answer: Value = serde_json::from_str(&answer.unwrap()).unwrap();
            assert_eq!(answer["state"], "passkey_used");
            assert_eq!(answer["site"], "a.test");
            let message = answer["message"].as_str().unwrap();
            assert!(message.contains("may still refuse"), "{message}");
            assert_eq!(browser.calls(), [(tool.to_string(), json!({ "url": url }))]);
            let result = "result a.test";
            assert_eq!(script.asked(), ["await a.test", result, result, result]);
        }
    }

    #[test]
    fn a_site_that_is_refused_is_not_opened() {
        let denied = status(SignInState::PolicyDenied, Some("action_not_allowed"));
        let server = Server::new(true);
        let answer = sign_in(&Script::new([denied]), &server, json!({ "site": "a.test" }));
        let answer = answer.unwrap();
        assert_eq!(answer["state"], "policy_denied");
        assert_eq!(answer["reason"], "action_not_allowed");
        assert!(server.calls().is_empty());
    }

    #[test]
    fn a_page_that_does_not_load_or_does_not_ask_is_told() {
        use SignInState::{NoRequest, PasskeyUsed, WaitingForApproval};
        let state = |script: &Script, loads| {
            let server = Server::new(loads);
            let answer = sign_in(script, &server, json!({ "site": "a.test" })).unwrap();
            (answer["state"].clone(), answer["reason"].clone())
        };
        let nothing = Script::states(&[NoRequest]);
        assert_eq!(
            state(&nothing, false),
            (json!("failed"), json!("navigation_failed"))
        );
        assert_eq!(
            state(&nothing, true),
            (json!("no_passkey_request"), Value::Null)
        );
        // The page never finished to load, but asked for a passkey.
        let used = Script::states(&[NoRequest, PasskeyUsed]);
        assert_eq!(state(&used, false).0, "passkey_used");
        let waiting = Script::states(&[NoRequest, WaitingForApproval]);
        assert_eq!(state(&waiting, true).0, "waiting_for_approval");
    }

    #[test]
    fn without_open_it_waits_for_a_sign_in_after_an_earlier_call() {
        let arguments = json!({ "site": "a.test", "open": false });
        let server = Server::new(true);
        let script = Script::states(&[SignInState::PasskeyUsed]);
        let answer = sign_in(&script, &server, arguments.clone()).unwrap();
        assert_eq!(answer["state"], "passkey_used");
        assert_eq!(script.asked(), ["result a.test"]);
        let script = Script::states(&[SignInState::NotAwaited]);
        let error = sign_in(&script, &server, arguments).unwrap_err();
        assert!(error.contains("open = true"), "{error}");
        assert!(server.calls().is_empty());
    }

    #[test]
    fn it_opens_only_https_pages_of_the_site() {
        let url = |site: &str, url: &str| {
            let call = parse_sign_in(&json!({ "site": site, "url": url }));
            call.map(|call| call.url.to_string()).map_err(|e| e.message)
        };
        for good in [
            "https://a.test/",
            "https://a.test:8443/x",
            "https://b.c.a.test/",
        ] {
            assert_eq!(url("a.test", good).as_deref(), Ok(good));
        }
        for bad in [
            "http://a.test/",
            "https://b.test/",
            "https://xa.test/",
            "https://a.test.b.test/",
            "https://a.test@b.test/",
            "https://test/",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "a.test",
            "",
        ] {
            assert!(url("a.test", bad).is_err(), "{bad}");
        }
        let default = parse_sign_in(&json!({ "site": "A.test" })).unwrap();
        assert_eq!(default.url.as_str(), "https://a.test/");
        assert!(default.open);
        let long = format!("https://a.test/{}", "x".repeat(MAX_URL_BYTES));
        for bad in [
            Value::Null,
            json!({}),
            json!({ "site": 1 }),
            json!({ "site": "*" }),
            json!({ "site": "a.test/x" }),
            json!({ "site": "a.test", "url": long }),
            json!({ "site": "a.test", "url": 1 }),
            json!({ "site": "a.test", "open": "no" }),
            json!({ "site": "a.test", "profile": "other" }),
        ] {
            assert!(parse_sign_in(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn two_sign_ins_do_not_run_at_once() {
        let script = Script::states(&[SignInState::NoRequest]);
        let tools = script.tools(McpAdapterKind::Playwright);
        let _other = tools.signing_in.lock().unwrap();
        let error = tools
            .call(SIGN_IN, &json!({ "site": "a.test" }), &Server::new(true))
            .unwrap_err();
        assert!(error.contains("busy"), "{error}");
        assert!(script.asked().is_empty());
    }
}
