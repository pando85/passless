//! `passless_scrape`: read a page as Markdown through Firecrawl, signed in as the managed browser
//! is (ADR 0015 "Session delegation and Firecrawl").
//!
//! The wrapper reads the cookies the browser would send to the URL, and passes them to the
//! Firecrawl REST API of `[agents.firecrawl]` with the request. The agent names a URL and gets
//! text: no cookie appears in a result, an error or a log. Only `https` pages of the listed sites,
//! at which the profile may sign in, can be read.
//!
//! The tool exists where the wrapper already holds the browser's CDP endpoint (port mode), so it
//! gives the process that runs it no new authority. Behind the MCP gateway the agent has no CDP,
//! and this is the only thing it can do with a session.

use super::mcp_relay::ScrapeTool;
use super::playwright_mcp::load_agent_config;

use std::collections::HashSet;
use std::net::TcpStream;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use passless_core::agent::config::{AgentConfig, FirecrawlConfig, RuleAction};
use passless_core::agent::rule_for_host;

use serde_json::{Value, json};
use tungstenite::{Message, WebSocket};
use url::{Host, Url};
use zeroize::Zeroizing;

/// The tool the relay adds when `[agents.firecrawl]` is configured.
pub const SCRAPE_TOOL_NAME: &str = "passless_scrape";
/// The longest Markdown returned, in characters.
const MAX_MARKDOWN_CHARS: usize = 200_000;
/// The largest Firecrawl response read.
const MAX_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;
/// The largest `Cookie` header sent; servers refuse more.
const MAX_COOKIE_HEADER_BYTES: usize = 32 * 1024;
/// How long reading the cookies from the browser may take.
const CDP_TIMEOUT: Duration = Duration::from_secs(5);
/// Added to the scrape's own time limit before the connection is given up.
const HTTP_MARGIN: Duration = Duration::from_secs(10);
/// Cookie values shorter than this are not looked for in results: they would match ordinary text.
const MIN_REDACTED_CHARS: usize = 8;

/// The tool as `tools/list` shows it.
pub fn scrape_tool_definition() -> Value {
    json!({
        "name": SCRAPE_TOOL_NAME,
        "description": "Read a page as clean Markdown, signed in with this browser's session. Use \
    it instead of a snapshot to read content behind a login: articles, listings, reports. Sign in \
    first with the browser tools (navigate to the site and use its passkey sign-in); the session \
    is then used for you and never shown. It only reads: to click or type, use the browser tools. \
    If the text is a sign-in page, the session has expired or the site does not keep it in \
    cookies: sign in again, or read the page with the browser.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": { "type": "string", "description": "The https URL of the page" },
                "only_main_content": { "type": "boolean", "default": true, "description": "Leave out navigation, headers and footers" }
            },
            "required": ["url"],
            "additionalProperties": false
        },
        "annotations": { "readOnlyHint": true, "openWorldHint": true }
    })
}

#[derive(Debug, PartialEq)]
struct ScrapeCall {
    url: Url,
    host: String,
    only_main_content: bool,
}

fn parse_arguments(arguments: &Value) -> Result<ScrapeCall, String> {
    let object = arguments
        .as_object()
        .ok_or("url is required: the https URL of the page")?;
    if let Some(unknown) = object
        .keys()
        .find(|key| !["url", "only_main_content"].contains(&key.as_str()))
    {
        return Err(format!(
            "unknown argument '{}' (the arguments are url and only_main_content)",
            unknown.chars().take(40).collect::<String>()
        ));
    }
    let raw = object
        .get("url")
        .and_then(Value::as_str)
        .ok_or("url is required: the https URL of the page")?;
    let mut url = Url::parse(raw).map_err(|_| "url is not a valid URL")?;
    if url.scheme() != "https" {
        return Err("url must start with https://".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("url must not contain a user name or password".to_string());
    }
    let host = match url.host() {
        Some(Host::Domain(name)) => name.to_ascii_lowercase(),
        _ => return Err("url must name a site by its domain".to_string()),
    };
    url.set_fragment(None);
    let only_main_content = match object.get("only_main_content") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(value)) => *value,
        Some(_) => return Err("only_main_content must be true or false".to_string()),
    };
    Ok(ScrapeCall {
        url,
        host,
        only_main_content,
    })
}

/// Whether `profile` may have pages of `host` read with its session.
fn authorize<'a>(
    config: &'a AgentConfig,
    profile: &str,
    host: &str,
) -> Result<&'a FirecrawlConfig, String> {
    let firecrawl = config
        .firecrawl
        .as_ref()
        .ok_or("Firecrawl is not configured any more ([agents.firecrawl])")?;
    if !firecrawl.covers(host) {
        return Err(format!(
            "{host} is not in the operator's list of sites whose session may be sent to \
             Firecrawl. Read the page with the browser tools, or ask the operator to add the site \
             to `sites` in [agents.firecrawl]."
        ));
    }
    let may_sign_in = config
        .get_profile(profile)
        .and_then(|profile| rule_for_host(&profile.rules, host))
        .is_some_and(|rule| rule.authenticate != RuleAction::Deny);
    if !may_sign_in {
        return Err(format!(
            "the profile's rules do not let it sign in at {host}, so its session cannot be used"
        ));
    }
    Ok(firecrawl)
}

// ---------------------------------------------------------------------------------------------
// Cookies.
// ---------------------------------------------------------------------------------------------

/// The `Cookie` header for a URL, and the values in it.
struct Cookies {
    header: Zeroizing<String>,
    values: Vec<Zeroizing<String>>,
}

impl Cookies {
    /// `text` without any cookie value.
    fn redact(&self, text: &str) -> String {
        self.values
            .iter()
            .filter(|value| value.len() >= MIN_REDACTED_CHARS)
            .fold(text.to_string(), |text, value| {
                text.replace(value.as_str(), "[redacted]")
            })
    }
}

/// RFC 6265 section 5.1.3. Chromium writes a leading dot for a cookie that covers subdomains.
fn domain_matches(cookie_domain: &str, host: &str) -> bool {
    match cookie_domain.strip_prefix('.') {
        Some(domain) => {
            host == domain
                || host
                    .strip_suffix(domain)
                    .is_some_and(|rest| rest.ends_with('.'))
        }
        None => host == cookie_domain,
    }
}

/// RFC 6265 section 5.1.4.
fn path_matches(cookie_path: &str, path: &str) -> bool {
    path == cookie_path
        || path
            .strip_prefix(cookie_path)
            .is_some_and(|rest| cookie_path.ends_with('/') || rest.starts_with('/'))
}

/// The cookies among `all` (CDP `Network.Cookie` objects) the browser would send to `url` as a
/// top-level navigation; `None` when there are none. Partitioned cookies belong to an embedded
/// use of the site and are left out.
fn cookies_for(all: &[Value], url: &Url) -> Option<Cookies> {
    let host = url.host_str()?.to_ascii_lowercase();
    let text = |cookie: &Value, field: &str| {
        cookie
            .get(field)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let mut matching: Vec<(_, String, Zeroizing<String>)> = all
        .iter()
        .filter(|cookie| cookie.get("partitionKey").is_none_or(Value::is_null))
        .filter(|cookie| domain_matches(&text(cookie, "domain").to_ascii_lowercase(), &host))
        .filter(|cookie| path_matches(&text(cookie, "path"), url.path()))
        .map(|cookie| {
            let domain = text(cookie, "domain");
            let own = domain.trim_start_matches('.').len();
            (
                (text(cookie, "path").len(), own, !domain.starts_with('.')),
                text(cookie, "name"),
                Zeroizing::new(text(cookie, "value")),
            )
        })
        .filter(|(_, name, value)| {
            !name.contains(|c: char| c.is_control() || c == ';')
                && !value.contains(|c: char| c.is_control() || c == ';')
        })
        .collect();
    if matching.is_empty() {
        return None;
    }
    // Longer paths first, as a browser sends them. For equal ones it goes by age, which CDP does not
    // tell: the host's own cookie comes before one of a parent domain.
    matching.sort_by_key(|(specific, _, _)| std::cmp::Reverse(*specific));
    // Firecrawl puts them in a browser again, all with the same path: of two with one name it would
    // keep the last, and sites read the first.
    let mut names = HashSet::new();
    matching.retain(|(_, name, _)| names.insert(name.clone()));
    let mut header = Zeroizing::new(String::new());
    for (_, name, value) in &matching {
        if !header.is_empty() {
            header.push_str("; ");
        }
        if !name.is_empty() {
            header.push_str(name);
            header.push('=');
        }
        header.push_str(value);
    }
    Some(Cookies {
        header,
        values: matching.into_iter().map(|(_, _, value)| value).collect(),
    })
}

/// A CDP connection of the wrapper's own, next to the MCP server's.
struct Cdp {
    socket: WebSocket<TcpStream>,
    next_id: u64,
    deadline: Instant,
}

impl Cdp {
    fn connect(endpoint: &str) -> Result<Self, String> {
        let failed = |e: String| format!("cannot reach the managed browser: {e}");
        let url = Url::parse(endpoint).map_err(|e| failed(e.to_string()))?;
        let (host, port) = match (url.scheme(), url.host(), url.port()) {
            ("ws", Some(Host::Ipv4(ip)), Some(port)) if ip.is_loopback() => (ip, port),
            _ => return Err(failed("unexpected endpoint".to_string())),
        };
        let stream = TcpStream::connect_timeout(&(host, port).into(), CDP_TIMEOUT)
            .map_err(|e| failed(e.to_string()))?;
        stream
            .set_read_timeout(Some(CDP_TIMEOUT))
            .and_then(|()| stream.set_write_timeout(Some(CDP_TIMEOUT)))
            .map_err(|e| failed(e.to_string()))?;
        let (socket, _) =
            tungstenite::client(endpoint, stream).map_err(|_| failed("handshake".to_string()))?;
        Ok(Self {
            socket,
            next_id: 0,
            deadline: Instant::now() + CDP_TIMEOUT,
        })
    }

    /// Errors never carry the browser's message, which may hold cookies.
    fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let failed = || format!("the managed browser did not answer {method}");
        self.next_id += 1;
        let id = self.next_id;
        let request = json!({ "id": id, "method": method, "params": params }).to_string();
        self.socket
            .send(Message::text(request))
            .map_err(|_| failed())?;
        while Instant::now() < self.deadline {
            let Message::Text(text) = self.socket.read().map_err(|_| failed())? else {
                continue;
            };
            let Ok(mut reply) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            if reply.get("id").and_then(Value::as_u64) == Some(id) {
                return reply.get_mut("result").map(Value::take).ok_or_else(failed);
            }
        }
        Err(failed())
    }
}

/// The browser contexts in the order their cookies are tried: those with a page open on `host`,
/// then the others, the default context (`None`) last.
fn contexts_to_try(targets: &Value, contexts: &Value, host: &str) -> Vec<Option<String>> {
    let known: Vec<String> = contexts["browserContextIds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|id| id.as_str().map(str::to_string))
        .collect();
    let on_host = targets["targetInfos"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|target| target["type"] == "page")
        .filter(|target| {
            target["url"]
                .as_str()
                .and_then(|url| Url::parse(url).ok())
                .is_some_and(|url| url.host_str() == Some(host))
        })
        .map(|target| {
            target["browserContextId"]
                .as_str()
                .filter(|id| known.iter().any(|known| known == id))
                .map(str::to_string)
        });
    let mut order: Vec<Option<String>> = Vec::new();
    for context in on_host.chain(known.iter().cloned().map(Some)).chain([None]) {
        if !order.contains(&context) {
            order.push(context);
        }
    }
    order
}

/// The managed browser's cookies for `url`, from one browser context.
fn browser_cookies(endpoint: &str, url: &Url, host: &str) -> Result<Option<Cookies>, String> {
    let mut cdp = Cdp::connect(endpoint)?;
    let contexts = cdp.call("Target.getBrowserContexts", json!({}))?;
    let targets = cdp.call("Target.getTargets", json!({}))?;
    for context in contexts_to_try(&targets, &contexts, host) {
        let params = match context {
            Some(id) => json!({ "browserContextId": id }),
            None => json!({}),
        };
        // A context may close meanwhile.
        let Ok(reply) = cdp.call("Storage.getCookies", params) else {
            continue;
        };
        let all = reply["cookies"].as_array().map_or(&[][..], Vec::as_slice);
        if let Some(cookies) = cookies_for(all, url) {
            return Ok(Some(cookies));
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------------------------
// Firecrawl.
// ---------------------------------------------------------------------------------------------

fn request_body(call: &ScrapeCall, cookies: &Cookies, timeout: u64) -> Zeroizing<String> {
    Zeroizing::new(
        json!({
            "url": call.url.as_str(),
            "formats": ["markdown"],
            "onlyMainContent": call.only_main_content,
            "headers": { "Cookie": cookies.header.as_str() },
            "timeout": timeout * 1000,
            // A private page must not be kept: a server that cannot promise it refuses.
            "zeroDataRetention": true,
        })
        .to_string(),
    )
}

/// The Firecrawl server's API key, when it wants one.
const API_KEY_ENV: &str = "PASSLESS_FIRECRAWL_API_KEY";

static API_KEY: OnceLock<Zeroizing<String>> = OnceLock::new();

/// Move the API key out of the environment: the MCP server and the browser must not inherit it.
///
/// # Safety
/// No other thread may be running: call it first in `main`.
pub unsafe fn take_env_api_key() {
    // SAFETY: the caller's contract is the same.
    let key = unsafe { crate::storage::envelope::take_env_secret(API_KEY_ENV) };
    if let Some(key) = key.filter(|key| !key.trim().is_empty()) {
        let _ = API_KEY.set(Zeroizing::new(key.trim().to_string()));
    }
}

/// `POST <url>/v2/scrape`: the status and the JSON answer.
fn post(config: &FirecrawlConfig, body: &str) -> Result<(u16, Value), String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(config.timeout) + HTTP_MARGIN))
        .http_status_as_error(false)
        // The request carries the session: it goes to the configured server only.
        .max_redirects(0)
        .proxy(None)
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .into();
    let mut request = agent
        .post(format!("{}/v2/scrape", config.url.trim_end_matches('/')))
        .header("Content-Type", "application/json");
    if let Some(key) = API_KEY.get() {
        request = request.header("Authorization", format!("Bearer {}", key.as_str()));
    }
    let mut response = request
        .send(body)
        .map_err(|e| format!("cannot reach Firecrawl: {e}"))?;
    let status = response.status().as_u16();
    let text = response
        .body_mut()
        .with_config()
        .limit(MAX_RESPONSE_BYTES)
        .read_to_string()
        .map_err(|e| format!("cannot read Firecrawl's answer: {e}"))?;
    let answer = serde_json::from_str(&text)
        .map_err(|_| format!("Firecrawl answered {status} without JSON; check `url`"))?;
    Ok((status, answer))
}

/// The tool's text for a Firecrawl answer: a short header, then the Markdown.
fn render(call: &ScrapeCall, status: u16, answer: &Value) -> Result<String, String> {
    if answer["success"] != true {
        let error: String = answer["error"]
            .as_str()
            .unwrap_or("no reason given")
            .chars()
            .take(500)
            .collect();
        return Err(match status {
            401 | 403 => {
                format!("Firecrawl refused the request ({status}): {error} Check {API_KEY_ENV}.")
            }
            _ => format!("Firecrawl could not read the page ({status}): {error}"),
        });
    }
    let data = &answer["data"];
    let metadata = &data["metadata"];
    let markdown = data["markdown"].as_str().unwrap_or_default();
    let final_url = metadata["url"].as_str().unwrap_or(call.url.as_str());
    let mut out = format!("URL: {final_url}\n");
    if let Some(title) = metadata["title"].as_str() {
        out.push_str(&format!("Title: {}\n", title.replace(['\n', '\r'], " ")));
    }
    if let Some(page_status) = metadata["statusCode"].as_u64() {
        out.push_str(&format!("Status: {page_status}\n"));
        if matches!(page_status, 401 | 403) {
            out.push_str("Note: the site refused the session; sign in again with the browser.\n");
        }
    }
    let left_site = Url::parse(final_url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
        .is_some_and(|host| host != call.host);
    if left_site {
        out.push_str(
            "Note: the site redirected to another host, which may not know the session: ask for \
             that URL instead, or sign in again.\n",
        );
    }
    out.push('\n');
    match markdown.char_indices().nth(MAX_MARKDOWN_CHARS) {
        Some((end, _)) => {
            out.push_str(&markdown[..end]);
            out.push_str("\n\n[cut: the page is longer]");
        }
        None if markdown.trim().is_empty() => out.push_str(
            "[no text: the page may need JavaScript that this Firecrawl does not run; read it \
             with the browser]",
        ),
        None => out.push_str(markdown),
    }
    Ok(out)
}

/// [`ScrapeTool`] over a managed browser.
pub struct SignedInScrape {
    profile: String,
    /// The browser's CDP endpoint, starting the browser if needed.
    endpoint: Box<dyn Fn() -> Result<String, String> + Send + Sync>,
}

impl SignedInScrape {
    /// The tool, when `[agents.firecrawl]` is configured. The section is read again on every call,
    /// so a change of `sites` needs no restart of the MCP server.
    pub fn configured(
        profile: &str,
        endpoint: impl Fn() -> Result<String, String> + Send + Sync + 'static,
    ) -> Option<Self> {
        load_agent_config()?.firecrawl?;
        Some(Self {
            profile: profile.to_string(),
            endpoint: Box::new(endpoint),
        })
    }
}

impl ScrapeTool for SignedInScrape {
    fn scrape(&self, arguments: &Value) -> Result<String, String> {
        let call = parse_arguments(arguments)?;
        let config = load_agent_config().ok_or("the passless configuration cannot be read")?;
        let firecrawl = authorize(&config, &self.profile, &call.host)?;
        firecrawl.validate().map_err(|e| e.to_string())?;
        let endpoint = (self.endpoint)()?;
        let host = &call.host;
        let cookies = browser_cookies(&endpoint, &call.url, host)?.ok_or_else(|| {
            format!(
                "this browser has no session at {host}. Navigate there and sign in with its \
                 passkey sign-in first, then call this tool again."
            )
        })?;
        if cookies.header.len() > MAX_COOKIE_HEADER_BYTES {
            return Err(format!(
                "{host} keeps too many cookies to pass on; read the page with the browser tools"
            ));
        }
        eprintln!(
            "passless: profile '{}': reading a page of {host} through Firecrawl with the \
             browser's session",
            self.profile
        );
        let body = request_body(&call, &cookies, firecrawl.timeout);
        post(firecrawl, &body)
            .and_then(|(status, answer)| render(&call, status, &answer))
            .map(|text| cookies.redact(&text))
            .map_err(|error| cookies.redact(&error))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(url: &str) -> ScrapeCall {
        parse_arguments(&json!({ "url": url })).unwrap()
    }

    fn cookie(name: &str, value: &str, domain: &str, path: &str) -> Value {
        json!({ "name": name, "value": value, "domain": domain, "path": path })
    }

    fn header(all: &[Value], url: &str) -> Option<String> {
        cookies_for(all, &Url::parse(url).unwrap()).map(|cookies| cookies.header.to_string())
    }

    #[test]
    fn arguments_name_an_https_page_of_a_domain() {
        let ok = call("https://App.Example.com/a?b=c#frag");
        assert_eq!(ok.url.as_str(), "https://app.example.com/a?b=c");
        assert_eq!(ok.host, "app.example.com");
        assert!(ok.only_main_content);
        for bad in [
            json!(null),
            json!({}),
            json!({ "url": 1 }),
            json!({ "url": "example.com" }),
            json!({ "url": "http://example.com/" }),
            json!({ "url": "https://10.0.0.1/" }),
            json!({ "url": "https://[::1]/" }),
            json!({ "url": "https://user@example.com/" }),
            json!({ "url": "https://example.com/", "only_main_content": "no" }),
            json!({ "url": "https://example.com/", "headers": { "Cookie": "x" } }),
        ] {
            assert!(parse_arguments(&bad).is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn of_two_cookies_with_one_name_the_most_specific_is_sent() {
        let all = [
            cookie("sid", "parent", ".example.com", "/"),
            cookie("other", "x", "app.example.com", "/"),
            cookie("sid", "page", "app.example.com", "/admin"),
        ];
        assert_eq!(
            header(&all, "https://app.example.com/admin/users").as_deref(),
            Some("sid=page; other=x")
        );
    }

    #[test]
    fn with_equal_paths_the_hosts_own_cookie_wins_in_any_order() {
        let mut all = [
            cookie("sid", "parent", ".example.com", "/"),
            cookie("sid", "subdomains", ".app.example.com", "/"),
            cookie("sid", "own", "app.example.com", "/"),
        ];
        for _ in 0..all.len() {
            all.rotate_left(1);
            assert_eq!(
                header(&all, "https://app.example.com/").as_deref(),
                Some("sid=own")
            );
        }
        assert_eq!(
            header(&all[..], "https://www.app.example.com/").as_deref(),
            Some("sid=subdomains")
        );
    }

    #[test]
    fn a_site_needs_the_list_and_a_rule() {
        let config: AgentConfig = toml::from_str(
            r#"
            [firecrawl]
            url = "http://firecrawl:3002"
            sites = ["example.com", "denied.example", "unruled.example"]
            [profiles.p]
            mode = "same-user"
            principal_user = "u"
            max_session_ttl = 60
            max_operations = 1
            [[profiles.p.rules]]
            rp_id = "example.com"
            authenticate = "allow"
            [[profiles.p.rules]]
            rp_id = "denied.example"
            [[profiles.p.rules]]
            rp_id = "unlisted.example"
            authenticate = "allow"
            "#,
        )
        .unwrap();
        assert!(authorize(&config, "p", "example.com").is_ok());
        assert!(authorize(&config, "p", "app.example.com").is_ok());
        for host in [
            "denied.example",
            "unruled.example",
            "unlisted.example",
            "notexample.com",
            "example.com.evil.test",
        ] {
            assert!(authorize(&config, "p", host).is_err(), "allowed {host}");
        }
        assert!(authorize(&config, "other", "example.com").is_err());
    }

    #[test]
    fn only_the_cookies_the_browser_would_send_are_taken() {
        let all = [
            cookie("host", "1", "app.example.com", "/"),
            cookie("parent", "2", ".example.com", "/"),
            cookie("deep", "3", "app.example.com", "/a/b"),
            cookie("sibling", "x", "www.example.com", "/"),
            cookie("hostonly", "x", "example.com", "/"),
            cookie("lookalike", "x", ".ample.com", "/"),
            cookie("path", "x", "app.example.com", "/admin"),
            json!({ "name": "part", "value": "x", "domain": "app.example.com", "path": "/",
                    "partitionKey": { "topLevelSite": "https://other.test" } }),
            cookie("inject", "x\r\nHost: evil", "app.example.com", "/"),
        ];
        assert_eq!(
            header(&all, "https://app.example.com/a/b/c").as_deref(),
            Some("deep=3; host=1; parent=2")
        );
        assert_eq!(
            header(&all, "https://app.example.com/a/bc").as_deref(),
            Some("host=1; parent=2")
        );
        assert_eq!(header(&all, "https://evil.test/"), None);
    }

    #[test]
    fn the_context_with_the_site_open_comes_first() {
        let targets = json!({ "targetInfos": [
            { "type": "page", "url": "https://other.test/", "browserContextId": "A" },
            { "type": "page", "url": "https://example.com/x", "browserContextId": "B" },
            { "type": "page", "url": "https://example.com/y", "browserContextId": "default-id" },
        ]});
        let contexts = json!({ "browserContextIds": ["A", "B"] });
        assert_eq!(
            contexts_to_try(&targets, &contexts, "example.com"),
            [Some("B".to_string()), None, Some("A".to_string())]
        );
        assert_eq!(
            contexts_to_try(&json!({}), &json!({}), "example.com"),
            [None]
        );
    }

    #[test]
    fn results_are_readable_and_never_show_a_cookie() {
        let call = call("https://example.com/private");
        let all = [cookie("sid", "secret-session", "example.com", "/")];
        let cookies = cookies_for(&all, &call.url).unwrap();
        let body: Value = serde_json::from_str(&request_body(&call, &cookies, 60)).unwrap();
        assert_eq!(body["headers"]["Cookie"], "sid=secret-session");
        assert_eq!(body["zeroDataRetention"], true);
        assert_eq!(body["timeout"], 60_000);

        let ok = json!({ "success": true, "data": { "markdown": "# Hi secret-session",
            "metadata": { "url": "https://example.com/private", "title": "T", "statusCode": 200 } } });
        assert_eq!(
            cookies.redact(&render(&call, 200, &ok).unwrap()),
            "URL: https://example.com/private\nTitle: T\nStatus: 200\n\n# Hi [redacted]"
        );
        let moved = json!({ "success": true, "data": { "markdown": "Sign in",
            "metadata": { "url": "https://login.example.com/", "statusCode": 200 } } });
        assert!(render(&call, 200, &moved).unwrap().contains("redirected"));
        let empty = json!({ "success": true, "data": { "markdown": "" } });
        assert!(render(&call, 200, &empty).unwrap().contains("no text"));
        let refused = json!({ "success": false, "error": "bad secret-session" });
        let error = cookies.redact(&render(&call, 400, &refused).unwrap_err());
        assert!(
            error.contains("400") && !error.contains("secret-session"),
            "{error}"
        );
        let long = json!({ "success": true,
            "data": { "markdown": "é".repeat(MAX_MARKDOWN_CHARS + 1) } });
        assert!(render(&call, 200, &long).unwrap().ends_with("longer]"));
    }
}
