//! The cookies a managed browser would send to a page, for `passless_scrape` (ADR 0015 "Session
//! delegation and Firecrawl"): which sites they may be read for, and which cookies those are.
//!
//! The wrapper asks a port-mode browser itself (`commands/firecrawl.rs`); a pipe-mode browser is
//! asked by the daemon (`PrincipalRequest::BrowserCookies`).

use std::collections::HashSet;

use passless_core::agent::config::{AgentConfig, FirecrawlConfig, RuleAction};
use passless_core::agent::{BrowserCookie, rule_for_host};

use serde_json::{Value, json};
use url::{Host, Url};

/// The `https` page of a named site that `raw` names, without its fragment, and its host in lower
/// case. Nothing else has cookies that may be passed on.
pub fn page_with_session(raw: &str) -> Result<(Url, String), String> {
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
    Ok((url, host))
}

/// The host of a web address for the audit: of any that was asked for, also one that is refused.
pub fn host_for_audit(raw: &str) -> Option<String> {
    let url = Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    // Longer than a name can be.
    url.host_str()
        .filter(|host| host.len() <= 253)
        .map(str::to_ascii_lowercase)
}

/// Whether `profile` may have pages of `host` read with its session.
pub fn authorize<'a>(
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
/// top-level navigation. Partitioned cookies belong to an embedded use of the site and are left
/// out.
fn cookies_for(all: &[Value], url: &Url, host: &str) -> Vec<BrowserCookie> {
    let text = |cookie: &Value, field: &str| {
        cookie
            .get(field)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let mut matching: Vec<((usize, usize, bool), BrowserCookie)> = all
        .iter()
        .filter(|cookie| cookie.get("partitionKey").is_none_or(Value::is_null))
        .filter(|cookie| domain_matches(&text(cookie, "domain").to_ascii_lowercase(), host))
        .filter(|cookie| path_matches(&text(cookie, "path"), url.path()))
        .map(|cookie| {
            let domain = text(cookie, "domain");
            let own = domain.trim_start_matches('.').len();
            (
                (text(cookie, "path").len(), own, !domain.starts_with('.')),
                BrowserCookie {
                    name: text(cookie, "name"),
                    value: text(cookie, "value"),
                },
            )
        })
        .filter(|(_, BrowserCookie { name, value })| {
            !name.contains(|c: char| c.is_control() || c == ';')
                && !value.contains(|c: char| c.is_control() || c == ';')
        })
        .collect();
    // Longer paths first, as a browser sends them. For equal ones it goes by age, which CDP does not
    // tell: the host's own cookie comes before one of a parent domain.
    matching.sort_by_key(|(specific, _)| std::cmp::Reverse(*specific));
    // Firecrawl puts them in a browser again, all with the same path: of two with one name it would
    // keep the last, and sites read the first.
    let mut names = HashSet::new();
    matching.retain(|(_, cookie)| names.insert(cookie.name.clone()));
    matching.into_iter().map(|(_, cookie)| cookie).collect()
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

/// The managed browser's cookies for `url`, from one browser context; empty when it has no session
/// there. `call` sends one CDP command on the browser's root session and returns its result.
pub fn browser_cookies(
    call: &mut dyn FnMut(&'static str, Value) -> Result<Value, String>,
    url: &Url,
    host: &str,
) -> Result<Vec<BrowserCookie>, String> {
    let contexts = call("Target.getBrowserContexts", json!({}))?;
    let targets = call("Target.getTargets", json!({}))?;
    for context in contexts_to_try(&targets, &contexts, host) {
        let params = match context {
            Some(id) => json!({ "browserContextId": id }),
            None => json!({}),
        };
        // A context may close meanwhile.
        let Ok(reply) = call("Storage.getCookies", params) else {
            continue;
        };
        let all = reply["cookies"].as_array().map_or(&[][..], Vec::as_slice);
        let cookies = cookies_for(all, url, host);
        if !cookies.is_empty() {
            return Ok(cookies);
        }
    }
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cookie(name: &str, value: &str, domain: &str, path: &str) -> Value {
        json!({ "name": name, "value": value, "domain": domain, "path": path })
    }

    fn header(all: &[Value], url: &str) -> Option<String> {
        let (url, host) = page_with_session(url).unwrap();
        let cookies: Vec<String> = cookies_for(all, &url, &host)
            .into_iter()
            .map(|cookie| format!("{}={}", cookie.name, cookie.value))
            .collect();
        (!cookies.is_empty()).then(|| cookies.join("; "))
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
        assert_eq!(header(&all, "https://evil.test/").as_deref(), None);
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
    fn the_first_context_with_a_session_answers() {
        let mut asked = Vec::new();
        let mut call = |method: &'static str, params: Value| match method {
            "Target.getBrowserContexts" => Ok(json!({ "browserContextIds": ["A", "B"] })),
            "Target.getTargets" => Ok(json!({ "targetInfos": [] })),
            "Storage.getCookies" => {
                asked.push(params["browserContextId"].as_str().map(str::to_string));
                match params["browserContextId"].as_str() {
                    // A context that closed meanwhile is skipped.
                    Some("A") => Err("closed".to_string()),
                    Some("B") => Ok(json!({ "cookies": [
                        cookie("sid", "1", "example.com", "/"),
                        cookie("other", "2", "other.test", "/"),
                    ]})),
                    _ => Ok(json!({ "cookies": [] })),
                }
            }
            _ => Err("unexpected".to_string()),
        };
        let (url, host) = page_with_session("https://example.com/").unwrap();
        let cookies = browser_cookies(&mut call, &url, &host).unwrap();
        assert_eq!(cookies.len(), 1);
        assert_eq!(
            (cookies[0].name.as_str(), cookies[0].value.as_str()),
            ("sid", "1")
        );
        // Its value is not printed.
        assert!(!format!("{cookies:?}").contains("value: \"1\""));
        assert_eq!(asked, [Some("A".to_string()), Some("B".to_string())]);
    }
}
