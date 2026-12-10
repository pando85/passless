//! Where a tool call may send the browser: `http` and `https` URLs whose host is not the gateway
//! machine itself. A navigation to `127.0.0.1`, `localhost` or a link-local address would let a
//! remote agent reach services that listen on the browser's host only, the browser's own
//! debugging endpoint among them.
//!
//! The check covers the URL the client sends. It cannot see redirects (a public page that
//! redirects to `http://127.0.0.1`) nor DNS names that resolve to a loopback address; the
//! browser policy of the deployment is the control for those.

use std::net::{Ipv4Addr, Ipv6Addr};

use url::{Host, ParseError, Url};

/// Why a navigation URL is refused. The text is shown to the client; it never repeats the URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlRefusal {
    NotAString,
    Invalid,
    Scheme,
    LocalHost,
}

impl UrlRefusal {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::NotAString => "the URL must be a string",
            Self::Invalid => "the URL is not valid",
            Self::Scheme => "only http and https URLs are allowed",
            Self::LocalHost => {
                "loopback, link-local and unspecified addresses and localhost are not allowed"
            }
        }
    }
}

/// Check a navigation URL as given to a tool.
///
/// Every reading the browser side could make of the text must pass: the URL as parsed by a
/// WHATWG URL parser (what the browser does with an absolute URL), and, when the text does not
/// start with `scheme://`, the text with `https://` in front of it (Playwright MCP adds `http://`
/// or `https://` to such URLs; the host, and so the verdict, is the same for both).
pub fn check_url(raw: &str) -> Result<(), UrlRefusal> {
    // What a URL parser ignores: leading and trailing C0 controls and spaces, and every tab or
    // newline.
    let text: String = raw
        .trim_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let mut readings = 0;
    if !has_scheme_prefix(&text) {
        // Without a scheme the host comes first: any reading that parses must be allowed.
        if let Ok(url) = Url::parse(&format!("https://{text}")) {
            check_parsed(&url)?;
            readings += 1;
        }
    }
    match Url::parse(&text) {
        Ok(url) => {
            check_parsed(&url)?;
            readings += 1;
        }
        Err(ParseError::RelativeUrlWithoutBase) => {}
        Err(_) => return Err(UrlRefusal::Invalid),
    }
    if readings == 0 {
        return Err(UrlRefusal::Invalid);
    }
    Ok(())
}

/// Playwright MCP's test for a URL that already has a scheme: `scheme://`, or one of the
/// schemes without an authority.
fn has_scheme_prefix(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if ["about:", "data:", "blob:", "javascript:"]
        .iter()
        .any(|scheme| lower.starts_with(scheme))
    {
        return true;
    }
    let Some((scheme, _)) = text.split_once("://") else {
        return false;
    };
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
}

fn check_parsed(url: &Url) -> Result<(), UrlRefusal> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(UrlRefusal::Scheme);
    }
    match url.host() {
        None => Err(UrlRefusal::Invalid),
        Some(Host::Domain(domain)) => {
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            if domain == "localhost" || domain.ends_with(".localhost") || domain.is_empty() {
                Err(UrlRefusal::LocalHost)
            } else {
                Ok(())
            }
        }
        Some(Host::Ipv4(ip)) if is_local_v4(ip) => Err(UrlRefusal::LocalHost),
        Some(Host::Ipv6(ip)) if is_local_v6(ip) => Err(UrlRefusal::LocalHost),
        Some(_) => Ok(()),
    }
}

/// `127.0.0.0/8`, `0.0.0.0/8` and `169.254.0.0/16`.
fn is_local_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.octets()[0] == 0 || ip.is_link_local()
}

/// `::1`, `::`, `fe80::/10`, and IPv4-mapped or IPv4-compatible forms of a local IPv4 address.
fn is_local_v6(ip: Ipv6Addr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || (ip.segments()[0] & 0xffc0) == 0xfe80
        || ip.to_ipv4().is_some_and(is_local_v4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_public_http_urls() {
        for url in [
            "https://rp-a.test/login",
            "http://example.com:8080/a?b#c",
            "HTTPS://EXAMPLE.COM",
            "example.com",
            "rp-a.test/login",
            "https://user:pass@example.com/",
            "http://10.0.0.1/",
            "http://192.168.1.1/",
            "http://8.8.8.8/",
            "http://[2001:db8::1]/",
            "http://localhost.example.com/",
            "http://mylocalhost/",
            "  https://example.com  ",
        ] {
            assert_eq!(check_url(url), Ok(()), "{url}");
        }
    }

    #[test]
    fn refuses_local_hosts_in_every_spelling() {
        for url in [
            "http://127.0.0.1/",
            "http://127.1/",
            "http://127.0.0.1:9222/json/version",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0x7f.0.0.1/",
            "http://0177.0.0.1/",
            "http://127.255.255.254/",
            "http://0.0.0.0/",
            "http://0/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "http://[0:0:0:0:0:0:0:1]/",
            "http://[::]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:7f00:1]/",
            "http://[::127.0.0.1]/",
            "http://[fe80::1]/",
            "http://localhost/",
            "http://LOCALHOST:3000/",
            "http://localhost./",
            "http://localhost../",
            "http://app.localhost/",
            "http://a.b.LocalHost./",
            "http://user:pass@127.0.0.1/",
            "http://example.com@127.0.0.1/",
            "https://127.0.0.1.",
            "http:\\\\127.0.0.1\\",
            "http:/127.0.0.1/",
            "http:127.0.0.1",
            "\thttp://127.0.0.1",
            "http://127.0.\n0.1/",
            "localhost",
            "localhost:8080",
            "localhost:8080/x",
            "127.0.0.1",
            "127.0.0.1:9222",
            "[::1]:80",
            "0.0.0.0:80",
            "app.localhost",
            "user@localhost",
            "http://%6c%6f%63%61%6c%68%6f%73%74/",
            "http://ｌｏｃａｌｈｏｓｔ/",
        ] {
            assert_eq!(check_url(url), Err(UrlRefusal::LocalHost), "{url}");
        }
    }

    #[test]
    fn refuses_other_schemes_and_invalid_urls() {
        for url in [
            "file:///etc/passwd",
            "FILE:///etc/passwd",
            "chrome://settings",
            "chrome-extension://abc/x.html",
            "devtools://devtools/bundled/inspector.html",
            "view-source:https://example.com",
            "about:blank",
            "data:text/html,<p>x</p>",
            "javascript:alert(1)",
            "blob:https://example.com/x",
            "ftp://example.com/",
            "ws://example.com/",
            "ws://127.0.0.1:9222/devtools/browser/x",
            "mailto:a@example.com",
            // A host with a port looks like a scheme to a URL parser.
            "example.com:443/x",
        ] {
            assert_eq!(check_url(url), Err(UrlRefusal::Scheme), "{url}");
        }
        for url in ["", "   ", "http://", "https://[::1", "http://a b/"] {
            assert!(check_url(url).is_err(), "{url}");
        }
    }
}
