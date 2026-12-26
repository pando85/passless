//! Where a tool call may send the browser: `http` and `https` URLs whose host is neither the gateway
//! machine itself nor on a private network. A navigation to `127.0.0.1`, `localhost` or a link-local
//! address would let a remote agent reach services that listen on the browser's host only, the
//! browser's own debugging endpoint among them; a private address, the services of the network or
//! cluster the browser runs in. `allow_private` opens the private ones an operator names.
//!
//! The check covers the URL the client sends, and the addresses its host name resolves to. It cannot
//! see redirects (a public page that redirects to `http://10.0.0.1`), requests a page makes itself,
//! nor a name that resolves differently for the browser; the browser policy and the network policy of
//! the deployment are the control for those.

use crate::lookup::{self, Family, LookupError};
use crate::share::{Full, Limits};

use std::net::IpAddr;
use std::time::Duration;

use passless_core::addresses::{AddressRules, Refused};
use url::{Host, ParseError, Url};

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(6);
/// The questions at once to the resolver. Each keeps a thread, and other requests need some too.
pub const LOOKUPS: Limits = Limits {
    all: 128,
    per_user: 16,
};

/// Why a navigation URL is refused. The text is shown to the client; it never repeats the URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlRefusal {
    NotAString,
    Invalid,
    Scheme,
    LocalHost,
    Private,
    LookupTimeout,
    /// The site has addresses, but it is not known whether it has some of this kind too.
    NoAnswer(Family),
    /// Too many are being looked up, of this user or in all.
    LookupLimit,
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
            Self::Private => {
                "the site is on a private or blocked network (the operator can list it in `allow_private`)"
            }
            Self::LookupTimeout => "the address of the site could not be checked in time",
            Self::NoAnswer(Family::V4) => {
                "there was no answer whether the site has IPv4 addresses, which must be checked too"
            }
            Self::NoAnswer(Family::V6) => {
                "there was no answer whether the site has IPv6 addresses, which must be checked too"
            }
            Self::LookupLimit => {
                "too many sites are being looked up at the moment; try again in a few seconds"
            }
        }
    }

    /// As audited.
    pub fn outcome(&self) -> &'static str {
        match self {
            Self::LookupLimit => "lookup_limit",
            _ => "url_refused",
        }
    }
}

impl From<Refused> for UrlRefusal {
    fn from(refused: Refused) -> Self {
        match refused {
            Refused::Local => Self::LocalHost,
            Refused::Private => Self::Private,
        }
    }
}

/// Check a navigation URL as given to a tool.
///
/// Every reading the browser side could make of the text must pass: the URL as parsed by a
/// WHATWG URL parser (what the browser does with an absolute URL), and, when the text does not
/// start with `scheme://`, the text with `https://` in front of it (Playwright MCP adds `http://`
/// or `https://` to such URLs; the host, and so the verdict, is the same for both).
///
/// Returns the host names whose addresses are still to be checked with [`check_name`].
pub fn check_url(raw: &str, rules: &AddressRules) -> Result<Vec<String>, UrlRefusal> {
    // What a URL parser ignores: leading and trailing C0 controls and spaces, and every tab or
    // newline.
    let text: String = raw
        .trim_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let mut readings = 0;
    let mut names = Vec::new();
    if !has_scheme_prefix(&text) {
        // Without a scheme the host comes first: any reading that parses must be allowed.
        if let Ok(url) = Url::parse(&format!("https://{text}")) {
            names.extend(check_parsed(&url, rules)?);
            readings += 1;
        }
    }
    match Url::parse(&text) {
        Ok(url) => {
            names.extend(check_parsed(&url, rules)?);
            readings += 1;
        }
        Err(ParseError::RelativeUrlWithoutBase) => {}
        Err(_) => return Err(UrlRefusal::Invalid),
    }
    if readings == 0 {
        return Err(UrlRefusal::Invalid);
    }
    names.dedup();
    Ok(names)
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

fn check_parsed(url: &Url, rules: &AddressRules) -> Result<Option<String>, UrlRefusal> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(UrlRefusal::Scheme);
    }
    match url.host() {
        None => Err(UrlRefusal::Invalid),
        Some(Host::Domain(domain)) => {
            let domain = domain.to_ascii_lowercase();
            let host = domain.trim_end_matches('.');
            if host == "localhost" || host.ends_with(".localhost") || host.is_empty() {
                Err(UrlRefusal::LocalHost)
            } else {
                // With its final dot, which keeps the resolver from trying its search domains: the
                // browser would look up another name than the one checked.
                Ok(Some(domain))
            }
        }
        Some(Host::Ipv4(ip)) => check_address(ip.into(), rules).map(|()| None),
        Some(Host::Ipv6(ip)) => check_address(ip.into(), rules).map(|()| None),
    }
}

fn check_address(ip: IpAddr, rules: &AddressRules) -> Result<(), UrlRefusal> {
    Ok(rules.check(ip, None)?)
}

/// Resolve a host name that [`check_url`] returned and check its addresses. One refused address is
/// enough: the browser may use any of them.
///
/// A name that does not resolve passes: the browser cannot open it either, or reaches it through a
/// proxy that resolves it. One without an answer in time is refused, also if the resolver gave up, as it
/// may still resolve for the browser, which looks it up again: a DNS server that changes its answer in
/// between gets past this. If it has addresses of one kind, IPv4 or IPv6, there must be an answer about the
/// other kind too.
///
/// Each question to the resolver takes a `place` (see [`LOOKUPS`]).
pub async fn check_name<P: Send + 'static>(
    name: &str,
    rules: &AddressRules,
    place: impl Fn() -> Result<P, Full>,
) -> Result<(), UrlRefusal> {
    let answer = lookup::all_addresses(name, LOOKUP_TIMEOUT, place).await;
    check_answer(name, answer, rules)
}

fn check_answer(
    name: &str,
    answer: Result<Vec<IpAddr>, LookupError>,
    rules: &AddressRules,
) -> Result<(), UrlRefusal> {
    match answer {
        Ok(addresses) => check_resolved(name, addresses.into_iter(), rules),
        Err(LookupError::Answer(_)) => Ok(()),
        Err(LookupError::Late) => Err(UrlRefusal::LookupTimeout),
        Err(LookupError::Without(family)) => Err(UrlRefusal::NoAnswer(family)),
        Err(LookupError::Full) => Err(UrlRefusal::LookupLimit),
    }
}

fn check_resolved(
    name: &str,
    addresses: impl Iterator<Item = IpAddr>,
    rules: &AddressRules,
) -> Result<(), UrlRefusal> {
    for ip in addresses {
        rules.check(ip, Some(name))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_url(url: &str) -> Result<(), UrlRefusal> {
        super::check_url(url, &AddressRules::default()).map(|_| ())
    }

    fn allow(sites: &[&str]) -> AddressRules {
        AddressRules::new(
            sites.iter().map(|site| site.parse().unwrap()).collect(),
            vec![],
        )
    }

    #[test]
    fn refuses_private_addresses_in_every_spelling() {
        for url in [
            "http://10.0.0.1/",
            "http://10.1/",
            "http://167772161/",
            "10.96.0.1:443",
            "http://172.16.0.1/",
            "http://172.31.255.255/",
            "http://192.168.1.1/",
            "http://100.64.0.1/",
            "http://100.127.255.255/",
            "http://[fc00::1]/",
            "http://[fd12:3456::1]/",
            "http://[::ffff:10.0.0.1]/",
            "http://[::10.0.0.1]/",
            "http://[64:ff9b::10.0.0.1]/",
            "http://192.0.0.8/",
            "http://198.18.0.1/",
            "http://198.19.255.255/",
            "http://224.0.0.1/",
            "http://240.10.0.1/",
            "http://255.255.255.255/",
            "http://[fec0::1]/",
            "http://[ff02::1]/",
            "http://[2002:a00:1::]/",
            "http://[64:ff9b:1::a00:1]/",
        ] {
            assert_eq!(check_url(url), Err(UrlRefusal::Private), "{url}");
        }
        assert_eq!(
            check_url("http://[64:ff9b::127.0.0.1]/"),
            Err(UrlRefusal::LocalHost)
        );
        for url in [
            "http://172.15.0.1/",
            "http://172.32.0.1/",
            "http://100.63.0.1/",
            "http://100.128.0.1/",
            "http://[64:ff9b::8.8.8.8]/",
            "http://[2002:808:808::]/",
            "http://192.0.1.1/",
            "http://198.17.0.1/",
            "http://198.20.0.1/",
            "http://223.255.255.255/",
        ] {
            assert_eq!(check_url(url), Ok(()), "{url}");
        }
    }

    #[test]
    fn refuses_the_platform_addresses_of_clouds() {
        for url in [
            // Azure
            "http://168.63.129.16/?comp=versions",
            "http://2822734096/",
            "http://[::ffff:168.63.129.16]/",
            "http://[64:ff9b::168.63.129.16]/",
            "http://[2002:a83f:8110::]/",
            // Alibaba Cloud
            "http://100.100.100.200/",
            // AWS, Google Cloud and Oracle Cloud over IPv6
            "http://[fd00:ec2::254]/",
            "http://[fd20:ce::254]/",
            "http://[fd00:c1::a9fe:a9fe]/",
        ] {
            assert_eq!(check_url(url), Err(UrlRefusal::Private), "{url}");
        }
        for url in [
            "http://169.254.169.254/",
            "http://[::ffff:169.254.169.254]/",
            "http://[64:ff9b::169.254.169.254]/",
            "http://[2002:a9fe:a9fe::]/",
        ] {
            assert_eq!(check_url(url), Err(UrlRefusal::LocalHost), "{url}");
        }
        for url in ["http://168.63.129.15/", "http://168.63.129.17/"] {
            assert_eq!(check_url(url), Ok(()), "{url}");
        }
    }

    #[test]
    fn allow_private_opens_what_it_lists_and_never_the_host_itself() {
        let sites = allow(&["10.1.0.0/16", "fd00::5", "wiki.corp.example", "127.0.0.0/8"]);
        let check = |url| super::check_url(url, &sites);
        assert_eq!(check("http://10.1.2.3/"), Ok(vec![]));
        assert_eq!(check("http://[fd00::5]/"), Ok(vec![]));
        assert_eq!(check("http://10.2.0.1/"), Err(UrlRefusal::Private));
        assert_eq!(check("http://127.0.0.1/"), Err(UrlRefusal::LocalHost));

        let resolved =
            |name, ip: &str| check_resolved(name, [ip.parse().unwrap()].into_iter(), &sites);
        assert_eq!(resolved("wiki.corp.example", "10.9.9.9"), Ok(()));
        assert_eq!(resolved("a.wiki.corp.example", "10.9.9.9"), Ok(()));
        assert_eq!(resolved("wiki.corp.example.", "10.9.9.9"), Ok(()));
        assert_eq!(
            resolved("other.example", "10.1.2.3"),
            Ok(()),
            "a listed network"
        );
        assert_eq!(
            resolved("other.example", "10.9.9.9"),
            Err(UrlRefusal::Private)
        );
        assert_eq!(
            resolved("evilwiki.corp.example", "10.9.9.9"),
            Err(UrlRefusal::Private)
        );
        assert_eq!(
            resolved("wiki.corp.example", "127.0.0.1"),
            Err(UrlRefusal::LocalHost)
        );
    }

    #[test]
    fn every_address_of_a_name_is_checked() {
        let addresses = ["8.8.8.8", "10.0.0.1"].map(|ip| ip.parse().unwrap());
        assert_eq!(
            check_resolved("a.example", addresses.into_iter(), &AddressRules::default()),
            Err(UrlRefusal::Private)
        );
    }

    #[test]
    fn returns_the_names_to_resolve() {
        let names = |url| super::check_url(url, &AddressRules::default()).unwrap();
        assert_eq!(names("https://Example.COM./x"), ["example.com."]);
        assert_eq!(names("example.com/x"), ["example.com"]);
        assert!(names("http://8.8.8.8/").is_empty());
    }

    #[test]
    fn allows_public_http_urls() {
        for url in [
            "https://rp-a.test/login",
            "http://example.com:8080/a?b#c",
            "HTTPS://EXAMPLE.COM",
            "example.com",
            "rp-a.test/login",
            "https://user:pass@example.com/",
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

    #[test]
    fn a_name_without_an_answer_is_refused() {
        let answer = |answer| check_answer("a.example", answer, &AddressRules::default());
        assert_eq!(
            answer(Err(LookupError::Late)),
            Err(UrlRefusal::LookupTimeout)
        );
        let half = answer(Err(LookupError::Without(Family::V6)));
        assert_eq!(half, Err(UrlRefusal::NoAnswer(Family::V6)));
        let full = Err(LookupError::Full);
        assert_eq!(answer(full), Err(UrlRefusal::LookupLimit));
        let no_such_name = LookupError::Answer(std::io::Error::other("no such name"));
        assert_eq!(answer(Err(no_such_name)), Ok(()));
        assert_eq!(answer(Ok(vec!["1.1.1.1".parse().unwrap()])), Ok(()));
        let private = vec!["1.1.1.1".parse().unwrap(), "10.0.0.1".parse().unwrap()];
        assert_eq!(answer(Ok(private)), Err(UrlRefusal::Private));
    }
}
