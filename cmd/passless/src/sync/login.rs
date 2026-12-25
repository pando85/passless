//! The login at the OIDC provider: authorization code with PKCE and a redirect to this machine
//! (RFC 8252), and the tokens that follow from it.

use super::client::{Http, HttpAnswer, HttpRequest, error_name, plain};
use super::files::{Endpoints, Secret, Token};

use crate::util::constant_time_eq;

use passless_core::config::SyncConfig;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use log::warn;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

/// How long a login page is waited for.
pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(600);
/// So many wrong requests end the wait: somebody guesses.
const MAX_WRONG_REQUESTS: usize = 20;
const MAX_REQUEST_LEN: usize = 16 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(2);
const ACCEPT_POLL: Duration = Duration::from_millis(100);
/// An access token is not used in its last seconds.
const LIFETIME_MARGIN: u64 = 30;

const PAGE: &str = "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>passless</title>\
    <p>passless has the answer of the login page. You can close this page.</p></html>";

pub fn random() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

/// Ask the provider where it answers.
pub fn discover(http: &Http, issuer: &str) -> Result<Endpoints, String> {
    #[derive(Deserialize)]
    struct Discovery {
        issuer: String,
        #[serde(flatten)]
        endpoints: Endpoints,
    }
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let answer = http
        .send(HttpRequest {
            method: "GET",
            url: &url,
            token: None,
            body: None,
        })
        .map_err(|e| format!("{url}: {e}"))?;
    if answer.status != 200 {
        return Err(format!("{url} answered {}", answer.status));
    }
    let found: Discovery = serde_json::from_slice(&answer.body)
        .map_err(|_| format!("{url} does not describe a login provider"))?;
    if found.issuer != issuer {
        let found = plain(&found.issuer);
        return Err(format!("{url} is for the issuer '{found}'"));
    }
    let endpoints = found.endpoints;
    let named = [&endpoints.authorization, &endpoints.token];
    let optional = [&endpoints.revocation, &endpoints.userinfo];
    for endpoint in named.into_iter().chain(optional.into_iter().flatten()) {
        if !SyncConfig::is_safe_url(endpoint) {
            let endpoint = plain(endpoint);
            return Err(format!("{url} names '{endpoint}', which is not https"));
        }
    }
    Ok(endpoints)
}

/// One login page.
pub struct Attempt {
    listener: TcpListener,
    redirect_uri: String,
    state: String,
    verifier: Zeroizing<String>,
    issuer: String,
    client_id: String,
    /// The user whose browser may answer.
    pub(super) uid: u32,
    pub url: String,
}

pub struct Code(Zeroizing<String>);

impl Attempt {
    pub fn new(
        endpoints: &Endpoints,
        issuer: &str,
        client_id: &str,
        scopes: &[String],
    ) -> Result<Self, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0));
        let listener = listener.map_err(|e| format!("cannot wait for the login page: {e}"))?;
        let port = listener
            .set_nonblocking(true)
            .and_then(|()| listener.local_addr())
            .map_err(|e| format!("cannot wait for the login page: {e}"))?
            .port();
        let redirect_uri = format!("http://127.0.0.1:{port}/callback");
        let (state, verifier) = (random(), Zeroizing::new(random()));
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut url = Url::parse(&endpoints.authorization).map_err(|e| e.to_string())?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", client_id)
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("scope", &scopes.join(" "))
            .append_pair("state", &state)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        Ok(Self {
            listener,
            redirect_uri,
            state,
            verifier,
            issuer: issuer.to_string(),
            client_id: client_id.to_string(),
            uid: nix::unistd::getuid().as_raw(),
            url: url.into(),
        })
    }

    /// Wait until the browser comes back. `None`: until `end` or `is_over`, it did not.
    ///
    /// Other users of this computer can see the address of the page, and log in there with their own
    /// account. The passkeys would go to them, so their browsers are refused.
    pub fn wait(&self, end: Instant, is_over: impl Fn() -> bool) -> Result<Option<Code>, String> {
        let (mut wrong, mut told) = (0, false);
        while Instant::now() < end && !is_over() {
            let mut stream = match self.listener.accept() {
                Ok((stream, _)) => stream,
                // Also `WouldBlock`.
                Err(_) => {
                    std::thread::sleep(ACCEPT_POLL);
                    continue;
                }
            };
            if owner(&stream) != Some(self.uid) {
                // Not counted, and not even read: they could end or hold up the wait otherwise.
                if !std::mem::replace(&mut told, true) {
                    warn!("Sync: a program of another user came to the login page's address");
                }
                continue;
            }
            let result = read_request(&mut stream).and_then(|query| self.code(&query));
            let (status, page) = match &result {
                Some(_) => ("200 OK", PAGE),
                None => ("400 Bad Request", ""),
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n\
                 Content-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\
                 Content-Security-Policy: default-src 'none'\r\nConnection: close\r\n\r\n{page}",
                page.len(),
            );
            if let Some(answer) = result {
                return answer.map(Some);
            }
            wrong += 1;
            if wrong == MAX_WRONG_REQUESTS {
                return Err("too many wrong requests instead of the login".to_string());
            }
        }
        Ok(None)
    }

    /// The code from the address that a browser elsewhere ended at. Only the user sees the address of the
    /// page then, and types this one, so nobody else can bring in another login.
    pub fn code_from(&self, address: &str) -> Result<Code, String> {
        address
            .trim()
            .strip_prefix(&self.redirect_uri)
            .and_then(|rest| rest.strip_prefix('?'))
            .and_then(|query| self.code(query))
            .unwrap_or_else(|| Err("this is not the address of this login".to_string()))
    }

    /// `None` if the query does not belong to this attempt. Then it says nothing about it.
    fn code(&self, query: &str) -> Option<Result<Code, String>> {
        let one = |name: &str| {
            let mut values = url::form_urlencoded::parse(query.as_bytes())
                .filter(|(key, _)| key == name)
                .map(|(_, value)| value.into_owned());
            let value = values.next();
            values.next().is_none().then_some(value)
        };
        let state = one("state")??;
        let same = constant_time_eq(state.as_bytes(), self.state.as_bytes());
        // Another provider's answer (RFC 9207).
        if !same || one("iss")?.is_some_and(|issuer| issuer != self.issuer) {
            return None;
        }
        if let Some(error) = one("error")? {
            let error = error_name(&error);
            return Some(Err(format!("the login provider refused it: {error}")));
        }
        one("code")?.map(|code| Ok(Code(Zeroizing::new(code))))
    }

    /// The tokens for `code`.
    pub fn redeem(
        &self,
        http: &Http,
        endpoints: &Endpoints,
        code: &Code,
    ) -> Result<Tokens, TokenError> {
        let form = [
            ("grant_type", "authorization_code"),
            ("code", &code.0),
            ("redirect_uri", &self.redirect_uri),
            ("client_id", &self.client_id),
            ("code_verifier", &self.verifier),
        ];
        request_token(http, &endpoints.token, &form)
    }
}

/// The user of the program at the other end of `stream`, which is on this computer.
fn owner(stream: &TcpStream) -> Option<u32> {
    let (SocketAddr::V4(there), SocketAddr::V4(here)) =
        (stream.peer_addr().ok()?, stream.local_addr().ok()?)
    else {
        return None;
    };
    // A program can reach this address through a socket for IPv6 too.
    ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .filter_map(|table| std::fs::read_to_string(table).ok())
        .find_map(|table| owner_in(&table, there, here))
}

/// The user of the socket from `from` to `to` in a table of the kernel.
pub(super) fn owner_in(table: &str, from: SocketAddrV4, to: SocketAddrV4) -> Option<u32> {
    // The kernel prints each four bytes as a number of this machine.
    let word = |bytes| format!("{:08X}", u32::from_ne_bytes(bytes));
    let mapped = [[0; 4], [0; 4], [0, 0, 255, 255]].map(word).concat();
    let is = |field: &str, address: SocketAddrV4| {
        let address = format!("{}:{:04X}", word(address.ip().octets()), address.port());
        field.strip_prefix(&mapped).unwrap_or(field) == address
    };
    table.lines().find_map(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        let is_it = is(fields.get(1)?, from) && is(fields.get(2)?, to);
        // A socket that its program has closed has no inode, and is listed as one of root.
        let is_open = fields.get(9).is_some_and(|inode| *inode != "0");
        (is_it && is_open)
            .then(|| fields.get(7)?.parse().ok())
            .flatten()
    })
}

/// The query of `GET /callback` for this listener.
fn read_request(stream: &mut TcpStream) -> Option<String> {
    let host = format!("127.0.0.1:{}", stream.local_addr().ok()?.port());
    stream.set_nonblocking(false).ok()?;
    let end = Instant::now() + READ_TIMEOUT;
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let left = end.checked_duration_since(Instant::now())?;
        stream
            .set_read_timeout(Some(left.max(Duration::from_millis(1))))
            .ok()?;
        stream.set_write_timeout(Some(READ_TIMEOUT)).ok()?;
        let mut part = [0; 2048];
        let count = stream.read(&mut part).ok().filter(|count| *count > 0)?;
        request.extend_from_slice(&part[..count]);
        if request.len() > MAX_REQUEST_LEN {
            return None;
        }
    }
    let request = String::from_utf8(request).ok()?;
    let mut lines = request.split("\r\n");
    let query = lines
        .next()?
        .strip_prefix("GET /callback?")?
        .split_once(' ')?
        .0
        .to_string();
    let mut hosts = lines.filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("host").then(|| value.trim())
    });
    // A page of a site whose name was turned to this machine sends its own.
    (hosts.next() == Some(&host) && hosts.next().is_none()).then_some(query)
}

/// What the provider gives for a code or an older token.
pub struct Tokens {
    pub access: Secret,
    /// How long the access token is used.
    pub lifetime: Duration,
    /// The one to use from now on, if the provider gave one.
    pub refresh: Option<Secret>,
    /// The ID token, if the scopes ask for one.
    id: Option<Secret>,
}

impl Tokens {
    /// How the provider calls the account, for the user to recognize it. Nothing else depends on it, so no
    /// signature is checked.
    pub fn account(&self, http: &Http, endpoints: &Endpoints) -> Option<String> {
        let claims = |token: &Secret| {
            let claims = token.as_str().split('.').nth(1)?;
            account_in(&URL_SAFE_NO_PAD.decode(claims).ok()?)
        };
        let ask = || {
            let answer = http.send(HttpRequest {
                method: "GET",
                url: endpoints.userinfo.as_deref()?,
                token: Some(&self.access),
                body: None,
            });
            account_in(&answer.ok().filter(|answer| answer.status == 200)?.body)
        };
        self.id
            .as_ref()
            .and_then(claims)
            .or_else(|| claims(&self.access))
            .or_else(ask)
    }

    /// The login to keep. Without a refresh token it would end within hours, or minutes.
    pub fn new_login(self) -> Result<Token, String> {
        let refresh = self.refresh.ok_or(
            "the login provider gave no refresh token, so the login would end soon. Add \
             \"offline_access\" to `scopes` in [sync], or allow refresh tokens for this client at the \
             provider",
        )?;
        let login = random();
        Ok(Token { login, refresh })
    }
}

/// The names of an account in the claims about it (OpenID Connect Core, section 5.1).
pub(super) fn account_in(claims: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Claims {
        preferred_username: Option<String>,
        name: Option<String>,
        email: Option<String>,
    }
    let claims: Claims = serde_json::from_slice(claims).ok()?;
    let mut names = Vec::new();
    for name in [claims.preferred_username, claims.name, claims.email] {
        let is_shown = |c: &char| c.is_alphanumeric() || c.is_ascii_graphic() || *c == ' ';
        let name: String = name
            .iter()
            .flat_map(|n| n.chars().filter(is_shown))
            .take(100)
            .collect();
        if !name.is_empty() && !names.contains(&name) {
            names.push(name);
        }
    }
    (!names.is_empty()).then(|| names.join(", "))
}

#[derive(Debug)]
pub enum TokenError {
    /// The login is over: only the user can start another.
    Lost(String),
    /// The provider does not take this client.
    Refused(String),
    /// No answer from the provider itself, or it says that another try can work.
    Unavailable(String, Option<Duration>),
}

impl std::fmt::Display for TokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Lost(why) | Self::Refused(why) => write!(f, "the provider refuses it: {why}"),
            Self::Unavailable(why, _) => f.write_str(why),
        }
    }
}

pub fn refresh(
    http: &Http,
    endpoints: &Endpoints,
    client_id: &str,
    token: &Secret,
) -> Result<Tokens, TokenError> {
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", token.as_str()),
        ("client_id", client_id),
    ];
    request_token(http, &endpoints.token, &form)
}

/// End the login (RFC 7009), as far as the provider can.
pub fn revoke(
    http: &Http,
    endpoints: &Endpoints,
    client_id: &str,
    token: &Secret,
) -> Result<(), String> {
    let url = endpoints.revocation.as_ref().ok_or("it has no way to")?;
    let form = [("token", token.as_str()), ("client_id", client_id)];
    let answer = post_form(http, url, &form)?;
    match answer.status {
        200 => Ok(()),
        status => Err(format!("it answered {status}")),
    }
}

fn post_form(http: &Http, url: &str, form: &[(&str, &str)]) -> Result<HttpAnswer, String> {
    // Growing would leave copies of the token behind.
    let body = String::with_capacity(16 * 1024);
    let body = url::form_urlencoded::Serializer::new(body)
        .extend_pairs(form)
        .finish();
    let body = Zeroizing::new(body);
    http.send(HttpRequest {
        method: "POST",
        url,
        token: None,
        body: Some(("application/x-www-form-urlencoded", &body)),
    })
}

fn request_token(http: &Http, url: &str, form: &[(&str, &str)]) -> Result<Tokens, TokenError> {
    #[derive(Deserialize)]
    struct Granted {
        access_token: Secret,
        expires_in: Option<u64>,
        refresh_token: Option<Secret>,
        id_token: Option<Secret>,
    }
    #[derive(Deserialize)]
    struct Refusal {
        error: String,
    }
    let answer = post_form(http, url, form).map_err(|e| TokenError::Unavailable(e, None))?;
    let unavailable = || {
        let why = format!("the login provider answered {}", answer.status);
        TokenError::Unavailable(why, answer.retry_after)
    };
    if answer.status == 200 {
        let granted: Granted = serde_json::from_slice(&answer.body).map_err(|_| unavailable())?;
        let lifetime = granted.expires_in.unwrap_or(300).min(24 * 3600);
        return Ok(Tokens {
            access: granted.access_token,
            lifetime: Duration::from_secs(lifetime.saturating_sub(LIFETIME_MARGIN)),
            refresh: granted.refresh_token,
            id: granted.id_token,
        });
    }
    if !(400..=499).contains(&answer.status) || answer.status == 429 {
        return Err(unavailable());
    }
    // Something in between, for example the login page of a hotel, does not answer like this.
    let refusal: Refusal = serde_json::from_slice(&answer.body).map_err(|_| unavailable())?;
    Err(match refusal.error.as_str() {
        "invalid_grant" | "login_required" | "interaction_required"
            if matches!(answer.status, 400 | 401) =>
        {
            TokenError::Lost(refusal.error)
        }
        "temporarily_unavailable" | "server_error" | "slow_down" => unavailable(),
        error => TokenError::Refused(error_name(error).to_string()),
    })
}
