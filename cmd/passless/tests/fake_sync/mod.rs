//! A login provider and a server for the sync of passkeys, on one local port. The server opens what it
//! gets, as a daemon does.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use passless_core::sync::seal::{Binding, ServerKey};
use passless_core::sync::{Passkey, PasskeyList, PutBody, decode_id, decode_sealed};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const STORE: &str = "profile:alice";

pub struct State {
    /// `METHOD /path` of each request.
    pub log: Vec<String>,
    /// The forms that the token endpoint got.
    pub forms: Vec<BTreeMap<String, String>>,
    /// By ID: the site, and whether it came through the sync.
    pub copies: BTreeMap<String, (String, bool)>,
    pub refresh_tokens: BTreeSet<String>,
    pub access_tokens: BTreeSet<String>,
    pub gives_refresh_token: bool,
    /// What the provider tells about the account.
    pub account: Value,
    pub store: String,
    pub key: ServerKey,
    pub counter: String,
    pub authorization_endpoint: String,
    pub issuer: String,
    /// Added to the time of the server.
    pub clock: i64,
    /// Answers for paths that begin like this: status, more headers, body.
    pub answers: BTreeMap<String, (u16, String, String)>,
    /// Paths that begin like this get no answer.
    pub hangs: Option<String>,
    challenge: String,
    made: u32,
}

pub struct Fake {
    pub url: String,
    state: Arc<Mutex<State>>,
}

impl Fake {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(State {
            log: Vec::new(),
            forms: Vec::new(),
            copies: BTreeMap::new(),
            refresh_tokens: BTreeSet::new(),
            access_tokens: BTreeSet::new(),
            gives_refresh_token: true,
            account: json!({ "sub": "1", "email": "alice@example.org" }),
            store: STORE.to_string(),
            key: ServerKey::derive(&[1; 32]),
            counter: "clock".to_string(),
            authorization_endpoint: format!("{url}/authorize"),
            issuer: url.clone(),
            clock: 0,
            answers: BTreeMap::new(),
            hangs: None,
            challenge: String::new(),
            made: 0,
        }));
        let (served, base) = (state.clone(), url.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (state, base) = (served.clone(), base.clone());
                std::thread::spawn(move || serve(stream, &state, &base));
            }
        });
        Self { url, state }
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// The requests to the server since the last call.
    pub fn log(&self) -> Vec<String> {
        std::mem::take(&mut self.state().log)
    }

    /// Log in as the user does in a browser. Returns the address that the provider sends the browser to.
    pub fn approve(&self, page: &str) -> String {
        assert!(
            page.starts_with(&format!("{}/authorize?", self.url)),
            "{page}"
        );
        let answer = get(page, None);
        let location = answer
            .lines()
            .find_map(|line| line.strip_prefix("Location: "));
        location.unwrap_or_else(|| panic!("{answer}")).to_string()
    }
}

impl State {
    fn new_token(&mut self, kind: &str) -> String {
        self.made += 1;
        format!("{kind}-{}", self.made)
    }

    /// Tokens for a login that the test did not make through the page.
    pub fn log_in(&mut self) -> String {
        let token = self.new_token("refresh");
        self.refresh_tokens.insert(token.clone());
        token
    }

    fn tokens(&mut self) -> Value {
        let access = self.new_token("access");
        self.access_tokens.insert(access.clone());
        let mut answer =
            json!({ "access_token": access, "token_type": "Bearer", "expires_in": 900 });
        if self.gives_refresh_token {
            answer["refresh_token"] = self.log_in().into();
        }
        answer
    }

    fn token(&mut self, form: BTreeMap<String, String>) -> (u16, Value) {
        let field = |name: &str| form.get(name).cloned().unwrap_or_default();
        let granted = match field("grant_type").as_str() {
            "authorization_code" => {
                let verifier = Sha256::digest(field("code_verifier"));
                field("code") == "the-code" && URL_SAFE_NO_PAD.encode(verifier) == self.challenge
            }
            // Each token works once.
            "refresh_token" => self.refresh_tokens.remove(&field("refresh_token")),
            _ => false,
        };
        self.forms.push(form);
        match granted {
            true => (200, self.tokens()),
            false => (400, json!({ "error": "invalid_grant" })),
        }
    }

    fn sync(&mut self, method: &str, path: &str, query: &str, body: &[u8]) -> (u16, Value) {
        let id = path
            .strip_prefix("passkeys/")
            .unwrap_or_default()
            .to_string();
        match (method, path) {
            ("GET", "info") => {
                let info = json!({
                    "version": 1, "store": self.store, "key": self.key.public(),
                    "counter": self.counter,
                });
                (200, info)
            }
            ("GET", "passkeys") => {
                let items = self.copies.iter().map(|(id, (rp, synced))| Passkey {
                    id: id.clone(),
                    rp: rp.clone(),
                    synced: *synced,
                });
                let page = PasskeyList::page(items.collect(), query.strip_prefix("after="));
                (200, serde_json::to_value(page).unwrap())
            }
            ("PUT", _) => {
                let body: PutBody = serde_json::from_slice(body).unwrap();
                if body.key != self.key.public().id {
                    return (409, json!({ "error": "unknown_key" }));
                }
                let raw = decode_id(&id).unwrap();
                let binding = Binding {
                    store: &self.store,
                    rp: &body.rp,
                    id: &raw,
                };
                let sealed = decode_sealed(&body).unwrap();
                let record = self.key.open(binding, &sealed).unwrap();
                let apart = self.now().abs_diff(record.sealed_at() as i64);
                if apart > passless_core::sync::CLOCK_TOLERANCE {
                    return (409, json!({ "error": "clock", "time": self.now() }));
                }
                self.copies.insert(id, (body.rp, true));
                (200, json!({ "result": "created" }))
            }
            ("DELETE", _) => match self.copies.get(&id) {
                Some((_, false)) => (409, json!({ "error": "not_synced" })),
                _ => {
                    self.copies.remove(&id);
                    (200, json!({ "result": "deleted" }))
                }
            },
            _ => (405, Value::Null),
        }
    }

    fn now(&self) -> i64 {
        let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
        now as i64 + self.clock
    }
}

fn form(text: &str) -> BTreeMap<String, String> {
    url::form_urlencoded::parse(text.as_bytes())
        .into_owned()
        .collect()
}

fn serve(mut stream: TcpStream, state: &Mutex<State>, base: &str) {
    let mut request = Vec::new();
    let mut part = [0; 4096];
    let (head, body) = loop {
        let Ok(count @ 1..) = stream.read(&mut part) else {
            return;
        };
        request.extend_from_slice(&part[..count]);
        let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8(request[..end].to_vec()).unwrap();
        let length = head.lines().find_map(|line| {
            let (name, value) = line.split_once(": ")?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.parse::<usize>().unwrap())
        });
        let length = length.unwrap_or(0);
        while request.len() < end + 4 + length {
            let count = stream.read(&mut part).unwrap();
            request.extend_from_slice(&part[..count]);
        }
        break (head, request[end + 4..].to_vec());
    };
    let mut first = head.split(' ');
    let (method, target) = (first.next().unwrap(), first.next().unwrap());
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    let mut state = state.lock().unwrap();
    state.log.push(format!("{method} {path}"));
    if state
        .hangs
        .as_ref()
        .is_some_and(|hangs| path.starts_with(hangs))
    {
        drop(state);
        std::thread::sleep(Duration::from_secs(120));
        return;
    }
    let made = state
        .answers
        .iter()
        .find(|(prefix, _)| path.starts_with(*prefix));
    let (status, headers, body) = if let Some((_, answer)) = made {
        answer.clone()
    } else if path == "/authorize" {
        let query = form(query);
        state.challenge = query["code_challenge"].clone();
        let mut back = url::Url::parse(&query["redirect_uri"]).unwrap();
        back.query_pairs_mut()
            .append_pair("code", "the-code")
            .append_pair("state", &query["state"])
            .append_pair("iss", &state.issuer);
        (302, format!("Location: {back}\r\n"), String::new())
    } else {
        let token = head.lines().find_map(|line| {
            let (name, value) = line.split_once(": ")?;
            let value = value.strip_prefix("Bearer ")?;
            name.eq_ignore_ascii_case("authorization")
                .then(|| value.to_string())
        });
        let (status, body) = match path.strip_prefix("/sync/v1/") {
            Some(_) if !token.is_some_and(|token| state.access_tokens.contains(&token)) => {
                (401, json!({ "error": "expired" }))
            }
            Some(path) => state.sync(method, path, query, &body),
            None if path == "/.well-known/openid-configuration" => {
                let found = json!({
                    "issuer": state.issuer,
                    "authorization_endpoint": state.authorization_endpoint,
                    "token_endpoint": format!("{base}/token"),
                    "revocation_endpoint": format!("{base}/revoke"),
                    "userinfo_endpoint": format!("{base}/userinfo"),
                    "jwks_uri": format!("{base}/keys"),
                });
                (200, found)
            }
            None if path == "/userinfo" => (200, state.account.clone()),
            None if path == "/token" => state.token(form(&String::from_utf8(body).unwrap())),
            None if path == "/revoke" => {
                let form = form(&String::from_utf8(body).unwrap());
                state.refresh_tokens.remove(&form["token"]);
                state.access_tokens.remove(&form["token"]);
                (200, json!({}))
            }
            None => (404, Value::Null),
        };
        (status, String::new(), body.to_string())
    };
    let date = std::time::UNIX_EPOCH + Duration::from_secs(state.now() as u64);
    drop(state);
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nDate: {}\r\nConnection: close\r\n{headers}\r\n{body}",
        body.len(),
        httpdate::fmt_http_date(date),
    );
}

/// `GET url`, as a browser does. Returns the whole answer.
pub fn get(url: &str, host: Option<&str>) -> String {
    let rest = url.strip_prefix("http://").unwrap();
    let (address, path) = rest.split_once('/').unwrap();
    let mut stream = TcpStream::connect(address).unwrap();
    let host = host.unwrap_or(address);
    write!(stream, "GET /{path} HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);
    answer
}
