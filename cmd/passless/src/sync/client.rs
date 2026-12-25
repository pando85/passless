//! The server over HTTP, with the user's login.

use super::files::{Files, LostLogin, Pins, Secret, Token};
use super::login::{TokenError, refresh, revoke};
use super::remote::{Failure, Page, Remote, Stop};

use crate::storage::unix_seconds;

use passless_core::config::SyncConfig;
use passless_core::sync::record::SyncRecordV1;
use passless_core::sync::seal::{Binding, seal};
use passless_core::sync::{
    CLOCK_TOLERANCE, DeleteBody, Info, PasskeyList, PutBody, PutResult, SyncError, VERSION,
    decode_id,
};

use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use log::{debug, warn};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use url::Url;
use zeroize::Zeroizing;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The server gives up after 12 seconds, so that no request of ours meets one that still runs. A mark
/// is not on disk while the thread waits for an answer.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_ANSWER_LEN: u64 = 64 * 1024;
const LONGEST_RETRY_AFTER: Duration = Duration::from_secs(3600);

pub struct Http(ureq::Agent);

pub struct HttpAnswer {
    pub status: u16,
    /// The clock of the other side, in unix seconds.
    pub date: Option<u64>,
    pub retry_after: Option<Duration>,
    pub body: Zeroizing<Vec<u8>>,
}

pub struct HttpRequest<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub token: Option<&'a Secret>,
    /// Its type and content.
    pub body: Option<(&'a str, &'a str)>,
}

impl Http {
    pub fn new() -> Self {
        let agent = ureq::Agent::config_builder()
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(REQUEST_TIMEOUT))
            // A redirect would carry a token to another host.
            .max_redirects(0)
            .http_status_as_error(false)
            .max_idle_connections(0)
            // The system's certificates, or those of `SSL_CERT_FILE`.
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                    .build(),
            )
            .build();
        Self(agent.into())
    }

    /// Any answer, in time and not too long. An error tells no secret.
    pub fn send(&self, request: HttpRequest<'_>) -> Result<HttpAnswer, String> {
        let mut http = ureq::http::Request::builder()
            .method(request.method)
            .uri(request.url)
            .header("Accept", "application/json");
        if let Some(token) = request.token {
            http = http.header(
                "Authorization",
                Zeroizing::new(format!("Bearer {}", token.as_str())).as_str(),
            );
        }
        let answer = match request.body {
            Some((kind, body)) => {
                let http = http.header("Content-Type", kind).body(body);
                self.0.run(http.map_err(|e| e.to_string())?)
            }
            None => self.0.run(http.body(()).map_err(|e| e.to_string())?),
        };
        let mut answer = answer.map_err(|e| e.to_string())?;
        let header = |name: &str| answer.headers().get(name)?.to_str().ok();
        let date = header("date").and_then(|date| httpdate::parse_http_date(date).ok());
        let date = date.and_then(|date| date.duration_since(std::time::UNIX_EPOCH).ok());
        let retry_after = header("retry-after").and_then(|seconds| seconds.trim().parse().ok());
        Ok(HttpAnswer {
            status: answer.status().as_u16(),
            date: date.map(|date| date.as_secs()),
            retry_after: retry_after
                .map(|seconds| Duration::from_secs(seconds).min(LONGEST_RETRY_AFTER)),
            body: answer
                .body_mut()
                .with_config()
                .limit(MAX_ANSWER_LEN)
                .read_to_vec()
                .map(Zeroizing::new)
                .map_err(|e| e.to_string())?,
        })
    }
}

/// A name from the other side, for a log, a terminal or a notification.
pub fn plain(text: &str) -> String {
    let printable = |c: char| c.is_ascii_graphic() || c == ' ';
    text.chars().filter(|c| printable(*c)).take(100).collect()
}

/// The name of an error (RFC 6749 and ours). Any other text could be written for the user to read.
pub fn error_name(text: &str) -> &str {
    let is_plain = |c: u8| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_');
    match (1..=64).contains(&text.len()) && text.bytes().all(is_plain) {
        true => text,
        false => "unknown_error",
    }
}

/// What an answer that is not 200 means. The name of the error counts, and the status only without one.
pub(super) fn failure(answer: &HttpAnswer) -> Failure {
    #[derive(Deserialize)]
    struct Refusal {
        error: String,
        time: Option<u64>,
    }
    let refusal = serde_json::from_slice::<Refusal>(&answer.body).ok();
    let (name, time) = refusal.map_or((None, None), |r| (Some(r.error), r.time));
    let known = name
        .as_deref()
        .and_then(|name| serde_json::from_value::<SyncError>(name.into()).ok());
    use SyncError::*;
    match known {
        Some(Clock) => {
            return Failure::Stopped(Stop::Clock {
                ahead: ahead_of(time.or(answer.date).unwrap_or_default()),
            });
        }
        Some(UnknownKey) => return Failure::Stopped(Stop::KeyChanged),
        Some(CounterMode) => return Failure::Stopped(Stop::CounterMode),
        Some(Version) => return Failure::Stopped(Stop::Version),
        Some(Off) => return Failure::Stopped(Stop::Off),
        Some(NoOwnStore) => {
            return Failure::Stopped(Stop::Refused {
                why: NoOwnStore.to_string(),
            });
        }
        Some(Busy | Unavailable | Expired | Unauthorized) => {
            return Failure::Later(answer.retry_after);
        }
        Some(
            why @ (Malformed | TooLarge | TooMany | CannotOpen | DifferentKey | DeletedInVault
            | NotSynced),
        ) => return Failure::Refused(why),
        None => {}
    }
    match (answer.status, name) {
        (404, None) => Failure::Stopped(Stop::Off),
        // Without a name it is not the server's answer, but that of something in between.
        (408 | 429, _) | (_, None) => Failure::Later(answer.retry_after),
        (400..=499, Some(name)) => {
            let why = error_name(&name).to_string();
            Failure::Stopped(Stop::Refused { why })
        }
        _ => Failure::Later(answer.retry_after),
    }
}

/// How far the clock of this machine is ahead of `time`, in seconds.
fn ahead_of(time: u64) -> i64 {
    i64::try_from(i128::from(unix_seconds()) - i128::from(time)).unwrap_or(i64::MAX)
}

/// `<server>/sync/v1/<path>`
pub fn server_url(server: &str, path: &[&str]) -> Result<Url, String> {
    let mut url = Url::parse(server).map_err(|e| format!("{server}: {e}"))?;
    url.path_segments_mut()
        .map_err(|()| format!("{server} is not a web address"))?
        .pop_if_empty()
        .extend(["sync", "v1"])
        .extend(path);
    Ok(url)
}

/// What the server says about itself and the user's store, and how far our clock is ahead of its.
pub fn read_info(answer: &HttpAnswer) -> Result<(Info, Option<i64>), Failure> {
    if answer.status != 200 {
        return Err(failure(answer));
    }
    let info: Info = serde_json::from_slice(&answer.body).map_err(|_| Failure::Later(None))?;
    if info.version != VERSION {
        return Err(Failure::Stopped(Stop::Version));
    }
    if info.counter != "clock" {
        return Err(Failure::Stopped(Stop::CounterMode));
    }
    Ok((info, answer.date.map(ahead_of)))
}

/// What a change did. Something in between can answer 200 too, and then nothing was done.
fn done<T: DeserializeOwned>(answer: &HttpAnswer) -> Result<T, Failure> {
    #[derive(Deserialize)]
    struct Done<T> {
        result: T,
    }
    serde_json::from_slice(&answer.body)
        .map(|done: Done<T>| done.result)
        .map_err(|_| Failure::Later(None))
}

fn load_pins(files: &Files) -> Option<Pins> {
    files.pins().unwrap_or_else(|e| {
        warn!("Sync: {e}");
        None
    })
}

pub struct Client {
    http: Http,
    config: SyncConfig,
    files: Files,
    pins: Option<Pins>,
    /// [`super::files::Token::login`] of the one that was seen last.
    login: Option<String>,
    /// The access token, and until when it is used.
    access: Option<(Secret, Instant)>,
    /// The login as the provider changed it last, while it cannot be saved.
    unsaved: Option<Token>,
}

impl Client {
    pub fn new(config: SyncConfig, files: Files) -> Self {
        let mut client = Self {
            http: Http::new(),
            config,
            pins: load_pins(&files),
            files,
            login: None,
            access: None,
            unsaved: None,
        };
        client.reload();
        client
    }

    fn pins(&self) -> Result<Pins, Failure> {
        let pins = self
            .pins
            .as_ref()
            .ok_or(Failure::Stopped(Stop::NotLoggedIn))?;
        let config = &self.config;
        let same = pins.server == config.server
            && pins.issuer == config.issuer
            && pins.client_id == config.client_id;
        if same {
            Ok(pins.clone())
        } else {
            Err(Failure::Stopped(Stop::OtherServer))
        }
    }

    /// The login on this machine.
    pub(super) fn token(&mut self) -> Result<Option<Token>, String> {
        let saved = self.files.token()?;
        let is_same = |token: &mut Token| saved.as_ref().is_some_and(|s| s.login == token.login);
        let Some(token) = self.unsaved.take_if(is_same) else {
            self.unsaved = None;
            return Ok(saved);
        };
        self.save_token(&token);
        Ok(Some(token))
    }

    /// The token before it may not work any more, so without the disk it is kept in memory.
    fn save_token(&mut self, token: &Token) {
        if let Err(e) = self.files.save_token(token) {
            warn!("Sync: the login will be lost when passless stops: {e}");
            self.unsaved = Some(token.clone());
        }
    }

    /// An access token, and whether it is a new one.
    fn access(&mut self, pins: &Pins) -> Result<(Secret, bool), Failure> {
        if let Some((access, until)) = &self.access
            && Instant::now() < *until
        {
            return Ok((access.clone(), false));
        }
        self.access = None;
        let failed = |e: String| {
            warn!("Sync: {e}");
            Failure::Stopped(Stop::NotLoggedIn)
        };
        let _lock = self.files.lock().map_err(failed)?;
        let mut token = self
            .token()
            .map_err(failed)?
            .ok_or(Failure::Stopped(Stop::NotLoggedIn))?;
        if self.login.as_ref() != Some(&token.login) {
            // A new login: the caller takes it with `reload`.
            return Err(Failure::Later(None));
        }
        let answer = refresh(&self.http, &pins.endpoints, &pins.client_id, &token.refresh);
        let answer = answer.map_err(|e| match e {
            TokenError::Lost(why) => {
                warn!("Sync: the login has ended: {why}");
                self.mark_lost(&token.login);
                Failure::Stopped(Stop::LoginLost)
            }
            TokenError::Refused(why) => Failure::Stopped(Stop::Provider { why }),
            TokenError::Unavailable(why, after) => {
                debug!("Sync: no answer from the login provider: {why}");
                Failure::Later(after)
            }
        })?;
        if let Some(new) = answer.refresh {
            token.refresh = new;
            // On disk before the access token is used.
            self.save_token(&token);
        }
        self.access = Some((answer.access.clone(), Instant::now() + answer.lifetime));
        Ok((answer.access, true))
    }

    /// Without this file no page opens by itself.
    fn mark_lost(&self, login: &str) {
        let known = self.files.lost_login().ok().flatten().unwrap_or_default();
        if known.login == login {
            return;
        }
        let lost = LostLogin {
            login: login.to_string(),
            page_opened: false,
            last_page: known.last_page,
        };
        if let Err(e) = self.files.save_lost_login(&lost) {
            warn!("Sync: {e}");
        }
    }

    /// The answer of the server if it is 200, after one new access token at most.
    fn ask(
        &mut self,
        pins: &Pins,
        method: &str,
        url: &Url,
        body: Option<&str>,
    ) -> Result<HttpAnswer, Failure> {
        loop {
            let (token, is_new) = self.access(pins)?;
            let answer = self.http.send(HttpRequest {
                method,
                url: url.as_str(),
                token: Some(&token),
                body: body.map(|body| ("application/json", body)),
            });
            let answer = answer.map_err(|e| {
                debug!("Sync: no answer from the server: {e}");
                Failure::Later(None)
            })?;
            match answer.status {
                200 => return Ok(answer),
                401 if !is_new => self.access = None,
                401 => return Err(Failure::Stopped(Stop::Unauthorized)),
                _ => {
                    let failure = failure(&answer);
                    debug!("Sync: the server answered {}: {failure:?}", answer.status);
                    return Err(failure);
                }
            }
        }
    }

    fn url(&self, pins: &Pins, path: &[&str]) -> Result<Url, Failure> {
        server_url(&pins.server, path).map_err(|e| {
            warn!("Sync: {e}");
            Failure::Stopped(Stop::OtherServer)
        })
    }

    /// That it is still the server that the user agreed to. Returns how far our clock is ahead.
    fn check_server(&mut self, pins: &Pins) -> Result<Option<i64>, Failure> {
        let url = self.url(pins, &["info"])?;
        let (info, ahead) = read_info(&self.ask(pins, "GET", &url, None)?)?;
        if info.store != pins.store {
            return Err(Failure::Stopped(Stop::OtherStore));
        }
        if info.key != pins.key {
            return Err(Failure::Stopped(Stop::KeyChanged));
        }
        match ahead {
            // It would refuse what is sealed now.
            Some(ahead) if ahead.unsigned_abs() > CLOCK_TOLERANCE => {
                Err(Failure::Stopped(Stop::Clock { ahead }))
            }
            ahead => Ok(ahead),
        }
    }
}

impl Remote for Client {
    fn list(&mut self, after: Option<&str>) -> Result<Page, Failure> {
        let pins = self.pins()?;
        let mut url = self.url(&pins, &["passkeys"])?;
        let ahead = match after {
            None => self.check_server(&pins)?,
            Some(after) => {
                url.query_pairs_mut().append_pair("after", after);
                None
            }
        };
        let answer = self.ask(&pins, "GET", &url, None)?;
        let page: PasskeyList =
            serde_json::from_slice(&answer.body).map_err(|_| Failure::Later(None))?;
        // An ID that is none is not one of ours, and could be of any length.
        let items = page.items.into_iter().filter(|i| decode_id(&i.id).is_ok());
        let copies = items.map(|item| (item.id, item.synced));
        Ok(Page {
            copies: copies.collect(),
            next: page.next,
            ahead,
        })
    }

    fn put(&mut self, id: &str, record: SyncRecordV1) -> Result<(), Failure> {
        let pins = self.pins()?;
        let raw = decode_id(id).map_err(Failure::Refused)?;
        let binding = Binding {
            store: &pins.store,
            rp: record.rp(),
            id: &raw,
        };
        let sealed = seal(&pins.key, binding, &record).map_err(|e| match e {
            SyncError::UnknownKey => Failure::Stopped(Stop::KeyChanged),
            e => Failure::Refused(e),
        })?;
        let body = PutBody {
            v: VERSION,
            rp: record.rp().to_string(),
            key: pins.key.id.clone(),
            sealed: URL_SAFE_NO_PAD.encode(sealed),
        };
        drop(record);
        let body = serde_json::to_string(&body).map_err(|_| Failure::Later(None))?;
        let url = self.url(&pins, &["passkeys", id])?;
        done::<PutResult>(&self.ask(&pins, "PUT", &url, Some(&body))?).map(drop)
    }

    fn delete(&mut self, id: &str, rp_id: &str) -> Result<(), Failure> {
        let pins = self.pins()?;
        let body = DeleteBody {
            v: VERSION,
            rp: rp_id.to_string(),
        };
        let body = serde_json::to_string(&body).map_err(|_| Failure::Later(None))?;
        let url = self.url(&pins, &["passkeys", id])?;
        let result: String = done(&self.ask(&pins, "DELETE", &url, Some(&body))?)?;
        (result == "deleted")
            .then_some(())
            .ok_or(Failure::Later(None))
    }

    fn pinned(&self) -> Option<&Pins> {
        self.pins.as_ref()
    }

    fn reload(&mut self) -> bool {
        let login = self.files.token().unwrap_or_else(|e| {
            debug!("Sync: {e}");
            None
        });
        let login = login.map(|token| token.login);
        if login == self.login {
            return false;
        }
        self.login = login;
        self.access = None;
        self.pins = load_pins(&self.files);
        true
    }

    fn log_out(&mut self) -> Result<Option<String>, String> {
        let _lock = self.files.lock()?;
        let mut not_ended = None;
        if let (Ok(Some(token)), Some(pins)) = (self.token(), &self.pins)
            && let Err(e) = revoke(&self.http, &pins.endpoints, &pins.client_id, &token.refresh)
        {
            warn!("Sync: the login provider did not end the login: {e}");
            not_ended = Some(e);
        }
        self.unsaved = None;
        self.files.remove_login()?;
        self.pins = None;
        self.login = None;
        self.access = None;
        Ok(not_ended)
    }
}
