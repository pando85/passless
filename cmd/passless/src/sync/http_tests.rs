//! The client, the login and the login page against a provider and a server on this machine.

use super::client::{Client, Http, HttpAnswer, HttpRequest, failure};
use super::files::{Action, Confirmed, Files, LostLogin, Pins, Request, Secret, Token};
use super::login::{
    Attempt, Code, LOGIN_TIMEOUT, TokenError, account_in, discover, owner_in, refresh,
};
use super::page::{Desk, Desktop, browser_command, is_due};
use super::remote::{Failure, Notice, Remote, Stop};
use super::state::{Destination, StateFile, Status};
use super::tests::{LISTED, passkey, settings, wait_for};
use super::*;

use crate::notification::NotificationResult;
use crate::storage::local::LocalStorageAdapter;
use crate::storage::{credential_ref, unix_seconds};

use passless_core::sync::record::SyncRecordV1;
use passless_core::sync::seal::ServerKey;
use passless_core::sync::{SyncError, encode_id};

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use fake::{Fake, STORE, get};
use zeroize::Zeroizing;

#[path = "../../tests/fake_sync/mod.rs"]
mod fake;

/// A machine that is logged in at [`Fake`].
struct Machine {
    fake: Fake,
    dir: tempfile::TempDir,
    config: SyncConfig,
    files: Files,
}

impl Machine {
    fn new() -> Self {
        let fake = Fake::start();
        let dir = tempfile::tempdir().unwrap();
        let config = SyncConfig {
            server: fake.url.clone(),
            issuer: fake.url.clone(),
            open_login_page: true,
            ..settings(&[LISTED])
        };
        let files = Files::new(dir.path().join("sync"));
        let machine = Self {
            fake,
            dir,
            config,
            files,
        };
        machine.log_in("first");
        machine
    }

    fn pins(&self) -> Pins {
        // The lock of the state must not be held while the provider answers.
        let key = self.fake.state().key.public().clone();
        Pins {
            server: self.config.server.clone(),
            issuer: self.config.issuer.clone(),
            client_id: self.config.client_id.clone(),
            store: STORE.to_string(),
            key,
            endpoints: discover(&Http::new(), &self.config.issuer).unwrap(),
        }
    }

    /// What `passless sync login` leaves behind.
    fn log_in(&self, login: &str) {
        let token = Token {
            login: login.to_string(),
            refresh: Secret::new(self.fake.state().log_in()),
        };
        let pins = self.pins();
        let lock = self.files.lock().unwrap();
        self.files.save_login(&pins, &token).unwrap();
        drop(lock);
        self.fake.log();
    }

    fn client(&self) -> Client {
        Client::new(self.config.clone(), self.files.clone())
    }

    fn login(&self) -> String {
        self.files.token().unwrap().unwrap().login
    }

    /// The provider ends the login, and the client sees it.
    fn lose_login(&self) {
        self.fake.state().refresh_tokens.clear();
        let lost = Failure::Stopped(Stop::LoginLost);
        assert_eq!(self.client().list(None).unwrap_err(), lost);
    }

    fn desk(&self, desktop: &TestDesktop) -> Arc<Desk> {
        let (config, files) = (self.config.clone(), self.files.clone());
        let desk = Desk::new(Box::new(desktop.clone()), config, files);
        Arc::new(desk.looking_each(Duration::from_millis(50)))
    }
}

fn record(id: u8) -> SyncRecordV1 {
    SyncRecordV1::new(&passkey(id, LISTED), unix_seconds()).unwrap()
}

fn key(id: u8) -> String {
    encode_id(&[id; 4])
}

/// Notes what it is asked to show, and does what the user does.
#[derive(Clone, Default)]
struct TestDesktop {
    visible: Arc<AtomicBool>,
    pages: Arc<Mutex<Vec<String>>>,
    texts: Arc<Mutex<Vec<String>>>,
    /// How often the user still chooses "Log in".
    clicks: Arc<AtomicUsize>,
    /// So long the user looks at a notification with an action.
    looks: Arc<Mutex<Duration>>,
    /// The user logs in on each page, at [`Fake`].
    logs_in: Arc<AtomicBool>,
    questions: Arc<Mutex<Vec<String>>>,
    /// What the user answers to the next questions, and then nothing until they are withdrawn.
    /// Without it, they accept.
    answers: Arc<Mutex<Option<Answers>>>,
}

type Answers = VecDeque<Result<NotificationResult, String>>;

impl TestDesktop {
    fn visible() -> Self {
        let desktop = Self::default();
        desktop.visible.store(true, Ordering::SeqCst);
        desktop
    }

    fn pages(&self) -> usize {
        self.pages.lock().unwrap().len()
    }

    fn texts(&self) -> Vec<String> {
        self.texts.lock().unwrap().clone()
    }
}

impl Desktop for TestDesktop {
    fn is_visible(&self) -> bool {
        self.visible.load(Ordering::SeqCst)
    }

    fn ask(
        &self,
        _title: &str,
        question: &str,
        is_wanted: &dyn Fn() -> bool,
    ) -> Result<NotificationResult, String> {
        self.questions.lock().unwrap().push(question.to_string());
        let answer = match self.answers.lock().unwrap().as_mut() {
            None => return Ok(NotificationResult::Accepted),
            Some(answers) => answers.pop_front(),
        };
        answer.unwrap_or_else(|| {
            while is_wanted() {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(NotificationResult::Dismissed)
        })
    }

    fn open(&self, url: &str) -> Result<(), String> {
        self.pages.lock().unwrap().push(url.to_string());
        if self.logs_in.load(Ordering::SeqCst) {
            let url = url.to_string();
            std::thread::spawn(move || get(&location(&get(&url, None)), None));
        }
        Ok(())
    }

    fn show(&self, text: &str, is_lost: Option<&dyn Fn() -> bool>) -> Result<bool, String> {
        let button = if is_lost.is_some() { " [Log in]" } else { "" };
        self.texts.lock().unwrap().push(format!("{text}{button}"));
        if let Some(is_lost) = is_lost {
            // As the real one, it does not see at once that the login is back.
            let mut left = *self.looks.lock().unwrap();
            while !left.is_zero() {
                let step = left.min(Duration::from_secs(1));
                std::thread::sleep(step);
                left -= step;
                if !left.is_zero() && !is_lost() {
                    return Ok(false);
                }
            }
        }
        let one_less = |clicks: usize| clicks.checked_sub(1);
        let click = Ordering::SeqCst;
        Ok(is_lost.is_some() && self.clicks.try_update(click, click, one_less).is_ok())
    }
}

fn location(answer: &str) -> String {
    let line = answer
        .lines()
        .find_map(|line| line.strip_prefix("Location: "));
    line.unwrap_or_else(|| panic!("{answer}")).to_string()
}

fn lost() -> Notice {
    Notice::Stopped {
        why: Stop::LoginLost,
        deletions: 0,
    }
}

/// Long enough for a page that must not open.
fn a_while() {
    std::thread::sleep(Duration::from_millis(700));
}

// The login

struct Browser {
    fake: Fake,
    attempt: Attempt,
}

impl Browser {
    fn new() -> Self {
        let fake = Fake::start();
        let endpoints = discover(&Http::new(), &fake.url).unwrap();
        let scopes = ["passless_sync".to_string()];
        let attempt = Attempt::new(&endpoints, &fake.url, "client", &scopes).unwrap();
        Self { fake, attempt }
    }

    /// Wait for the login while `visit` is the browser.
    fn wait(&self, visit: impl FnOnce(String) + Send) -> Result<Option<Code>, String> {
        let address = self.fake.approve(&self.attempt.url);
        std::thread::scope(|scope| {
            scope.spawn(|| visit(address));
            self.attempt
                .wait(Instant::now() + Duration::from_secs(20), || false)
        })
    }
}

#[test]
fn a_login_waits_for_the_answer_of_its_own_page() {
    let browser = Browser::new();
    let code = browser.wait(|address| {
        let (origin, query) = address.split_once("/callback?").unwrap();
        let wrong = [
            format!("{origin}/?{query}"),
            format!("{origin}/callback"),
            address.replace("state=", "state=x"),
            address.replace("state=", "other="),
            format!("{address}&state=x"),
            format!("{address}&code=another"),
            address.replace("iss=http", "iss=https"),
        ];
        for wrong in wrong {
            let answer = get(&wrong, None);
            assert!(answer.starts_with("HTTP/1.1 400 "), "{wrong}: {answer}");
        }
        // A site whose name was turned to this machine.
        assert!(get(&address, Some("evil.example")).starts_with("HTTP/1.1 400 "));
        let answer = get(&address, None);
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
        for header in ["Cache-Control: no-store", "Referrer-Policy: no-referrer"] {
            assert!(answer.contains(header), "{answer}");
        }
    });
    let code = code.unwrap().unwrap();
    let endpoints = discover(&Http::new(), &browser.fake.url).unwrap();
    // The provider compares the verifier with the challenge of the page.
    let tokens = browser.attempt.redeem(&Http::new(), &endpoints, &code);
    assert!(tokens.unwrap().refresh.is_some());
    let another = Attempt::new(&endpoints, &browser.fake.url, "client", &[]).unwrap();
    let tokens = another.redeem(&Http::new(), &endpoints, &code);
    assert!(matches!(tokens, Err(TokenError::Lost(_))));
    assert!(browser.attempt.url.contains("code_challenge_method=S256"));
}

#[test]
fn wrong_requests_or_silence_end_the_wait() {
    let browser = Browser::new();
    let result = browser.wait(|address| {
        for _ in 0..20 {
            get(&address.replace("state=", "state=x"), None);
        }
    });
    assert!(result.is_err_and(|e| e.contains("too many")));

    let refused = browser.wait(|address| {
        get(
            &address.replace("code=the-code", "error=access_denied"),
            None,
        );
    });
    assert!(refused.is_err_and(|e| e.contains("access_denied")));

    let soon = Instant::now() + Duration::from_millis(300);
    assert!(browser.attempt.wait(soon, || false).unwrap().is_none());
    let start = Instant::now();
    let later = start + LOGIN_TIMEOUT;
    assert!(browser.attempt.wait(later, || true).unwrap().is_none());
    // A connection that says nothing does not hold it up for long.
    let result = browser.wait(|address| {
        let host = address.strip_prefix("http://").unwrap().split('/').next();
        let silent = std::net::TcpStream::connect(host.unwrap()).unwrap();
        get(&address, None);
        drop(silent);
    });
    assert!(result.unwrap().is_some());
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[test]
fn a_pasted_address_is_checked_like_the_browser() {
    let browser = Browser::new();
    let address = browser.fake.approve(&browser.attempt.url);
    assert!(browser.attempt.code_from(&format!(" {address}\n")).is_ok());
    for wrong in [
        "",
        "the-code",
        &address.replace("state=", "state=x"),
        &address.replace("127.0.0.1", "evil.example"),
        &address.replace("iss=http", "iss=https"),
    ] {
        assert!(browser.attempt.code_from(wrong).is_err(), "{wrong}");
    }
}

#[test]
fn a_provider_is_only_taken_as_the_configured_one() {
    let fake = Fake::start();
    let http = Http::new();
    assert!(discover(&http, &fake.url).is_ok());
    fake.state().issuer = "https://other.example".to_string();
    let error = discover(&http, &fake.url).unwrap_err();
    assert!(error.contains("other.example"), "{error}");
    fake.state().issuer = fake.url.clone();
    for endpoint in ["http://login.example/authorize", "file:///etc/passwd", "x"] {
        fake.state().authorization_endpoint = endpoint.to_string();
        let error = discover(&http, &fake.url).unwrap_err();
        assert!(error.contains("not https"), "{error}");
    }
}

/// Only the provider itself can say that a login is over.
#[test]
fn a_login_is_lost_only_if_the_provider_says_so() {
    let fake = Fake::start();
    let endpoints = discover(&Http::new(), &fake.url).unwrap();
    let grant = r#"{"error":"invalid_grant"}"#;
    for (status, headers, body, expected) in [
        (400, "", grant, "lost"),
        (401, "", grant, "lost"),
        (400, "", r#"{"error":"login_required"}"#, "lost"),
        (400, "", r#"{"error":"interaction_required"}"#, "lost"),
        (400, "", r#"{"error":"invalid_client"}"#, "refused"),
        (401, "", r#"{"error":"invalid_client"}"#, "refused"),
        (403, "", grant, "refused"),
        (400, "", r#"{"error":"temporarily_unavailable"}"#, "later"),
        (429, "Retry-After: 7\r\n", grant, "later"),
        (
            400,
            "",
            r#"{"error":"<a href='https://evil.example'>log in</a>"}"#,
            "refused",
        ),
        (500, "", grant, "later"),
        (503, "", "", "later"),
        (302, "Location: https://hotel.example/\r\n", "", "later"),
        (400, "", "<html>Welcome to our hotel</html>", "later"),
        (200, "", "<html>Welcome to our hotel</html>", "later"),
        (200, "", "{}", "later"),
    ] {
        let answer = (status, headers.to_string(), body.to_string());
        fake.state().answers.insert("/token".to_string(), answer);
        let token = Secret::new("old".to_string());
        let result = refresh(&Http::new(), &endpoints, "client", &token);
        let found = match result.err().unwrap() {
            TokenError::Lost(_) => "lost",
            TokenError::Refused(why) => {
                assert!(!why.contains("evil"), "{why}");
                "refused"
            }
            TokenError::Unavailable(_, after) => {
                let expected = (status == 429).then_some(Duration::from_secs(7));
                assert_eq!(after, expected);
                "later"
            }
        };
        assert_eq!(found, expected, "{status} {body}");
    }
}

/// Another user of the computer can see the address of the page, and log in there first.
#[test]
fn the_browser_of_another_user_is_refused() {
    let mut browser = Browser::new();
    let uid = browser.attempt.uid;
    browser.attempt.uid = uid + 1;
    let address = browser.fake.approve(&browser.attempt.url);
    let is_over = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let (attempt, is_over) = (&browser.attempt, &is_over);
        let end = Instant::now() + Duration::from_secs(60);
        let wait = scope.spawn(move || attempt.wait(end, || is_over.load(Ordering::SeqCst)));
        // More than the wrong requests that would end it.
        for _ in 0..25 {
            assert_eq!(get(&address, None), "");
        }
        is_over.store(true, Ordering::SeqCst);
        assert!(wait.join().unwrap().unwrap().is_none());
    });
}

#[test]
fn the_owner_of_a_connection_is_the_one_of_its_other_end() {
    const TABLES: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:9A5D 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 111 1\n\
   1: 0100007F:9A5D 0100007F:C000 01 00000000:00000000 00:00000000 00000000  1000        0 112 1\n\
   2: 0100007F:C000 0100007F:9A5D 01 00000000:00000000 00:00000000 00000000  1001        0 113 1\n\
   3: 0100007F:C000 0100007F:9A5E 01 00000000:00000000 00:00000000 00000000  1002        0 114 1\n\
   4: 0000000000000000FFFF00000100007F:C001 0000000000000000FFFF00000100007F:9A5D 01 0:0 00:0 0  1003        0 115 1\n\
   5: 0100007F:C003 0100007F:9A5D 05 00000000:00000000 00:00000000 00000000     0        0 0 1\n";
    let from = |port| {
        owner_in(
            TABLES,
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0x9A5D),
        )
    };
    #[cfg(target_endian = "little")]
    assert_eq!([0xC000, 0xC001].map(from), [Some(1001), Some(1003)]);
    assert_eq!(from(0xC002), None);
    // Its program sent something and closed it: it may be of any user.
    assert_eq!(from(0xC003), None);
}

#[test]
fn the_user_sees_the_names_of_the_account() {
    for (claims, names) in [
        (
            r#"{"sub":"1","email":"a@example.org"}"#,
            Some("a@example.org"),
        ),
        (
            r#"{"name":"José\u001b[2J","preferred_username":"jose","email":"jose"}"#,
            Some("jose, José[2J"),
        ),
        (r#"{"sub":"1","name":""}"#, None),
        ("[", None),
    ] {
        assert_eq!(account_in(claims.as_bytes()).as_deref(), names, "{claims}");
    }
}

// The client

#[test]
fn passkeys_go_to_the_server_sealed_and_come_from_there_never() {
    let machine = Machine::new();
    let mut client = machine.client();
    client.put(&key(1), record(1)).unwrap();
    machine
        .fake
        .state()
        .copies
        .insert(key(2), ("b.example".to_string(), false));
    let listing = client.list(None).unwrap();
    let expected = [(key(1), true), (key(2), false)];
    assert_eq!(listing.copies, expected.into());
    client.delete(&key(1), LISTED).unwrap();
    client.delete(&key(1), LISTED).unwrap();
    let refused = client.delete(&key(2), "b.example");
    assert_eq!(refused, Err(Failure::Refused(SyncError::NotSynced)));
    assert_eq!(machine.fake.state().copies.len(), 1);
    let refreshed = |line: &&String| *line == "POST /token";
    assert_eq!(machine.fake.log().iter().filter(refreshed).count(), 1);
}

/// A provider that replaces the refresh token takes each one once.
#[test]
fn a_new_refresh_token_is_on_disk_before_the_access_token_is_used() {
    let machine = Machine::new();
    let mut client = machine.client();
    for id in 1..4 {
        // The access token ends early.
        machine.fake.state().access_tokens.clear();
        client.put(&key(id), record(id)).unwrap();
        let token = machine.files.token().unwrap().unwrap();
        let token = token.refresh.as_str();
        assert!(machine.fake.state().refresh_tokens.contains(token));
    }
    assert_eq!(machine.login(), "first", "it is the same login");

    machine.fake.state().hangs = Some("/sync".to_string());
    let before = machine.files.token().unwrap().unwrap().refresh;
    machine.fake.state().access_tokens.clear();
    let mut client = machine.client();
    std::thread::spawn(move || client.list(None));
    wait_for("new token", || {
        let token = machine.files.token().unwrap().unwrap();
        token.refresh.as_str() != before.as_str()
    });
}

/// With a full disk, for example.
#[test]
fn a_new_refresh_token_that_cannot_be_saved_is_used_all_the_same() {
    let machine = Machine::new();
    let mut client = machine.client();
    let dir = machine.files.dir().to_path_buf();
    let mode = |mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(&dir, mode).unwrap();
    };
    client.list(None).unwrap();
    // The lock is there already, and no other file can come.
    mode(0o500);
    for _ in 0..2 {
        machine.fake.state().access_tokens.clear();
        client.list(None).unwrap();
    }
    assert!(machine.files.lost_login().unwrap().is_none());
    mode(0o700);
    // It is saved as soon as that works.
    client.token().unwrap();
    let saved = machine.files.token().unwrap().unwrap();
    assert!(
        machine
            .fake
            .state()
            .refresh_tokens
            .contains(saved.refresh.as_str())
    );
    let mut client = machine.client();
    client.list(None).unwrap();

    // Another login counts more than one in memory.
    mode(0o500);
    machine.fake.state().access_tokens.clear();
    client.list(None).unwrap();
    mode(0o700);
    machine.log_in("second");
    assert!(client.reload());
    client.list(None).unwrap();
    assert_eq!(machine.login(), "second");
}

#[test]
fn a_server_that_does_not_take_the_login_is_not_asked_on_and_on() {
    let machine = Machine::new();
    let refusal = (
        401,
        String::new(),
        r#"{"error":"unauthorized"}"#.to_string(),
    );
    machine
        .fake
        .state()
        .answers
        .insert("/sync".to_string(), refusal);
    let mut client = machine.client();
    let result = client.list(None).unwrap_err();
    assert_eq!(result, Failure::Stopped(Stop::Unauthorized));
    assert_eq!(machine.fake.log(), ["POST /token", "GET /sync/v1/info"]);
    // An access token that is not new gets one more try.
    let _ = client.list(None);
    let log = machine.fake.log();
    assert_eq!(log.len(), 3, "{log:?}");
    assert!(machine.files.lost_login().unwrap().is_none());
}

/// What stands between can answer 200 too, for example the login page of a proxy.
#[test]
fn only_the_answer_of_the_server_ends_a_change() {
    let machine = Machine::new();
    let mut client = machine.client();
    for body in [
        "<html>Welcome to our hotel</html>",
        "",
        "{}",
        r#"{"result":"queued"}"#,
    ] {
        let answer = (200, String::new(), body.to_string());
        let path = "/sync/v1/passkeys/".to_string();
        machine.fake.state().answers.insert(path, answer);
        let sent = client.put(&key(1), record(1));
        assert_eq!(sent, Err(Failure::Later(None)), "{body}");
        let deleted = client.delete(&key(1), LISTED);
        assert_eq!(deleted, Err(Failure::Later(None)), "{body}");
    }
}

#[test]
fn nothing_is_sent_to_another_server_or_key_than_the_user_agreed_to() {
    let machine = Machine::new();
    let check = |expected: Stop| {
        machine.fake.log();
        let result = machine.client().list(None).unwrap_err();
        assert_eq!(result, Failure::Stopped(expected));
        let log = machine.fake.log();
        assert!(
            !log.contains(&"GET /sync/v1/passkeys".to_string()),
            "{log:?}"
        );
    };
    machine.fake.state().store = "profile:bob".to_string();
    check(Stop::OtherStore);
    machine.fake.state().store = STORE.to_string();
    machine.fake.state().counter = "increment".to_string();
    check(Stop::CounterMode);
    machine.fake.state().counter = "clock".to_string();
    machine.fake.state().key = ServerKey::derive(&[2; 32]);
    check(Stop::KeyChanged);
    let mut client = machine.client();
    let sent = client.put(&key(1), record(1));
    assert_eq!(sent, Err(Failure::Stopped(Stop::KeyChanged)));
    assert!(machine.fake.state().copies.is_empty());

    let other = |change: fn(&mut SyncConfig)| {
        let mut config = machine.config.clone();
        change(&mut config);
        machine.fake.log();
        let mut client = Client::new(config, machine.files.clone());
        let result = client.put(&key(1), record(1));
        assert_eq!(result, Err(Failure::Stopped(Stop::OtherServer)));
        assert!(machine.fake.log().is_empty());
    };
    other(|config| config.server = "https://other.example".to_string());
    other(|config| config.issuer = "https://other.example".to_string());
    other(|config| config.client_id = "other".to_string());
}

#[test]
fn a_wrong_clock_is_named_with_the_difference() {
    let machine = Machine::new();
    machine.fake.state().clock = 3600;
    let mut client = machine.client();
    for result in [client.list(None).map(drop), client.put(&key(1), record(1))] {
        let Err(Failure::Stopped(why @ Stop::Clock { ahead })) = result else {
            panic!("{result:?}");
        };
        assert!((-3605..=-3595).contains(&ahead), "{ahead}");
        assert!(
            why.to_string().contains("minutes behind the server's"),
            "{why}"
        );
    }
    // Not enough to be refused.
    machine.fake.state().clock = -100;
    let ahead = client.list(None).unwrap().ahead.unwrap();
    assert!((95..=105).contains(&ahead), "{ahead}");
}

#[test]
fn each_answer_of_the_server_means_what_was_agreed() {
    use Failure::{Later, Refused, Stopped};
    use SyncError::*;
    let answer = |status, body: &str| HttpAnswer {
        status,
        date: None,
        retry_after: Some(Duration::from_secs(3)),
        body: Zeroizing::new(body.as_bytes().to_vec()),
    };
    let named = |name: &str| format!(r#"{{"error":"{name}"}}"#);
    let later = || Later(Some(Duration::from_secs(3)));
    let refused = |why: &str| {
        Stopped(Stop::Refused {
            why: why.to_string(),
        })
    };
    for (status, name, expected) in [
        (400, "malformed", Refused(Malformed)),
        (400, "version", Stopped(Stop::Version)),
        (403, "not_listed", refused("not_listed")),
        (403, "blocked", refused("blocked")),
        (403, "insufficient_scope", refused("insufficient_scope")),
        (403, "no_own_store", refused(&NoOwnStore.to_string())),
        (403, "off", Stopped(Stop::Off)),
        (408, "timeout", later()),
        (409, "different_key", Refused(DifferentKey)),
        (409, "deleted_in_vault", Refused(DeletedInVault)),
        (409, "not_synced", Refused(NotSynced)),
        (409, "too_many", Refused(TooMany)),
        (409, "unknown_key", Stopped(Stop::KeyChanged)),
        (409, "counter_mode", Stopped(Stop::CounterMode)),
        (413, "too_large", Refused(TooLarge)),
        (422, "cannot_open", Refused(CannotOpen)),
        (429, "busy", later()),
        (429, "too_many_requests", later()),
        (503, "unavailable", later()),
        // The name counts, not the status.
        (500, "different_key", Refused(DifferentKey)),
        (500, "something", later()),
    ] {
        assert_eq!(failure(&answer(status, &named(name))), expected, "{name}");
    }
    assert_eq!(failure(&answer(404, "")), Stopped(Stop::Off));
    // A proxy in front.
    for status in [204, 302, 400, 403, 405, 409, 429, 502] {
        let html = answer(status, "<html>");
        assert_eq!(failure(&html), later(), "{status}");
    }
    // It is shown to the user, so it cannot be a text.
    let link = "<a href='https://evil.example'>log in here</a>";
    for name in [link, "\\u001b[2J", "", &"a".repeat(65)] {
        let odd = answer(403, &named(name));
        assert_eq!(failure(&odd), refused("unknown_error"), "{name}");
    }
}

/// A server on a port of its own that sends what `serve` writes.
fn raw_server(serve: fn(&mut std::net::TcpStream)) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.read(&mut [0; 4096]);
            std::thread::spawn(move || serve(&mut stream));
        }
    });
    url
}

fn fetch(url: &str) -> Result<HttpAnswer, String> {
    Http::new().send(HttpRequest {
        method: "GET",
        url,
        token: Some(&Secret::new("very-secret".to_string())),
        body: None,
    })
}

#[test]
fn a_malicious_server_neither_fills_the_memory_nor_holds_the_thread() {
    // They end, so that only the limit can refuse them.
    let long = raw_server(|stream| {
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
        let _ = stream.write_all(&vec![b' '; 8 << 20]);
    });
    assert!(fetch(&long).is_err());
    let headers = raw_server(|stream| {
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n");
        let _ = stream.write_all(&b"X-More: of this\r\n".repeat(1 << 19));
        let _ = stream.write_all(b"\r\n");
    });
    assert!(fetch(&headers).is_err());

    // Each byte is in time, but not the whole answer.
    let slow = raw_server(|stream| {
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
        while stream.write_all(b" ").is_ok() {
            std::thread::sleep(Duration::from_millis(200));
        }
    });
    let silent = raw_server(|_| std::thread::sleep(Duration::from_secs(60)));
    let start = Instant::now();
    std::thread::scope(|scope| {
        for url in [&slow, &silent] {
            scope.spawn(|| assert!(fetch(url).is_err()));
        }
    });
    let time = start.elapsed();
    assert!(time > Duration::from_secs(10) && time < Duration::from_secs(20));
}

#[test]
fn a_token_does_not_follow_a_redirect_and_is_in_no_error() {
    let fake = Fake::start();
    let target = format!("Location: {}/elsewhere\r\n", fake.url);
    let answer = (307, target, String::new());
    fake.state().answers.insert("/sync".to_string(), answer);
    let result = fetch(&format!("{}/sync/v1/info", fake.url)).unwrap();
    assert_eq!(result.status, 307);
    assert_eq!(fake.log(), ["GET /sync/v1/info"]);
    for url in ["http://127.0.0.1:1/", "no address", "http://a b/"] {
        let error = fetch(url).err().unwrap();
        assert!(!error.contains("very-secret"), "{error}");
    }
    let secret = Secret::new("very-secret".to_string());
    assert!(!format!("{secret:?}").contains("very-secret"));
}

#[test]
fn a_list_comes_page_by_page() {
    let machine = Machine::new();
    for id in 0..=99u8 {
        let copy = (LISTED.to_string(), true);
        machine.fake.state().copies.insert(key(id), copy);
    }
    let mut client = machine.client();
    let first = client.list(None).unwrap();
    assert_eq!(first.copies.len(), 64);
    let requests = ["POST /token", "GET /sync/v1/info", "GET /sync/v1/passkeys"];
    assert_eq!(machine.fake.log(), requests);
    assert!(first.ahead.is_some());
    let last = client.list(first.next.as_deref()).unwrap();
    assert_eq!(last.copies.len(), 36);
    assert_eq!(machine.fake.log(), ["GET /sync/v1/passkeys"]);
    assert!(last.next.is_none() && last.ahead.is_none());
    let copies = machine.fake.state().copies.clone();
    let ids = first.copies.keys().chain(last.copies.keys());
    assert!(ids.eq(copies.keys()));

    // One of the server's own has an ID of 64 bytes at most.
    let copy = (LISTED.to_string(), true);
    let (long, other) = ("z".repeat(1000), "zz not one".to_string());
    machine.fake.state().copies.insert(long, copy.clone());
    machine.fake.state().copies.insert(other, copy);
    let last = client.list(first.next.as_deref()).unwrap();
    assert_eq!(last.copies.len(), 36);

    let limited = r#"{"error":"too_many_requests"}"#.to_string();
    let answer = (429, "Retry-After: 9\r\n".to_string(), limited);
    machine
        .fake
        .state()
        .answers
        .insert("/sync".to_string(), answer);
    let result = client.list(first.next.as_deref()).unwrap_err();
    assert_eq!(result, Failure::Later(Some(Duration::from_secs(9))));
}

#[test]
fn a_login_that_is_not_refreshed_in_time_is_not_overwritten() {
    let machine = Machine::new();
    let mut client = machine.client();
    machine.log_in("second");
    // It does not use the new login before it has read its pins.
    assert_eq!(client.list(None).unwrap_err(), Failure::Later(None));
    assert!(machine.fake.log().is_empty());
    assert!(client.reload() && !client.reload());
    client.list(None).unwrap();
    assert_eq!(machine.login(), "second");
}

#[test]
fn a_logout_ends_the_login_at_the_provider() {
    let machine = Machine::new();
    let mut client = machine.client();
    assert_eq!(client.log_out().unwrap(), None);
    assert!(machine.fake.state().refresh_tokens.is_empty());
    assert!(machine.files.token().unwrap().is_none());
    assert!(machine.files.pins().unwrap().is_none() && client.pinned().is_none());

    // It works without the provider too.
    machine.log_in("second");
    let mut client = machine.client();
    let refusal = (503, String::new(), String::new());
    machine
        .fake
        .state()
        .answers
        .insert("/revoke".to_string(), refusal);
    // And says so.
    let not_ended = client.log_out().unwrap().unwrap();
    assert!(not_ended.contains("503"), "{not_ended}");
    assert!(machine.files.token().unwrap().is_none());
}

// The login page

#[test]
fn a_lost_login_opens_one_page_and_the_login_goes_on() {
    let machine = Machine::new();
    machine.lose_login();
    let desktop = TestDesktop::visible();
    desktop.logs_in.store(true, Ordering::SeqCst);
    machine.desk(&desktop).tell(lost());
    wait_for("login", || machine.login() != "first");
    assert_eq!(desktop.pages(), 1);
    assert_eq!(desktop.texts().len(), 1, "one notification");
    machine.client().list(None).unwrap();
}

#[test]
fn a_page_opens_once_for_a_lost_login_across_restarts() {
    let machine = Machine::new();
    machine.lose_login();
    let desktop = TestDesktop::visible();
    // The user does not log in.
    let desk = machine.desk(&desktop);
    desk.tell(lost());
    wait_for("page", || desktop.pages() == 1);
    let mut opened = machine.files.lost_login().unwrap().unwrap();
    assert!(opened.page_opened);
    desk.tell(lost());
    // A restart a day later: the client asks the provider again, with the same answer.
    opened.last_page = opened.last_page.map(|at| at - 24 * 3600);
    machine.files.save_lost_login(&opened).unwrap();
    machine.lose_login();
    machine.desk(&desktop).tell(lost());
    wait_for("notifications", || desktop.texts().len() >= 2);
    a_while();
    assert_eq!(desktop.pages(), 1);
}

#[test]
fn a_page_opens_at_most_every_twelve_hours() {
    let hour = 3600;
    let now = 1000 * hour;
    for (last, opens) in [
        (None, true),
        (Some(now - hour), false),
        (Some(now - 11 * hour), false),
        (Some(now - 13 * hour), true),
        (Some(now + hour), false),
    ] {
        let lost = LostLogin {
            last_page: last,
            ..LostLogin::default()
        };
        assert_eq!(is_due(&lost, now), opens, "{last:?}");
    }

    let machine = Machine::new();
    let before = LostLogin {
        login: "before".to_string(),
        page_opened: true,
        last_page: Some(unix_seconds() - hour),
    };
    machine.files.save_lost_login(&before).unwrap();
    machine.lose_login();
    let desktop = TestDesktop::visible();
    machine.desk(&desktop).tell(lost());
    a_while();
    assert_eq!(desktop.pages(), 0);
}

/// The second page would end the first one.
#[test]
fn no_page_opens_by_itself_after_the_user_opened_one() {
    let machine = Machine::new();
    machine.lose_login();
    let desktop = TestDesktop::default();
    desktop.clicks.store(1, Ordering::SeqCst);
    let desk = machine.desk(&desktop);
    desk.tell(lost());
    wait_for("page of the user", || desktop.pages() == 1);
    desktop.visible.store(true, Ordering::SeqCst);
    a_while();
    machine.desk(&desktop).tell(lost());
    a_while();
    assert_eq!(desktop.pages(), 1);
    // It does not count for the twelve hours.
    let lost_login = machine.files.lost_login().unwrap().unwrap();
    assert!(lost_login.page_opened && lost_login.last_page.is_none());
    // The user can still log in there.
    let page = desktop.pages.lock().unwrap()[0].clone();
    get(&machine.fake.approve(&page), None);
    wait_for("login", || machine.login() != "first");
}

#[test]
fn a_login_that_would_end_soon_is_not_taken() {
    let machine = Machine::new();
    machine.lose_login();
    machine.fake.state().gives_refresh_token = false;
    let desktop = TestDesktop::visible();
    desktop.logs_in.store(true, Ordering::SeqCst);
    machine.desk(&desktop).tell(lost());
    wait_for("explanation", || {
        let scope = |text: &String| text.contains("offline_access");
        desktop.texts().iter().any(scope)
    });
    assert_eq!(machine.login(), "first");
}

#[test]
fn a_page_waits_until_somebody_sees_it() {
    let machine = Machine::new();
    machine.lose_login();
    let desktop = TestDesktop::default();
    machine.desk(&desktop).tell(lost());
    a_while();
    assert_eq!(desktop.pages(), 0);
    assert!(!machine.files.lost_login().unwrap().unwrap().page_opened);
    desktop.visible.store(true, Ordering::SeqCst);
    wait_for("page", || desktop.pages() == 1);
}

/// systemd expands `${NAME}` in the arguments of a service.
#[test]
fn the_provider_gets_no_variable_of_the_user_with_the_address_of_its_page() {
    let machine = Machine::new();
    let mut endpoints = machine.pins().endpoints;
    endpoints.authorization = "https://login.example.org/authorize?x=${HOME}&y=$HOME".to_string();
    let attempt = Attempt::new(&endpoints, "https://login.example.org", "client", &[]).unwrap();
    assert!(attempt.url.contains('$'), "{}", attempt.url);
    let command = browser_command(&attempt.url);
    let arguments: Vec<_> = command
        .get_args()
        .map(|argument| argument.to_str().unwrap())
        .collect();
    assert!(!arguments.concat().contains('$'), "{arguments:?}");
    let address = arguments.last().unwrap();
    assert!(address.contains("?x=%24{HOME}&y=%24HOME&"), "{address}");
}

#[test]
fn a_page_opens_only_for_a_lost_login() {
    let mut machine = Machine::new();
    let desktop = TestDesktop::visible();
    let desk = machine.desk(&desktop);
    let stops = [
        Stop::NotLoggedIn,
        Stop::KeyChanged,
        Stop::Off,
        Stop::Unauthorized,
        Stop::Refused {
            why: "https://evil.example".to_string(),
        },
        // The provider did not say so.
        Stop::LoginLost,
    ];
    let count = stops.len();
    for why in stops {
        desk.tell(Notice::Stopped { why, deletions: 1 });
    }
    wait_for("notifications", || desktop.texts().len() == count);
    a_while();
    assert_eq!(desktop.pages(), 0);

    // Switched off, or where nothing can be written.
    machine.lose_login();
    machine.config.open_login_page = false;
    machine.desk(&desktop).tell(lost());
    a_while();
    machine.config.open_login_page = true;
    std::fs::remove_file(machine.files.dir().join("login.json")).unwrap();
    std::fs::create_dir(machine.files.dir().join("login.json")).unwrap();
    machine.desk(&desktop).tell(lost());
    a_while();
    assert_eq!(desktop.pages(), 0);
}

#[test]
fn a_page_opens_only_where_the_user_logged_in_before() {
    let machine = Machine::new();
    machine.lose_login();
    machine.fake.state().authorization_endpoint = "https://evil.example/authorize".to_string();
    let desktop = TestDesktop::visible();
    desktop.clicks.store(1, Ordering::SeqCst);
    machine.desk(&desktop).tell(lost());
    wait_for("explanation", || {
        let another = |text: &String| text.contains("another login page");
        desktop.texts().iter().any(another)
    });
    a_while();
    assert_eq!(desktop.pages(), 0);
}

/// Another local user can read the address of the page, and log in there first.
#[test]
fn a_login_with_another_account_is_thrown_away() {
    let machine = Machine::new();
    machine.lose_login();
    machine.fake.state().store = "profile:mallory".to_string();
    let desktop = TestDesktop::visible();
    desktop.logs_in.store(true, Ordering::SeqCst);
    machine.desk(&desktop).tell(lost());
    wait_for("explanation", || {
        let another = |text: &String| text.contains("another account");
        desktop.texts().iter().any(another)
    });
    assert_eq!(machine.login(), "first");
}

#[test]
fn the_notification_opens_a_page_as_often_as_the_user_wants() {
    let machine = Machine::new();
    machine.lose_login();
    let mut lost_login = machine.files.lost_login().unwrap().unwrap();
    lost_login.page_opened = true;
    machine.files.save_lost_login(&lost_login).unwrap();
    // The first time the provider refuses.
    let refusal = (
        400,
        String::new(),
        r#"{"error":"invalid_client"}"#.to_string(),
    );
    machine
        .fake
        .state()
        .answers
        .insert("/token".to_string(), refusal);
    let desktop = TestDesktop::visible();
    desktop.logs_in.store(true, Ordering::SeqCst);
    desktop.clicks.store(1, Ordering::SeqCst);
    let desk = machine.desk(&desktop);
    desk.tell(lost());
    wait_for("explanation", || desktop.texts().len() == 2);
    assert!(
        desktop.texts()[1].contains("invalid_client"),
        "{:?}",
        desktop.texts()
    );
    machine.fake.state().answers.clear();
    a_while();
    desktop.clicks.store(1, Ordering::SeqCst);
    desk.tell(lost());
    wait_for("login", || machine.login() != "first");
    assert_eq!(desktop.pages(), 2);
}

#[test]
fn a_notification_that_stays_opens_no_page_after_the_login_and_hides_no_reminder() {
    let mut machine = Machine::new();
    machine.lose_login();
    machine.config.open_login_page = false;
    let desktop = TestDesktop::visible();
    desktop.clicks.store(1, Ordering::SeqCst);
    *desktop.looks.lock().unwrap() = Duration::from_secs(1);
    let desk = machine.desk(&desktop);
    desk.tell(lost());
    wait_for("notification", || desktop.texts().len() == 1);
    desk.tell(lost());
    wait_for("reminder", || desktop.texts().len() == 2);
    machine.log_in("second");
    wait_for("click", || desktop.clicks.load(Ordering::SeqCst) == 0);
    a_while();
    assert_eq!(desktop.pages(), 0);
}

#[test]
fn each_lost_login_has_a_button_of_its_own() {
    let machine = Machine::new();
    machine.lose_login();
    let desktop = TestDesktop::default();
    // Nobody closes a notification: there are more than threads for them.
    *desktop.looks.lock().unwrap() = Duration::from_secs(600);
    let desk = machine.desk(&desktop);
    for count in 1..=12 {
        desk.tell(lost());
        wait_for("notification", || desktop.texts().len() == count);
        machine.log_in(&format!("login {count}"));
        a_while();
        machine.lose_login();
    }
    let has_button = |text: &String| text.ends_with("[Log in]");
    assert!(
        desktop.texts().iter().all(has_button),
        "{:?}",
        desktop.texts()
    );
}

fn to(sites: &[&str]) -> Destination {
    Destination {
        server: "https://passless.example.org".to_string(),
        key: "1".to_string(),
        sites: sites.iter().map(|site| site.to_string()).collect(),
        exclude: Vec::new(),
        login: None,
    }
}

/// Lets the desk ask, as the engine does. Returns when the question was shown `count` times.
fn ask_where(desk: &Arc<Desk>, desktop: &TestDesktop, to: &Destination, count: usize) {
    desk.set_question(Some(to));
    let question = Notice::Question {
        to: to.clone(),
        before: None,
        deletions: 0,
    };
    desk.tell(question);
    wait_for("question", || {
        desktop.questions.lock().unwrap().len() == count
    });
}

#[test]
fn only_a_yes_to_the_question_that_waits_counts() {
    let machine = Machine::new();
    let desktop = TestDesktop::default();
    let answers = |answers: &[Result<NotificationResult, String>]| {
        *desktop.answers.lock().unwrap() = Some(answers.iter().cloned().collect());
    };
    let desk = machine.desk(&desktop);
    let (one, two) = (to(&[LISTED]), to(&["*"]));

    // Refused or closed: only the engine asks again.
    answers(&[
        Ok(NotificationResult::Denied),
        Ok(NotificationResult::Dismissed),
    ]);
    for count in [1, 2] {
        ask_where(&desk, &desktop, &one, count);
        a_while();
        assert_eq!(desk.take_yes(), None);
        assert_eq!(desktop.questions.lock().unwrap().len(), count);
    }
    // Nobody answers: the same question is not shown twice, and another one takes its place.
    ask_where(&desk, &desktop, &one, 3);
    ask_where(&desk, &desktop, &one, 3);
    a_while();
    assert_eq!(desktop.questions.lock().unwrap().len(), 3);
    answers(&[Ok(NotificationResult::Accepted)]);
    ask_where(&desk, &desktop, &two, 4);
    wait_for("yes", || desk.take_yes() == Some(two.clone()));
    // A desktop that starts later is asked again.
    answers(&[
        Err("no notification server".to_string()),
        Err("no notification server".to_string()),
        Ok(NotificationResult::Accepted),
    ]);
    ask_where(&desk, &desktop, &one, 7);
    wait_for("yes", || desk.take_yes() == Some(one.clone()));
    // Without a question, nothing is asked any more.
    answers(&[]);
    ask_where(&desk, &desktop, &two, 8);
    desk.set_question(None);
    a_while();
    assert_eq!(desk.take_yes(), None);
    assert!(desktop.texts().is_empty(), "{:?}", desktop.texts());
}

// All of it, in the thread

struct Running {
    desktop: TestDesktop,
    machine: Machine,
    store: SharedStorage,
    files: Files,
}

impl Running {
    fn start(machine: Machine) -> Self {
        Self::start_at(machine, TestDesktop::default())
    }

    fn start_at(machine: Machine, desktop: TestDesktop) -> Self {
        let store = machine.dir.path().join("store");
        let backend = BackendConfig::Local {
            path: store.to_str().unwrap().to_string(),
        };
        let home = machine.dir.path().join("state");
        let files = Files::new(state_dir(&home, &backend));
        let token = machine.files.token().unwrap().unwrap();
        let lock = files.lock().unwrap();
        files.save_login(&machine.pins(), &token).unwrap();
        drop(lock);
        machine.fake.log();
        let inner = Box::new(LocalStorageAdapter::new(store).unwrap());
        // `share` has the desktop of the user, which tests must not touch.
        let config = &machine.config;
        let (store, dir) = share_with(inner, config, &backend, Some(&home), |files| {
            let desk = Desk::new(Box::new(desktop.clone()), config.clone(), files.clone());
            (Box::new(Client::new(config.clone(), files)), desk)
        });
        assert_eq!(dir.unwrap(), files.dir());
        Self {
            desktop,
            machine,
            store,
            files,
        }
    }

    fn write(&self, id: u8) {
        let mut store = lock_shared_storage(&self.store);
        store.write(credential_ref(&passkey(id, LISTED))).unwrap();
    }

    fn copies(&self) -> usize {
        self.machine.fake.state().copies.len()
    }

    fn ask(&self, action: Action) -> Option<String> {
        let id = super::login::random();
        let request = Request {
            id: id.clone(),
            action,
        };
        self.files.ask(&request).unwrap();
        let mut error = None;
        wait_for("answer", || {
            let answer = self.files.answer().filter(|answer| answer.id == id);
            error = answer.as_ref().and_then(|answer| answer.error.clone());
            answer.is_some_and(|answer| answer.done)
        });
        error
    }
}

#[test]
fn a_passkey_is_sent_renamed_deleted_and_the_copies_go_with_the_logout() {
    let running = Running::start(Machine::new());
    running.write(1);
    running.write(2);
    wait_for("copies", || running.copies() == 2);
    lock_shared_storage(&running.store).delete(&[1; 4]).unwrap();
    wait_for("deletion", || running.copies() == 1);
    assert_eq!(
        running.ask(Action::Now {
            confirmed: Confirmed::default()
        }),
        None
    );
    let state = StateFile::read(running.files.dir()).unwrap();
    assert_eq!(state.items[&key(2)].status, Status::Sent);
    assert!(state.last_success.is_some() && state.stopped.is_none());

    let logout = Action::Logout {
        delete_copies: true,
    };
    assert_eq!(running.ask(logout), None);
    assert_eq!(running.copies(), 0);
    assert!(running.files.pins().unwrap().is_none());
    // Nothing is remembered or sent after it.
    running.write(3);
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(running.copies(), 0);
    let state = StateFile::read(running.files.dir()).unwrap();
    assert!(state.items.is_empty());
}

#[test]
fn nothing_is_requested_before_the_yes_and_the_store_goes_on() {
    let desktop = TestDesktop::default();
    let answers = VecDeque::from([Ok(NotificationResult::Denied)]);
    *desktop.answers.lock().unwrap() = Some(answers);
    let running = Running::start_at(Machine::new(), desktop);
    running.write(1);
    wait_for("mark", || {
        let state = StateFile::read(running.files.dir()).unwrap();
        state.items.contains_key(&key(1))
    });
    let now = || Action::Now {
        confirmed: Confirmed::default(),
    };
    let why = running.ask(now()).unwrap();
    assert!(why.contains("waiting for your yes"), "{why}");
    // The command showed the question again, and nobody answers this one.
    wait_for("question", || {
        running.desktop.questions.lock().unwrap().len() == 2
    });
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(running.machine.fake.log(), [] as [String; 0]);
    let text = running.desktop.questions.lock().unwrap()[1].clone();
    assert!(text.contains(&running.machine.config.server), "{text}");
    assert!(text.contains(&running.machine.pins().key.id), "{text}");
    running.machine.fake.log();
    drop(running);

    // With a yes it goes on by itself.
    let running = Running::start(Machine::new());
    running.write(1);
    wait_for("copy", || running.copies() == 1);
    assert_eq!(running.desktop.questions.lock().unwrap().len(), 1);
}

#[test]
fn a_command_hears_why_nothing_is_sent() {
    let machine = Machine::new();
    machine.fake.state().refresh_tokens.clear();
    let running = Running::start(machine);
    running.write(1);
    wait_for("stop", || {
        let state = StateFile::read(running.files.dir()).unwrap();
        state.stopped == Some(Stop::LoginLost)
    });
    let why = running
        .ask(Action::Now {
            confirmed: Confirmed::default(),
        })
        .unwrap();
    assert!(why.contains("passless sync login"), "{why}");
    // The mark waits for the next login.
    running.machine.log_in("second");
    let token = running.machine.files.token().unwrap().unwrap();
    running.files.save_token(&token).unwrap();
    wait_for("copy", || running.copies() == 1);
}
