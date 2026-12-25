//! What the user sees of the sync: notifications, and the login page when the login is lost.
//!
//! Everything here runs on threads of its own. A page opens by itself only because the login provider
//! said that the login is over, once for each lost login, and only at the provider that the user agreed
//! to. Nothing that a server or another program sends opens one.

use super::client::{Http, HttpRequest, read_info, server_url};
use super::files::{Endpoints, Files, LostLogin, Pins, Secret};
use super::login::{Attempt, LOGIN_TIMEOUT, discover};
use super::remote::{Failure, Notice, Stop};
use super::state::{Destination, question};

use crate::notification::{NotificationResult, show_sync_notification, show_sync_question};
use crate::storage::unix_seconds;

use passless_core::config::SyncConfig;
use passless_core::sync::Info;

use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use log::{debug, info, warn};

/// Between two pages that open by themselves, in seconds.
const PAGE_GAP: u64 = 12 * 3600;
/// How often to look whether the user can see a page.
const LOOK_AGAIN: Duration = Duration::from_secs(60);
/// A notification server that hangs keeps a thread each time.
const MAX_THREADS: usize = 8;

pub trait Desktop: Send + Sync {
    /// Whether the user would see a page now.
    fn is_visible(&self) -> bool;
    fn open(&self, url: &str) -> Result<(), String>;
    /// With `is_lost`, offer to log in, and wait until the user closes it or the login is not lost any
    /// more. Returns whether the user wants to log in.
    fn show(&self, text: &str, is_lost: Option<&dyn Fn() -> bool>) -> Result<bool, String>;
    /// Ask for a yes, and wait until the user answers or closes it, or `is_wanted` does not hold any more.
    fn ask(
        &self,
        title: &str,
        question: &str,
        is_wanted: &dyn Fn() -> bool,
    ) -> Result<NotificationResult, String>;
}

pub struct UserDesktop;

impl Desktop for UserDesktop {
    fn is_visible(&self) -> bool {
        let ask = |arguments: &[&str]| {
            let output = Command::new("loginctl")
                .args(arguments)
                .stdin(Stdio::null())
                .output()
                .ok()?;
            String::from_utf8(output.stdout).ok()
        };
        let user = nix::unistd::getuid().to_string();
        ask(&["show-user", &user, "--property=Display", "--value"])
            .filter(|session| !session.trim().is_empty())
            .and_then(|session| ask(&["show-session", session.trim()]))
            .is_some_and(|session| is_in_use(&session))
    }

    fn open(&self, url: &str) -> Result<(), String> {
        if cfg!(test) {
            return Err("tests leave the desktop alone".to_string());
        }
        let status = browser_command(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        match status {
            Ok(status) if status.success() => Ok(()),
            _ => Err("the browser cannot be opened".to_string()),
        }
    }

    fn show(&self, text: &str, is_lost: Option<&dyn Fn() -> bool>) -> Result<bool, String> {
        if cfg!(test) {
            return Err("tests leave the desktop alone".to_string());
        }
        show_sync_notification(text, is_lost.map(|is_lost| ("Log in", is_lost)))
    }

    fn ask(
        &self,
        title: &str,
        question: &str,
        is_wanted: &dyn Fn() -> bool,
    ) -> Result<NotificationResult, String> {
        if cfg!(test) {
            return Err("tests leave the desktop alone".to_string());
        }
        // As for the other prompts, the E2E tests accept it.
        #[cfg(debug_assertions)]
        if std::env::var("PASSLESS_E2E_AUTO_ACCEPT_UV").is_ok() {
            return Ok(NotificationResult::Accepted);
        }
        show_sync_question(title, question, is_wanted)
    }
}

/// Not as a child: the browser would have the limits of the daemon, and end with its service. The desktop
/// portal refuses a process that takes no core dumps, which passless is.
pub(super) fn browser_command(url: &str) -> Command {
    // systemd replaces `${NAME}` by a variable of the user, which the provider would then get.
    let url = url.replace('$', "%24");
    let mut command = Command::new("systemd-run");
    command.args(["--user", "--collect", "--quiet", "--", "xdg-open", &url]);
    command
}

/// From the properties of a session of logind.
fn is_in_use(session: &str) -> bool {
    let has = |property| session.lines().any(|line| line == property);
    (has("Type=wayland") || has("Type=x11")) && has("Active=yes") && has("LockedHint=no")
}

/// Ask the server about itself with a new login.
pub fn info_for(http: &Http, server: &str, token: &Secret) -> Result<(Info, Option<i64>), String> {
    let url = server_url(server, &["info"])?;
    let answer = http.send(HttpRequest {
        method: "GET",
        url: url.as_str(),
        token: Some(token),
        body: None,
    })?;
    read_info(&answer).map_err(|failure| match failure {
        Failure::Stopped(why) => why.to_string(),
        Failure::Refused(why) => why.to_string(),
        Failure::Later(_) => format!("{server} answered {}", answer.status),
    })
}

/// The lost login that a thread takes care of.
#[derive(Default)]
struct Current(Mutex<Option<String>>);

impl Current {
    fn get(&self) -> MutexGuard<'_, Option<String>> {
        lock(&self.0)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub struct Desk {
    desktop: Box<dyn Desktop>,
    config: SyncConfig,
    files: Files,
    threads: AtomicUsize,
    /// Its page waits until it can open by itself.
    page_waits: Current,
    /// The user is asked to log in again.
    asks: Current,
    /// The user is asked where passkeys may go.
    asks_where: Current,
    /// What the sync waits for now, and the last yes of the user.
    question: Mutex<Option<Destination>>,
    yes: Mutex<Option<Destination>>,
    /// The number of the last attempt. It ends the ones before.
    attempt: AtomicUsize,
    look_again: Duration,
}

impl Desk {
    pub fn new(desktop: Box<dyn Desktop>, config: SyncConfig, files: Files) -> Self {
        Self {
            desktop,
            config,
            files,
            threads: AtomicUsize::new(0),
            page_waits: Current::default(),
            asks: Current::default(),
            asks_where: Current::default(),
            question: Mutex::default(),
            yes: Mutex::default(),
            attempt: AtomicUsize::new(0),
            look_again: LOOK_AGAIN,
        }
    }

    #[cfg(test)]
    pub fn looking_each(mut self, time: Duration) -> Self {
        self.look_again = time;
        self
    }

    /// A question that is not this one is withdrawn.
    pub fn set_question(&self, question: Option<&Destination>) {
        let mut current = lock(&self.question);
        if current.as_ref() != question {
            *current = question.cloned();
        }
    }

    pub fn take_yes(&self) -> Option<Destination> {
        lock(&self.yes).take()
    }

    /// Never waits.
    pub fn tell(self: &Arc<Self>, notice: Notice) {
        warn!("Sync: {notice}");
        let text = notice.to_string();
        if let Notice::Question {
            to,
            before,
            deletions,
        } = notice
        {
            // If the same question is open already, that one is enough.
            self.start_once(
                |desk| &desk.asks_where,
                &format!("{to:?}"),
                move |desk, _| desk.ask_where(to, before.as_ref(), deletions),
            );
            return;
        }
        let is_lost = matches!(&notice, Notice::Stopped { why, .. } if *why == Stop::LoginLost);
        let mut is_asked = false;
        if is_lost && let Ok(Some(token)) = self.files.token() {
            let login = token.login;
            if self.config.open_login_page {
                self.start_once(|desk| &desk.page_waits, &login, Self::open_page);
            }
            let text = text.clone();
            is_asked = self.start_once(
                |desk| &desk.asks,
                &login,
                |desk, login| desk.ask(text, login),
            );
        }
        if !is_asked {
            // Or the first one still waits for the user, or for a desktop that forgot it.
            self.start(move |desk| desk.show(&text));
        }
    }

    /// [`Self::start`], unless a thread takes care of `login` already.
    fn start_once(
        self: &Arc<Self>,
        current: fn(&Self) -> &Current,
        login: &str,
        work: impl FnOnce(&Self, &str) + Send + 'static,
    ) -> bool {
        // The thread ends only after this function.
        let mut known = current(self).get();
        if known.as_deref() == Some(login) {
            return false;
        }
        let of_thread = login.to_string();
        let started = self.start(move |desk| {
            work(desk, &of_thread);
            let mut known = current(desk).get();
            if *known == Some(of_thread) {
                *known = None;
            }
        });
        if started {
            *known = Some(login.to_string());
        }
        started
    }

    fn start(self: &Arc<Self>, work: impl FnOnce(&Self) + Send + 'static) -> bool {
        if self.threads.fetch_add(1, Ordering::AcqRel) < MAX_THREADS {
            let desk = self.clone();
            let thread = std::thread::Builder::new().name("sync-desktop".to_string());
            let started = thread.spawn(move || {
                work(&desk);
                desk.threads.fetch_sub(1, Ordering::AcqRel);
            });
            if started.is_ok() {
                return true;
            }
        }
        self.threads.fetch_sub(1, Ordering::AcqRel);
        false
    }

    /// The journal has it too, for a machine without a desktop.
    fn show(&self, text: &str) {
        if let Err(e) = self.desktop.show(text, None) {
            debug!("Sync: {e}");
        }
    }

    /// Ask whether passkeys may go `to`. A desktop that cannot ask yet, as after the start of the
    /// computer, is tried again.
    fn ask_where(&self, to: Destination, before: Option<&Destination>, deletions: usize) {
        let is_wanted = || lock(&self.question).as_ref() == Some(&to);
        let (title, text) = question(&to, before, deletions);
        let mut is_told = false;
        while is_wanted() {
            match self.desktop.ask(&title, &text, &is_wanted) {
                _ if !is_wanted() => {}
                Ok(NotificationResult::Accepted) => {
                    info!("Sync: you said yes");
                    *lock(&self.yes) = Some(to);
                    return;
                }
                Ok(NotificationResult::Denied | NotificationResult::Dismissed) => {
                    warn!(
                        "Sync: you did not say yes, so nothing is sent. The next start asks again, and \
                         `passless sync now`"
                    );
                    return;
                }
                Err(e) => {
                    if !std::mem::replace(&mut is_told, true) {
                        warn!("Sync: cannot ask on the desktop yet, and tries again: {e}");
                    }
                    std::thread::sleep(self.look_again);
                }
            }
        }
    }

    fn is_lost(&self, login: &str) -> bool {
        matches!(self.files.token(), Ok(Some(token)) if token.login == login)
    }

    /// Offer to log in, as often as the user wants to try.
    fn ask(&self, mut text: String, login: &str) {
        let is_lost = || self.is_lost(login);
        while is_lost() && self.desktop.show(&text, Some(&is_lost)).unwrap_or(false) {
            // It can be answered long after the login.
            if !is_lost() {
                return;
            }
            let page = self.find_page().and_then(|found| {
                // Not once more by itself then.
                if let Err(e) = self.claim_page(login, false) {
                    debug!("Sync: {e}");
                }
                self.log_in(login, &found)
            });
            match page {
                Ok(true) => return,
                Ok(false) => {}
                Err(e) => {
                    warn!("Sync: {e}");
                    text = format!("The login did not work: {e}.");
                }
            }
        }
    }

    /// Open the page by itself, once the user can see it.
    fn open_page(&self, login: &str) {
        while self.is_lost(login) {
            let lost = match self.files.lost_login() {
                Ok(Some(lost)) if lost.login == login && !lost.page_opened => lost,
                _ => return,
            };
            if is_due(&lost, unix_seconds()) && self.desktop.is_visible() {
                match self.find_page() {
                    // There is no page to open yet.
                    Err(e) => debug!("Sync: {e}"),
                    Ok(found) => {
                        // On disk before it opens, so that no restart opens it again.
                        let page = self
                            .claim_page(login, true)
                            .and_then(|is_first| Ok(!is_first || self.log_in(login, &found)?));
                        if let Err(e) = page {
                            warn!("Sync: {e}");
                            self.show(&format!("The login did not work: {e}."));
                        }
                        return;
                    }
                }
            }
            std::thread::sleep(self.look_again);
        }
    }

    fn pins(&self) -> Result<Pins, String> {
        self.files
            .pins()?
            .ok_or_else(|| Stop::NotLoggedIn.to_string())
    }

    /// Where the provider answers now.
    fn find_page(&self) -> Result<Endpoints, String> {
        discover(&Http::new(), &self.pins()?.issuer)
    }

    /// Remember that the page of `login` opens, by itself or not. Returns whether it is the first one.
    fn claim_page(&self, login: &str, by_itself: bool) -> Result<bool, String> {
        let _lock = self.files.lock()?;
        let mut lost = self.files.lost_login()?.unwrap_or_default();
        let is_first = lost.login != login || !lost.page_opened;
        if is_first {
            lost.login = login.to_string();
            lost.page_opened = true;
            if by_itself {
                lost.last_page = Some(unix_seconds());
            }
            self.files.save_lost_login(&lost)?;
        }
        Ok(is_first)
    }

    /// Open the page, and take the new login if it is for the same account. Returns whether it is done.
    fn log_in(&self, login: &str, found: &Endpoints) -> Result<bool, String> {
        let number = self.attempt.fetch_add(1, Ordering::AcqRel) + 1;
        let by_hand = "run `passless sync login`";
        let http = Http::new();
        let pins = self.pins()?;
        if found.authorization != pins.endpoints.authorization {
            return Err(format!(
                "the login provider has another login page than before: {by_hand}"
            ));
        }
        let endpoints = &pins.endpoints;
        let scopes = &self.config.scopes;
        let attempt = Attempt::new(endpoints, &pins.issuer, &pins.client_id, scopes)?;
        self.desktop
            .open(&attempt.url)
            .map_err(|e| format!("{e}: {by_hand}"))?;
        let is_over = || self.attempt.load(Ordering::Acquire) != number || !self.is_lost(login);
        let Some(code) = attempt.wait(Instant::now() + LOGIN_TIMEOUT, is_over)? else {
            return Ok(false);
        };
        let tokens = attempt.redeem(&http, endpoints, &code);
        let tokens = tokens.map_err(|e| e.to_string())?;
        let (info, _) = info_for(&http, &pins.server, &tokens.access)?;
        // The address of the page is not secret: somebody else could have used it with their account.
        if info.store != pins.store {
            return Err("you logged in with another account, so nothing was sent".to_string());
        }
        if info.key != pins.key {
            return Err(Stop::KeyChanged.to_string());
        }
        let _lock = self.files.lock()?;
        if self.is_lost(login) {
            self.files.save_token(&tokens.new_login()?)?;
            info!("Sync: logged in");
        }
        Ok(true)
    }
}

/// Whether the last page that opened by itself is long ago. Not if the clock says that it is to come.
pub(super) fn is_due(lost: &LostLogin, now: u64) -> bool {
    lost.last_page
        .is_none_or(|last| now.checked_sub(last).is_some_and(|ago| ago >= PAGE_GAP))
}
