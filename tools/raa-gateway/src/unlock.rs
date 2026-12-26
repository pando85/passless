//! Opening a user's passkey store with the access token they present (`[[oidc]] unlock_store`), for
//! daemon profiles with `storage.vault`.
//!
//! The token goes to `passless agent-admin profile unlock` on standard input: never in an argument, the
//! environment or a file, and never to a wrapper. The daemon locks a store some minutes after the last
//! unlock, so the token of a later request opens it again while the user is active; it is locked at once
//! when the user's last session ends.

use crate::files::restore_limit;
use crate::session::Wrapper;
use crate::token::Principal;

use std::collections::HashMap;
use std::fmt;
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Mutex;
use tokio::task::JoinSet;

/// Well within the daemon's limit (15 minutes), so that an active user's store never locks.
const UNLOCK_AGAIN: Duration = Duration::from_secs(5 * 60);
/// Between attempts after a failure: short, since the user has no session until one succeeds.
const RETRY: Duration = Duration::from_secs(5);
/// Before a store that could not be locked is locked again, doubled each time up to the longest.
const LOCK_RETRY: Duration = Duration::from_millis(if cfg!(test) { 10 } else { 5_000 });
const LONGEST_LOCK_RETRY: Duration = Duration::from_secs(5 * 60);
/// The daemon's own requests to Vault time out before.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
/// For locking all stores when the gateway stops.
const STOP_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 10 });

/// A command that failed.
#[derive(Debug)]
pub struct Failure {
    text: String,
    /// It will fail again: the daemon does not know the profile, or there is no such program.
    lasting: bool,
}

impl From<String> for Failure {
    fn from(text: String) -> Self {
        Self {
            text,
            lasting: false,
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

#[derive(Default)]
struct Store {
    unlocked: Option<Instant>,
    /// The token ID of the user it is open for, set before the command starts: a failed one may have opened
    /// the store.
    maybe_open: Option<String>,
    failed: Option<Instant>,
    /// Counts the attempts to open or to lock it. One that locks it later gives up when there was another.
    attempts: u64,
}

/// The stores of the users with sessions, by profile. A profile belongs to one user at a time, but a change of
/// the configuration can give it to another.
#[derive(Default)]
pub struct Stores {
    /// A store's lock is held while its command runs: the unlocks and locks of a profile never cross, and
    /// users with different ones do not wait for each other.
    stores: StdMutex<HashMap<String, Arc<Mutex<Store>>>>,
    /// The gateway is stopping: nothing opens a store any more.
    stopping: AtomicBool,
}

impl Stores {
    fn store(&self, principal: &Principal) -> Arc<Mutex<Store>> {
        let mut stores = self.stores.lock().unwrap_or_else(|e| e.into_inner());
        stores.entry(principal.profile.clone()).or_default().clone()
    }

    /// Open the store with `token`, unless it was opened a moment ago and this is not a `new_session`,
    /// which must not find that the daemon has locked it meanwhile. Not if the user is not `allowed` any more:
    /// it may be another user's now.
    pub async fn unlock(
        &self,
        wrapper: &Wrapper,
        principal: &Principal,
        token: &str,
        new_session: bool,
        allowed: impl Fn() -> bool,
    ) -> Result<(), Failure> {
        let store = self.store(principal);
        let mut store = store.lock().await;
        if self.stopping.load(Ordering::SeqCst) {
            return Err("the gateway is stopping".to_string().into());
        }
        let recent =
            |at: Option<Instant>, limit| at.is_some_and(|at: Instant| at.elapsed() < limit);
        if !new_session && recent(store.unlocked, UNLOCK_AGAIN) {
            return Ok(());
        }
        if !allowed() {
            return Err("the user's access was changed".to_string().into());
        }
        let user = Some(&principal.token_id);
        if store.maybe_open.is_some() && store.maybe_open.as_ref() != user {
            // The daemon opens it for one user at a time. If this fails, it says so below.
            close(wrapper, &principal.profile, &mut store).await;
            store.failed = None;
        }
        if recent(store.failed, RETRY) {
            return Err("the last attempt failed".to_string().into());
        }
        store.maybe_open = user.cloned();
        store.attempts += 1;
        match run(wrapper, "unlock", &principal.profile, Some(token)).await {
            Ok(()) => {
                store.unlocked = Some(Instant::now());
                store.failed = None;
                Ok(())
            }
            Err(e) => {
                store.failed = Some(Instant::now());
                Err(e)
            }
        }
    }

    /// Lock the store that is open for this user, unless `in_use` once no unlock is running. If that fails, go
    /// on trying in the background until it is locked, it is opened again, there is no use in it or the gateway
    /// stops.
    pub async fn lock(&self, wrapper: &Wrapper, principal: &Principal, in_use: impl Fn() -> bool) {
        if self.stopping.load(Ordering::SeqCst) {
            // `stop` does it, with all others.
            return;
        }
        let store = self.store(principal);
        let mut locked = store.lock().await;
        if locked.maybe_open.as_ref() != Some(&principal.token_id) || in_use() {
            return;
        }
        if close(wrapper, &principal.profile, &mut locked).await != Closed::NotYet {
            return;
        }
        let attempts = locked.attempts;
        drop(locked);
        tokio::spawn(lock_later(
            wrapper.clone(),
            principal.profile.clone(),
            store,
            attempts,
        ));
    }

    /// Open no more stores, and leave locking them to [`Self::stop`].
    pub fn open_no_more(&self) {
        self.stopping.store(true, Ordering::SeqCst);
    }

    /// Lock every store, also those whose sessions are still ending or starting, and open no more. Together
    /// they have [`STOP_TIMEOUT`].
    pub async fn stop(&self, wrapper: &Wrapper) {
        self.open_no_more();
        let stores: Vec<_> = {
            let stores = self.stores.lock().unwrap_or_else(|e| e.into_inner());
            stores.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        let mut closing = JoinSet::new();
        for (profile, store) in stores {
            let wrapper = wrapper.clone();
            closing.spawn(async move {
                close(&wrapper, &profile, &mut *store.lock().await).await;
            });
        }
        let all = async { while closing.join_next().await.is_some() {} };
        if tokio::time::timeout(STOP_TIMEOUT, all).await.is_err() {
            log::warn!(
                "{} passkey stores were not locked in time; the daemon locks them later",
                closing.len()
            );
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Closed {
    Done,
    /// It failed, and may work later.
    NotYet,
    /// It failed, and would again.
    Never,
}

/// Lock a store that may be open.
async fn close(wrapper: &Wrapper, profile: &str, store: &mut Store) -> Closed {
    let Some(user) = &store.maybe_open else {
        return Closed::Done;
    };
    store.unlocked = None;
    store.attempts += 1;
    if let Err(e) = run(wrapper, "lock", profile, None).await {
        log::warn!("the passkey store of '{user}' could not be locked: {e}");
        return if e.lasting {
            Closed::Never
        } else {
            Closed::NotYet
        };
    }
    store.maybe_open = None;
    Closed::Done
}

/// Lock a store after the last attempt, number `attempts`, failed.
async fn lock_later(
    wrapper: Wrapper,
    profile: String,
    store: Arc<Mutex<Store>>,
    mut attempts: u64,
) {
    let mut wait = LOCK_RETRY;
    loop {
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(LONGEST_LOCK_RETRY);
        let mut store = store.lock().await;
        if store.attempts != attempts {
            return;
        }
        match close(&wrapper, &profile, &mut store).await {
            Closed::Done => {
                log::info!("the passkey store of profile '{profile}' is locked now");
                return;
            }
            Closed::NotYet => {}
            Closed::Never => return,
        }
        attempts = store.attempts;
    }
}

async fn run(
    wrapper: &Wrapper,
    action: &str,
    profile: &str,
    input: Option<&str>,
) -> Result<(), Failure> {
    let args = ["profile", action, profile];
    let output = admin(wrapper, &args, input, COMMAND_TIMEOUT).await?;
    if output.status.success() {
        return Ok(());
    }
    let error = last_line(&output.stderr);
    Err(Failure {
        text: format!("{}: {error}", output.status),
        // The daemon's error code.
        lasting: error.contains("[not_found]"),
    })
}

/// The last line of what a command wrote.
pub(crate) fn last_line(text: &[u8]) -> String {
    let text = String::from_utf8_lossy(text);
    let line = text.trim().rsplit('\n').next();
    line.unwrap_or_default().to_string()
}

/// Run `passless agent-admin` with `args`, and `input` on standard input: whatever is secret goes there.
pub(crate) async fn admin(
    wrapper: &Wrapper,
    args: &[&str],
    input: Option<&str>,
    limit: Duration,
) -> Result<Output, Failure> {
    let mut command = Command::new(&wrapper.program);
    command
        .arg("agent-admin")
        .args(args)
        .env_clear()
        .envs(wrapper.environment(std::env::vars_os()))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    restore_limit(command.as_std_mut());
    let mut child = command.spawn().map_err(|e| Failure {
        text: format!("cannot start {}: {e}", wrapper.program.display()),
        lasting: e.kind() == std::io::ErrorKind::NotFound,
    })?;
    let stdin = child.stdin.take();
    let exchange = async {
        if let (Some(mut stdin), Some(input)) = (stdin, input) {
            // A failure shows in the exit status.
            let _ = stdin.write_all(input.as_bytes()).await;
        }
        child.wait_with_output().await
    };
    let output = tokio::time::timeout(limit, exchange)
        .await
        .map_err(|_| "timed out".to_string())?
        .map_err(|e| e.to_string())?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `passless` that logs what it is asked to do, and fails to lock while there is a file `broken`: with
    /// what is in it, if anything, as its error. It takes a while to lock if there is a file `slow`.
    struct Admin {
        dir: tempfile::TempDir,
        wrapper: Wrapper,
    }

    impl Admin {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let (source, program) = (dir.path().join("source"), dir.path().join("admin"));
            std::fs::write(
                &source,
                "#!/bin/sh\ncd \"${0%/*}\"\necho \"$3 $4\" >> log\n\
                 [ \"$3\" = lock ] || exit 0\n[ ! -e slow ] || sleep 1\n[ ! -e broken ] || { cat broken >&2; exit 1; }\n",
            )
            .unwrap();
            // By another process. One that another test starts just then would keep a file that is written
            // here open, and it could not be run.
            let installed = std::process::Command::new("install")
                .args(["-m", "700"])
                .args([&source, &program])
                .status();
            assert!(installed.unwrap().success());
            let wrapper = Wrapper {
                program,
                with_access_tool: false,
                pass_env: Vec::new(),
            };
            Self { dir, wrapper }
        }

        fn break_lock(&self, broken: bool) {
            let path = self.dir.path().join("broken");
            if broken {
                std::fs::write(path, "").unwrap();
            } else {
                std::fs::remove_file(path).unwrap();
            }
        }

        fn log(&self) -> Vec<String> {
            let log = std::fs::read_to_string(self.dir.path().join("log")).unwrap();
            log.lines().map(str::to_string).collect()
        }

        /// The log once it has `count` lines or more.
        async fn log_of(&self, count: usize) -> Vec<String> {
            for _ in 0..500 {
                if self.log().len() >= count {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            self.log()
        }

        /// The log once nothing is added any more.
        async fn last_log(&self) -> Vec<String> {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let log = self.log();
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(self.log(), log, "it still goes on");
            log
        }
    }

    fn user(name: &str) -> Principal {
        Principal {
            token_id: format!("oidc:idp:{name}-id"),
            profile: name.into(),
            ..alice()
        }
    }

    fn alice() -> Principal {
        Principal {
            token_id: "oidc:idp:alice-id".into(),
            profile: "alice".into(),
            server: None,
            credential: crate::token::Credential::Oidc { unlock_store: true },
            rule: None,
            max_sessions: None,
            claims: crate::token::TokenClaims::default(),
        }
    }

    /// For a new session.
    async fn open(stores: &Stores, wrapper: &Wrapper, user: &Principal) -> Result<(), Failure> {
        stores.unlock(wrapper, user, "t", true, || true).await
    }

    #[tokio::test]
    async fn a_store_that_another_user_has_now_is_left_to_them() {
        let (admin, stores) = (Admin::new(), Stores::default());
        let wrapper = &admin.wrapper;
        let [alice, bob] = ["alice", "bob"].map(|name| Principal {
            profile: "home".into(),
            ..user(name)
        });
        open(&stores, wrapper, &alice).await.unwrap();
        open(&stores, wrapper, &bob).await.unwrap();
        let log = ["unlock home", "lock home", "unlock home"];
        assert_eq!(admin.log(), log, "for one user at a time");

        // What is left of alice's last session and requests.
        stores.lock(wrapper, &alice, || false).await;
        for new_session in [false, true] {
            let _ = stores
                .unlock(wrapper, &alice, "t", new_session, || false)
                .await;
        }
        assert_eq!(admin.log(), log);
        stores.lock(wrapper, &bob, || false).await;
        assert_eq!(admin.log().last().unwrap(), "lock home");
        assert_eq!(admin.log().len(), 4);
    }

    #[tokio::test]
    async fn stopping_locks_what_is_open_and_opens_no_more() {
        let (admin, alice, stores) = (Admin::new(), alice(), Stores::default());
        let wrapper = &admin.wrapper;
        open(&stores, wrapper, &alice).await.unwrap();
        stores.stop(wrapper).await;
        stores.stop(wrapper).await;
        assert!(open(&stores, wrapper, &alice).await.is_err());
        assert_eq!(admin.log(), ["unlock alice", "lock alice"]);
    }

    #[tokio::test]
    async fn a_store_that_could_not_be_locked_is_locked_later() {
        let (admin, alice, stores) = (Admin::new(), alice(), Stores::default());
        let wrapper = &admin.wrapper;
        admin.break_lock(true);
        open(&stores, wrapper, &alice).await.unwrap();
        stores.lock(wrapper, &alice, || false).await;
        assert!(admin.log_of(4).await.len() >= 4);
        admin.break_lock(false);
        let log = admin.last_log().await;
        assert!(log[1..].iter().all(|line| line == "lock alice"), "{log:?}");
        // Locked: there is nothing left to do.
        stores.lock(wrapper, &alice, || false).await;
        stores.stop(wrapper).await;
        assert_eq!(admin.log(), log);
    }

    #[tokio::test]
    async fn a_store_that_its_user_opens_again_is_not_locked() {
        let (admin, alice, stores) = (Admin::new(), alice(), Stores::default());
        let wrapper = &admin.wrapper;
        admin.break_lock(true);
        open(&stores, wrapper, &alice).await.unwrap();
        stores.lock(wrapper, &alice, || false).await;
        admin.log_of(3).await;
        open(&stores, wrapper, &alice).await.unwrap();
        assert_eq!(admin.last_log().await.last().unwrap(), "unlock alice");
    }

    #[tokio::test]
    async fn a_store_that_is_not_there_any_more_is_not_locked_again() {
        let (admin, alice, stores) = (Admin::new(), alice(), Stores::default());
        let wrapper = &admin.wrapper;
        open(&stores, wrapper, &alice).await.unwrap();
        let error = "Error: protocol error: [not_found] profile 'alice' does not exist\n";
        std::fs::write(admin.dir.path().join("broken"), error).unwrap();
        stores.lock(wrapper, &alice, || false).await;
        assert_eq!(admin.last_log().await, ["unlock alice", "lock alice"]);
    }

    #[tokio::test]
    async fn stopping_locks_all_stores_at_once() {
        let (admin, stores) = (Admin::new(), Stores::default());
        let wrapper = &admin.wrapper;
        for i in 0..8 {
            let user = user(&format!("user{i}"));
            open(&stores, wrapper, &user).await.unwrap();
        }
        std::fs::write(admin.dir.path().join("slow"), "").unwrap();
        let started = Instant::now();
        stores.stop(wrapper).await;
        assert!(started.elapsed() < STOP_TIMEOUT, "one after another");
        assert_eq!(admin.log().len(), 16);
    }

    #[tokio::test]
    async fn stopping_does_not_wait_for_a_store_for_ever() {
        let (admin, alice, stores) = (Admin::new(), alice(), Stores::default());
        let wrapper = &admin.wrapper;
        open(&stores, wrapper, &alice).await.unwrap();
        let store = stores.store(&alice);
        let _busy = store.lock().await;
        let stopped = tokio::time::timeout(STOP_TIMEOUT * 2, stores.stop(wrapper)).await;
        assert!(stopped.is_ok());
    }

    #[tokio::test]
    async fn stopping_tries_once_more_to_lock_a_store() {
        let (admin, alice, stores) = (Admin::new(), alice(), Stores::default());
        let wrapper = &admin.wrapper;
        admin.break_lock(true);
        open(&stores, wrapper, &alice).await.unwrap();
        stores.lock(wrapper, &alice, || false).await;
        let before = admin.log().len();
        stores.stop(wrapper).await;
        assert!(admin.log().len() > before);
        admin.last_log().await;
    }
}
