//! Opening a user's passkey store with the access token they present (`[[oidc]] unlock_store`), for
//! daemon profiles with `storage.vault`.
//!
//! The token goes to `passless agent-admin profile unlock` on standard input: never in an argument, the
//! environment or a file, and never to a wrapper. The daemon locks a store some minutes after the last
//! unlock, so the token of a later request opens it again while the user is active; it is locked at once
//! when the user's last session ends.

use crate::session::Wrapper;
use crate::token::Principal;

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Mutex;

/// Well within the daemon's limit (15 minutes), so that an active user's store never locks.
const UNLOCK_AGAIN: Duration = Duration::from_secs(5 * 60);
/// Between attempts after a failure: short, since the user has no session until one succeeds.
const RETRY: Duration = Duration::from_secs(5);
/// The daemon's own requests to Vault time out before.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Default)]
struct Store {
    unlocked: Option<Instant>,
    /// The profile, set before the command starts: a failed one may have opened the store.
    maybe_open: Option<String>,
    failed: Option<Instant>,
}

/// The stores of the users with sessions, by token ID.
#[derive(Default)]
pub struct Stores {
    /// A store's lock is held while its command runs: one user's unlock and lock never cross, and
    /// users do not wait for each other.
    stores: StdMutex<HashMap<String, Arc<Mutex<Store>>>>,
    /// The gateway is stopping: nothing opens a store any more.
    stopping: AtomicBool,
}

impl Stores {
    fn store(&self, principal: &Principal) -> Arc<Mutex<Store>> {
        let mut stores = self.stores.lock().unwrap_or_else(|e| e.into_inner());
        stores
            .entry(principal.token_id.clone())
            .or_default()
            .clone()
    }

    /// Open the store with `token`, unless it was opened a moment ago and this is not a `new_session`,
    /// which must not find that the daemon has locked it meanwhile.
    pub async fn unlock(
        &self,
        wrapper: &Wrapper,
        principal: &Principal,
        token: &str,
        new_session: bool,
    ) -> Result<(), String> {
        let store = self.store(principal);
        let mut store = store.lock().await;
        if self.stopping.load(Ordering::SeqCst) {
            return Err("the gateway is stopping".to_string());
        }
        let recent =
            |at: Option<Instant>, limit| at.is_some_and(|at: Instant| at.elapsed() < limit);
        if !new_session && recent(store.unlocked, UNLOCK_AGAIN) {
            return Ok(());
        }
        if recent(store.failed, RETRY) {
            return Err("the last attempt failed".to_string());
        }
        store.maybe_open = Some(principal.profile.clone());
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

    /// Lock the store, unless `in_use` once no unlock is running.
    pub async fn lock(&self, wrapper: &Wrapper, principal: &Principal, in_use: impl Fn() -> bool) {
        let store = self.store(principal);
        let mut store = store.lock().await;
        if !in_use() {
            close(wrapper, &principal.token_id, &mut store).await;
        }
    }

    /// Lock every store, also those whose sessions are still ending or starting, and open no more.
    pub async fn stop(&self, wrapper: &Wrapper) {
        self.stopping.store(true, Ordering::SeqCst);
        let stores: Vec<_> = {
            let stores = self.stores.lock().unwrap_or_else(|e| e.into_inner());
            stores.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        for (token_id, store) in stores {
            close(wrapper, &token_id, &mut *store.lock().await).await;
        }
    }
}

async fn close(wrapper: &Wrapper, token_id: &str, store: &mut Store) {
    let Some(profile) = store.maybe_open.take() else {
        return;
    };
    store.unlocked = None;
    if let Err(e) = run(wrapper, "lock", &profile, None).await {
        log::warn!(
            "the passkey store of '{token_id}' could not be locked and locks by itself later: {e}"
        );
    }
}

async fn run(
    wrapper: &Wrapper,
    action: &str,
    profile: &str,
    input: Option<&str>,
) -> Result<(), String> {
    let mut child = Command::new(&wrapper.program)
        .args(["agent-admin", "profile", action, profile])
        .env_clear()
        .envs(wrapper.environment(std::env::vars_os()))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("cannot start {}: {e}", wrapper.program.display()))?;
    let stdin = child.stdin.take();
    let exchange = async {
        if let (Some(mut stdin), Some(input)) = (stdin, input) {
            // A failure shows in the exit status.
            let _ = stdin.write_all(input.as_bytes()).await;
        }
        child.wait_with_output().await
    };
    let output = tokio::time::timeout(COMMAND_TIMEOUT, exchange)
        .await
        .map_err(|_| "timed out".to_string())?
        .map_err(|e| e.to_string())?;
    if output.status.success() {
        return Ok(());
    }
    let error = String::from_utf8_lossy(&output.stderr);
    let error = error.trim().rsplit('\n').next().unwrap_or_default();
    Err(format!("{}: {error}", output.status))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn stopping_locks_what_is_open_and_opens_no_more() {
        let dir = tempfile::tempdir().unwrap();
        let (program, log) = (dir.path().join("admin"), dir.path().join("log"));
        std::fs::write(
            &program,
            format!("#!/bin/sh\necho \"$3 $4\" >> '{}'\n", log.display()),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        let wrapper = Wrapper {
            program,
            with_access_tool: false,
            pass_env: Vec::new(),
        };
        let alice = Principal {
            token_id: "oidc:idp:alice-id".into(),
            profile: "alice".into(),
            server: None,
            credential: crate::token::Credential::Oidc { unlock_store: true },
        };
        let stores = Stores::default();
        stores.unlock(&wrapper, &alice, "t", true).await.unwrap();
        stores.stop(&wrapper).await;
        stores.stop(&wrapper).await;
        assert!(stores.unlock(&wrapper, &alice, "t", true).await.is_err());
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "unlock alice\nlock alice\n"
        );
    }
}
