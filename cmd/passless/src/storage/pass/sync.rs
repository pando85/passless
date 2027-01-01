//! Operation-scoped Git synchronization for the pass backend.
//!
//! Credential and PIN storage share this coordinator. A logical authenticator
//! operation opens a transaction, individual storage accesses lazily prepare
//! (pull) at most once, and all Git-visible writes are finalized in one commit
//! and push when the outer operation ends.

use super::availability::{Availability, AvailabilityPolicy};

use crate::storage::GitCopies;

use git2::Repository;
use log::{debug, info, warn};
use passless_core::error::Error;
use prs_lib::Store;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

const PASS_GIT_SSH_AUTH_SOCK_ENV: &str = "PASSLESS_PASS_GIT_SSH_AUTH_SOCK";
const SSH_AUTH_SOCK_ENV: &str = "SSH_AUTH_SOCK";
#[cfg(not(windows))]
const PASS_GIT_SYNC_HELPER_BIN: &str = "passless-git-sync";
#[cfg(windows)]
const PASS_GIT_SYNC_HELPER_BIN: &str = "passless-git-sync.exe";

/// Minimum time between two pulls for reads outside an operation. One agent ceremony reads the
/// store several times in a burst (candidate selection, then the chosen credential), and one pull
/// serves the whole burst.
const READ_PULL_MIN_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub struct PassGitSync {
    state: Arc<Mutex<SyncState>>,
    policy: AvailabilityPolicy,
}

/// An implicit one-call operation (see [`PassGitSync::implicit_operation`]). Dropping it ends
/// the operation, committing and pushing what the call marked dirty.
#[derive(Debug)]
pub struct ImplicitOperation {
    sync: PassGitSync,
}

impl Drop for ImplicitOperation {
    fn drop(&mut self) {
        self.sync.end_operation();
    }
}

#[derive(Debug)]
struct SyncState {
    store_path: PathBuf,
    enabled: bool,
    auto_push: bool,
    depth: usize,
    prepared: bool,
    dirty: bool,
    messages: Vec<String>,
    /// When [`PassGitSync::prepare_for_read`] last pulled outside an operation.
    last_read_pull: Option<Instant>,
    policy: AvailabilityPolicy,
    availability: Option<Availability>,
    availability_epoch: u64,
    local_only_paths: Vec<PathBuf>,
    exclude_patterns: Vec<String>,
    excludes_epoch: Option<u64>,
    /// Whether the last availability probe failed, to warn once per failure period.
    probe_failed: bool,
}

impl SyncState {
    fn observe_availability(&mut self) -> passless_core::error::Result<u64> {
        if self.policy == AvailabilityPolicy::Standard {
            return Ok(0);
        }
        let observed = match self.policy.probe(&self.store_path) {
            Ok(observed) => {
                self.probe_failed = false;
                observed
            }
            Err(error) => {
                // Usually a sandbox hiding /proc/self/mountinfo or the store.
                // Fail closed, but make the cause visible in the normal log.
                if self.probe_failed {
                    debug!("Password store availability probe failed: {error}");
                } else {
                    warn!(
                        "Password store availability probe failed for {:?}: {error}",
                        self.store_path
                    );
                }
                self.probe_failed = true;
                Availability::Unavailable
            }
        };
        if self.availability != Some(observed) {
            let was_ready = self.availability.map(Availability::is_ready);
            if was_ready != Some(observed.is_ready()) {
                if observed.is_ready() {
                    info!("Password store at {:?} is available", self.store_path);
                } else {
                    info!(
                        "Password store at {:?} is not available ({observed:?}); refusing access",
                        self.store_path
                    );
                }
            } else {
                debug!("Password store identity changed: {observed:?}");
            }
            let same_coffin_root = matches!(
                (self.availability, observed),
                (
                    Some(Availability::CoffinReady {
                        device: a,
                        inode: b,
                        ..
                    }),
                    Availability::CoffinReady {
                        device: c,
                        inode: d,
                        ..
                    }
                ) if a == c && b == d
            );
            self.availability = Some(observed);
            self.availability_epoch = self.availability_epoch.wrapping_add(1);
            self.prepared = false;
            self.last_read_pull = None;
            // A root directory's ctime can also change when our own write
            // creates a new scope. Preserve pending commits in that case.
            // A detected closure or changed mount must never be finalized.
            if !same_coffin_root {
                self.dirty = false;
                self.messages.clear();
            }
        }
        if observed.is_ready() {
            Ok(self.availability_epoch)
        } else {
            Err(Error::Storage(format!("Password store is {observed:?}")))
        }
    }

    fn ready_for_git(&mut self) -> bool {
        let Ok(epoch) = self.observe_availability() else {
            return false;
        };
        if self.policy != AvailabilityPolicy::Standard
            && (!self.store_path.join(".git").exists()
                || !Repository::open(&self.store_path).is_ok_and(|repo| repo.workdir().is_some()))
        {
            // Git is optional. Do not discover an unrelated parent repository.
            self.excludes_epoch = None;
            return false;
        }
        if self.policy != AvailabilityPolicy::Standard && self.excludes_epoch != Some(epoch) {
            for path in &self.local_only_paths {
                PassGitSync::exclude_local_path(&self.store_path, path);
            }
            for pattern in &self.exclude_patterns {
                PassGitSync::exclude_pattern(&self.store_path, pattern);
            }
            self.excludes_epoch = Some(epoch);
        }
        true
    }
}

impl PassGitSync {
    pub fn new(store_path: PathBuf, enabled: bool, auto_push: bool) -> Self {
        Self::new_with_availability(store_path, enabled, auto_push, AvailabilityPolicy::Standard)
    }

    pub fn new_with_availability(
        store_path: PathBuf,
        enabled: bool,
        auto_push: bool,
        policy: AvailabilityPolicy,
    ) -> Self {
        Self {
            policy,
            state: Arc::new(Mutex::new(SyncState {
                store_path,
                enabled,
                auto_push,
                depth: 0,
                prepared: false,
                dirty: false,
                messages: Vec::new(),
                last_read_pull: None,
                policy,
                availability: None,
                availability_epoch: 0,
                local_only_paths: Vec::new(),
                exclude_patterns: Vec::new(),
                excludes_epoch: None,
                probe_failed: false,
            })),
        }
    }

    /// Standard stores bypass the coordinator and perform no additional I/O.
    pub fn availability_epoch(&self) -> passless_core::error::Result<u64> {
        if self.policy == AvailabilityPolicy::Standard {
            return Ok(0);
        }
        self.lock_state().observe_availability()
    }

    #[cfg(feature = "sync")]
    pub fn policy(&self) -> AvailabilityPolicy {
        self.policy
    }

    /// What a deletion does to the file elsewhere.
    pub fn copies(&self) -> GitCopies {
        let state = self.lock_state();
        let repository = match state.enabled {
            true => Repository::open(&state.store_path).ok(),
            false => None,
        };
        let Some(repository) = repository else {
            return GitCopies::None;
        };
        let has_remote = repository
            .remotes()
            .is_ok_and(|remotes| !remotes.is_empty());
        match state.auto_push && has_remote {
            true => GitCopies::Pushed,
            false => GitCopies::History,
        }
    }

    pub fn is_managed(&self) -> bool {
        self.policy != AvailabilityPolicy::Standard
    }

    /// Pull once during backend construction so the initial credential index
    /// and PIN state are loaded from the latest local/remote Git state.
    pub fn prepare_startup(&self) {
        let mut state = self.lock_state();
        if !state.enabled || !state.ready_for_git() {
            return;
        }
        if let Err(error) = Self::prepare_store(&state.store_path) {
            warn!("Failed to prepare password-store Git sync during startup: {error}");
        }
    }

    /// Begin a logical Passless operation. Network I/O is lazy and only occurs
    /// if this operation actually touches synchronized pass state.
    pub fn begin_operation(&self) {
        let mut state = self.lock_state();
        if !state.enabled {
            return;
        }
        if state.depth == 0 {
            state.prepared = false;
        }
        state.depth += 1;
    }

    /// Begin a one-storage-call transaction when code accesses pass storage
    /// outside the normal CTAP operation boundary (for example agent paths).
    /// Returns a guard when the caller owns the implicit transaction. The
    /// transaction ends when the guard is dropped, including when the thread
    /// unwinds, so a panic between the begin and the end cannot leave the depth
    /// counter raised (which would stop Git sync for the process lifetime).
    #[must_use = "the implicit operation ends when the guard is dropped"]
    pub fn implicit_operation(&self) -> Option<ImplicitOperation> {
        let mut state = self.lock_state();
        if !state.enabled || state.depth != 0 {
            return None;
        }
        state.depth = 1;
        state.prepared = false;
        drop(state);
        Some(ImplicitOperation { sync: self.clone() })
    }

    /// Lock the coordinator's state, recovering a poisoned lock. The state is
    /// plain data (a depth counter, flags and pending messages), and a panic
    /// while it is held at worst leaves a stale `prepared` or `dirty` flag, a
    /// retry that the next operation makes anyway. Ignoring a poisoned lock
    /// instead would stop Git sync for the process lifetime.
    fn lock_state(&self) -> MutexGuard<'_, SyncState> {
        self.state.lock().unwrap_or_else(|poisoned| {
            warn!("pass Git sync lock was poisoned by a panicked thread; recovering");
            self.state.clear_poison();
            poisoned.into_inner()
        })
    }

    /// Pull at most once for the active operation.
    pub fn prepare_if_needed(&self) {
        let mut state = self.lock_state();
        if !state.enabled || state.depth == 0 || !state.ready_for_git() || state.prepared {
            return;
        }

        if let Err(error) = Self::prepare_store(&state.store_path) {
            warn!("Failed to prepare password-store Git sync: {error}");
        }
        // Do not hammer a failing/slow remote repeatedly inside one operation.
        state.prepared = true;
    }

    /// Pull before a credential read, so the read sees what another clone pushed (a new passkey,
    /// a sign counter). Inside an operation this is [`Self::prepare_if_needed`]: at most one pull
    /// per operation. Outside one (the agent paths open none), at most one pull per
    /// [`READ_PULL_MIN_INTERVAL`].
    ///
    /// Without it a long-running process reads its clone as of its own last write. After another
    /// clone used the same passkey, it signs with a counter the relying party has already seen
    /// (and rejects), and the pull that precedes its counter write brings the newer file in only
    /// to overwrite it with the stale counter plus one.
    pub fn prepare_for_read(&self) {
        let mut state = self.lock_state();
        if !state.enabled {
            return;
        }
        if !state.ready_for_git() {
            return;
        }
        if state.depth > 0 {
            drop(state);
            self.prepare_if_needed();
            return;
        }
        if state
            .last_read_pull
            .is_some_and(|at| at.elapsed() < READ_PULL_MIN_INTERVAL)
        {
            return;
        }
        if let Err(error) = Self::prepare_store(&state.store_path) {
            warn!("Failed to pull the password store before a read: {error}");
        }
        state.last_read_pull = Some(Instant::now());
    }

    /// Whether the repository index contains unresolved merge conflicts.
    ///
    /// Conflicts are left in place for the user to resolve; callers must not treat a failed
    /// pull as permission to overwrite either side.
    pub fn has_conflicts(&self) -> bool {
        let state = self.lock_state();
        let Ok(repository) = Repository::open(&state.store_path) else {
            return false;
        };
        let Ok(mut index) = repository.index() else {
            return false;
        };
        index
            .conflicts()
            .is_ok_and(|mut conflicts| conflicts.any(|conflict| conflict.is_ok()))
    }

    /// Mark a synchronized file change. Local-only state must never call this.
    pub fn mark_dirty(&self, message: impl Into<String>) {
        let mut state = self.lock_state();
        if !state.enabled {
            return;
        }
        state.dirty = true;
        let message = message.into();
        if !state.messages.contains(&message) {
            state.messages.push(message);
        }
    }

    /// Finish a logical operation. The outermost operation produces at most one
    /// Git commit (and optionally push), irrespective of how many writes occurred.
    pub fn end_operation(&self) {
        let mut state = self.lock_state();
        if !state.enabled {
            return;
        }
        if state.depth == 0 {
            warn!("Ignoring unmatched pass Git sync end_operation");
            return;
        }

        state.depth -= 1;
        if state.depth != 0 {
            return;
        }

        if !state.ready_for_git() || !state.dirty {
            state.prepared = false;
            state.messages.clear();
            return;
        }

        if !state.prepared {
            if let Err(error) = Self::prepare_store(&state.store_path) {
                warn!("Failed to prepare password-store Git sync before finalize: {error}");
            }
            state.prepared = true;
        }

        // An unresolved merge must never be finalized. Keep the local changes and dirty
        // state so a later operation can retry after the user resolves the conflict.
        if Repository::open(&state.store_path)
            .ok()
            .and_then(|repository| repository.index().ok())
            .is_some_and(|mut index| {
                index
                    .conflicts()
                    .is_ok_and(|mut conflicts| conflicts.any(|conflict| conflict.is_ok()))
            })
        {
            warn!("Password-store Git sync has unresolved merge conflicts; skipping finalize");
            state.prepared = false;
            return;
        }

        let message = match state.messages.as_slice() {
            [only] => only.clone(),
            _ => "Update Passless authenticator state.".to_string(),
        };

        match Self::finalize_store(&state.store_path, &message, state.auto_push) {
            Ok(()) => {
                state.dirty = false;
                state.messages.clear();
            }
            Err(error) => {
                // Keep dirty state so a later operation can retry finalization.
                warn!("Failed to finalize password-store Git sync: {error}");
            }
        }
        state.prepared = false;
    }

    /// Add a machine-local path to the repository-local exclude file. This is
    /// intentionally not committed and therefore applies independently per clone.
    pub fn ensure_local_only_path(&self, path: &Path) {
        let mut state = self.lock_state();
        if self.is_managed() {
            if !state
                .local_only_paths
                .iter()
                .any(|existing| existing == path)
            {
                state.local_only_paths.push(path.to_path_buf());
                state.excludes_epoch = None;
            }
            state.ready_for_git();
            return;
        }
        let store_path = state.store_path.clone();
        drop(state);
        Self::exclude_local_path(&store_path, path);
    }

    fn exclude_local_path(store_path: &Path, path: &Path) {
        let Ok(repo) = Repository::discover(store_path) else {
            debug!("No Git repository found while configuring local-only pass state");
            return;
        };
        let Some(workdir) = repo.workdir() else {
            warn!("Password-store Git repository has no working directory");
            return;
        };
        let Ok(relative) = path.strip_prefix(workdir) else {
            warn!(
                "Local-only pass path {} is outside Git worktree {}",
                path.display(),
                workdir.display()
            );
            return;
        };

        let pattern = format!("/{}", relative.to_string_lossy().replace('\\', "/"));
        Self::add_exclude_pattern(&repo, &pattern);
    }

    /// Add `pattern` (a gitignore pattern) to the repository-local exclude file, so `git add .`
    /// (what prs-lib's commit runs) never stages a matching file. Like the local-only paths, this
    /// is not committed and applies per clone.
    pub fn ensure_local_exclude_pattern(&self, pattern: &str) {
        let mut state = self.lock_state();
        if self.is_managed() {
            if !state
                .exclude_patterns
                .iter()
                .any(|existing| existing == pattern)
            {
                state.exclude_patterns.push(pattern.to_string());
                state.excludes_epoch = None;
            }
            state.ready_for_git();
            return;
        }
        let store_path = state.store_path.clone();
        drop(state);
        Self::exclude_pattern(&store_path, pattern);
    }

    fn exclude_pattern(store_path: &Path, pattern: &str) {
        let Ok(repo) = Repository::discover(store_path) else {
            debug!("No Git repository found while configuring a local exclude pattern");
            return;
        };
        Self::add_exclude_pattern(&repo, pattern);
    }

    fn add_exclude_pattern(repo: &Repository, pattern: &str) {
        let exclude_path = repo.path().join("info").join("exclude");
        let mut contents = fs::read_to_string(&exclude_path).unwrap_or_default();
        if contents.lines().any(|line| line.trim() == pattern) {
            return;
        }
        if !contents.is_empty() && !contents.ends_with('\n') {
            contents.push('\n');
        }
        contents.push_str(pattern);
        contents.push('\n');
        if let Some(parent) = exclude_path.parent()
            && let Err(error) = fs::create_dir_all(parent)
        {
            warn!("Failed to create Git info directory: {error}");
            return;
        }
        if let Err(error) = fs::write(&exclude_path, contents) {
            warn!("Failed to add {pattern} to the Git exclude file: {error}");
        }
    }

    fn prepare_store(store_path: &Path) -> Result<(), String> {
        debug!("Preparing password-store Git sync");
        if let Some(ssh_auth_sock) = configured_ssh_auth_sock() {
            return run_sync_helper(
                store_path,
                SyncHelperAction::Prepare,
                None,
                ssh_auth_sock.as_os_str(),
            );
        }

        let store = Store::open(store_path.to_string_lossy().as_ref())
            .map_err(|error| format!("failed to open store: {error:?}"))?;
        store
            .sync()
            .prepare()
            .map_err(|error| format!("prepare failed: {error:?}"))
    }

    fn finalize_store(store_path: &Path, message: &str, auto_push: bool) -> Result<(), String> {
        debug!("Finalizing password-store Git sync: {message}");

        if !auto_push {
            // prs-lib's finalize() always pushes when a remote is configured.
            // Use its own commit implementation to retain local commits without
            // reaching any remote or needing the SSH helper.
            let store = Store::open(store_path.to_string_lossy().as_ref())
                .map_err(|error| format!("failed to open store: {error:?}"))?;
            let sync = store.sync();
            return if sync.is_init() {
                sync.commit_all(message, false)
                    .map_err(|error| format!("commit failed: {error:?}"))
            } else {
                Ok(())
            };
        }
        if let Some(ssh_auth_sock) = configured_ssh_auth_sock() {
            return run_sync_helper(
                store_path,
                SyncHelperAction::Finalize,
                Some(message),
                ssh_auth_sock.as_os_str(),
            );
        }

        let store = Store::open(store_path.to_string_lossy().as_ref())
            .map_err(|error| format!("failed to open store: {error:?}"))?;
        store
            .sync()
            .finalize(message)
            .map_err(|error| format!("finalize failed: {error:?}"))
    }
}

#[derive(Debug, Clone, Copy)]
enum SyncHelperAction {
    Prepare,
    Finalize,
}

impl SyncHelperAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Prepare => "prepare",
            Self::Finalize => "finalize",
        }
    }
}

fn configured_ssh_auth_sock() -> Option<OsString> {
    std::env::var_os(PASS_GIT_SSH_AUTH_SOCK_ENV).filter(|value| !value.is_empty())
}

fn sync_helper_path() -> Result<PathBuf, String> {
    let current_exe = std::env::current_exe()
        .map_err(|error| format!("failed to resolve Passless executable: {error}"))?;
    Ok(sync_helper_path_from_exe(&current_exe))
}

fn sync_helper_path_from_exe(current_exe: &Path) -> PathBuf {
    current_exe.with_file_name(PASS_GIT_SYNC_HELPER_BIN)
}

fn sync_helper_command(
    helper_path: &Path,
    store_path: &Path,
    action: SyncHelperAction,
    message: Option<&str>,
    ssh_auth_sock: &OsStr,
) -> Command {
    let mut command = Command::new(helper_path);
    command.arg(action.as_str()).arg(store_path);
    if let Some(message) = message {
        command.arg(message);
    }
    command.env(SSH_AUTH_SOCK_ENV, ssh_auth_sock);
    command
}

fn run_sync_helper(
    store_path: &Path,
    action: SyncHelperAction,
    message: Option<&str>,
    ssh_auth_sock: &OsStr,
) -> Result<(), String> {
    let helper_path = sync_helper_path()?;
    let output = sync_helper_command(&helper_path, store_path, action, message, ssh_auth_sock)
        .output()
        .map_err(|error| {
            format!(
                "failed to invoke {}: {error}",
                helper_path.to_string_lossy()
            )
        })?;

    if output.status.success() {
        return Ok(());
    }

    Err(sync_helper_failure(&helper_path, &output))
}

fn sync_helper_failure(helper_path: &Path, output: &Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if stderr.is_empty() {
        format!(
            "{} exited with {}",
            helper_path.to_string_lossy(),
            output.status
        )
    } else {
        format!(
            "{} exited with {}: {stderr}",
            helper_path.to_string_lossy(),
            output.status
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_sync_defers_local_excludes_until_vault_is_open() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = Repository::init(root).unwrap();
        let exclude = repo.path().join("info/exclude");
        let before = fs::read(&exclude).unwrap_or_default();
        fs::create_dir(root.join(".coffin")).unwrap();
        let archive = root.join(".coffin/coffin.tar.gpg");
        fs::write(&archive, "archive").unwrap();

        let sync = PassGitSync::new_with_availability(
            root.to_path_buf(),
            true,
            false,
            AvailabilityPolicy::Coffin,
        );
        let pattern = "managed-vault-regression";
        sync.ensure_local_exclude_pattern(pattern);
        sync.prepare_startup();
        sync.begin_operation();
        sync.mark_dirty("Must not commit a closed vault");
        sync.end_operation();
        assert_eq!(fs::read(&exclude).unwrap_or_default(), before);
        assert!(repo.head().is_err());

        fs::remove_file(archive).unwrap();
        fs::remove_dir(root.join(".coffin")).unwrap();
        // No network access: apply only the previously registered excludes.
        assert!(sync.lock_state().ready_for_git());
        assert!(fs::read_to_string(exclude).unwrap().contains(pattern));
    }

    #[test]
    fn nested_operations_do_not_finalize_inner_boundary() {
        let temp = tempfile::tempdir().unwrap();
        let sync = PassGitSync::new(temp.path().to_path_buf(), true, true);

        sync.begin_operation();
        sync.begin_operation();
        sync.mark_dirty("first");
        sync.end_operation();

        let state = sync.state.lock().unwrap();
        assert_eq!(state.depth, 1);
        assert!(state.dirty);
        assert_eq!(state.messages, vec!["first"]);
    }

    #[test]
    fn an_implicit_operation_ends_when_its_guard_drops() {
        let temp = tempfile::tempdir().unwrap();
        let sync = PassGitSync::new(temp.path().to_path_buf(), true, true);

        let guard = sync
            .implicit_operation()
            .expect("owns the implicit operation");
        assert_eq!(sync.state.lock().unwrap().depth, 1);
        // Nested in an operation, a second implicit operation is not owned.
        assert!(sync.implicit_operation().is_none());
        drop(guard);
        assert_eq!(sync.state.lock().unwrap().depth, 0);
        assert!(sync.implicit_operation().is_some());
    }

    /// A panic between the begin and the end of an implicit operation must not leave the depth
    /// raised: every later operation would nest inside it and none would ever finalize.
    #[test]
    fn a_panic_inside_an_implicit_operation_releases_the_depth() {
        let temp = tempfile::tempdir().unwrap();
        let sync = PassGitSync::new(temp.path().to_path_buf(), true, true);

        let panicking = sync.clone();
        let result = std::thread::spawn(move || {
            let _guard = panicking.implicit_operation().unwrap();
            panic!("simulated panic in a storage write");
        })
        .join();
        assert!(result.is_err());

        assert_eq!(sync.state.lock().map_or(0, |state| state.depth), 0);
        // The next implicit operation is owned again, so its commit is not blocked.
        assert!(sync.implicit_operation().is_some());
    }

    /// A panic while the state lock is held poisons it. The coordinator recovers instead of
    /// ignoring every later call.
    #[test]
    fn a_poisoned_state_lock_is_recovered() {
        let temp = tempfile::tempdir().unwrap();
        let sync = PassGitSync::new(temp.path().to_path_buf(), true, true);

        let poisoner = sync.clone();
        let _ = std::thread::spawn(move || {
            let _state = poisoner.state.lock().unwrap();
            panic!("simulated panic under the state lock");
        })
        .join();
        assert!(sync.state.is_poisoned());

        sync.begin_operation();
        assert_eq!(sync.lock_state().depth, 1);
        sync.end_operation();
        assert_eq!(sync.lock_state().depth, 0);
    }

    /// A temporary credential file a crash left behind must not be staged by `git add .` (what
    /// the Git-sync commit runs); the credentials next to it still are.
    #[test]
    fn the_temp_file_pattern_keeps_leftovers_out_of_a_git_add() {
        let temp = tempfile::tempdir().unwrap();
        let repo = Repository::init(temp.path()).unwrap();
        let rp_dir = temp.path().join("fido2/example.com");
        fs::create_dir_all(&rp_dir).unwrap();
        fs::write(rp_dir.join("aa.gpg"), b"credential").unwrap();
        fs::write(rp_dir.join(".tmp.4242.aa.gpg.new"), b"half").unwrap();

        let sync = PassGitSync::new(temp.path().to_path_buf(), true, false);
        sync.ensure_local_exclude_pattern(crate::storage::pass::TEMP_FILE_EXCLUDE_PATTERN);
        // Idempotent: the pattern is written once.
        sync.ensure_local_exclude_pattern(crate::storage::pass::TEMP_FILE_EXCLUDE_PATTERN);
        let exclude = fs::read_to_string(repo.path().join("info/exclude")).unwrap();
        assert_eq!(
            exclude
                .lines()
                .filter(|line| *line == crate::storage::pass::TEMP_FILE_EXCLUDE_PATTERN)
                .count(),
            1
        );

        let mut index = repo.index().unwrap();
        index
            .add_all(["."], git2::IndexAddOption::DEFAULT, None)
            .unwrap();
        let staged: Vec<String> = index
            .iter()
            .map(|entry| String::from_utf8_lossy(&entry.path).into_owned())
            .collect();
        assert_eq!(staged, vec!["fido2/example.com/aa.gpg"]);
    }

    #[test]
    fn local_only_path_is_written_to_repository_exclude() {
        let temp = tempfile::tempdir().unwrap();
        let repo = Repository::init(temp.path()).unwrap();
        let local = temp.path().join("fido2/pin_retries.local.gpg");
        let sync = PassGitSync::new(temp.path().to_path_buf(), false, true);

        sync.ensure_local_only_path(&local);

        let exclude = fs::read_to_string(repo.path().join("info/exclude")).unwrap();
        assert!(
            exclude
                .lines()
                .any(|line| line == "/fido2/pin_retries.local.gpg")
        );
    }

    #[test]
    fn commit_only_mode_never_pushes_to_remote() {
        if !test_support::in_isolated_git_process(
            "storage::pass::sync::tests::commit_only_mode_never_pushes_to_remote",
        ) {
            return;
        }

        let temp = tempfile::tempdir().unwrap();
        let (store_path, remote_path) = test_support::store_with_remote(temp.path());
        let repository = Repository::open(&store_path).unwrap();
        let remote = Repository::open_bare(&remote_path).unwrap();
        let seed = repository.head().unwrap().target().unwrap();
        let branch = repository.head().unwrap().shorthand().unwrap().to_string();
        let remote_ref = format!("refs/heads/{branch}");
        assert_eq!(
            remote.find_reference(&remote_ref).unwrap().target(),
            Some(seed)
        );

        fs::write(store_path.join("credential.gpg"), b"test encrypted bytes").unwrap();
        let sync = PassGitSync::new(store_path.clone(), true, false);
        assert_eq!(sync.copies(), GitCopies::History);
        let copies = |enabled| PassGitSync::new(store_path.clone(), enabled, true).copies();
        assert_eq!(copies(true), GitCopies::Pushed);
        assert_eq!(copies(false), GitCopies::None);
        let no_repository = PassGitSync::new(temp.path().join("none"), true, true);
        assert_eq!(no_repository.copies(), GitCopies::None);
        sync.begin_operation();
        sync.mark_dirty("Update credential");
        sync.end_operation();

        assert!(
            !sync.state.lock().unwrap().dirty,
            "Git commit-only finalization failed"
        );
        let commit = repository.head().unwrap().peel_to_commit().unwrap();
        assert_eq!(commit.message(), Ok("Update credential\n"));
        assert_ne!(commit.id(), seed, "the change must be committed locally");
        assert_eq!(
            remote.find_reference(&remote_ref).unwrap().target(),
            Some(seed),
            "commit-only mode must leave the remote branch unchanged"
        );
    }

    /// The agent paths read outside any operation. Each read burst must pull what another clone
    /// pushed, or the next signature uses a stale counter; a burst shares one pull.
    #[test]
    fn a_read_outside_an_operation_pulls_at_most_once_per_interval() {
        if !test_support::in_isolated_git_process(
            "storage::pass::sync::tests::a_read_outside_an_operation_pulls_at_most_once_per_interval",
        ) {
            return;
        }

        let temp = tempfile::tempdir().unwrap();
        let (store_path, remote_path) = test_support::store_with_remote(temp.path());
        let other = test_support::clone_of(&remote_path, &temp.path().join("other"));
        let sync = PassGitSync::new(store_path.clone(), true, true);
        let pulled = |name: &str| store_path.join("fido2/example.com").join(name).exists();

        test_support::push_file(&other, "fido2/example.com/aa.gpg", b"first");
        sync.prepare_for_read();
        assert!(pulled("aa.gpg"), "a read outside an operation must pull");

        test_support::push_file(&other, "fido2/example.com/bb.gpg", b"second");
        sync.prepare_for_read();
        assert!(
            !pulled("bb.gpg"),
            "a second read within the interval must not pull again"
        );

        // Inside an operation a read pulls once for the operation, whatever the interval.
        sync.begin_operation();
        sync.prepare_for_read();
        assert!(pulled("bb.gpg"), "a read inside an operation must pull");
        test_support::push_file(&other, "fido2/example.com/cc.gpg", b"third");
        sync.prepare_for_read();
        assert!(!pulled("cc.gpg"), "one pull per operation");
        sync.end_operation();

        // Once the interval has passed, the next read outside an operation pulls again.
        sync.lock_state().last_read_pull = Instant::now().checked_sub(READ_PULL_MIN_INTERVAL);
        sync.prepare_for_read();
        assert!(pulled("cc.gpg"), "a read after the interval must pull");
    }

    #[test]
    fn unresolved_merge_conflicts_are_detected_and_preserved() {
        if !test_support::in_isolated_git_process(
            "storage::pass::sync::tests::unresolved_merge_conflicts_are_detected_and_preserved",
        ) {
            return;
        }

        let temp = tempfile::tempdir().unwrap();
        let (store_path, remote_path) = test_support::store_with_remote(temp.path());
        let other = test_support::clone_of(&remote_path, &temp.path().join("other"));
        let relative = "fido2/example.com/aa.gpg";

        // Commit a local version without pushing it.
        let local = Repository::open(&store_path).unwrap();
        let local_file = store_path.join(relative);
        fs::create_dir_all(local_file.parent().unwrap()).unwrap();
        fs::write(&local_file, b"\0local encrypted bytes").unwrap();
        let mut index = local.index().unwrap();
        index.add_path(Path::new(relative)).unwrap();
        index.write().unwrap();
        let tree = local.find_tree(index.write_tree().unwrap()).unwrap();
        let signature = Signature::now("Passless Test", "passless@example.invalid").unwrap();
        let parent = local.head().unwrap().peel_to_commit().unwrap();
        local
            .commit(
                Some("HEAD"),
                &signature,
                &signature,
                "local credential update",
                &tree,
                &[&parent],
            )
            .unwrap();

        // Push a different version of the same path from another clone.
        test_support::push_file(&other, relative, b"\0remote encrypted bytes");

        let branch = local.head().unwrap().shorthand().unwrap().to_string();
        let fetch = Command::new("git")
            .arg("-C")
            .arg(&store_path)
            .args(["fetch", "origin"])
            .output()
            .unwrap();
        assert!(
            fetch.status.success(),
            "git fetch failed: {}",
            String::from_utf8_lossy(&fetch.stderr)
        );
        let merge = Command::new("git")
            .arg("-C")
            .arg(&store_path)
            .args(["merge", &format!("origin/{branch}")])
            .output()
            .unwrap();
        assert!(
            !merge.status.success(),
            "the divergent credential edits must conflict"
        );

        let sync = PassGitSync::new(store_path.clone(), true, true);
        assert!(sync.has_conflicts());
        assert_eq!(
            fs::read(&local_file).unwrap(),
            b"\0local encrypted bytes",
            "conflict detection must not discard the local working copy"
        );
    }

    #[test]
    fn helper_is_resolved_next_to_passless_binary() {
        let current = Path::new("/usr/bin/passless");
        assert_eq!(
            sync_helper_path_from_exe(current),
            Path::new("/usr/bin").join(PASS_GIT_SYNC_HELPER_BIN)
        );
    }

    #[test]
    fn helper_command_scopes_ssh_auth_sock_to_child() {
        let command = sync_helper_command(
            Path::new("/usr/bin/passless-git-sync"),
            Path::new("/tmp/password-store"),
            SyncHelperAction::Finalize,
            Some("Update credential"),
            OsStr::new("/tmp/passless-agent.sock"),
        );

        assert_eq!(
            command.get_program(),
            OsStr::new("/usr/bin/passless-git-sync")
        );
        assert!(command.get_envs().any(|(key, value)| {
            key == OsStr::new(SSH_AUTH_SOCK_ENV)
                && value == Some(OsStr::new("/tmp/passless-agent.sock"))
        }));
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            vec![
                OsStr::new("finalize"),
                OsStr::new("/tmp/password-store"),
                OsStr::new("Update credential"),
            ]
        );
    }
}

/// Git fixtures for tests that run prs-lib's sync, which executes the external `git` binary.
#[cfg(test)]
pub(crate) mod test_support {
    use super::PASS_GIT_SSH_AUTH_SOCK_ENV;

    use git2::{Repository, Signature};

    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    const CHILD: &str = "PASSLESS_GIT_SYNC_TEST_CHILD";

    /// Other unit tests temporarily replace the process-wide PATH, and the user's Git
    /// configuration must not apply, so a Git test runs again in a child process. Returns true in
    /// that child, where the test body runs; in the parent it runs the child, asserts that it
    /// passed, and returns false.
    pub(crate) fn in_isolated_git_process(test: &str) -> bool {
        if std::env::var_os(CHILD).is_some() {
            return true;
        }
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut git_paths = vec![
            PathBuf::from("/usr/local/bin"),
            PathBuf::from("/usr/bin"),
            PathBuf::from("/bin"),
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/opt/local/bin"),
        ];
        git_paths.extend(std::env::split_paths(&path));
        let output = Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg(test)
            .arg("--nocapture")
            .env(CHILD, "1")
            .env("PATH", std::env::join_paths(git_paths).unwrap())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env(
                "GIT_CONFIG_GLOBAL",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            )
            .env_remove(PASS_GIT_SSH_AUTH_SOCK_ENV)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "isolated Git test {test} failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

    fn set_identity(repository: &Repository) {
        let mut config = repository.config().unwrap();
        config.set_str("user.name", "Passless Test").unwrap();
        config
            .set_str("user.email", "passless@example.invalid")
            .unwrap();
    }

    /// A store at `root/password-store` whose first commit (a `.gpg-id`) is pushed to a bare
    /// remote at `root/remote.git`. Returns both paths.
    pub(crate) fn store_with_remote(root: &Path) -> (PathBuf, PathBuf) {
        let store_path = root.join("password-store");
        let remote_path = root.join("remote.git");
        let repository = Repository::init(&store_path).unwrap();
        Repository::init_bare(&remote_path).unwrap();
        repository
            .remote("origin", remote_path.to_str().unwrap())
            .unwrap();
        set_identity(&repository);
        // Seed an actual remote branch: an initially empty bare remote would not detect a push
        // to an unexpected branch.
        push_file(&repository, ".gpg-id", b"test@example.invalid\n");
        // Track the remote branch, as a `git clone` of the store does.
        let branch = repository.head().unwrap().shorthand().unwrap().to_string();
        let mut config = repository.config().unwrap();
        config
            .set_str(&format!("branch.{branch}.remote"), "origin")
            .unwrap();
        config
            .set_str(
                &format!("branch.{branch}.merge"),
                &format!("refs/heads/{branch}"),
            )
            .unwrap();
        (store_path, remote_path)
    }

    /// A second clone of `remote`, as another machine's store.
    pub(crate) fn clone_of(remote: &Path, path: &Path) -> Repository {
        let repository = Repository::clone(remote.to_str().unwrap(), path).unwrap();
        set_identity(&repository);
        repository
    }

    /// Commit `contents` at `relative` in `repository` and push it.
    pub(crate) fn push_file(repository: &Repository, relative: &str, contents: &[u8]) {
        let path = repository.workdir().unwrap().join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, contents).unwrap();
        let mut index = repository.index().unwrap();
        index.add_path(Path::new(relative)).unwrap();
        index.write().unwrap();
        let tree = repository.find_tree(index.write_tree().unwrap()).unwrap();
        let signature = Signature::now("Passless Test", "passless@example.invalid").unwrap();
        let parent = repository
            .head()
            .ok()
            .and_then(|head| head.peel_to_commit().ok());
        let parents: Vec<_> = parent.iter().collect();
        repository
            .commit(
                Some("HEAD"),
                &signature,
                &signature,
                relative,
                &tree,
                &parents,
            )
            .unwrap();

        let branch = repository.head().unwrap().shorthand().unwrap().to_string();
        repository
            .find_remote("origin")
            .unwrap()
            .push(&[format!("refs/heads/{branch}:refs/heads/{branch}")], None)
            .unwrap();
    }
}
