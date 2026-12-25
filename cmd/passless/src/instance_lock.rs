use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use nix::fcntl::{Flock, FlockArg};
use passless_core::BackendConfig;
use sha2::{Digest, Sha256};

#[derive(Debug)]
pub struct InstanceLock {
    _flock: Flock<File>,
    lock_path: PathBuf,
}

/// Lock ordering (acquired in this order, released in reverse):
///
/// 1. Daemon-wide agent-state lock (`agent-state.lock`)
///    - Single lock per daemon process; guards agent registry mutations.
/// 2. Backend locks (one per `BackendConfig`, sorted by canonical state path)
///    - Deterministic lexicographic order on the canonical state path ensures
///      that any two processes acquiring overlapping sets of backend locks
///      will always attempt them in the same order, preventing deadlocks.
///
/// On partial failure (any lock acquisition fails), all previously acquired
/// locks in the set are released before returning the error.
#[derive(Debug)]
#[cfg(any(feature = "agent", test))]
pub struct MultiLock {
    __agent_state_lock: Option<InstanceLock>,
    backend_locks: Vec<InstanceLock>,
}

#[derive(Debug)]
#[cfg(any(feature = "agent", test))]
pub struct DaemonLocks {
    _inner: MultiLock,
}

impl InstanceLock {
    pub fn acquire(backend: &BackendConfig) -> passless_core::Result<Self> {
        Self::acquire_with_runtime_dir(backend, None)
    }

    fn acquire_with_runtime_dir(
        backend: &BackendConfig,
        runtime_dir_override: Option<&Path>,
    ) -> passless_core::Result<Self> {
        let runtime_dir = if let Some(dir) = runtime_dir_override {
            dir.to_path_buf()
        } else {
            Self::resolve_runtime_dir()?
        };
        let lock_dir = runtime_dir.join("passless");
        Self::ensure_secure_dir(&lock_dir)?;

        let lock_file = Self::lock_filename(backend);
        let lock_path = lock_dir.join(&lock_file);

        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| {
                passless_core::Error::Other(format!(
                    "Failed to open lock file {}: {}",
                    lock_path.display(),
                    e
                ))
            })?;

        let metadata = fs::metadata(&lock_path).map_err(|e| {
            passless_core::Error::Other(format!(
                "Failed to stat lock file {}: {}",
                lock_path.display(),
                e
            ))
        })?;
        let mode = metadata.permissions().mode() & 0o777;
        if mode != 0o600 {
            fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
                passless_core::Error::Other(format!(
                    "Failed to set lock file permissions {}: {}",
                    lock_path.display(),
                    e
                ))
            })?;
        }

        let flock =
            Flock::lock(file, FlockArg::LockExclusiveNonblock).map_err(|(_, e)| match e {
                nix::errno::Errno::EWOULDBLOCK => passless_core::Error::AlreadyRunning {
                    path: backend.state_path(),
                },
                _ => passless_core::Error::Other(format!("Failed to acquire instance lock: {}", e)),
            })?;

        Self::write_metadata(&flock, backend);

        Ok(Self {
            _flock: flock,
            lock_path,
        })
    }

    fn resolve_runtime_dir() -> passless_core::Result<PathBuf> {
        if let Some(dir) = dirs::runtime_dir() {
            return Ok(dir);
        }
        let uid = unsafe { libc::getuid() };
        let fallback = PathBuf::from(format!("/tmp/passless-{}", uid));
        Self::ensure_secure_dir(&fallback)?;
        Ok(fallback)
    }

    fn ensure_secure_dir(path: &Path) -> passless_core::Result<()> {
        if !path.exists() {
            fs::create_dir_all(path).map_err(|e| {
                passless_core::Error::Other(format!(
                    "Failed to create runtime directory {}: {}",
                    path.display(),
                    e
                ))
            })?;
        }

        let metadata = fs::metadata(path).map_err(|e| {
            passless_core::Error::Other(format!(
                "Failed to stat runtime directory {}: {}",
                path.display(),
                e
            ))
        })?;

        if !metadata.is_dir() {
            return Err(passless_core::Error::Other(format!(
                "Runtime path is not a directory: {}",
                path.display()
            )));
        }

        let mode = metadata.permissions().mode() & 0o777;
        if mode != 0o700 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| {
                passless_core::Error::Other(format!(
                    "Failed to set permissions on runtime directory {}: {}",
                    path.display(),
                    e
                ))
            })?;
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let expected_uid = unsafe { libc::getuid() };
            if metadata.uid() != expected_uid {
                return Err(passless_core::Error::Other(format!(
                    "Runtime directory {} is not owned by current user (uid {})",
                    path.display(),
                    expected_uid
                )));
            }
        }

        Ok(())
    }

    fn lock_filename(backend: &BackendConfig) -> String {
        let state_path = backend.state_path();
        let mut hasher = Sha256::new();
        hasher.update(state_path.as_os_str().as_encoded_bytes());
        let hash = hasher.finalize();
        format!("{}.lock", hex::encode(&hash[..16]))
    }

    fn write_metadata(flock: &Flock<File>, backend: &BackendConfig) {
        let mut file: &File = flock;
        let metadata = format!(
            "pid={}\nbackend={}\nstate={}\n",
            std::process::id(),
            match backend {
                BackendConfig::Local { .. } => "local",
                BackendConfig::Pass { .. } => "pass",
                #[cfg(feature = "tpm")]
                BackendConfig::Tpm { .. } => "tpm",
            },
            backend.state_path().display()
        );
        let _ = file.set_len(0);
        let _ = file.write_all(metadata.as_bytes());
        let _ = file.sync_all();
    }

    /// Tell the commands of the sync where its files are.
    pub fn announce_sync(&self, dir: &Path) {
        // The metadata was written through the same descriptor: this follows it.
        let mut file: &File = &self._flock;
        let _ = file.write_all(format!("sync={}\n", dir.display()).as_bytes());
        let _ = file.sync_all();
    }

    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }
}

#[cfg(any(feature = "agent", test))]
impl MultiLock {
    pub fn acquire_agent_state(runtime_dir: &Path) -> passless_core::Result<Self> {
        let agent_backend = Self::agent_state_backend();
        let lock = InstanceLock::acquire_with_runtime_dir(&agent_backend, Some(runtime_dir))?;
        Ok(Self {
            __agent_state_lock: Some(lock),
            backend_locks: Vec::new(),
        })
    }

    pub fn then_backends(
        mut self,
        backends: &[BackendConfig],
        runtime_dir: &Path,
    ) -> passless_core::Result<Self> {
        let mut sorted: Vec<(PathBuf, &BackendConfig)> =
            backends.iter().map(|b| (b.state_path(), b)).collect();
        sorted.sort_by(|(a, _), (b, _)| a.cmp(b));

        let mut acquired: Vec<InstanceLock> = Vec::with_capacity(sorted.len());
        for (canonical, backend) in &sorted {
            match InstanceLock::acquire_with_runtime_dir(backend, Some(runtime_dir)) {
                Ok(lock) => acquired.push(lock),
                Err(e) => {
                    return Err(passless_core::Error::Other(format!(
                        "failed to acquire backend lock for {}: {}",
                        canonical.display(),
                        e
                    )));
                }
            }
        }

        self.backend_locks = acquired;
        Ok(self)
    }

    fn agent_state_backend() -> BackendConfig {
        BackendConfig::Local {
            path: "__passless_daemon_agent_state__".to_string(),
        }
    }
}

#[cfg(any(feature = "agent", test))]
impl DaemonLocks {
    pub fn acquire(
        human_backend: &BackendConfig,
        agent_backends: &[BackendConfig],
        runtime_dir: &Path,
    ) -> passless_core::Result<Self> {
        let multi = MultiLock::acquire_agent_state(runtime_dir)?;

        let mut all_backends: Vec<BackendConfig> = Vec::new();
        all_backends.push(human_backend.clone());
        for b in agent_backends {
            all_backends.push(b.clone());
        }

        let multi = multi.then_backends(&all_backends, runtime_dir)?;

        Ok(Self { _inner: multi })
    }

    /// [`InstanceLock::announce_sync`] in the lock of `backend`.
    pub fn announce_sync(&self, backend: &BackendConfig, dir: &Path) {
        let name = InstanceLock::lock_filename(backend);
        let locks = &self._inner.backend_locks;
        if let Some(lock) = locks.iter().find(|lock| lock.lock_path.ends_with(&name)) {
            lock.announce_sync(dir);
        }
    }
}

/// A running daemon that syncs its passkeys, from its lock file.
#[cfg(feature = "sync")]
#[derive(Debug, PartialEq, Eq)]
pub struct RunningSync {
    pub backend: String,
    pub store: String,
    /// See [`InstanceLock::announce_sync`].
    pub dir: PathBuf,
}

#[cfg(feature = "sync")]
pub fn running_syncs() -> Vec<RunningSync> {
    let runtime_dir = InstanceLock::resolve_runtime_dir();
    let locks = fs::read_to_string("/proc/locks").unwrap_or_default();
    runtime_dir.map_or_else(|_| Vec::new(), |dir| syncs_in(&dir, &locks))
}

/// The files that `locks`, in the format of `/proc/locks`, says are held, by the process that wrote them:
/// a file on another disk can have the same inode number. Trying to lock one could stop a daemon that
/// starts right now.
#[cfg(feature = "sync")]
fn syncs_in(runtime_dir: &Path, locks: &str) -> Vec<RunningSync> {
    use std::os::unix::fs::MetadataExt;

    let files = fs::read_dir(runtime_dir.join("passless"));
    let files = files
        .into_iter()
        .flatten()
        .flatten()
        .map(|file| file.path());
    let mut found: Vec<_> = files
        .filter_map(|path| {
            let inode = fs::metadata(&path).ok()?.ino().to_string();
            let text = fs::read_to_string(&path).ok()?;
            let line = |name: &str| text.lines().find_map(|line| line.strip_prefix(name));
            let pid = line("pid=")?;
            // `1: FLOCK ADVISORY WRITE <pid> <device>:<inode> 0 EOF`
            let is_held = |line: &str| {
                let fields: Vec<_> = line.split_whitespace().collect();
                matches!(fields[..], [_, "FLOCK", _, _, by, file, ..]
                    if by == pid && file.rsplit(':').next() == Some(&inode))
            };
            if !locks.lines().any(is_held) {
                return None;
            }
            Some(RunningSync {
                backend: line("backend=")?.to_string(),
                store: line("state=")?.to_string(),
                dir: PathBuf::from(line("sync=")?),
            })
        })
        .collect();
    found.sort_by(|a, b| a.dir.cmp(&b.dir));
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn test_backend(path: &str) -> BackendConfig {
        BackendConfig::Local {
            path: path.to_string(),
        }
    }

    #[test]
    fn test_lock_filename_is_hash() {
        let backend = test_backend("/home/user/.password-store/fido2");
        let filename = InstanceLock::lock_filename(&backend);
        assert!(filename.ends_with(".lock"));
        assert!(!filename.contains("password-store"));
        assert!(!filename.contains("fido2"));
    }

    #[test]
    fn test_lock_filename_same_for_same_identity() {
        let a = test_backend("/tmp/passless_test");
        let b = test_backend("/tmp/passless_test");
        assert_eq!(
            InstanceLock::lock_filename(&a),
            InstanceLock::lock_filename(&b)
        );
    }

    #[test]
    fn test_lock_filename_differs_for_different_identities() {
        let a = test_backend("/tmp/passless_a");
        let b = test_backend("/tmp/passless_b");
        assert_ne!(
            InstanceLock::lock_filename(&a),
            InstanceLock::lock_filename(&b)
        );
    }

    #[test]
    fn test_acquire_and_drop() {
        let dir = tempfile::tempdir().unwrap();
        let runtime_dir = dir.path().to_path_buf();

        let backend = test_backend(&dir.path().join("state_a").display().to_string());

        let lock = InstanceLock::acquire_with_runtime_dir(&backend, Some(&runtime_dir))
            .expect("first lock should succeed");
        let lock_path = lock.lock_path().to_path_buf();
        assert!(lock_path.exists());

        let metadata = fs::metadata(&lock_path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

        drop(lock);

        let lock2 = InstanceLock::acquire_with_runtime_dir(&backend, Some(&runtime_dir))
            .expect("should reacquire after drop");
        drop(lock2);
    }

    #[test]
    fn the_lock_of_the_users_store_tells_where_the_sync_is() {
        let dir = tempfile::tempdir().unwrap();
        let [human, agent] =
            ["human", "agent"].map(|name| test_backend(dir.path().join(name).to_str().unwrap()));
        let lines = |backend: &BackendConfig| {
            let name = InstanceLock::lock_filename(backend);
            let text = fs::read_to_string(dir.path().join("passless").join(name)).unwrap();
            text.lines().skip(1).map(str::to_string).collect::<Vec<_>>()
        };
        let state = |backend: &BackendConfig| format!("state={}", backend.state_path().display());

        let agents = std::slice::from_ref(&agent);
        let locks = DaemonLocks::acquire(&human, agents, dir.path()).unwrap();
        assert_eq!(lines(&human), ["backend=local".to_string(), state(&human)]);
        locks.announce_sync(&human, Path::new("/state/sync/1"));
        let expected = ["backend=local", &state(&human), "sync=/state/sync/1"];
        assert_eq!(lines(&human), expected);
        assert_eq!(lines(&agent).len(), 2);
        drop(locks);

        let lock = InstanceLock::acquire_with_runtime_dir(&human, Some(dir.path())).unwrap();
        lock.announce_sync(Path::new("/state/sync/1"));
        assert_eq!(lines(&human), expected);
    }

    #[test]
    fn test_concurrent_lock_same_identity() {
        let dir = tempfile::tempdir().unwrap();
        let runtime_dir = dir.path().join("runtime");
        fs::create_dir_all(&runtime_dir).unwrap();

        let state_dir = dir.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let backend = test_backend(&state_dir.display().to_string());

        let _lock1 = InstanceLock::acquire_with_runtime_dir(&backend, Some(&runtime_dir))
            .expect("first lock should succeed");

        let result = InstanceLock::acquire_with_runtime_dir(&backend, Some(&runtime_dir));
        assert!(result.is_err());
        match result.unwrap_err() {
            passless_core::Error::AlreadyRunning { path } => {
                assert_eq!(path, backend.state_path());
            }
            other => panic!("Expected AlreadyRunning, got: {:?}", other),
        }
    }

    #[test]
    fn test_concurrent_lock_different_identities() {
        let dir = tempfile::tempdir().unwrap();
        let runtime_dir = dir.path().join("runtime");
        fs::create_dir_all(&runtime_dir).unwrap();

        let state_a = dir.path().join("state_a");
        let state_b = dir.path().join("state_b");
        fs::create_dir_all(&state_a).unwrap();
        fs::create_dir_all(&state_b).unwrap();

        let backend_a = test_backend(&state_a.display().to_string());
        let backend_b = test_backend(&state_b.display().to_string());

        let _lock_a = InstanceLock::acquire_with_runtime_dir(&backend_a, Some(&runtime_dir))
            .expect("lock A should succeed");
        let _lock_b = InstanceLock::acquire_with_runtime_dir(&backend_b, Some(&runtime_dir))
            .expect("lock B should succeed");
    }

    #[test]
    fn test_runtime_dir_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let runtime_dir = dir.path().join("runtime");
        fs::create_dir_all(&runtime_dir).unwrap();

        let backend = test_backend(&dir.path().join("state").display().to_string());

        let _lock = InstanceLock::acquire_with_runtime_dir(&backend, Some(&runtime_dir))
            .expect("lock should succeed");

        let passless_dir = runtime_dir.join("passless");
        let metadata = fs::metadata(&passless_dir).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
    }

    #[test]
    fn test_stale_lock_file_does_not_block() {
        let dir = tempfile::tempdir().unwrap();
        let runtime_dir = dir.path().join("runtime");
        fs::create_dir_all(&runtime_dir).unwrap();

        let state_dir = dir.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let backend = test_backend(&state_dir.display().to_string());

        let lock = InstanceLock::acquire_with_runtime_dir(&backend, Some(&runtime_dir))
            .expect("first lock should succeed");
        let lock_path = lock.lock_path().to_path_buf();
        drop(lock);

        assert!(lock_path.exists());

        let lock2 = InstanceLock::acquire_with_runtime_dir(&backend, Some(&runtime_dir))
            .expect("should acquire despite stale file");
        drop(lock2);
    }

    #[test]
    fn test_multi_lock_sorted_backend_order() {
        let dir = tempfile::tempdir().unwrap();
        let runtime_dir = dir.path().join("runtime");
        fs::create_dir_all(&runtime_dir).unwrap();

        let state_c = dir.path().join("state_c");
        let state_a = dir.path().join("state_a");
        let state_b = dir.path().join("state_b");
        fs::create_dir_all(&state_c).unwrap();
        fs::create_dir_all(&state_a).unwrap();
        fs::create_dir_all(&state_b).unwrap();

        let backends = vec![
            test_backend(&state_c.display().to_string()),
            test_backend(&state_a.display().to_string()),
            test_backend(&state_b.display().to_string()),
        ];

        let multi =
            MultiLock::acquire_agent_state(&runtime_dir).expect("agent state should succeed");
        let multi = multi
            .then_backends(&backends, &runtime_dir)
            .expect("backends should succeed");

        assert_eq!(multi.backend_locks.len(), 3);

        let mut sorted_backends = backends.clone();
        sorted_backends.sort_by_key(|a| a.state_path());

        for (lock, backend) in multi.backend_locks.iter().zip(sorted_backends.iter()) {
            let expected_filename = InstanceLock::lock_filename(backend);
            assert!(
                lock.lock_path().file_name().unwrap().to_str().unwrap() == expected_filename,
                "lock {:?} should correspond to backend {:?}",
                lock.lock_path(),
                backend.state_path()
            );
        }
    }

    #[test]
    fn test_multi_lock_partial_failure_releases_all() {
        let dir = tempfile::tempdir().unwrap();
        let runtime_dir = dir.path().join("runtime");
        fs::create_dir_all(&runtime_dir).unwrap();

        let state_a = dir.path().join("state_a");
        let state_b = dir.path().join("state_b");
        fs::create_dir_all(&state_a).unwrap();
        fs::create_dir_all(&state_b).unwrap();

        let backend_a = test_backend(&state_a.display().to_string());
        let backend_b = test_backend(&state_b.display().to_string());

        let _holder = InstanceLock::acquire_with_runtime_dir(&backend_a, Some(&runtime_dir))
            .expect("holder should succeed");

        let multi =
            MultiLock::acquire_agent_state(&runtime_dir).expect("agent state should succeed");
        let result = multi.then_backends(&[backend_a, backend_b], &runtime_dir);
        assert!(result.is_err());
    }

    #[test]
    fn test_multi_lock_with_agent_state() {
        let dir = tempfile::tempdir().unwrap();
        let runtime_dir = dir.path().join("runtime");
        fs::create_dir_all(&runtime_dir).unwrap();

        let state_a = dir.path().join("state_a");
        fs::create_dir_all(&state_a).unwrap();

        let backends = vec![test_backend(&state_a.display().to_string())];
        let multi =
            MultiLock::acquire_agent_state(&runtime_dir).expect("agent state should succeed");
        let multi = multi
            .then_backends(&backends, &runtime_dir)
            .expect("backends should succeed");

        assert!(multi.__agent_state_lock.is_some());
        assert_eq!(multi.backend_locks.len(), 1);
    }

    #[test]
    fn test_multi_lock_agent_state_failure_releases_backends() {
        let dir = tempfile::tempdir().unwrap();
        let runtime_dir = dir.path().join("runtime");
        fs::create_dir_all(&runtime_dir).unwrap();

        let agent_backend = MultiLock::agent_state_backend();
        let _agent_holder =
            InstanceLock::acquire_with_runtime_dir(&agent_backend, Some(&runtime_dir))
                .expect("agent holder should succeed");

        let result = MultiLock::acquire_agent_state(&runtime_dir);
        assert!(result.is_err());
    }

    #[test]
    fn test_daemon_locks_acquire_and_release() {
        let dir = tempfile::tempdir().unwrap();
        let runtime_dir = dir.path().join("runtime");
        fs::create_dir_all(&runtime_dir).unwrap();

        let human_state = dir.path().join("human");
        let agent_state = dir.path().join("agent");
        fs::create_dir_all(&human_state).unwrap();
        fs::create_dir_all(&agent_state).unwrap();

        let human = test_backend(&human_state.display().to_string());
        let agent = test_backend(&agent_state.display().to_string());

        let locks = DaemonLocks::acquire(&human, std::slice::from_ref(&agent), &runtime_dir)
            .expect("daemon locks should succeed");
        assert_eq!(locks._inner.backend_locks.len(), 2);
        assert!(locks._inner.__agent_state_lock.is_some());

        drop(locks);

        let locks2 = DaemonLocks::acquire(&human, &[agent], &runtime_dir)
            .expect("should reacquire after drop");
        drop(locks2);
    }

    #[test]
    fn test_daemon_locks_contention_on_human_backend() {
        let dir = tempfile::tempdir().unwrap();
        let runtime_dir = dir.path().join("runtime");
        fs::create_dir_all(&runtime_dir).unwrap();

        let human_state = dir.path().join("human");
        let agent_state = dir.path().join("agent");
        fs::create_dir_all(&human_state).unwrap();
        fs::create_dir_all(&agent_state).unwrap();

        let human = test_backend(&human_state.display().to_string());
        let agent = test_backend(&agent_state.display().to_string());

        let _locks1 = DaemonLocks::acquire(&human, std::slice::from_ref(&agent), &runtime_dir)
            .expect("first daemon locks should succeed");

        let result = DaemonLocks::acquire(&human, &[agent], &runtime_dir);
        assert!(result.is_err());
    }

    #[test]
    fn test_multi_lock_empty_backends() {
        let dir = tempfile::tempdir().unwrap();
        let runtime_dir = dir.path().join("runtime");
        fs::create_dir_all(&runtime_dir).unwrap();

        let backends: Vec<BackendConfig> = vec![];
        let multi =
            MultiLock::acquire_agent_state(&runtime_dir).expect("agent state should succeed");
        let multi = multi
            .then_backends(&backends, &runtime_dir)
            .expect("empty backends should succeed");
        assert_eq!(multi.backend_locks.len(), 0);
    }

    #[test]
    fn test_multi_lock_duplicate_backends_sorted() {
        let dir = tempfile::tempdir().unwrap();
        let runtime_dir = dir.path().join("runtime");
        fs::create_dir_all(&runtime_dir).unwrap();

        let state_a = dir.path().join("state_a");
        let state_b = dir.path().join("state_b");
        fs::create_dir_all(&state_a).unwrap();
        fs::create_dir_all(&state_b).unwrap();

        let backends = vec![
            test_backend(&state_b.display().to_string()),
            test_backend(&state_a.display().to_string()),
            test_backend(&state_b.display().to_string()),
        ];

        let multi =
            MultiLock::acquire_agent_state(&runtime_dir).expect("agent state should succeed");
        let result = multi.then_backends(&backends, &runtime_dir);
        assert!(result.is_err());
    }

    #[test]
    fn test_concurrent_multi_lock_different_sets() {
        let dir = tempfile::tempdir().unwrap();
        let runtime_dir = dir.path().join("runtime");
        fs::create_dir_all(&runtime_dir).unwrap();

        let state_a = dir.path().join("state_a");
        let state_b = dir.path().join("state_b");
        let state_c = dir.path().join("state_c");
        fs::create_dir_all(&state_a).unwrap();
        fs::create_dir_all(&state_b).unwrap();
        fs::create_dir_all(&state_c).unwrap();

        let backends_1 = vec![
            test_backend(&state_a.display().to_string()),
            test_backend(&state_b.display().to_string()),
        ];
        let backends_2 = vec![test_backend(&state_c.display().to_string())];

        let multi1 = MultiLock {
            __agent_state_lock: None,
            backend_locks: Vec::new(),
        };
        let _multi1 = multi1
            .then_backends(&backends_1, &runtime_dir)
            .expect("first set should succeed");

        let multi2 = MultiLock {
            __agent_state_lock: None,
            backend_locks: Vec::new(),
        };
        let _multi2 = multi2
            .then_backends(&backends_2, &runtime_dir)
            .expect("non-overlapping set should succeed");
    }

    #[test]
    fn test_daemon_lock_ordering_agent_state_first() {
        let dir = tempfile::tempdir().unwrap();
        let runtime_dir = dir.path().join("runtime");
        fs::create_dir_all(&runtime_dir).unwrap();

        let human_state = dir.path().join("human");
        let agent_state_dir = dir.path().join("agent");
        fs::create_dir_all(&human_state).unwrap();
        fs::create_dir_all(&agent_state_dir).unwrap();

        let human = test_backend(&human_state.display().to_string());
        let agent = test_backend(&agent_state_dir.display().to_string());

        let agent_backend = MultiLock::agent_state_backend();
        let _agent_holder =
            InstanceLock::acquire_with_runtime_dir(&agent_backend, Some(&runtime_dir))
                .expect("agent holder should succeed");

        let result = DaemonLocks::acquire(&human, &[agent], &runtime_dir);
        assert!(
            result.is_err(),
            "daemon locks should fail because agent-state lock is held"
        );
    }

    #[cfg(feature = "sync")]
    #[test]
    fn a_daemon_that_syncs_is_found_by_its_lock() {
        let dir = tempfile::tempdir().unwrap();
        let backend = |name: &str| BackendConfig::Local {
            path: dir.path().join(name).display().to_string(),
        };
        let lock = |name| InstanceLock::acquire_with_runtime_dir(&backend(name), Some(dir.path()));
        let found = || {
            let locks = fs::read_to_string("/proc/locks").unwrap();
            syncs_in(dir.path(), &locks)
        };
        let (first, _without) = (lock("a").unwrap(), lock("b").unwrap());
        assert!(found().is_empty());
        first.announce_sync(Path::new("/sync/a"));
        let expected = RunningSync {
            backend: "local".to_string(),
            store: backend("a").state_path().display().to_string(),
            dir: "/sync/a".into(),
        };
        assert_eq!(found(), [expected]);
        // It ended, and its file stays.
        drop(first);
        assert!(found().is_empty());
    }
}
