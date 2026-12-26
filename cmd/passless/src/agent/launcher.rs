use crate::util::constant_time_eq;

use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

#[cfg(test)]
use std::ffi::CString;
#[cfg(test)]
use std::os::unix::ffi::OsStrExt;

use rand::RngCore;
use zeroize::Zeroize;

use passless_core::agent::PeerCred;

pub const CAPABILITY_BYTES: usize = 32;
pub const CONTROL_FD: i32 = 3;

pub const DEFAULT_RLIMIT_NOFILE: u64 = 64;
pub const DEFAULT_RLIMIT_NPROC: u64 = 32;
pub const DEFAULT_RLIMIT_CORE: u64 = 0;
pub const DEFAULT_RLIMIT_AS: u64 = 256 * 1024 * 1024;

const NS_USER: &str = "user";
const NS_PID: &str = "pid";
const NS_MNT: &str = "mnt";

#[derive(PartialEq, Eq)]
pub struct NamespaceInodes {
    pub user: u64,
    pub pid: u64,
    pub mnt: u64,
}

impl NamespaceInodes {
    pub fn new(user: u64, pid: u64, mnt: u64) -> Self {
        Self { user, pid, mnt }
    }
}

impl fmt::Debug for NamespaceInodes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NamespaceInodes")
            .field("user", &self.user)
            .field("pid", &self.pid)
            .field("mnt", &self.mnt)
            .finish()
    }
}

#[derive(PartialEq, Eq)]
pub struct PeerIdentity {
    pub uid: u32,
    pub gid: u32,
    pub pid: i32,
    pub start_time: u64,
    pub cgroup_path: String,
    pub ns_inodes: NamespaceInodes,
}

impl PeerIdentity {
    pub fn new(
        uid: u32,
        gid: u32,
        pid: i32,
        start_time: u64,
        cgroup_path: String,
        ns_inodes: NamespaceInodes,
    ) -> Self {
        Self {
            uid,
            gid,
            pid,
            start_time,
            cgroup_path,
            ns_inodes,
        }
    }
}

impl fmt::Debug for PeerIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerIdentity")
            .field("uid", &self.uid)
            .field("gid", &self.gid)
            .field("pid", &self.pid)
            .field("start_time", &self.start_time)
            .field("cgroup_path", &self.cgroup_path)
            .field("ns_inodes", &self.ns_inodes)
            .finish()
    }
}

pub struct SessionCapability([u8; CAPABILITY_BYTES]);

impl SessionCapability {
    pub fn generate() -> Self {
        let mut bytes = [0u8; CAPABILITY_BYTES];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; CAPABILITY_BYTES]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; CAPABILITY_BYTES] {
        &self.0
    }

    pub fn verify(&self, other: &SessionCapability) -> bool {
        constant_time_eq(&self.0, &other.0)
    }
}

impl Drop for SessionCapability {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SessionCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionCapability(***)")
    }
}

impl fmt::Display for SessionCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum LauncherError {
    PeerCred {
        source: String,
    },
    ProcRead {
        path: String,
        source: String,
    },
    ProcParse {
        path: String,
        detail: String,
    },
    IdentityMismatch {
        field: String,
        expected: String,
        got: String,
    },
    SameUserFallback,
    PrivilegeInsufficient {
        detail: String,
    },
    DoubleReadInconsistent {
        detail: String,
    },
    PostExecVerification {
        detail: String,
    },
    CapabilityTransfer {
        detail: String,
    },
    SpawnFailed {
        detail: String,
    },
    #[cfg(test)]
    SecurityEnforcement {
        detail: String,
    },
    SecretAbsent,
}

impl fmt::Display for LauncherError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PeerCred { source } => write!(f, "peer credential retrieval failed: {}", source),
            Self::ProcRead { path, source } => {
                write!(f, "failed to read {}: {}", path, source)
            }
            Self::ProcParse { path, detail } => {
                write!(f, "failed to parse {}: {}", path, detail)
            }
            Self::IdentityMismatch {
                field,
                expected,
                got,
            } => write!(
                f,
                "identity mismatch for {}: expected {}, got {}",
                field, expected, got
            ),
            Self::SameUserFallback => {
                write!(
                    f,
                    "principal uid matches daemon uid; same-user fallback denied"
                )
            }
            Self::PrivilegeInsufficient { detail } => {
                write!(f, "insufficient privilege: {}", detail)
            }
            Self::DoubleReadInconsistent { detail } => {
                write!(f, "double-read peer cred inconsistent: {}", detail)
            }
            Self::PostExecVerification { detail } => {
                write!(f, "post-exec verification failed: {}", detail)
            }
            Self::CapabilityTransfer { detail } => {
                write!(f, "capability transfer failed: {}", detail)
            }
            Self::SpawnFailed { detail } => write!(f, "principal spawn failed: {}", detail),
            #[cfg(test)]
            Self::SecurityEnforcement { detail } => {
                write!(f, "security enforcement failed: {}", detail)
            }
            Self::SecretAbsent => write!(f, "session capability not present on control channel"),
        }
    }
}

impl std::error::Error for LauncherError {}

pub fn read_peer_cred(fd: RawFd) -> Result<PeerCred, LauncherError> {
    PeerCred::from_fd(fd).map_err(|e| LauncherError::PeerCred {
        source: e.to_string(),
    })
}

pub fn read_proc_start_time(pid: i32, proc_root: &Path) -> Result<u64, LauncherError> {
    let stat_path = proc_root.join(format!("{}/stat", pid));
    let stat_path_str = stat_path.display().to_string();

    let content = fs::read_to_string(&stat_path).map_err(|e| LauncherError::ProcRead {
        path: stat_path_str.clone(),
        source: e.to_string(),
    })?;

    parse_start_time_from_stat(&content, &stat_path_str)
}

fn parse_start_time_from_stat(content: &str, path: &str) -> Result<u64, LauncherError> {
    let close_paren = content.rfind(')').ok_or_else(|| LauncherError::ProcParse {
        path: path.to_string(),
        detail: "missing closing paren in stat".to_string(),
    })?;

    let after_comm = &content[close_paren + 2..];
    let fields: Vec<&str> = after_comm.split_whitespace().collect();

    if fields.len() < 20 {
        return Err(LauncherError::ProcParse {
            path: path.to_string(),
            detail: format!(
                "expected at least 20 fields after comm, got {}",
                fields.len()
            ),
        });
    }

    fields[19]
        .parse::<u64>()
        .map_err(|e| LauncherError::ProcParse {
            path: path.to_string(),
            detail: format!("invalid starttime: {}", e),
        })
}

pub fn read_cgroup_v2_path(pid: i32, proc_root: &Path) -> Result<String, LauncherError> {
    let cgroup_path = proc_root.join(format!("{}/cgroup", pid));
    let cgroup_path_str = cgroup_path.display().to_string();

    let content = fs::read_to_string(&cgroup_path).map_err(|e| LauncherError::ProcRead {
        path: cgroup_path_str.clone(),
        source: e.to_string(),
    })?;

    parse_cgroup_v2_path(&content, &cgroup_path_str)
}

fn parse_cgroup_v2_path(content: &str, path: &str) -> Result<String, LauncherError> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            return Ok(rest.to_string());
        }
    }

    for line in content.lines() {
        let parts: Vec<&str> = line.splitn(3, ':').collect();
        if parts.len() == 3 {
            return Ok(parts[2].to_string());
        }
    }

    Err(LauncherError::ProcParse {
        path: path.to_string(),
        detail: "no cgroup entry found".to_string(),
    })
}

pub fn read_namespace_inodes(pid: i32, proc_root: &Path) -> Result<NamespaceInodes, LauncherError> {
    let user = read_ns_inode(pid, NS_USER, proc_root)?;
    let pid_ns = read_ns_inode(pid, NS_PID, proc_root)?;
    let mnt = read_ns_inode(pid, NS_MNT, proc_root)?;
    Ok(NamespaceInodes::new(user, pid_ns, mnt))
}

fn read_ns_inode(pid: i32, ns_name: &str, proc_root: &Path) -> Result<u64, LauncherError> {
    let ns_path = proc_root.join(format!("{}/ns/{}", pid, ns_name));
    let ns_path_str = ns_path.display().to_string();

    let link = fs::read_link(&ns_path).map_err(|e| LauncherError::ProcRead {
        path: ns_path_str.clone(),
        source: e.to_string(),
    })?;

    let link_str = link.to_string_lossy();
    parse_ns_inode_from_link(&link_str, &ns_path_str)
}

fn parse_ns_inode_from_link(link: &str, path: &str) -> Result<u64, LauncherError> {
    let start = link.find('[').ok_or_else(|| LauncherError::ProcParse {
        path: path.to_string(),
        detail: format!("missing '[' in ns link: {}", link),
    })? + 1;
    let end = link.find(']').ok_or_else(|| LauncherError::ProcParse {
        path: path.to_string(),
        detail: format!("missing ']' in ns link: {}", link),
    })?;

    link[start..end]
        .parse::<u64>()
        .map_err(|e| LauncherError::ProcParse {
            path: path.to_string(),
            detail: format!("invalid inode in ns link '{}': {}", link, e),
        })
}

fn read_proc_uid_gid(pid: i32, proc_root: &Path) -> Result<(u32, u32), LauncherError> {
    let status_path = proc_root.join(format!("{}/status", pid));
    let status_path_str = status_path.display().to_string();

    let content = fs::read_to_string(&status_path).map_err(|e| LauncherError::ProcRead {
        path: status_path_str.clone(),
        source: e.to_string(),
    })?;

    let mut actual_uid = None;
    let mut actual_gid = None;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Uid:\t") {
            actual_uid = rest.split_whitespace().next().and_then(|s| s.parse().ok());
        }
        if let Some(rest) = line.strip_prefix("Gid:\t") {
            actual_gid = rest.split_whitespace().next().and_then(|s| s.parse().ok());
        }
    }

    let uid = actual_uid.ok_or_else(|| LauncherError::ProcParse {
        path: status_path_str.clone(),
        detail: "cannot parse Uid from status".to_string(),
    })?;
    let gid = actual_gid.ok_or_else(|| LauncherError::ProcParse {
        path: status_path_str,
        detail: "cannot parse Gid from status".to_string(),
    })?;

    Ok((uid, gid))
}

pub fn read_proc_no_new_privs(pid: i32, proc_root: &Path) -> Result<bool, LauncherError> {
    let status_path = proc_root.join(format!("{}/status", pid));
    let status_path_str = status_path.display().to_string();

    let content = fs::read_to_string(&status_path).map_err(|e| LauncherError::ProcRead {
        path: status_path_str.clone(),
        source: e.to_string(),
    })?;

    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("NoNewPrivs:\t") {
            return Ok(rest.trim() == "1");
        }
    }

    Err(LauncherError::ProcParse {
        path: status_path_str,
        detail: "NoNewPrivs field not found in status".to_string(),
    })
}

pub fn capture_peer_identity_double_read(
    fd: RawFd,
    proc_root: &Path,
) -> Result<PeerIdentity, LauncherError> {
    let cred1 = read_peer_cred(fd)?;
    let start_time_1 = read_proc_start_time(cred1.pid, proc_root)?;

    let cred2 = read_peer_cred(fd)?;
    let start_time_2 = read_proc_start_time(cred2.pid, proc_root)?;

    if cred1.pid != cred2.pid
        || cred1.uid != cred2.uid
        || cred1.gid != cred2.gid
        || start_time_1 != start_time_2
    {
        return Err(LauncherError::DoubleReadInconsistent {
            detail: format!(
                "pid: {} vs {}, uid: {} vs {}, gid: {} vs {}, start_time: {} vs {}",
                cred1.pid,
                cred2.pid,
                cred1.uid,
                cred2.uid,
                cred1.gid,
                cred2.gid,
                start_time_1,
                start_time_2
            ),
        });
    }

    let cgroup_path = read_cgroup_v2_path(cred1.pid, proc_root)?;
    let ns_inodes = read_namespace_inodes(cred1.pid, proc_root)?;

    Ok(PeerIdentity::new(
        cred1.uid,
        cred1.gid,
        cred1.pid,
        start_time_1,
        cgroup_path,
        ns_inodes,
    ))
}

#[cfg(test)]
pub fn verify_peer_identity(
    identity: &PeerIdentity,
    expected_uid: u32,
    daemon_uid: u32,
) -> Result<(), LauncherError> {
    if identity.uid == daemon_uid {
        return Err(LauncherError::SameUserFallback);
    }

    if identity.uid != expected_uid {
        return Err(LauncherError::IdentityMismatch {
            field: "uid".to_string(),
            expected: expected_uid.to_string(),
            got: identity.uid.to_string(),
        });
    }

    Ok(())
}

#[cfg(test)]
pub fn verify_identity_fields(
    actual: &PeerIdentity,
    expected: &PeerIdentity,
) -> Result<(), LauncherError> {
    if actual.uid != expected.uid {
        return Err(LauncherError::IdentityMismatch {
            field: "uid".to_string(),
            expected: expected.uid.to_string(),
            got: actual.uid.to_string(),
        });
    }
    if actual.gid != expected.gid {
        return Err(LauncherError::IdentityMismatch {
            field: "gid".to_string(),
            expected: expected.gid.to_string(),
            got: actual.gid.to_string(),
        });
    }
    if actual.pid != expected.pid {
        return Err(LauncherError::IdentityMismatch {
            field: "pid".to_string(),
            expected: expected.pid.to_string(),
            got: actual.pid.to_string(),
        });
    }
    if actual.start_time != expected.start_time {
        return Err(LauncherError::IdentityMismatch {
            field: "start_time".to_string(),
            expected: expected.start_time.to_string(),
            got: actual.start_time.to_string(),
        });
    }
    if actual.cgroup_path != expected.cgroup_path {
        return Err(LauncherError::IdentityMismatch {
            field: "cgroup_path".to_string(),
            expected: expected.cgroup_path.clone(),
            got: actual.cgroup_path.clone(),
        });
    }
    if actual.ns_inodes != expected.ns_inodes {
        return Err(LauncherError::IdentityMismatch {
            field: "ns_inodes".to_string(),
            expected: format!("{:?}", expected.ns_inodes),
            got: format!("{:?}", actual.ns_inodes),
        });
    }
    Ok(())
}

#[cfg(test)]
pub fn verify_child_post_exec(
    child_pid: i32,
    expected_uid: u32,
    expected_gid: u32,
    expected_identity: &PeerIdentity,
    proc_root: &Path,
) -> Result<(), LauncherError> {
    let (actual_uid, actual_gid) = read_proc_uid_gid(child_pid, proc_root)?;

    if actual_uid != expected_uid {
        return Err(LauncherError::IdentityMismatch {
            field: "child uid".to_string(),
            expected: expected_uid.to_string(),
            got: actual_uid.to_string(),
        });
    }
    if actual_gid != expected_gid {
        return Err(LauncherError::IdentityMismatch {
            field: "child gid".to_string(),
            expected: expected_gid.to_string(),
            got: actual_gid.to_string(),
        });
    }

    let actual_start_time = read_proc_start_time(child_pid, proc_root)?;
    if actual_start_time != expected_identity.start_time {
        return Err(LauncherError::PostExecVerification {
            detail: format!(
                "start_time mismatch: expected {}, got {}",
                expected_identity.start_time, actual_start_time
            ),
        });
    }

    let actual_cgroup = read_cgroup_v2_path(child_pid, proc_root)?;
    if actual_cgroup != expected_identity.cgroup_path {
        return Err(LauncherError::PostExecVerification {
            detail: format!(
                "cgroup mismatch: expected {}, got {}",
                expected_identity.cgroup_path, actual_cgroup
            ),
        });
    }

    let actual_ns = read_namespace_inodes(child_pid, proc_root)?;
    if actual_ns != expected_identity.ns_inodes {
        return Err(LauncherError::PostExecVerification {
            detail: format!(
                "namespace mismatch: expected {:?}, got {:?}",
                expected_identity.ns_inodes, actual_ns
            ),
        });
    }

    Ok(())
}

pub fn send_capability(fd: RawFd, cap: &SessionCapability) -> Result<(), LauncherError> {
    let bytes = cap.as_bytes();
    let n = unsafe {
        libc::send(
            fd,
            bytes.as_ptr() as *const libc::c_void,
            bytes.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    if n < 0 {
        return Err(LauncherError::CapabilityTransfer {
            detail: io::Error::last_os_error().to_string(),
        });
    }
    if n as usize != CAPABILITY_BYTES {
        return Err(LauncherError::CapabilityTransfer {
            detail: format!("short write: {} of {} bytes", n, CAPABILITY_BYTES),
        });
    }
    Ok(())
}

#[cfg(test)]
pub fn recv_capability(fd: RawFd) -> Result<SessionCapability, LauncherError> {
    let mut buf = [0u8; CAPABILITY_BYTES];
    let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
    if n < 0 {
        return Err(LauncherError::CapabilityTransfer {
            detail: io::Error::last_os_error().to_string(),
        });
    }
    if n == 0 {
        return Err(LauncherError::SecretAbsent);
    }
    if n as usize != CAPABILITY_BYTES {
        return Err(LauncherError::CapabilityTransfer {
            detail: format!("short read: {} of {} bytes", n, CAPABILITY_BYTES),
        });
    }
    Ok(SessionCapability::from_bytes(buf))
}

pub fn peek_capability(fd: RawFd) -> Result<SessionCapability, LauncherError> {
    let mut buf = [0u8; CAPABILITY_BYTES];
    let n = unsafe {
        libc::recv(
            fd,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            libc::MSG_PEEK,
        )
    };
    if n < 0 {
        return Err(LauncherError::CapabilityTransfer {
            detail: io::Error::last_os_error().to_string(),
        });
    }
    if n == 0 {
        return Err(LauncherError::SecretAbsent);
    }
    if n as usize != CAPABILITY_BYTES {
        return Err(LauncherError::CapabilityTransfer {
            detail: format!("short peek: {} of {} bytes", n, CAPABILITY_BYTES),
        });
    }
    Ok(SessionCapability::from_bytes(buf))
}

#[derive(Debug, Clone)]
pub struct HardenedChildSetup {
    pub target_uid: u32,
    pub target_gid: u32,
    pub daemon_uid: u32,
    pub daemon_gid: u32,
    pub rlimit_nofile: u64,
    pub rlimit_nproc: u64,
    pub rlimit_core: u64,
    pub rlimit_as: u64,
    pub bind_parent_death: bool,
}

impl HardenedChildSetup {
    pub fn validate(&self) -> Result<(), LauncherError> {
        if self.daemon_uid == 0 {
            if self.target_uid == self.daemon_uid {
                return Err(LauncherError::SameUserFallback);
            }
            if self.target_gid == self.daemon_gid {
                return Err(LauncherError::IdentityMismatch {
                    field: "gid".to_string(),
                    expected: format!("!= {}", self.daemon_gid),
                    got: self.target_gid.to_string(),
                });
            }
        } else if !self.same_user() {
            return Err(LauncherError::PrivilegeInsufficient {
                detail: format!(
                    "non-root daemon (uid={}) cannot spawn as different user (uid={})",
                    self.daemon_uid, self.target_uid
                ),
            });
        }
        Ok(())
    }

    fn same_user(&self) -> bool {
        self.target_uid == self.daemon_uid && self.target_gid == self.daemon_gid
    }

    /// Pre-exec setup of a hardened child (a principal or a managed browser):
    ///
    /// 1. every inherited descriptor except `preserved_fds` is marked close-on-exec, for the same
    ///    user too (not closed: Rust's exec-error pipe must survive until exec, so that a failing
    ///    step below, or the exec itself, reaches `Command::spawn`);
    /// 2. `setsid`;
    /// 3. for another user, `setgroups(0)`, `setgid`, `setuid`, irreversibly;
    /// 4. `PR_SET_PDEATHSIG(SIGTERM)` when `bind_parent_death`, **after** the credential change,
    ///    which clears it, then a check that `parent` is still the parent (it may have died before
    ///    the signal was armed). The signal follows the *thread* that forked the child, so a child
    ///    that must outlive the request that started it is spawned from the long-lived launcher
    ///    thread ([`spawn_on_launcher_thread`], defect B1);
    /// 5. `PR_SET_NO_NEW_PRIVS`, then the rlimits for another user.
    ///
    /// # Safety
    ///
    /// Must be called in the forked child before `exec`. `preserved_fds` must
    /// contain only descriptors intentionally transferred to the principal.
    pub unsafe fn apply(
        &self,
        preserved_fds: &[RawFd],
        parent: libc::pid_t,
    ) -> Result<(), io::Error> {
        unsafe { cloexec_except(preserved_fds)? };

        if unsafe { libc::setsid() } < 0 {
            return Err(io::Error::last_os_error());
        }

        if !self.same_user() {
            if unsafe { libc::setgroups(0, std::ptr::null()) } < 0 {
                return Err(io::Error::last_os_error());
            }

            if unsafe { libc::setgid(self.target_gid) } < 0 {
                return Err(io::Error::last_os_error());
            }

            if unsafe { libc::setuid(self.target_uid) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }

        if self.bind_parent_death {
            unsafe { bind_parent_death(libc::SIGTERM, parent)? };
        }

        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } < 0 {
            return Err(io::Error::last_os_error());
        }

        if !self.same_user() {
            let rlim_nofile = libc::rlimit {
                rlim_cur: self.rlimit_nofile,
                rlim_max: self.rlimit_nofile,
            };
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rlim_nofile) } < 0 {
                return Err(io::Error::last_os_error());
            }

            let rlim_nproc = libc::rlimit {
                rlim_cur: self.rlimit_nproc,
                rlim_max: self.rlimit_nproc,
            };
            if unsafe { libc::setrlimit(libc::RLIMIT_NPROC, &rlim_nproc) } < 0 {
                return Err(io::Error::last_os_error());
            }

            let rlim_core = libc::rlimit {
                rlim_cur: self.rlimit_core,
                rlim_max: self.rlimit_core,
            };
            if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &rlim_core) } < 0 {
                return Err(io::Error::last_os_error());
            }

            let rlim_as = libc::rlimit {
                rlim_cur: self.rlimit_as,
                rlim_max: self.rlimit_as,
            };
            if unsafe { libc::setrlimit(libc::RLIMIT_AS, &rlim_as) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }

        Ok(())
    }

    /// Pre-exec setup of the escalation prompt child (ADR 0014 section 8.2):
    ///
    /// 1. mark every inherited descriptor above stdio close-on-exec (not closed: the runtime's
    ///    exec-error pipe must survive until exec, or a failing step would look like a spawn);
    /// 2. when the target differs from the daemon (a root daemon): `setgroups(0)`, `setresgid`,
    ///    `setresuid` to the target, irreversibly;
    /// 3. `PR_SET_PDEATHSIG(SIGKILL)`, after the credential change (which clears it), then
    ///    confirm `parent` is still the parent (it may have died before the signal was armed);
    /// 4. no core dumps, then `PR_SET_NO_NEW_PRIVS`.
    ///
    /// It allocates nothing and calls only async-signal-safe functions.
    ///
    /// # Safety
    ///
    /// Must be called in the forked child before `exec`, after stdio is set up.
    pub unsafe fn apply_prompt_child(&self, parent: libc::pid_t) -> Result<(), io::Error> {
        let last_error = || Err(io::Error::last_os_error());

        // SAFETY: plain syscalls on this process; no memory is shared with the parent.
        unsafe {
            // Mark, not close: Rust's CLOEXEC error-report pipe must stay open until exec so a
            // failure below (or of the exec itself) reaches `Command::spawn`.
            mark_inherited_cloexec()?;

            if !self.same_user() {
                if libc::setgroups(0, std::ptr::null()) < 0 {
                    return last_error();
                }
                if libc::setresgid(self.target_gid, self.target_gid, self.target_gid) < 0 {
                    return last_error();
                }
                if libc::setresuid(self.target_uid, self.target_uid, self.target_uid) < 0 {
                    return last_error();
                }
            }

            bind_parent_death(libc::SIGKILL, parent)?;

            let no_core = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_CORE, &no_core) < 0 {
                return last_error();
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
                return last_error();
            }
        }
        Ok(())
    }
}

/// Mark every descriptor above stdio close-on-exec, so none survives the exec but the ones
/// the runtime itself needs until then (the `Command` error-report pipe) stay open.
///
/// Uses `CLOSE_RANGE_CLOEXEC`; a kernel that rejects the flag (`EINVAL`, before Linux 5.11)
/// gets a plain `close_range`, and one without the syscall (`ENOSYS`) a per-descriptor
/// `FD_CLOEXEC` loop. Async-signal-safe.
///
/// # Safety
///
/// Must only be called in a forked child before `exec`.
unsafe fn mark_inherited_cloexec() -> Result<(), io::Error> {
    // SAFETY: plain syscalls on this process.
    unsafe {
        let marked = libc::syscall(
            libc::SYS_close_range,
            3 as libc::c_ulong,
            !0 as libc::c_ulong,
            CLOSE_RANGE_CLOEXEC,
        );
        if marked >= 0 {
            return Ok(());
        }
        match io::Error::last_os_error().raw_os_error() {
            Some(libc::EINVAL) => {
                let closed = libc::syscall(
                    libc::SYS_close_range,
                    3 as libc::c_ulong,
                    !0 as libc::c_ulong,
                    0 as libc::c_ulong,
                );
                if closed < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Some(libc::ENOSYS) => {
                for fd in 3..get_nofile_limit() {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags >= 0 {
                        libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                    }
                }
            }
            _ => return Err(io::Error::last_os_error()),
        }
    }
    Ok(())
}

/// Arm `PR_SET_PDEATHSIG(signal)` and confirm that `parent` is still this process's parent: if it
/// died before the signal was armed, the signal will never come, so the child refuses to run
/// (`ESRCH`). Call it after any credential change, which clears the parent-death signal.
/// The signal gets its default action back: until `exec` the child has the daemon's handlers.
/// Async-signal-safe.
///
/// # Safety
///
/// Must only be called in a forked child before `exec`.
pub(crate) unsafe fn bind_parent_death(
    signal: libc::c_int,
    parent: libc::pid_t,
) -> Result<(), io::Error> {
    // SAFETY: plain syscalls on this process.
    unsafe {
        libc::signal(signal, libc::SIG_DFL);
        if libc::prctl(libc::PR_SET_PDEATHSIG, signal, 0, 0, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::getppid() != parent {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
    }
    Ok(())
}

/// Mark every descriptor except `preserved` close-on-exec, so that only `preserved` survives the
/// exec while the runtime's exec-error pipe stays usable until then (a pre-exec failure then
/// surfaces as a `Command::spawn` error instead of a child that exits at once). `preserved` must
/// not be close-on-exec itself. Uses `CLOSE_RANGE_CLOEXEC` (Linux 5.11), else a per-descriptor
/// `FD_CLOEXEC` loop up to the descriptor limit. Async-signal-safe; allocates nothing.
///
/// # Safety
///
/// Must only be called in a forked child before `exec`.
pub(crate) unsafe fn cloexec_except(preserved: &[RawFd]) -> Result<(), io::Error> {
    // Gaps between the preserved descriptors, without sorting (no allocation): for each candidate
    // gap start `lo` (0 and every preserved fd + 1), the gap ends just before the next preserved
    // descriptor above it.
    let next_preserved_above =
        |fd: RawFd| -> Option<RawFd> { preserved.iter().copied().filter(|&p| p >= fd).min() };
    let mut starts = [0 as RawFd; 16];
    if preserved.len() + 1 > starts.len() {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let mut count = 1;
    for &p in preserved {
        starts[count] = p + 1;
        count += 1;
    }
    for &lo in &starts[..count] {
        if preserved.contains(&lo) {
            continue;
        }
        let hi = match next_preserved_above(lo) {
            Some(p) => p - 1,
            None => RawFd::MAX,
        };
        if lo > hi {
            continue;
        }
        // SAFETY: plain syscalls on this process.
        unsafe { cloexec_range(lo, hi)? };
    }
    Ok(())
}

/// Mark `lo..=hi` close-on-exec. Async-signal-safe.
///
/// # Safety
///
/// Must only be called in a forked child before `exec`.
unsafe fn cloexec_range(lo: RawFd, hi: RawFd) -> Result<(), io::Error> {
    // SAFETY: plain syscalls on this process.
    unsafe {
        let ret = libc::syscall(
            libc::SYS_close_range,
            lo as libc::c_ulong,
            if hi == RawFd::MAX {
                !0 as libc::c_ulong
            } else {
                hi as libc::c_ulong
            },
            CLOSE_RANGE_CLOEXEC,
        );
        if ret >= 0 {
            return Ok(());
        }
        match io::Error::last_os_error().raw_os_error() {
            Some(libc::EINVAL) | Some(libc::ENOSYS) => {
                let end = hi.min(get_nofile_limit().saturating_sub(1));
                let mut fd = lo;
                while fd <= end {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags >= 0 {
                        libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                    }
                    fd += 1;
                }
                Ok(())
            }
            _ => Err(io::Error::last_os_error()),
        }
    }
}

/// One job of the launcher thread: a command to spawn, and where to send the result.
type LauncherJob = (Command, std::sync::mpsc::Sender<io::Result<Child>>);

/// How long a new process may take to its `exec`. That is a matter of milliseconds, but a disk can be
/// slow, and the only harm of a long limit is that others wait for one that is held up on purpose.
const EXEC_LIMIT: Duration = Duration::from_secs(30);
/// How often a caller looks at a process that did not get to its `exec` yet.
const EXEC_LOOK_INTERVAL: Duration = Duration::from_millis(100);

/// Spawn `command` from the daemon's long-lived launcher thread and return the child.
///
/// Linux delivers `PR_SET_PDEATHSIG` when the *thread* that forked the child exits, not the
/// process. A managed browser spawned from a short-lived IPC handler thread was therefore killed as
/// soon as that request returned (defect B1, `browser_scope = "session"`), and `bwrap
/// --die-with-parent` has the same tie to its forking thread. Every child whose parent-death signal
/// must mean "the daemon died" is forked here instead: the thread is started on first use and lives
/// as long as the process, so the signal fires only when the daemon itself exits. The browser's
/// lifetime is otherwise bounded by its lease (revocation, expiry, principal exit and shutdown
/// terminate it explicitly).
///
/// The caller blocks until the process runs its program; the thread takes no lock, so this wait may
/// happen under any lock (LOCKING.md, "Known bounded waits"). As soon as `in_child` changed the user,
/// other processes of that user can stop the new one, and this thread, which waits for its `exec`,
/// with it. So a process that is stopped then, or takes longer than [`EXEC_LIMIT`], is killed. For the
/// same reason every child that changes its user is started here: a child of another thread could keep
/// a copy of the pipe that tells of the `exec`.
///
/// # Safety
///
/// `in_child` runs in the new process as with [`CommandExt::pre_exec`]: only async-signal-safe calls.
pub(crate) unsafe fn spawn_on_launcher_thread(
    mut command: Command,
    in_child: impl FnMut() -> io::Result<()> + Send + Sync + 'static,
) -> io::Result<Child> {
    static LAUNCHER: std::sync::OnceLock<Result<std::sync::mpsc::Sender<LauncherJob>, String>> =
        std::sync::OnceLock::new();
    let sender = LAUNCHER
        .get_or_init(|| {
            let (tx, rx) = std::sync::mpsc::channel::<LauncherJob>();
            std::thread::Builder::new()
                .name("browser-launcher".to_string())
                .spawn(move || {
                    // The sender lives in the static, so `recv` never fails and this thread never
                    // exits before the process does.
                    while let Ok((mut command, reply)) = rx.recv() {
                        let _ = reply.send(command.spawn());
                    }
                })
                .map(|_| tx)
                .map_err(|e| format!("cannot start the launcher thread: {e}"))
        })
        .as_ref()
        .map_err(|why| io::Error::other(why.clone()))?;
    // The new process says its pid here.
    // SAFETY: a new descriptor, which is checked and which nothing else owns.
    let pid = unsafe {
        let fd = libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        fs::File::from_raw_fd(fd)
    };
    let pid_fd = pid.as_raw_fd();
    // SAFETY: plain system calls, with `pid` open until the process runs its program. The caller
    // answers for `in_child`.
    unsafe {
        command.pre_exec(move || {
            let pid = u64::from(std::process::id()).to_ne_bytes();
            if libc::write(pid_fd, pid.as_ptr().cast(), pid.len()) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
        command.pre_exec(in_child);
    }
    let (reply_tx, reply_rx) = std::sync::mpsc::channel();
    sender
        .send((command, reply_tx))
        .map_err(|_| io::Error::other("the launcher thread is gone"))?;
    wait_for_exec(&reply_rx, pid, EXEC_LIMIT)
}

/// Wait for the launcher thread's answer, and kill the process that says its pid on `pid` if it does
/// not get to its `exec`.
fn wait_for_exec(
    reply: &std::sync::mpsc::Receiver<io::Result<Child>>,
    mut pid: fs::File,
    limit: Duration,
) -> io::Result<Child> {
    use std::sync::mpsc::RecvTimeoutError;

    let gone = || io::Error::other("the launcher thread dropped the spawn");
    // Not from here on, but once it is this one's turn.
    let mut started: Option<(u32, Instant)> = None;
    let mut was_stopped = false;
    let (pid, why) = loop {
        match reply.recv_timeout(EXEC_LOOK_INTERVAL) {
            Ok(result) => return result,
            Err(RecvTimeoutError::Disconnected) => return Err(gone()),
            Err(RecvTimeoutError::Timeout) => {}
        }
        let Some((pid, since)) = started else {
            let mut said = [0; 8];
            started = (pid.read_exact(&mut said).ok())
                .and_then(|()| u32::try_from(u64::from_ne_bytes(said)).ok())
                .map(|pid| (pid, Instant::now()));
            continue;
        };
        // Twice in a row: a terminal stops the daemon and its new child together.
        let stopped = is_stopped(pid);
        if stopped && was_stopped {
            break (pid, "another process stopped it".to_string());
        }
        was_stopped = stopped;
        if since.elapsed() >= limit {
            break (pid, format!("it took longer than {} s", limit.as_secs()));
        }
    };
    // It is the daemon's child, and is reaped only after the answer: the pid is still its own.
    // SAFETY: a plain system call.
    unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    if let Ok(mut child) = reply.recv().map_err(|_| gone())? {
        end(&mut child);
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("the new process was killed before it ran its program: {why}"),
    ))
}

/// Kill `child` and reap it. Not longer than 3 s: also the end of a process can wait, for a file of a
/// filesystem that it serves itself.
pub(crate) fn end(child: &mut Child) {
    let _ = child.kill();
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && matches!(child.try_wait(), Ok(None)) {
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Whether a signal stopped `pid`.
fn is_stopped(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rsplit_once(") ")
            .is_some_and(|(_, rest)| rest.starts_with('T'))
    })
}

pub fn dup_fd_cloexec(fd: RawFd) -> Result<OwnedFd, LauncherError> {
    let new_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if new_fd < 0 {
        return Err(LauncherError::SpawnFailed {
            detail: format!("dup_fd_cloexec failed: {}", io::Error::last_os_error()),
        });
    }
    Ok(unsafe { OwnedFd::from_raw_fd(new_fd) })
}

pub const CLOSE_RANGE_FALLBACK_CAP: RawFd = 4096;

/// `CLOSE_RANGE_CLOEXEC` (Linux 5.11): mark the range close-on-exec instead of closing it.
const CLOSE_RANGE_CLOEXEC: libc::c_ulong = 4;

fn get_nofile_limit() -> RawFd {
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let ret = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) };
    if ret < 0 {
        return CLOSE_RANGE_FALLBACK_CAP;
    }
    let val = rlim.rlim_cur as RawFd;
    if val <= 0 {
        return CLOSE_RANGE_FALLBACK_CAP;
    }
    val.min(CLOSE_RANGE_FALLBACK_CAP)
}

#[derive(Debug)]
pub struct SpawnConfig {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub target_uid: u32,
    pub target_gid: u32,
    pub daemon_uid: u32,
    pub daemon_gid: u32,
    pub rlimit_nofile: u64,
    pub rlimit_nproc: u64,
    pub rlimit_core: u64,
    pub rlimit_as: u64,
    pub stdin_fd: Option<OwnedFd>,
    pub stdout_fd: Option<OwnedFd>,
    pub stderr_fd: Option<OwnedFd>,
}

impl SpawnConfig {
    #[cfg(test)]
    pub fn validate(&self) -> Result<(), LauncherError> {
        self.hardening().validate()
    }

    pub fn hardening(&self) -> HardenedChildSetup {
        HardenedChildSetup {
            target_uid: self.target_uid,
            target_gid: self.target_gid,
            daemon_uid: self.daemon_uid,
            daemon_gid: self.daemon_gid,
            rlimit_nofile: self.rlimit_nofile,
            rlimit_nproc: self.rlimit_nproc,
            rlimit_core: self.rlimit_core,
            rlimit_as: self.rlimit_as,
            bind_parent_death: true,
        }
    }
}

#[derive(Debug)]
pub struct PrincipalSession {
    pub child: Child,
    pub capability: SessionCapability,
    pub identity: PeerIdentity,
    pub pidfd: Option<OwnedFd>,
    pub proc_root: PathBuf,
}

pub(super) fn try_open_pidfd(pid: i32) -> Option<OwnedFd> {
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::c_int, 0 as libc::c_uint) };
    if fd < 0 {
        None
    } else {
        Some(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
    }
}

fn try_pidfd_send_signal(pidfd: &OwnedFd, sig: libc::c_int) -> bool {
    let ret = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            sig as libc::c_int,
            std::ptr::null::<libc::siginfo_t>(),
            0 as libc::c_uint,
        )
    };
    ret >= 0
}

fn verify_process_identity(
    pid: i32,
    proc_root: &Path,
    expected_start_time: u64,
    expected_cgroup: &str,
) -> bool {
    let actual_start_time = match read_proc_start_time(pid, proc_root) {
        Ok(t) => t,
        Err(_) => return false,
    };
    let actual_cgroup = match read_cgroup_v2_path(pid, proc_root) {
        Ok(c) => c,
        Err(_) => return false,
    };
    actual_start_time == expected_start_time && actual_cgroup == expected_cgroup
}

impl PrincipalSession {
    /// Send SIGTERM. `false` if the pid is no longer the session's.
    pub fn ask_to_end(&self) -> bool {
        let pid = self.child.id() as i32;

        if let Some(ref pidfd) = self.pidfd {
            try_pidfd_send_signal(pidfd, libc::SIGTERM);
            true
        } else if verify_process_identity(
            pid,
            &self.proc_root,
            self.identity.start_time,
            &self.identity.cgroup_path,
        ) {
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
            true
        } else {
            false
        }
    }

    /// Wait for the end of a process that was asked to end, and kill it at `deadline`.
    pub fn wait_or_kill(
        &mut self,
        deadline: std::time::Instant,
    ) -> Option<std::process::ExitStatus> {
        let pid = self.child.id() as i32;
        let poll_interval = Duration::from_millis(10);
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) => {}
                Err(_) => return None,
            }
            if std::time::Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(poll_interval);
        }

        if let Some(ref pidfd) = self.pidfd {
            try_pidfd_send_signal(pidfd, libc::SIGKILL);
        } else if verify_process_identity(
            pid,
            &self.proc_root,
            self.identity.start_time,
            &self.identity.cgroup_path,
        ) {
            if Self::verify_leader_and_pgid(pid, &self.proc_root) {
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
            } else {
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
        }

        let kill_deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) => {}
                Err(_) => return None,
            }
            if std::time::Instant::now() >= kill_deadline {
                break;
            }
            std::thread::sleep(poll_interval);
        }
        None
    }

    /// Kill the process without waiting for its end, which dropping the session does. `false` if
    /// the pid is no longer the session's.
    pub fn kill(&self) -> bool {
        let pid = self.child.id() as i32;

        if let Some(ref pidfd) = self.pidfd {
            try_pidfd_send_signal(pidfd, libc::SIGKILL);
            true
        } else if verify_process_identity(
            pid,
            &self.proc_root,
            self.identity.start_time,
            &self.identity.cgroup_path,
        ) {
            if Self::verify_leader_and_pgid(pid, &self.proc_root) {
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
            } else {
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
            true
        } else {
            false
        }
    }

    fn verify_leader_and_pgid(pid: i32, proc_root: &Path) -> bool {
        let stat_path = proc_root.join(format!("{}/stat", pid));
        let content = match fs::read_to_string(&stat_path) {
            Ok(c) => c,
            Err(_) => return false,
        };
        let close_paren = match content.rfind(')') {
            Some(p) => p,
            None => return false,
        };
        let after_comm = &content[close_paren + 2..];
        let fields: Vec<&str> = after_comm.split_whitespace().collect();
        if fields.len() < 5 {
            return false;
        }
        let pgid = match fields[2].parse::<i32>() {
            Ok(p) => p,
            Err(_) => return false,
        };
        pgid == pid
    }
}

impl Drop for PrincipalSession {
    fn drop(&mut self) {
        if self.kill() {
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                match self.child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) => {
                        if std::time::Instant::now() >= deadline {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        } else {
            let _ = self.child.try_wait();
        }
    }
}

fn kill_verified_process_group(pid: i32) {
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
}

/// The daemon's and the child's end of the socket for the capability. The child can only read: a
/// descriptor that it sent would be closed with the daemon's end, which then may have to wait
/// ([`super::peer_fd`]).
fn control_sockets() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as RawFd; 2];
    let kind = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC;
    // SAFETY: the array has room for both descriptors, which are new and owned by nothing else.
    let (ours, childs) = unsafe {
        if libc::socketpair(libc::AF_UNIX, kind, 0, fds.as_mut_ptr()) < 0 {
            return Err(io::Error::last_os_error());
        }
        (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))
    };
    // SAFETY: a plain system call on a descriptor that is open.
    if unsafe { libc::shutdown(ours.as_raw_fd(), libc::SHUT_RD) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((ours, childs))
}

pub fn spawn_principal(config: SpawnConfig) -> Result<PrincipalSession, LauncherError> {
    let setup = config.hardening();
    setup.validate()?;

    let (parent_fd, child_end) = control_sockets().map_err(|e| LauncherError::SpawnFailed {
        detail: format!("cannot create the control socket: {e}"),
    })?;
    // The child has its own copy (`pre_exec`). This one is kept until the capability is sent, so
    // that a command that ends at once does not fail its launch, and is then closed.
    let child_fd = child_end.as_raw_fd();

    let capability = SessionCapability::generate();

    let target_uid = setup.target_uid;
    let target_gid = setup.target_gid;
    let is_same_user = setup.same_user();

    let mut cmd = Command::new(&config.program);
    cmd.args(&config.args);

    if let Some(stdin_fd) = config.stdin_fd {
        cmd.stdin(Stdio::from(stdin_fd));
    }
    if let Some(stdout_fd) = config.stdout_fd {
        cmd.stdout(Stdio::from(stdout_fd));
    }
    if let Some(stderr_fd) = config.stderr_fd {
        cmd.stderr(Stdio::from(stderr_fd));
    }

    let parent = std::process::id() as libc::pid_t;
    let in_child = move || {
        // SAFETY: plain system calls in the new process, with descriptors that are open there.
        unsafe {
            if child_fd != CONTROL_FD {
                if libc::dup2(child_fd, CONTROL_FD) < 0 {
                    return Err(io::Error::last_os_error());
                }
                libc::close(child_fd);
            }
            if libc::fcntl(CONTROL_FD, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }

            setup.apply(&[0, 1, 2, CONTROL_FD], parent)
        }
    };

    // Not from this request's thread, whose end would send the child its parent-death signal.
    // SAFETY: `in_child` is async-signal-safe.
    let child = unsafe { spawn_on_launcher_thread(cmd, in_child) }.map_err(|e| {
        LauncherError::SpawnFailed {
            detail: format!("exec {} failed: {}", config.program.display(), e),
        }
    })?;

    let child_pid = child.id() as i32;
    let proc_root = Path::new("/proc");

    let pidfd = try_open_pidfd(child_pid);

    let cleanup_on_failure = |err: LauncherError| -> LauncherError {
        kill_verified_process_group(child_pid);
        err
    };

    let start_time = read_proc_start_time(child_pid, proc_root).map_err(cleanup_on_failure)?;
    let cgroup_path = read_cgroup_v2_path(child_pid, proc_root).map_err(cleanup_on_failure)?;
    let ns_inodes = match read_namespace_inodes(child_pid, proc_root) {
        Ok(ns) => ns,
        Err(_) if is_same_user => read_namespace_inodes(std::process::id() as i32, proc_root)
            .map_err(cleanup_on_failure)?,
        Err(e) => return Err(cleanup_on_failure(e)),
    };

    let (actual_uid, actual_gid) =
        read_proc_uid_gid(child_pid, proc_root).map_err(cleanup_on_failure)?;

    if actual_uid != target_uid {
        return Err(cleanup_on_failure(LauncherError::PostExecVerification {
            detail: format!("child uid: expected {}, got {}", target_uid, actual_uid),
        }));
    }
    if actual_gid != target_gid {
        return Err(cleanup_on_failure(LauncherError::PostExecVerification {
            detail: format!("child gid: expected {}, got {}", target_gid, actual_gid),
        }));
    }

    let nnp = read_proc_no_new_privs(child_pid, proc_root).map_err(cleanup_on_failure)?;
    if !nnp {
        return Err(cleanup_on_failure(LauncherError::PostExecVerification {
            detail: "NoNewPrivs not set on child".to_string(),
        }));
    }

    send_capability(parent_fd.as_raw_fd(), &capability).inspect_err(|_e| {
        kill_verified_process_group(child_pid);
    })?;
    drop(child_end);

    let identity = PeerIdentity::new(
        actual_uid,
        actual_gid,
        child_pid,
        start_time,
        cgroup_path,
        ns_inodes,
    );

    Ok(PrincipalSession {
        child,
        capability,
        identity,
        pidfd,
        proc_root: proc_root.to_path_buf(),
    })
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeResult {
    Allowed { path: String },
    Denied { path: String, errno: i32 },
}

#[cfg(test)]
pub fn probe_protected_node_access(path: &Path) -> ProbeResult {
    let path_str = path.display().to_string();
    let c_path = match CString::new(path.as_os_str().as_bytes()) {
        Ok(c) => c,
        Err(_) => {
            return ProbeResult::Denied {
                path: path_str,
                errno: libc::EINVAL,
            };
        }
    };
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        let err = io::Error::last_os_error();
        return ProbeResult::Denied {
            path: path_str,
            errno: err.raw_os_error().unwrap_or(0),
        };
    }
    unsafe { libc::close(fd) };
    ProbeResult::Allowed { path: path_str }
}

#[cfg(test)]
pub fn check_security_enforcement(proc_root: &Path) -> Result<(), LauncherError> {
    let self_pid = std::process::id() as i32;

    let status_path = proc_root.join(format!("{}/status", self_pid));
    let status_content =
        fs::read_to_string(&status_path).map_err(|e| LauncherError::SecurityEnforcement {
            detail: format!("cannot read {}: {}", status_path.display(), e),
        })?;

    for line in status_content.lines() {
        if let Some(rest) = line.strip_prefix("NoNewPrivs:\t") {
            let val = rest.trim();
            if val != "1" {
                return Err(LauncherError::SecurityEnforcement {
                    detail: "NoNewPrivs is not set".to_string(),
                });
            }
        }
    }

    let _ = read_namespace_inodes(self_pid, proc_root).map_err(|e| {
        LauncherError::SecurityEnforcement {
            detail: format!("cannot read namespace inodes: {}", e),
        }
    })?;

    // A range that ends before it starts closes nothing.
    let close_range_ret = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            libc::c_uint::MAX as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if close_range_ret < 0 {
        let errno = io::Error::last_os_error().raw_os_error();
        if errno == Some(libc::ENOSYS) {
            return Err(LauncherError::SecurityEnforcement {
                detail: "close_range syscall not available (kernel too old)".to_string(),
            });
        }
    }

    Ok(())
}

pub fn read_ppid(pid: i32, proc_root: &Path) -> Result<i32, LauncherError> {
    let stat_path = proc_root.join(format!("{}/stat", pid));
    let stat_path_str = stat_path.display().to_string();

    let content = fs::read_to_string(&stat_path).map_err(|e| LauncherError::ProcRead {
        path: stat_path_str.clone(),
        source: e.to_string(),
    })?;

    parse_ppid_from_stat(&content, &stat_path_str)
}

fn parse_ppid_from_stat(content: &str, path: &str) -> Result<i32, LauncherError> {
    let close_paren = content.rfind(')').ok_or_else(|| LauncherError::ProcParse {
        path: path.to_string(),
        detail: "missing closing paren in stat".to_string(),
    })?;

    let after_comm = &content[close_paren + 2..];
    let fields: Vec<&str> = after_comm.split_whitespace().collect();

    if fields.len() < 2 {
        return Err(LauncherError::ProcParse {
            path: path.to_string(),
            detail: format!(
                "expected at least 2 fields after comm for ppid, got {}",
                fields.len()
            ),
        });
    }

    fields[1]
        .parse::<i32>()
        .map_err(|e| LauncherError::ProcParse {
            path: path.to_string(),
            detail: format!("invalid ppid: {}", e),
        })
}

pub struct AncestorEntry {
    pub pid: i32,
    pub start_time: u64,
}

pub fn walk_ancestor_pids(pid: i32, proc_root: &Path) -> Result<Vec<AncestorEntry>, LauncherError> {
    let mut ancestors = Vec::new();
    let mut current_pid = pid;
    let max_depth = 128;

    for _ in 0..max_depth {
        if current_pid <= 1 {
            break;
        }

        let start_time = read_proc_start_time(current_pid, proc_root)?;
        ancestors.push(AncestorEntry {
            pid: current_pid,
            start_time,
        });

        let ppid = read_ppid(current_pid, proc_root)?;
        if ppid == current_pid {
            break;
        }
        current_pid = ppid;
    }

    Ok(ancestors)
}

pub fn verify_process_ancestry(
    peer_pid: i32,
    session_identity: &PeerIdentity,
    proc_root: &Path,
) -> Result<(), LauncherError> {
    let ancestors = walk_ancestor_pids(peer_pid, proc_root)?;

    for ancestor in &ancestors {
        if ancestor.pid == session_identity.pid
            && ancestor.start_time == session_identity.start_time
        {
            return Ok(());
        }
    }

    Err(LauncherError::IdentityMismatch {
        field: "ancestry".to_string(),
        expected: format!(
            "descendant of pid {} (start_time {})",
            session_identity.pid, session_identity.start_time
        ),
        got: format!("pid {} not in ancestor chain", peer_pid),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::fd::AsFd;
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::UnixStream;

    use crate::agent::browser::{ChildState, child_state};
    use crate::agent::peer_fd::tests::{lingering, send_with};

    fn make_identity(uid: u32, gid: u32, pid: i32, start_time: u64, cgroup: &str) -> PeerIdentity {
        PeerIdentity::new(
            uid,
            gid,
            pid,
            start_time,
            cgroup.to_string(),
            NamespaceInodes::new(4026531837, 4026531836, 4026531840),
        )
    }

    fn make_identity_full(
        uid: u32,
        gid: u32,
        pid: i32,
        start_time: u64,
        cgroup: &str,
        ns: NamespaceInodes,
    ) -> PeerIdentity {
        PeerIdentity::new(uid, gid, pid, start_time, cgroup.to_string(), ns)
    }

    fn default_spawn_config() -> SpawnConfig {
        SpawnConfig {
            program: PathBuf::from("/bin/true"),
            args: vec![],
            target_uid: 1001,
            target_gid: 1001,
            daemon_uid: 0,
            daemon_gid: 0,
            rlimit_nofile: DEFAULT_RLIMIT_NOFILE,
            rlimit_nproc: DEFAULT_RLIMIT_NPROC,
            rlimit_core: DEFAULT_RLIMIT_CORE,
            rlimit_as: DEFAULT_RLIMIT_AS,
            stdin_fd: None,
            stdout_fd: None,
            stderr_fd: None,
        }
    }

    #[test]
    fn test_dup_fd_cloexec_does_not_close_original() {
        let (s1, _s2) = UnixStream::pair().unwrap();
        let original_fd = s1.as_raw_fd();
        let duped = dup_fd_cloexec(original_fd).unwrap();
        assert_ne!(duped.as_raw_fd(), original_fd);
        let flags = unsafe { libc::fcntl(duped.as_raw_fd(), libc::F_GETFD) };
        assert!(flags & libc::FD_CLOEXEC != 0);
        let original_flags = unsafe { libc::fcntl(original_fd, libc::F_GETFD) };
        assert!(original_flags >= 0);
    }

    #[test]
    fn test_dup_fd_cloexec_drop_does_not_close_original() {
        let (s1, _s2) = UnixStream::pair().unwrap();
        let original_fd = s1.as_raw_fd();
        {
            let _duped = dup_fd_cloexec(original_fd).unwrap();
        }
        let flags = unsafe { libc::fcntl(original_fd, libc::F_GETFD) };
        assert!(flags >= 0, "original fd was closed when dup was dropped");
    }

    #[test]
    fn prompt_child_pre_exec_failure_surfaces_as_a_spawn_error() {
        use std::os::unix::process::CommandExt;
        let setup = HardenedChildSetup {
            target_uid: unsafe { libc::getuid() },
            target_gid: unsafe { libc::getgid() },
            daemon_uid: unsafe { libc::getuid() },
            daemon_gid: unsafe { libc::getgid() },
            rlimit_nofile: DEFAULT_RLIMIT_NOFILE,
            rlimit_nproc: DEFAULT_RLIMIT_NPROC,
            rlimit_core: DEFAULT_RLIMIT_CORE,
            rlimit_as: DEFAULT_RLIMIT_AS,
            bind_parent_death: true,
        };
        // No process is pid 0's child: the parent check after the descriptor step fails.
        let mut command = std::process::Command::new("/bin/true");
        // SAFETY: `apply_prompt_child` is async-signal-safe and runs pre-exec.
        unsafe {
            command.pre_exec(move || setup.apply_prompt_child(0));
        }
        let err = command
            .spawn()
            .expect_err("a failing pre_exec step must fail the spawn");
        assert_eq!(err.raw_os_error(), Some(libc::ESRCH), "{err}");
    }

    #[test]
    fn test_close_range_fallback_cap_from_rlimit() {
        let cap = get_nofile_limit();
        assert!(cap > 0);
        assert!(cap <= CLOSE_RANGE_FALLBACK_CAP);
    }

    #[test]
    fn test_session_capability_not_clone() {
        fn assert_not_clone<T>() {}
        assert_not_clone::<SessionCapability>();
    }

    #[test]
    fn test_session_capability_generate_unique() {
        let a = SessionCapability::generate();
        let b = SessionCapability::generate();
        assert_ne!(a.as_bytes(), b.as_bytes());
    }

    #[test]
    fn test_session_capability_debug_redacted() {
        let cap = SessionCapability::generate();
        let debug = format!("{:?}", cap);
        assert_eq!(debug, "SessionCapability(***)");
        let cap_hex = cap
            .as_bytes()
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>();
        assert!(!debug.contains(&cap_hex));
    }

    #[test]
    fn test_session_capability_display_redacted() {
        let cap = SessionCapability::generate();
        let display = format!("{}", cap);
        assert_eq!(display, "***");
    }

    #[test]
    fn test_session_capability_verify_matching() {
        let bytes = [0xABu8; CAPABILITY_BYTES];
        let a = SessionCapability::from_bytes(bytes);
        let b = SessionCapability::from_bytes(bytes);
        assert!(a.verify(&b));
    }

    #[test]
    fn test_session_capability_verify_mismatch_single_byte() {
        let bytes_a = [0u8; CAPABILITY_BYTES];
        let mut bytes_b = [0u8; CAPABILITY_BYTES];
        bytes_b[15] = 1;
        let a = SessionCapability::from_bytes(bytes_a);
        let b = SessionCapability::from_bytes(bytes_b);
        assert!(!a.verify(&b));
    }

    #[test]
    fn test_verify_peer_identity_correct_uid() {
        let identity = make_identity(1001, 1001, 1234, 100, "/");
        assert!(verify_peer_identity(&identity, 1001, 0).is_ok());
    }

    #[test]
    fn test_verify_peer_identity_wrong_uid() {
        let identity = make_identity(1002, 1002, 1234, 100, "/");
        let err = verify_peer_identity(&identity, 1001, 0).unwrap_err();
        assert!(matches!(err, LauncherError::IdentityMismatch { .. }));
        assert!(err.to_string().contains("uid"));
    }

    #[test]
    fn test_verify_peer_identity_same_user_fallback() {
        let identity = make_identity(0, 0, 1234, 100, "/");
        let err = verify_peer_identity(&identity, 1001, 0).unwrap_err();
        assert!(matches!(err, LauncherError::SameUserFallback));
    }

    #[test]
    fn test_verify_peer_identity_same_user_fallback_nonzero() {
        let identity = make_identity(500, 500, 1234, 100, "/");
        let err = verify_peer_identity(&identity, 1001, 500).unwrap_err();
        assert!(matches!(err, LauncherError::SameUserFallback));
    }

    #[test]
    fn test_verify_identity_fields_all_match() {
        let a = make_identity(1001, 1001, 1234, 100, "/user.slice");
        let b = make_identity(1001, 1001, 1234, 100, "/user.slice");
        assert!(verify_identity_fields(&a, &b).is_ok());
    }

    #[test]
    fn test_verify_identity_fields_wrong_uid() {
        let a = make_identity(1002, 1002, 1234, 100, "/");
        let b = make_identity(1001, 1001, 1234, 100, "/");
        let err = verify_identity_fields(&a, &b).unwrap_err();
        assert!(matches!(err, LauncherError::IdentityMismatch { .. }));
        assert!(err.to_string().contains("uid"));
    }

    #[test]
    fn test_verify_identity_fields_wrong_gid() {
        let a = make_identity(1001, 9999, 1234, 100, "/");
        let b = make_identity(1001, 1001, 1234, 100, "/");
        let err = verify_identity_fields(&a, &b).unwrap_err();
        assert!(err.to_string().contains("gid"));
    }

    #[test]
    fn test_verify_identity_fields_wrong_pid() {
        let a = make_identity(1001, 1001, 9999, 100, "/");
        let b = make_identity(1001, 1001, 1234, 100, "/");
        let err = verify_identity_fields(&a, &b).unwrap_err();
        assert!(err.to_string().contains("pid"));
    }

    #[test]
    fn test_verify_identity_fields_wrong_start_time() {
        let a = make_identity(1001, 1001, 1234, 999, "/");
        let b = make_identity(1001, 1001, 1234, 100, "/");
        let err = verify_identity_fields(&a, &b).unwrap_err();
        assert!(err.to_string().contains("start_time"));
    }

    #[test]
    fn test_verify_identity_fields_wrong_cgroup() {
        let a = make_identity(1001, 1001, 1234, 100, "/evil.slice");
        let b = make_identity(1001, 1001, 1234, 100, "/user.slice");
        let err = verify_identity_fields(&a, &b).unwrap_err();
        assert!(err.to_string().contains("cgroup_path"));
    }

    #[test]
    fn test_verify_identity_fields_wrong_ns_inodes() {
        let ns_a = NamespaceInodes::new(1, 2, 3);
        let ns_b = NamespaceInodes::new(4, 5, 6);
        let a = make_identity_full(1001, 1001, 1234, 100, "/", ns_a);
        let b = make_identity_full(1001, 1001, 1234, 100, "/", ns_b);
        let err = verify_identity_fields(&a, &b).unwrap_err();
        assert!(err.to_string().contains("ns_inodes"));
    }

    #[test]
    fn test_capability_transfer_over_socketpair() {
        let (s1, s2) = UnixStream::pair().unwrap();
        let fd1 = s1.as_raw_fd();
        let fd2 = s2.as_raw_fd();

        let cap = SessionCapability::generate();
        send_capability(fd1, &cap).unwrap();
        let received = recv_capability(fd2).unwrap();
        assert!(cap.verify(&received));
    }

    #[test]
    fn test_capability_wrong_value_rejected() {
        let (s1, s2) = UnixStream::pair().unwrap();
        let fd1 = s1.as_raw_fd();
        let fd2 = s2.as_raw_fd();

        let sent = SessionCapability::generate();
        send_capability(fd1, &sent).unwrap();
        let received = recv_capability(fd2).unwrap();

        let expected = SessionCapability::generate();
        assert!(!expected.verify(&received));
    }

    #[test]
    fn test_secret_absence_empty_socket() {
        let (s1, s2) = UnixStream::pair().unwrap();
        let fd2 = s2.as_raw_fd();

        drop(s1);
        let err = recv_capability(fd2).unwrap_err();
        assert!(matches!(err, LauncherError::SecretAbsent));
    }

    #[test]
    fn test_secret_absence_short_read() {
        let (s1, s2) = UnixStream::pair().unwrap();
        let fd1 = s1.as_raw_fd();
        let fd2 = s2.as_raw_fd();

        let short = [0u8; 16];
        unsafe {
            libc::send(
                fd1,
                short.as_ptr() as *const libc::c_void,
                short.len(),
                libc::MSG_NOSIGNAL,
            );
        }
        let err = recv_capability(fd2).unwrap_err();
        assert!(matches!(err, LauncherError::CapabilityTransfer { .. }));
    }

    #[test]
    fn test_parse_start_time_from_stat() {
        let stat_line = "1234 (bash) S 1 1 1 0 -1 4194304 100 0 0 0 10 5 0 0 20 0 1 0 55555 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0";
        let result = parse_start_time_from_stat(stat_line, "/proc/1234/stat").unwrap();
        assert_eq!(result, 55555);
    }

    #[test]
    fn test_parse_start_time_from_stat_with_parens_in_comm() {
        let stat_line = "1234 (my (weird) program) S 1 1 1 0 -1 4194304 100 0 0 0 10 5 0 0 20 0 1 0 12345 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0";
        let result = parse_start_time_from_stat(stat_line, "/proc/1234/stat").unwrap();
        assert_eq!(result, 12345);
    }

    #[test]
    fn test_parse_start_time_from_stat_too_few_fields() {
        let stat_line = "1234 (bash) S 1 1 1";
        let err = parse_start_time_from_stat(stat_line, "/proc/1234/stat").unwrap_err();
        assert!(matches!(err, LauncherError::ProcParse { .. }));
    }

    #[test]
    fn test_parse_start_time_from_stat_no_closing_paren() {
        let stat_line = "1234 bash S 1 1 1 0 -1 4194304";
        let err = parse_start_time_from_stat(stat_line, "/proc/1234/stat").unwrap_err();
        assert!(matches!(err, LauncherError::ProcParse { .. }));
    }

    #[test]
    fn test_parse_cgroup_v2_path_found() {
        let content = "0::/user.slice/user-1000.slice/session-1.scope\n";
        let result = parse_cgroup_v2_path(content, "/proc/1234/cgroup").unwrap();
        assert_eq!(result, "/user.slice/user-1000.slice/session-1.scope");
    }

    #[test]
    fn test_parse_cgroup_v2_path_with_v1_entries() {
        let content = "12:memory:/\n11:cpu:/\n0::/user.slice\n";
        let result = parse_cgroup_v2_path(content, "/proc/1234/cgroup").unwrap();
        assert_eq!(result, "/user.slice");
    }

    #[test]
    fn test_parse_cgroup_v2_path_fallback_to_v1() {
        let content = "12:memory:/user.slice\n11:cpu:/user.slice\n";
        let result = parse_cgroup_v2_path(content, "/proc/1234/cgroup").unwrap();
        assert_eq!(result, "/user.slice");
    }

    #[test]
    fn test_parse_cgroup_v2_path_not_found() {
        let content = "";
        let err = parse_cgroup_v2_path(content, "/proc/1234/cgroup").unwrap_err();
        assert!(matches!(err, LauncherError::ProcParse { .. }));
    }

    #[test]
    fn test_parse_cgroup_v2_path_root() {
        let content = "0::/\n";
        let result = parse_cgroup_v2_path(content, "/proc/1234/cgroup").unwrap();
        assert_eq!(result, "/");
    }

    #[test]
    fn test_parse_ns_inode_from_link() {
        let link = "user:[4026531837]";
        let result = parse_ns_inode_from_link(link, "/proc/1234/ns/user").unwrap();
        assert_eq!(result, 4026531837);
    }

    #[test]
    fn test_parse_ns_inode_from_link_pid() {
        let link = "pid:[4026531836]";
        let result = parse_ns_inode_from_link(link, "/proc/1234/ns/pid").unwrap();
        assert_eq!(result, 4026531836);
    }

    #[test]
    fn test_parse_ns_inode_from_link_missing_brackets() {
        let link = "user:4026531837";
        let err = parse_ns_inode_from_link(link, "/proc/1234/ns/user").unwrap_err();
        assert!(matches!(err, LauncherError::ProcParse { .. }));
    }

    #[test]
    fn test_parse_ns_inode_from_link_missing_close_bracket() {
        let link = "user:[4026531837";
        let err = parse_ns_inode_from_link(link, "/proc/1234/ns/user").unwrap_err();
        assert!(matches!(err, LauncherError::ProcParse { .. }));
    }

    #[test]
    fn test_parse_ns_inode_from_link_invalid_number() {
        let link = "user:[abc]";
        let err = parse_ns_inode_from_link(link, "/proc/1234/ns/user").unwrap_err();
        assert!(matches!(err, LauncherError::ProcParse { .. }));
    }

    #[test]
    fn test_proc_reads_with_mock_fs() {
        let dir = tempfile::tempdir().unwrap();
        let pid_dir = dir.path().join("1234");
        fs::create_dir_all(pid_dir.join("ns")).unwrap();

        fs::write(
            pid_dir.join("stat"),
            "1234 (test) S 1 1 1 0 -1 4194304 0 0 0 0 1 2 0 0 20 0 1 0 99999 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0",
        )
        .unwrap();

        fs::write(pid_dir.join("cgroup"), "0::/mock/cgroup/path\n").unwrap();

        let _ = std::os::unix::fs::symlink("user:[4026531837]", pid_dir.join("ns/user"));
        let _ = std::os::unix::fs::symlink("pid:[4026531836]", pid_dir.join("ns/pid"));
        let _ = std::os::unix::fs::symlink("mnt:[4026531840]", pid_dir.join("ns/mnt"));

        let start_time = read_proc_start_time(1234, dir.path()).unwrap();
        assert_eq!(start_time, 99999);

        let cgroup = read_cgroup_v2_path(1234, dir.path()).unwrap();
        assert_eq!(cgroup, "/mock/cgroup/path");

        let ns = read_namespace_inodes(1234, dir.path()).unwrap();
        assert_eq!(ns.user, 4026531837);
        assert_eq!(ns.pid, 4026531836);
        assert_eq!(ns.mnt, 4026531840);
    }

    #[test]
    fn test_proc_read_missing_stat() {
        let dir = tempfile::tempdir().unwrap();
        let err = read_proc_start_time(99999, dir.path()).unwrap_err();
        assert!(matches!(err, LauncherError::ProcRead { .. }));
    }

    #[test]
    fn test_proc_read_missing_cgroup() {
        let dir = tempfile::tempdir().unwrap();
        let err = read_cgroup_v2_path(99999, dir.path()).unwrap_err();
        assert!(matches!(err, LauncherError::ProcRead { .. }));
    }

    #[test]
    fn test_proc_read_missing_ns() {
        let dir = tempfile::tempdir().unwrap();
        let err = read_namespace_inodes(99999, dir.path()).unwrap_err();
        assert!(matches!(err, LauncherError::ProcRead { .. }));
    }

    #[test]
    fn test_namespace_inodes_equality() {
        let a = NamespaceInodes::new(1, 2, 3);
        let b = NamespaceInodes::new(1, 2, 3);
        let c = NamespaceInodes::new(1, 2, 4);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn test_peer_identity_equality() {
        let a = make_identity(1001, 1001, 1234, 100, "/");
        let b = make_identity(1001, 1001, 1234, 100, "/");
        let c = make_identity(1002, 1002, 1234, 100, "/");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn test_launcher_error_display() {
        let e = LauncherError::SameUserFallback;
        assert!(e.to_string().contains("same-user"));

        let e = LauncherError::SecretAbsent;
        assert!(e.to_string().contains("not present"));

        let e = LauncherError::IdentityMismatch {
            field: "uid".to_string(),
            expected: "1001".to_string(),
            got: "1002".to_string(),
        };
        assert!(e.to_string().contains("uid"));
        assert!(e.to_string().contains("1001"));
        assert!(e.to_string().contains("1002"));

        let e = LauncherError::SecurityEnforcement {
            detail: "NoNewPrivs not set".to_string(),
        };
        assert!(e.to_string().contains("NoNewPrivs"));

        let e = LauncherError::PrivilegeInsufficient {
            detail: "not root".to_string(),
        };
        assert!(e.to_string().contains("insufficient privilege"));

        let e = LauncherError::DoubleReadInconsistent {
            detail: "mismatch".to_string(),
        };
        assert!(e.to_string().contains("double-read"));

        let e = LauncherError::PostExecVerification {
            detail: "bad child".to_string(),
        };
        assert!(e.to_string().contains("post-exec"));
    }

    #[test]
    fn test_capability_bytes_roundtrip() {
        let original = [0x42u8; CAPABILITY_BYTES];
        let cap = SessionCapability::from_bytes(original);
        assert_eq!(*cap.as_bytes(), original);
    }

    #[test]
    fn test_capability_size_is_256_bits() {
        assert_eq!(CAPABILITY_BYTES * 8, 256);
    }

    #[test]
    fn test_verify_peer_identity_daemon_uid_zero() {
        let identity = make_identity(1001, 1001, 1234, 100, "/");
        assert!(verify_peer_identity(&identity, 1001, 0).is_ok());
    }

    #[test]
    fn test_verify_peer_identity_principal_is_root_rejected_as_same_user() {
        let identity = make_identity(0, 0, 1234, 100, "/");
        let err = verify_peer_identity(&identity, 0, 0).unwrap_err();
        assert!(matches!(err, LauncherError::SameUserFallback));
    }

    #[test]
    fn test_spawn_config_control_fd_constant() {
        assert_eq!(CONTROL_FD, 3);
    }

    #[test]
    fn test_multiple_capability_transfers() {
        let (s1, s2) = UnixStream::pair().unwrap();
        let fd1 = s1.as_raw_fd();
        let fd2 = s2.as_raw_fd();

        let cap1 = SessionCapability::generate();
        let cap2 = SessionCapability::generate();

        send_capability(fd1, &cap1).unwrap();
        send_capability(fd1, &cap2).unwrap();

        let recv1 = recv_capability(fd2).unwrap();
        let recv2 = recv_capability(fd2).unwrap();

        assert!(cap1.verify(&recv1));
        assert!(cap2.verify(&recv2));
        assert!(!cap1.verify(&recv2));
    }

    #[test]
    fn test_verify_identity_fields_all_wrong() {
        let ns_a = NamespaceInodes::new(1, 2, 3);
        let ns_b = NamespaceInodes::new(4, 5, 6);
        let a = make_identity_full(9999, 9999, 9999, 9999, "/wrong", ns_a);
        let b = make_identity_full(1001, 1001, 1234, 100, "/correct", ns_b);
        let err = verify_identity_fields(&a, &b).unwrap_err();
        assert!(err.to_string().contains("uid"));
    }

    #[test]
    fn test_check_security_enforcement_with_mock_proc() {
        let dir = tempfile::tempdir().unwrap();
        let self_pid = std::process::id() as i32;
        let pid_dir = dir.path().join(self_pid.to_string());
        fs::create_dir_all(pid_dir.join("ns")).unwrap();

        fs::write(pid_dir.join("status"), "Name:\tpassless\nNoNewPrivs:\t1\n").unwrap();

        let _ = std::os::unix::fs::symlink("user:[1]", pid_dir.join("ns/user"));
        let _ = std::os::unix::fs::symlink("pid:[2]", pid_dir.join("ns/pid"));
        let _ = std::os::unix::fs::symlink("mnt:[3]", pid_dir.join("ns/mnt"));

        let stdin = || fs::read_link("/proc/self/fd/0").unwrap();
        let before = stdin();
        assert!(check_security_enforcement(dir.path()).is_ok());
        assert_eq!(stdin(), before);
    }

    #[test]
    fn test_check_security_enforcement_no_new_privs_not_set() {
        let dir = tempfile::tempdir().unwrap();
        let self_pid = std::process::id() as i32;
        let pid_dir = dir.path().join(self_pid.to_string());
        fs::create_dir_all(pid_dir.join("ns")).unwrap();

        fs::write(pid_dir.join("status"), "Name:\tpassless\nNoNewPrivs:\t0\n").unwrap();

        let _ = std::os::unix::fs::symlink("user:[1]", pid_dir.join("ns/user"));
        let _ = std::os::unix::fs::symlink("pid:[2]", pid_dir.join("ns/pid"));
        let _ = std::os::unix::fs::symlink("mnt:[3]", pid_dir.join("ns/mnt"));

        let err = check_security_enforcement(dir.path()).unwrap_err();
        assert!(matches!(err, LauncherError::SecurityEnforcement { .. }));
        assert!(err.to_string().contains("NoNewPrivs"));
    }

    #[test]
    fn test_check_security_enforcement_missing_status() {
        let dir = tempfile::tempdir().unwrap();
        let err = check_security_enforcement(dir.path()).unwrap_err();
        assert!(matches!(err, LauncherError::SecurityEnforcement { .. }));
    }

    #[test]
    fn test_spawn_config_validate_distinct_uid() {
        let mut config = default_spawn_config();
        config.target_uid = 0;
        config.daemon_uid = 0;
        let err = config.validate().unwrap_err();
        assert!(matches!(err, LauncherError::SameUserFallback));
    }

    #[test]
    fn test_spawn_config_validate_distinct_gid() {
        let mut config = default_spawn_config();
        config.target_gid = 0;
        config.daemon_gid = 0;
        config.daemon_uid = 0;
        let err = config.validate().unwrap_err();
        assert!(matches!(err, LauncherError::IdentityMismatch { .. }));
        assert!(err.to_string().contains("gid"));
    }

    #[test]
    fn test_spawn_config_validate_non_root_different_target_fails() {
        let mut config = default_spawn_config();
        config.daemon_uid = 1000;
        config.daemon_gid = 1000;
        config.target_uid = 1001;
        config.target_gid = 1001;
        let err = config.validate().unwrap_err();
        assert!(matches!(err, LauncherError::PrivilegeInsufficient { .. }));
    }

    #[test]
    fn test_spawn_config_validate_success() {
        let config = default_spawn_config();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_read_proc_uid_gid_mock() {
        let dir = tempfile::tempdir().unwrap();
        let pid_dir = dir.path().join("1234");
        fs::create_dir_all(&pid_dir).unwrap();

        fs::write(
            pid_dir.join("status"),
            "Name:\ttest\nUid:\t1001\t1001\t1001\t1001\nGid:\t1001\t1001\t1001\t1001\n",
        )
        .unwrap();

        let (uid, gid) = read_proc_uid_gid(1234, dir.path()).unwrap();
        assert_eq!(uid, 1001);
        assert_eq!(gid, 1001);
    }

    #[test]
    fn test_read_proc_uid_gid_missing_uid() {
        let dir = tempfile::tempdir().unwrap();
        let pid_dir = dir.path().join("1234");
        fs::create_dir_all(&pid_dir).unwrap();

        fs::write(
            pid_dir.join("status"),
            "Name:\ttest\nGid:\t1001\t1001\t1001\t1001\n",
        )
        .unwrap();

        let err = read_proc_uid_gid(1234, dir.path()).unwrap_err();
        assert!(matches!(err, LauncherError::ProcParse { .. }));
        assert!(err.to_string().contains("Uid"));
    }

    #[test]
    fn test_verify_child_post_exec_mock() {
        let dir = tempfile::tempdir().unwrap();
        let pid_dir = dir.path().join("5678");
        fs::create_dir_all(pid_dir.join("ns")).unwrap();

        fs::write(
            pid_dir.join("status"),
            "Name:\ttest\nUid:\t1001\t1001\t1001\t1001\nGid:\t1001\t1001\t1001\t1001\n",
        )
        .unwrap();

        fs::write(
            pid_dir.join("stat"),
            "5678 (test) S 1 1 1 0 -1 4194304 0 0 0 0 1 2 0 0 20 0 1 0 99999 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0",
        )
        .unwrap();

        fs::write(pid_dir.join("cgroup"), "0::/user.slice\n").unwrap();

        let _ = std::os::unix::fs::symlink("user:[4026531837]", pid_dir.join("ns/user"));
        let _ = std::os::unix::fs::symlink("pid:[4026531836]", pid_dir.join("ns/pid"));
        let _ = std::os::unix::fs::symlink("mnt:[4026531840]", pid_dir.join("ns/mnt"));

        let expected = make_identity(1001, 1001, 5678, 99999, "/user.slice");

        assert!(verify_child_post_exec(5678, 1001, 1001, &expected, dir.path()).is_ok());
    }

    #[test]
    fn test_verify_child_post_exec_uid_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let pid_dir = dir.path().join("5678");
        fs::create_dir_all(&pid_dir).unwrap();

        fs::write(
            pid_dir.join("status"),
            "Name:\ttest\nUid:\t9999\t9999\t9999\t9999\nGid:\t1001\t1001\t1001\t1001\n",
        )
        .unwrap();

        let expected = make_identity(1001, 1001, 5678, 100, "/");

        let err = verify_child_post_exec(5678, 1001, 1001, &expected, dir.path()).unwrap_err();
        assert!(matches!(err, LauncherError::IdentityMismatch { .. }));
        assert!(err.to_string().contains("child uid"));
    }

    #[test]
    fn test_verify_child_post_exec_gid_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let pid_dir = dir.path().join("5678");
        fs::create_dir_all(&pid_dir).unwrap();

        fs::write(
            pid_dir.join("status"),
            "Name:\ttest\nUid:\t1001\t1001\t1001\t1001\nGid:\t9999\t9999\t9999\t9999\n",
        )
        .unwrap();

        let expected = make_identity(1001, 1001, 5678, 100, "/");

        let err = verify_child_post_exec(5678, 1001, 1001, &expected, dir.path()).unwrap_err();
        assert!(matches!(err, LauncherError::IdentityMismatch { .. }));
        assert!(err.to_string().contains("child gid"));
    }

    #[test]
    fn test_send_capability_uses_msg_nosignal() {
        let (s1, s2) = UnixStream::pair().unwrap();
        let fd1 = s1.as_raw_fd();
        let fd2 = s2.as_raw_fd();

        let cap = SessionCapability::generate();
        send_capability(fd1, &cap).unwrap();

        let mut buf = [0u8; CAPABILITY_BYTES];
        let n = unsafe { libc::recv(fd2, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        assert_eq!(n as usize, CAPABILITY_BYTES);
        assert_eq!(buf, *cap.as_bytes());
    }

    #[test]
    fn test_spawn_principal_non_root_fails_closed() {
        let my_uid = unsafe { libc::getuid() };
        if my_uid == 0 {
            return;
        }

        let config = SpawnConfig {
            program: PathBuf::from("/bin/true"),
            args: vec![],
            target_uid: my_uid + 1,
            target_gid: my_uid + 1,
            daemon_uid: my_uid,
            daemon_gid: my_uid,
            rlimit_nofile: DEFAULT_RLIMIT_NOFILE,
            rlimit_nproc: DEFAULT_RLIMIT_NPROC,
            rlimit_core: DEFAULT_RLIMIT_CORE,
            rlimit_as: DEFAULT_RLIMIT_AS,
            stdin_fd: None,
            stdout_fd: None,
            stderr_fd: None,
        };

        let err = spawn_principal(config).unwrap_err();
        assert!(matches!(err, LauncherError::PrivilegeInsufficient { .. }));
    }

    #[test]
    fn test_spawn_principal_same_uid_fails_closed() {
        let config = SpawnConfig {
            program: PathBuf::from("/bin/true"),
            args: vec![],
            target_uid: 0,
            target_gid: 1001,
            daemon_uid: 0,
            daemon_gid: 0,
            rlimit_nofile: DEFAULT_RLIMIT_NOFILE,
            rlimit_nproc: DEFAULT_RLIMIT_NPROC,
            rlimit_core: DEFAULT_RLIMIT_CORE,
            rlimit_as: DEFAULT_RLIMIT_AS,
            stdin_fd: None,
            stdout_fd: None,
            stderr_fd: None,
        };

        let err = spawn_principal(config).unwrap_err();
        assert!(matches!(err, LauncherError::SameUserFallback));
    }

    #[test]
    fn test_spawn_principal_same_gid_fails_closed() {
        let config = SpawnConfig {
            program: PathBuf::from("/bin/true"),
            args: vec![],
            target_uid: 1001,
            target_gid: 0,
            daemon_uid: 0,
            daemon_gid: 0,
            rlimit_nofile: DEFAULT_RLIMIT_NOFILE,
            rlimit_nproc: DEFAULT_RLIMIT_NPROC,
            rlimit_core: DEFAULT_RLIMIT_CORE,
            rlimit_as: DEFAULT_RLIMIT_AS,
            stdin_fd: None,
            stdout_fd: None,
            stderr_fd: None,
        };

        let err = spawn_principal(config).unwrap_err();
        assert!(matches!(err, LauncherError::IdentityMismatch { .. }));
    }

    #[test]
    fn test_default_rlimit_constants() {
        assert_eq!(DEFAULT_RLIMIT_CORE, 0);
        const { assert!(DEFAULT_RLIMIT_NOFILE > 0) };
        const { assert!(DEFAULT_RLIMIT_NPROC > 0) };
        const { assert!(DEFAULT_RLIMIT_AS > 0) };
    }

    #[test]
    fn test_hardened_child_setup_validate_distinct_uid() {
        let setup = HardenedChildSetup {
            target_uid: 0,
            target_gid: 1001,
            daemon_uid: 0,
            daemon_gid: 0,
            rlimit_nofile: DEFAULT_RLIMIT_NOFILE,
            rlimit_nproc: DEFAULT_RLIMIT_NPROC,
            rlimit_core: DEFAULT_RLIMIT_CORE,
            rlimit_as: DEFAULT_RLIMIT_AS,
            bind_parent_death: true,
        };
        let err = setup.validate().unwrap_err();
        assert!(matches!(err, LauncherError::SameUserFallback));
    }

    #[test]
    fn test_hardened_child_setup_validate_distinct_gid() {
        let setup = HardenedChildSetup {
            target_uid: 1001,
            target_gid: 0,
            daemon_uid: 0,
            daemon_gid: 0,
            rlimit_nofile: DEFAULT_RLIMIT_NOFILE,
            rlimit_nproc: DEFAULT_RLIMIT_NPROC,
            rlimit_core: DEFAULT_RLIMIT_CORE,
            rlimit_as: DEFAULT_RLIMIT_AS,
            bind_parent_death: true,
        };
        let err = setup.validate().unwrap_err();
        assert!(matches!(err, LauncherError::IdentityMismatch { .. }));
        assert!(err.to_string().contains("gid"));
    }

    #[test]
    fn test_hardened_child_setup_validate_non_root_different_target_fails() {
        let setup = HardenedChildSetup {
            target_uid: 1001,
            target_gid: 1001,
            daemon_uid: 1000,
            daemon_gid: 1000,
            rlimit_nofile: DEFAULT_RLIMIT_NOFILE,
            rlimit_nproc: DEFAULT_RLIMIT_NPROC,
            rlimit_core: DEFAULT_RLIMIT_CORE,
            rlimit_as: DEFAULT_RLIMIT_AS,
            bind_parent_death: true,
        };
        let err = setup.validate().unwrap_err();
        assert!(matches!(err, LauncherError::PrivilegeInsufficient { .. }));
    }

    #[test]
    fn test_hardened_child_setup_validate_success() {
        let setup = HardenedChildSetup {
            target_uid: 1001,
            target_gid: 1001,
            daemon_uid: 0,
            daemon_gid: 0,
            rlimit_nofile: DEFAULT_RLIMIT_NOFILE,
            rlimit_nproc: DEFAULT_RLIMIT_NPROC,
            rlimit_core: DEFAULT_RLIMIT_CORE,
            rlimit_as: DEFAULT_RLIMIT_AS,
            bind_parent_death: true,
        };
        assert!(setup.validate().is_ok());
    }

    #[test]
    fn test_spawn_config_hardening_roundtrip() {
        let config = default_spawn_config();
        let setup = config.hardening();
        assert_eq!(setup.target_uid, config.target_uid);
        assert_eq!(setup.target_gid, config.target_gid);
        assert_eq!(setup.daemon_uid, config.daemon_uid);
        assert_eq!(setup.daemon_gid, config.daemon_gid);
        assert_eq!(setup.rlimit_nofile, config.rlimit_nofile);
    }

    #[test]
    fn test_read_proc_no_new_privs_mock_set() {
        let dir = tempfile::tempdir().unwrap();
        let pid_dir = dir.path().join("1234");
        fs::create_dir_all(&pid_dir).unwrap();

        fs::write(pid_dir.join("status"), "Name:\ttest\nNoNewPrivs:\t1\n").unwrap();

        assert!(read_proc_no_new_privs(1234, dir.path()).unwrap());
    }

    #[test]
    fn test_read_proc_no_new_privs_mock_not_set() {
        let dir = tempfile::tempdir().unwrap();
        let pid_dir = dir.path().join("1234");
        fs::create_dir_all(&pid_dir).unwrap();

        fs::write(pid_dir.join("status"), "Name:\ttest\nNoNewPrivs:\t0\n").unwrap();

        assert!(!read_proc_no_new_privs(1234, dir.path()).unwrap());
    }

    #[test]
    fn test_read_proc_no_new_privs_missing_field() {
        let dir = tempfile::tempdir().unwrap();
        let pid_dir = dir.path().join("1234");
        fs::create_dir_all(&pid_dir).unwrap();

        fs::write(pid_dir.join("status"), "Name:\ttest\n").unwrap();

        let err = read_proc_no_new_privs(1234, dir.path()).unwrap_err();
        assert!(matches!(err, LauncherError::ProcParse { .. }));
    }

    #[test]
    fn test_read_proc_no_new_privs_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let err = read_proc_no_new_privs(99999, dir.path()).unwrap_err();
        assert!(matches!(err, LauncherError::ProcRead { .. }));
    }

    #[test]
    fn test_probe_protected_node_nonexistent() {
        let result = probe_protected_node_access(Path::new("/nonexistent/device/node"));
        assert!(matches!(result, ProbeResult::Denied { .. }));
    }

    #[test]
    fn test_probe_protected_node_null_byte() {
        let result = probe_protected_node_access(Path::new("/dev/null\0evil"));
        assert!(matches!(result, ProbeResult::Denied { .. }));
    }

    #[test]
    fn test_probe_result_equality() {
        let a = ProbeResult::Allowed {
            path: "/dev/uhid".to_string(),
        };
        let b = ProbeResult::Allowed {
            path: "/dev/uhid".to_string(),
        };
        assert_eq!(a, b);

        let c = ProbeResult::Denied {
            path: "/dev/uhid".to_string(),
            errno: libc::EACCES,
        };
        let d = ProbeResult::Denied {
            path: "/dev/uhid".to_string(),
            errno: libc::EACCES,
        };
        assert_eq!(c, d);
        assert_ne!(a, c);
    }

    #[test]
    fn test_spawn_principal_orchestrated_non_root_fails_closed() {
        let my_uid = unsafe { libc::getuid() };
        if my_uid == 0 {
            return;
        }

        let config = SpawnConfig {
            program: PathBuf::from("/bin/true"),
            args: vec![],
            target_uid: my_uid + 1,
            target_gid: my_uid + 1,
            daemon_uid: my_uid,
            daemon_gid: my_uid,
            rlimit_nofile: DEFAULT_RLIMIT_NOFILE,
            rlimit_nproc: DEFAULT_RLIMIT_NPROC,
            rlimit_core: DEFAULT_RLIMIT_CORE,
            rlimit_as: DEFAULT_RLIMIT_AS,
            stdin_fd: None,
            stdout_fd: None,
            stderr_fd: None,
        };

        let err = spawn_principal(config).unwrap_err();
        assert!(matches!(err, LauncherError::PrivilegeInsufficient { .. }));
    }

    #[test]
    fn test_verify_process_identity_match() {
        let dir = tempfile::tempdir().unwrap();
        let pid_dir = dir.path().join("4242");
        fs::create_dir_all(&pid_dir).unwrap();

        fs::write(
            pid_dir.join("stat"),
            "4242 (test) S 1 1 1 0 -1 4194304 0 0 0 0 1 2 0 0 20 0 1 0 77777 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0",
        )
        .unwrap();
        fs::write(pid_dir.join("cgroup"), "0::/user.slice/test.scope\n").unwrap();

        assert!(verify_process_identity(
            4242,
            dir.path(),
            77777,
            "/user.slice/test.scope"
        ));
    }

    #[test]
    fn test_verify_process_identity_start_time_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let pid_dir = dir.path().join("4242");
        fs::create_dir_all(&pid_dir).unwrap();

        fs::write(
            pid_dir.join("stat"),
            "4242 (test) S 1 1 1 0 -1 4194304 0 0 0 0 1 2 0 0 20 0 1 0 99999 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0",
        )
        .unwrap();
        fs::write(pid_dir.join("cgroup"), "0::/user.slice/test.scope\n").unwrap();

        assert!(!verify_process_identity(
            4242,
            dir.path(),
            77777,
            "/user.slice/test.scope"
        ));
    }

    #[test]
    fn test_verify_process_identity_cgroup_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let pid_dir = dir.path().join("4242");
        fs::create_dir_all(&pid_dir).unwrap();

        fs::write(
            pid_dir.join("stat"),
            "4242 (test) S 1 1 1 0 -1 4194304 0 0 0 0 1 2 0 0 20 0 1 0 77777 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0",
        )
        .unwrap();
        fs::write(pid_dir.join("cgroup"), "0::/evil.slice\n").unwrap();

        assert!(!verify_process_identity(
            4242,
            dir.path(),
            77777,
            "/user.slice/test.scope"
        ));
    }

    #[test]
    fn test_verify_process_identity_already_exited() {
        let dir = tempfile::tempdir().unwrap();

        assert!(!verify_process_identity(
            999_999,
            dir.path(),
            77777,
            "/user.slice/test.scope"
        ));
    }

    #[test]
    fn test_peek_capability_repeatable() {
        let (s1, s2) = UnixStream::pair().unwrap();
        let fd1 = s1.as_raw_fd();
        let fd2 = s2.as_raw_fd();

        let cap = SessionCapability::generate();
        send_capability(fd1, &cap).unwrap();

        let peeked1 = peek_capability(fd2).unwrap();
        let peeked2 = peek_capability(fd2).unwrap();
        let peeked3 = peek_capability(fd2).unwrap();

        assert!(cap.verify(&peeked1));
        assert!(cap.verify(&peeked2));
        assert!(cap.verify(&peeked3));

        let consumed = recv_capability(fd2).unwrap();
        assert!(cap.verify(&consumed));
    }

    #[test]
    fn test_peek_capability_does_not_consume() {
        let (s1, s2) = UnixStream::pair().unwrap();
        let fd1 = s1.as_raw_fd();
        let fd2 = s2.as_raw_fd();

        let cap = SessionCapability::generate();
        send_capability(fd1, &cap).unwrap();

        let peeked = peek_capability(fd2).unwrap();
        assert!(cap.verify(&peeked));

        let recv1 = recv_capability(fd2).unwrap();
        assert!(cap.verify(&recv1));
    }

    #[test]
    fn test_peek_capability_empty_socket() {
        let (s1, s2) = UnixStream::pair().unwrap();
        let fd2 = s2.as_raw_fd();

        drop(s1);
        let err = peek_capability(fd2).unwrap_err();
        assert!(matches!(err, LauncherError::SecretAbsent));
    }

    #[test]
    fn test_parse_ppid_from_stat() {
        let stat_line = "1234 (bash) S 100 1234 1234 0 -1 4194304 100 0 0 0 10 5 0 0 20 0 1 0 55555 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0";
        let result = parse_ppid_from_stat(stat_line, "/proc/1234/stat").unwrap();
        assert_eq!(result, 100);
    }

    #[test]
    fn test_parse_ppid_from_stat_with_parens_in_comm() {
        let stat_line = "1234 (my (weird) program) S 200 1234 1234 0 -1 4194304 100 0 0 0 10 5 0 0 20 0 1 0 55555 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0";
        let result = parse_ppid_from_stat(stat_line, "/proc/1234/stat").unwrap();
        assert_eq!(result, 200);
    }

    #[test]
    fn test_walk_ancestor_pids_with_mock_fs() {
        let dir = tempfile::tempdir().unwrap();

        for (pid, ppid, start_time) in &[(100, 1, 1000), (200, 100, 2000), (300, 200, 3000)] {
            let pid_dir = dir.path().join(pid.to_string());
            fs::create_dir_all(&pid_dir).unwrap();
            fs::write(
                pid_dir.join("stat"),
                format!(
                    "{} (proc) S {} {} 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 0 {} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0",
                    pid, ppid, pid, start_time
                ),
            )
            .unwrap();
        }

        let ancestors = walk_ancestor_pids(300, dir.path()).unwrap();
        assert_eq!(ancestors.len(), 3);
        assert_eq!(ancestors[0].pid, 300);
        assert_eq!(ancestors[0].start_time, 3000);
        assert_eq!(ancestors[1].pid, 200);
        assert_eq!(ancestors[1].start_time, 2000);
        assert_eq!(ancestors[2].pid, 100);
        assert_eq!(ancestors[2].start_time, 1000);
    }

    #[test]
    fn test_verify_process_ancestry_found() {
        let dir = tempfile::tempdir().unwrap();

        for (pid, ppid, start_time) in &[(100, 1, 1000), (200, 100, 2000), (300, 200, 3000)] {
            let pid_dir = dir.path().join(pid.to_string());
            fs::create_dir_all(&pid_dir).unwrap();
            fs::write(
                pid_dir.join("stat"),
                format!(
                    "{} (proc) S {} {} 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 0 {} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0",
                    pid, ppid, pid, start_time
                ),
            )
            .unwrap();
        }

        let session_identity = PeerIdentity::new(
            1001,
            1001,
            100,
            1000,
            "/user.slice".to_string(),
            NamespaceInodes::new(1, 2, 3),
        );

        assert!(verify_process_ancestry(300, &session_identity, dir.path()).is_ok());
        assert!(verify_process_ancestry(200, &session_identity, dir.path()).is_ok());
        assert!(verify_process_ancestry(100, &session_identity, dir.path()).is_ok());
    }

    #[test]
    fn test_verify_process_ancestry_not_found() {
        let dir = tempfile::tempdir().unwrap();

        for (pid, ppid, start_time) in &[(100, 1, 1000), (200, 100, 2000), (300, 200, 3000)] {
            let pid_dir = dir.path().join(pid.to_string());
            fs::create_dir_all(&pid_dir).unwrap();
            fs::write(
                pid_dir.join("stat"),
                format!(
                    "{} (proc) S {} {} 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 0 {} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0",
                    pid, ppid, pid, start_time
                ),
            )
            .unwrap();
        }

        let session_identity = PeerIdentity::new(
            1001,
            1001,
            999,
            9999,
            "/user.slice".to_string(),
            NamespaceInodes::new(1, 2, 3),
        );

        let err = verify_process_ancestry(300, &session_identity, dir.path()).unwrap_err();
        assert!(matches!(err, LauncherError::IdentityMismatch { .. }));
        assert!(err.to_string().contains("ancestry"));
    }

    #[test]
    fn test_verify_process_ancestry_wrong_start_time() {
        let dir = tempfile::tempdir().unwrap();

        for (pid, ppid, start_time) in &[(100, 1, 1000), (200, 100, 2000)] {
            let pid_dir = dir.path().join(pid.to_string());
            fs::create_dir_all(&pid_dir).unwrap();
            fs::write(
                pid_dir.join("stat"),
                format!(
                    "{} (proc) S {} {} 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 0 {} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0",
                    pid, ppid, pid, start_time
                ),
            )
            .unwrap();
        }

        let session_identity = PeerIdentity::new(
            1001,
            1001,
            100,
            9999,
            "/user.slice".to_string(),
            NamespaceInodes::new(1, 2, 3),
        );

        let err = verify_process_ancestry(200, &session_identity, dir.path()).unwrap_err();
        assert!(matches!(err, LauncherError::IdentityMismatch { .. }));
    }

    #[test]
    fn test_verify_process_ancestry_proc_unavailable() {
        let dir = tempfile::tempdir().unwrap();

        let session_identity = PeerIdentity::new(
            1001,
            1001,
            100,
            1000,
            "/user.slice".to_string(),
            NamespaceInodes::new(1, 2, 3),
        );

        let err = verify_process_ancestry(999, &session_identity, dir.path()).unwrap_err();
        assert!(matches!(err, LauncherError::ProcRead { .. }));
    }

    fn same_user_setup(bind_parent_death: bool) -> HardenedChildSetup {
        HardenedChildSetup {
            target_uid: unsafe { libc::getuid() },
            target_gid: unsafe { libc::getgid() },
            daemon_uid: unsafe { libc::getuid() },
            daemon_gid: unsafe { libc::getgid() },
            rlimit_nofile: DEFAULT_RLIMIT_NOFILE,
            rlimit_nproc: DEFAULT_RLIMIT_NPROC,
            rlimit_core: DEFAULT_RLIMIT_CORE,
            rlimit_as: DEFAULT_RLIMIT_AS,
            bind_parent_death,
        }
    }

    #[test]
    fn hardened_child_arms_the_parent_death_signal_and_checks_the_parent() {
        // The parent check runs after the parent-death signal is armed (after any credential
        // change, which would clear it): a wrong parent fails the spawn with ESRCH.
        let setup = same_user_setup(true);
        let mut command = Command::new("/bin/true");
        // SAFETY: `apply` is async-signal-safe and runs pre-exec.
        unsafe {
            command.pre_exec(move || setup.apply(&[0, 1, 2], 0));
        }
        let err = command
            .spawn()
            .expect_err("a failing pre_exec step must fail the spawn");
        assert_eq!(err.raw_os_error(), Some(libc::ESRCH), "{err}");

        let setup = same_user_setup(true);
        let parent = std::process::id() as libc::pid_t;
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "grep -q . /proc/self/status"])
            .stdout(Stdio::null());
        // SAFETY: as above.
        unsafe {
            command.pre_exec(move || setup.apply(&[0, 1, 2], parent));
        }
        let status = command.status().expect("the real parent passes the check");
        assert!(status.success());
    }

    /// Review L2: a same-user child does not inherit the daemon's descriptors either.
    #[test]
    fn a_same_user_hardened_child_inherits_no_daemon_descriptor() {
        let leaked = fs::File::open("/dev/null").unwrap();
        let fd = leaked.as_raw_fd();
        assert!(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } >= 0);
        let setup = same_user_setup(false);
        let parent = std::process::id() as libc::pid_t;
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", &format!("! test -e /proc/self/fd/{fd}")])
            .stdin(Stdio::null());
        // SAFETY: `apply` is async-signal-safe and runs pre-exec.
        unsafe {
            command.pre_exec(move || setup.apply(&[0, 1, 2], parent));
        }
        assert!(command.status().unwrap().success(), "fd {fd} was inherited");
        drop(leaked);
    }

    #[test]
    fn cloexec_except_keeps_only_the_preserved_descriptors_across_exec() {
        let keep = fs::File::open("/dev/null").unwrap();
        let drop_ = fs::File::open("/dev/null").unwrap();
        let (keep_fd, drop_fd) = (keep.as_raw_fd(), drop_.as_raw_fd());
        // Neither is close-on-exec now: only `cloexec_except` decides which one survives.
        for fd in [keep_fd, drop_fd] {
            assert!(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } >= 0);
        }
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                &format!("test -e /proc/self/fd/{keep_fd} && ! test -e /proc/self/fd/{drop_fd}"),
            ])
            .stdin(Stdio::null());
        // SAFETY: `cloexec_except` is async-signal-safe and runs pre-exec.
        unsafe {
            command.pre_exec(move || cloexec_except(&[0, 1, 2, keep_fd]));
        }
        let status = command.status().unwrap();
        assert!(
            status.success(),
            "only the preserved descriptor survives the exec"
        );
        drop((keep, drop_));
    }

    /// Whether `pid` is alive (and not a zombie) right now.
    fn alive(pid: u32) -> bool {
        fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|stat| {
                stat.rsplit_once(')')
                    .and_then(|(_, rest)| rest.split_whitespace().next().map(str::to_string))
            })
            .is_some_and(|state| state != "Z" && state != "X")
    }

    /// A `sleep 30` whose pre-exec arms `PR_SET_PDEATHSIG(SIGTERM)` as the browser spawn does.
    fn sleeper_with_parent_death_signal() -> (
        Command,
        impl FnMut() -> io::Result<()> + Send + Sync + 'static,
    ) {
        let parent = std::process::id() as libc::pid_t;
        let mut command = Command::new("sleep");
        command
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: `bind_parent_death` is async-signal-safe and runs pre-exec.
        let in_child = move || unsafe { bind_parent_death(libc::SIGTERM, parent) };
        (command, in_child)
    }

    /// Defect B1 regression: a browser spawned for a request on a short-lived IPC handler thread
    /// must outlive that thread. The control shows that the test detects B1: a child forked
    /// directly on such a thread gets its parent-death signal as soon as the thread exits.
    #[test]
    fn a_child_spawned_on_the_launcher_thread_outlives_the_requesting_thread() {
        let direct = || {
            let (mut command, in_child) = sleeper_with_parent_death_signal();
            // SAFETY: it is async-signal-safe.
            unsafe { command.pre_exec(in_child) }.spawn()
        };
        let mut direct = std::thread::spawn(direct).join().unwrap().unwrap();
        let launched = || {
            let (command, in_child) = sleeper_with_parent_death_signal();
            // SAFETY: it is async-signal-safe.
            unsafe { spawn_on_launcher_thread(command, in_child) }
        };
        let mut launched = std::thread::spawn(launched).join().unwrap().unwrap();

        // The control dies of SIGTERM once its forking thread is gone (wait reaps it).
        let control = direct.wait().unwrap();
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&control),
            Some(libc::SIGTERM),
            "control: PDEATHSIG follows the forking thread ({control})"
        );

        std::thread::sleep(Duration::from_millis(300));
        assert!(
            alive(launched.id()),
            "a child of the launcher thread survives the request thread's exit"
        );
        assert!(launched.try_wait().unwrap().is_none());
        let _ = launched.kill();
        let _ = launched.wait();
    }

    /// A process that `in_child` holds up before its `exec`, and how long the start took.
    fn held_up(
        in_child: impl FnMut() -> io::Result<()> + Send + Sync + 'static,
    ) -> (io::Result<Child>, Duration) {
        let (done, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let started = Instant::now();
            // SAFETY: the tests only make plain system calls in it.
            let child = unsafe { spawn_on_launcher_thread(Command::new("true"), in_child) };
            let _ = done.send((child, started.elapsed()));
        });
        let result = result.recv_timeout(2 * EXEC_LIMIT);
        result.expect("the start does not return")
    }

    fn assert_starts_go_on() {
        let (child, _) = held_up(|| Ok(()));
        assert!(child.unwrap().wait().unwrap().success());
    }

    #[test]
    fn a_process_that_is_stopped_before_its_program_runs_holds_up_no_other_start() {
        // SAFETY: a plain system call.
        let stop = || match unsafe { libc::raise(libc::SIGSTOP) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        };
        let (child, took) = held_up(stop);
        let error = child.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("stopped"), "{error}");
        assert!(took < EXEC_LIMIT, "{took:?}");
        assert_starts_go_on();
    }

    #[test]
    fn a_process_that_does_not_get_to_its_program_is_killed_at_the_limit() {
        let (reply, answer) = std::sync::mpsc::channel();
        let mut command = Command::new("sleep");
        let child = command.arg("60").spawn().unwrap();
        let id = u64::from(child.id());
        // SAFETY: a new descriptor that nothing else owns.
        let pid = unsafe { fs::File::from_raw_fd(libc::eventfd(id as u32, libc::EFD_NONBLOCK)) };
        std::thread::spawn(move || {
            while child_state(id as u32) != ChildState::Exited {
                std::thread::sleep(Duration::from_millis(10));
            }
            let _ = reply.send(Ok(child));
        });
        let error = wait_for_exec(&answer, pid, Duration::from_secs(1)).unwrap_err();
        assert!(error.to_string().contains("longer than 1 s"), "{error}");
        assert!(!alive(id as u32));
    }

    #[test]
    fn a_slow_start_is_no_error() {
        let slow = || {
            // SAFETY: a plain system call. No signal comes.
            unsafe { libc::usleep(900_000) };
            unsafe { libc::usleep(900_000) };
            Ok(())
        };
        let (child, took) = held_up(slow);
        assert!(child.unwrap().wait().unwrap().success());
        assert!(took >= Duration::from_millis(1800));
    }

    #[test]
    fn a_program_cannot_send_the_daemon_a_descriptor_over_its_control_socket() {
        let (ours, childs) = control_sockets().unwrap();
        let (stuck, _deaf) = lingering();
        let sent = send_with(&childs, &[1], stuck.as_fd(), 0);
        drop(stuck);
        let (done, closed) = std::sync::mpsc::channel();
        let capability = SessionCapability::generate();
        send_capability(ours.as_raw_fd(), &capability).unwrap();
        std::thread::spawn(move || {
            drop(ours);
            let _ = done.send(());
        });
        closed
            .recv_timeout(Duration::from_secs(5))
            .expect("the close waits");
        assert_eq!(sent.unwrap_err().raw_os_error(), Some(libc::EPIPE));
        assert!(recv_capability(childs.as_raw_fd()).is_ok());
    }
}
