//! First tranche of #459: build a default-deny filesystem mount plan.
//!
//! A separate plan is intentional: native-path HID containment is not a general
//! filesystem sandbox. The existing launcher must not select a strict plan
//! until the principal identity handshake, browser resources and fail-closed
//! lifecycle are integrated and exercised under distinct UIDs.
//!
//! ## Race-safe pinned sources
//!
//! The initial validation was a snapshot: it checked mode bits and ownership at
//! compile time, but a hostile writer could rename or replace a source between
//! validation and the actual bind mount. [`PinnedSource`] opens each source
//! with `openat2` and `O_PATH | O_CLOEXEC`, rejecting symlink traversal; the
//! launcher must pass those descriptors using Bubblewrap's explicit FD bind
//! options. The kernel probe must verify the installed version's behavior.
//! Pinning a directory does not freeze its contents or recursive submounts.
//!
//! ## Protected resource inventory
//!
//! [`ProtectedInventory`] is a prototype for tracking protected paths and
//! inodes. The runtime has not integrated it at startup or reload yet.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use super::HardenedChildSetup;
use super::sandbox_exec::{ACK, READY};
use crate::agent::launcher::{
    PeerIdentity, capture_peer_identity_double_read, read_namespace_inodes, read_proc_no_new_privs,
    read_proc_start_time, walk_ancestor_pids,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountAccess {
    ReadOnly,
    ReadWrite,
    /// A socket grants communication, regardless of bind mount flags.
    ConnectSocket {
        group: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountSpec {
    /// Preserve the absolute path in the sandbox; no aliases are accepted.
    pub path: PathBuf,
    pub owner: u32,
    pub access: MountAccess,
}

#[derive(Debug)]
pub struct RestrictedMountPlan {
    mounts: Vec<MountSpec>,
    /// Pinned file descriptors for each mount source, opened with `O_PATH`.
    /// The launcher passes these descriptors to bwrap via FD bind options.
    pinned_sources: Vec<PinnedSource>,
}

/// Linux openat2 ABI. No fallback that would traverse symlinks.
fn open_no_symlinks(dirfd: i32, path: &Path, extra_resolve: u64) -> io::Result<fs::File> {
    use std::os::unix::ffi::OsStrExt;

    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| invalid("pinned source contains NUL"))?;
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_NO_SYMLINKS | extra_resolve,
    };
    // SAFETY: the path and versioned ABI structure remain valid.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dirfd,
            c_path.as_ptr(),
            &how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful syscall returned an owned descriptor.
    Ok(fs::File::from(unsafe { OwnedFd::from_raw_fd(fd as i32) }))
}

/// Keep mount sources out of the low descriptor range used for the principal
/// control channel (3) and Chromium's CDP pipes (3 and 4). This also makes
/// dup2 ordering independent of which descriptors were originally free.
fn duplicate_above_payload_fds(fd: RawFd) -> io::Result<OwnedFd> {
    const MIN_MOUNT_FD: RawFd = 10;
    // SAFETY: fcntl duplicates an open descriptor; the successful result is owned.
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, MIN_MOUNT_FD) };
    if duplicate < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(duplicate) })
}

/// A pinned mount source. Its metadata comes from the actual open descriptor,
/// not a second lookup of the original path.
#[derive(Debug)]
pub struct PinnedSource {
    fd: OwnedFd,
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl PinnedSource {
    /// Refuse symlink traversal in every path component. O_PATH | O_NOFOLLOW
    /// alone can successfully open a symlink inode instead of returning ELOOP.
    pub fn open(path: &Path) -> io::Result<Self> {
        if !normalized(path) {
            return Err(invalid("non-normalized pinned source"));
        }
        let file = open_no_symlinks(libc::AT_FDCWD, path, 0)?;
        let meta = file.metadata()?;
        if meta.file_type().is_symlink() {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }
        Ok(Self {
            fd: duplicate_above_payload_fds(file.as_raw_fd())?,
            path: path.to_path_buf(),
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }

    fn metadata(&self) -> io::Result<fs::Metadata> {
        fs::File::from(self.fd.try_clone()?).metadata()
    }

    fn raw_fd(&self) -> i32 {
        self.fd.as_raw_fd()
    }

    #[cfg(test)]
    pub fn bwrap_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.raw_fd()))
    }

    pub fn original_path(&self) -> &Path {
        &self.path
    }

    pub fn inode(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }
}

/// A maintained inventory of protected resources.
///
/// Collects the daemon's protected paths (credential storage, audit logs,
/// configuration) and their inodes at startup. The mount planner rejects any
/// mount whose source tree exposes a protected inode, and the inventory is
/// re-validated on reload so that a replaced file is caught before it can be
/// exposed.
#[derive(Debug, Default)]
pub struct ProtectedInventory {
    /// Protected paths and their inodes (device, inode).
    entries: Vec<(PathBuf, HashSet<(u64, u64)>)>,
}

impl ProtectedInventory {
    /// Create an empty inventory.
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Add a protected path and walk its tree to collect inodes.
    ///
    /// The path must be canonical (no symlinks). The walk collects every inode
    /// in the tree, so a mount that exposes any part of it is rejected.
    pub fn add(&mut self, path: &Path) -> io::Result<()> {
        if fs::canonicalize(path)? != path {
            return Err(invalid(format!(
                "protected path is not canonical: {}",
                path.display()
            )));
        }
        let mut inodes = HashSet::new();
        walk_tree(path, |_, meta| {
            inodes.insert((meta.dev(), meta.ino()));
            Ok(true)
        })?;
        self.entries.push((path.to_path_buf(), inodes));
        Ok(())
    }

    /// Re-validate the inventory: check that every protected path still exists
    /// and has the same inodes. A replaced file is caught here.
    pub fn revalidate(&self) -> io::Result<()> {
        for (path, expected_inodes) in &self.entries {
            let mut current_inodes = HashSet::new();
            walk_tree(path, |_, meta| {
                current_inodes.insert((meta.dev(), meta.ino()));
                Ok(true)
            })?;
            if &current_inodes != expected_inodes {
                return Err(invalid(format!(
                    "protected path changed: {}",
                    path.display()
                )));
            }
        }
        Ok(())
    }

    /// Check if a set of inodes overlaps with any protected inode.
    pub fn overlaps(&self, inodes: &HashSet<(u64, u64)>) -> bool {
        self.entries
            .iter()
            .any(|(_, protected)| inodes.intersection(protected).next().is_some())
    }

    /// The protected paths (for diagnostics).
    pub fn paths(&self) -> impl Iterator<Item = &Path> {
        self.entries.iter().map(|(path, _)| path.as_path())
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn normalized(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let mut rebuilt = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => rebuilt.push(name),
            _ => return false,
        }
    }
    rebuilt.as_os_str() == path.as_os_str()
}

fn overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn validate_layout(mounts: &[MountSpec], forbidden: &[PathBuf]) -> io::Result<()> {
    for path in forbidden {
        if !normalized(path) {
            return Err(invalid(format!(
                "invalid forbidden path: {}",
                path.display()
            )));
        }
    }
    for (i, mount) in mounts.iter().enumerate() {
        let path = &mount.path;
        if !normalized(path) || path == Path::new("/") {
            return Err(invalid(format!("invalid mount path: {}", path.display())));
        }
        // The wrapper owns these virtual filesystems. Never bind host versions
        // over them or expose a subtree via an otherwise permitted mount.
        if ["/dev", "/proc", "/sys", "/tmp"]
            .iter()
            .any(|reserved| overlap(path, Path::new(reserved)))
        {
            return Err(invalid(format!("reserved mount path: {}", path.display())));
        }
        if forbidden.iter().any(|deny| overlap(path, deny)) {
            return Err(invalid(format!(
                "mount overlaps forbidden storage: {}",
                path.display()
            )));
        }
        if mounts[..i].iter().any(|other| overlap(path, &other.path)) {
            return Err(invalid(format!(
                "duplicate or overlapping mount: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Only accept sources whose names cannot be replaced by an untrusted UID.
/// Parent directories must be trusted and non-writable by group/other; the
/// leaf can belong to the target UID (e.g. its writable workspace). Do not
/// canonicalize untrusted symlinks. This intentionally rejects /tmp-based
/// sources and user-writable ancestors; a future pinned-FD mount path can
/// support additional layouts without relaxing these checks.
///
/// This checks the source name and ordinary mode bits. The caller must also
/// validate mount topology and protected inode aliases. Host root is trusted.
/// These checks are snapshots, not a substitute for pinned sources at launch.
fn validate_source(mount: &MountSpec, daemon_uid: u32) -> io::Result<()> {
    let parents = mount.path.ancestors().skip(1).collect::<Vec<_>>();
    for parent in parents.into_iter().rev() {
        let meta = fs::symlink_metadata(parent)?;
        if !meta.is_dir()
            || (meta.uid() != 0 && meta.uid() != daemon_uid)
            || meta.mode() & 0o022 != 0
        {
            return Err(invalid(format!(
                "untrusted mount ancestor: {}",
                parent.display()
            )));
        }
    }
    validate_leaf(mount)
}

fn validate_leaf(mount: &MountSpec) -> io::Result<()> {
    let path = &mount.path;
    let meta = fs::symlink_metadata(path)?;
    validate_metadata(mount, &meta)
}

fn validate_metadata(mount: &MountSpec, meta: &fs::Metadata) -> io::Result<()> {
    let path = &mount.path;
    let kind = meta.file_type();
    let permitted = match mount.access {
        MountAccess::ConnectSocket { group } => {
            kind.is_socket() && meta.gid() == group && meta.mode() & 0o002 == 0
        }
        MountAccess::ReadOnly | MountAccess::ReadWrite => {
            (kind.is_dir() || kind.is_file()) && meta.mode() & 0o022 == 0
        }
    };
    if !permitted || meta.uid() != mount.owner {
        return Err(invalid(format!(
            "unexpected mount source type, owner or permissions: {}",
            path.display()
        )));
    }
    Ok(())
}

/// Decode mountinfo's octal escapes without losing non-UTF-8 path bytes.
fn mountinfo_path(field: &[u8]) -> io::Result<PathBuf> {
    let mut result = Vec::new();
    let mut i = 0;
    while i < field.len() {
        if field[i] != b'\\' {
            result.push(field[i]);
            i += 1;
            continue;
        }
        let decoded = match field.get(i + 1..i + 4) {
            Some(b"040") => b' ',
            Some(b"011") => b'\t',
            Some(b"012") => b'\n',
            Some(b"134") => b'\\',
            _ => return Err(invalid("invalid mountinfo path escape")),
        };
        result.push(decoded);
        i += 4;
    }
    let path = PathBuf::from(OsString::from_vec(result));
    if !normalized(&path) {
        return Err(invalid("non-normalized mountinfo path"));
    }
    Ok(path)
}

#[derive(Debug)]
struct MountEntry {
    root: PathBuf,
    point: PathBuf,
    read_only: bool,
    filesystem: Vec<u8>,
}

fn parse_mountinfo(data: &[u8]) -> io::Result<Vec<MountEntry>> {
    let mut entries = Vec::new();
    for line in data
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let fields: Vec<_> = line.split(|byte| *byte == b' ').collect();
        let separator = fields
            .iter()
            .position(|field| *field == b"-")
            .ok_or_else(|| invalid("malformed mountinfo separator"))?;
        if separator < 6 || separator + 3 >= fields.len() {
            return Err(invalid("malformed mountinfo"));
        }
        entries.push(MountEntry {
            root: mountinfo_path(fields[3])?,
            point: mountinfo_path(fields[4])?,
            read_only: fields[5]
                .split(|byte| *byte == b',')
                .any(|flag| flag == b"ro"),
            filesystem: fields[separator + 1].to_vec(),
        });
    }
    if !entries.iter().any(|entry| entry.point == Path::new("/")) {
        return Err(invalid("mountinfo has no root mount"));
    }
    Ok(entries)
}

/// Bubblewrap binds recursively. Reject nested mounts and conservatively reject
/// sources reached through a subtree mount (including bind-mounted aliases).
/// This may reject legitimate subvolume layouts; do not silently relax it.
fn validate_topology(path: &Path, entries: &[MountEntry]) -> io::Result<()> {
    for entry in entries {
        if (entry.point != path && entry.point.starts_with(path))
            || (path.starts_with(&entry.point) && entry.root != Path::new("/"))
        {
            return Err(invalid(format!(
                "unsupported mount topology at {} for {}",
                entry.point.display(),
                path.display()
            )));
        }
    }
    Ok(())
}

type Inode = (u64, u64);

/// Walk without following symlinks. This is a conservative preflight snapshot:
/// a hostile writer can still race a later bind, so it must not be used as the
/// only launch-time protection.
fn walk_tree(
    root: &Path,
    mut visit: impl FnMut(&Path, &fs::Metadata) -> io::Result<bool>,
) -> io::Result<()> {
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let meta = fs::symlink_metadata(&path)?;
        if visit(&path, &meta)? && meta.is_dir() {
            for entry in fs::read_dir(&path)? {
                pending.push(entry?.path());
            }
        }
    }
    Ok(())
}

fn validate_aliases(mounts: &[MountSpec], forbidden: &[PathBuf]) -> io::Result<()> {
    let mut protected = HashSet::<Inode>::new();
    for path in forbidden {
        if fs::canonicalize(path)? != *path {
            return Err(invalid(format!(
                "non-canonical protected path: {}",
                path.display()
            )));
        }
        walk_tree(path, |_, meta| {
            protected.insert((meta.dev(), meta.ino()));
            Ok(true)
        })?;
    }
    for mount in mounts {
        walk_tree(&mount.path, |path, meta| {
            if protected.contains(&(meta.dev(), meta.ino())) {
                return Err(invalid(format!(
                    "mount exposes a protected inode: {}",
                    path.display()
                )));
            }
            // A directory bind is recursive; a socket nested inside it
            // would grant communication without explicit socket authorization.
            let kind = meta.file_type();
            let explicit_socket =
                path == mount.path && matches!(mount.access, MountAccess::ConnectSocket { .. });
            if !(kind.is_dir() || kind.is_file() || kind.is_symlink() || explicit_socket) {
                return Err(invalid(format!(
                    "unexpected special file in mount tree: {}",
                    path.display()
                )));
            }
            Ok(true)
        })?;
    }
    Ok(())
}

impl RestrictedMountPlan {
    /// Compile an explicit mount inventory. There is no full-root bind, no
    /// optional bind and no fallback to the native HID-only containment.
    ///
    /// Each mount source is pinned with O_PATH and checked by descriptor.
    /// The caller must still constrain mutable source trees and verify the
    /// actual Bubblewrap mount boundary before production activation.
    pub fn new(
        mounts: Vec<MountSpec>,
        forbidden: &[PathBuf],
        daemon_uid: u32,
        target_uid: u32,
    ) -> io::Result<Self> {
        if daemon_uid != 0 || target_uid == 0 || target_uid == daemon_uid {
            return Err(invalid(
                "strict mounts require a root daemon and distinct non-root UID",
            ));
        }
        validate_layout(&mounts, forbidden)?;
        for mount in &mounts {
            if mount.access == MountAccess::ReadWrite && mount.owner != target_uid {
                return Err(invalid(format!(
                    "writable mount must belong to the target UID: {}",
                    mount.path.display()
                )));
            }
            if mount.owner != daemon_uid && mount.owner != target_uid {
                return Err(invalid(format!(
                    "mount has an unrelated owner: {}",
                    mount.path.display()
                )));
            }
            validate_source(mount, daemon_uid)?;
        }
        let topology = parse_mountinfo(&fs::read("/proc/self/mountinfo")?)?;
        for path in forbidden
            .iter()
            .chain(mounts.iter().map(|mount| &mount.path))
        {
            validate_topology(path, &topology)?;
        }
        validate_aliases(&mounts, forbidden)?;
        // Pin and validate the actual inode. Recursive tree validation
        // is still a snapshot, not a freeze of writable host contents.
        let pinned_sources = mounts
            .iter()
            .map(|mount| {
                let pinned = PinnedSource::open(&mount.path)?;
                validate_metadata(mount, &pinned.metadata()?)?;
                let current = fs::symlink_metadata(&mount.path)?;
                if pinned.inode() != (current.dev(), current.ino()) {
                    return Err(invalid(format!(
                        "mount source changed: {}",
                        pinned.original_path().display()
                    )));
                }
                Ok(pinned)
            })
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Self {
            mounts,
            pinned_sources,
        })
    }

    /// Options for a fresh Bubblewrap root. The launcher still has to supply
    /// a trusted bwrap binary, a controlled environment, a runtime-specific
    /// executable and descriptor policy. No host /proc is mounted here:
    /// process visibility and PID-namespace lifecycle are separate work.
    ///
    /// Use explicit FD bind operations, not ordinary path bind operations.
    /// The caller must pass the descriptors through exec, and must verify
    /// that Bubblewrap consumes them before the untrusted payload starts.
    pub fn bwrap_args(&self) -> Vec<OsString> {
        let mut args = [
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--die-with-parent",
            "--chdir",
            "/",
        ]
        .into_iter()
        .map(OsString::from)
        .collect::<Vec<_>>();
        for (mount, pinned) in self.mounts.iter().zip(self.pinned_sources.iter()) {
            args.push(OsString::from(match mount.access {
                MountAccess::ReadOnly | MountAccess::ConnectSocket { .. } => "--ro-bind-fd",
                MountAccess::ReadWrite => "--bind-fd",
            }));
            args.push(OsString::from(pinned.raw_fd().to_string()));
            args.push(mount.path.as_os_str().to_owned());
        }
        args
    }

    /// Verify the actual mounted roots from the daemon, not argv or a
    /// payload's self-report. The caller must hold a live, verified payload
    /// identity (ideally a pidfd) while this check runs.
    fn verify_mounted_sources(&self, pid: i32) -> io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;

        if pid <= 1 {
            return Err(invalid("invalid sandbox PID"));
        }
        // /proc/PID/root is the one intentional kernel magic link. Subsequent
        // path resolution is confined to this open root and rejects symlinks.
        let root = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
            .open(format!("/proc/{pid}/root"))?;
        const RESOLVE_IN_ROOT: u64 = 0x10;
        let topology = parse_mountinfo(&fs::read(format!("/proc/{pid}/mountinfo"))?)?;
        for private in ["/", "/dev", "/tmp"] {
            let entries: Vec<_> = topology
                .iter()
                .filter(|entry| entry.point == Path::new(private))
                .collect();
            if entries.len() != 1 || entries[0].filesystem != b"tmpfs" {
                return Err(invalid(format!("sandbox {private} is not a private tmpfs")));
            }
            let actual = open_no_symlinks(root.as_raw_fd(), Path::new(private), RESOLVE_IN_ROOT)?
                .metadata()?;
            if let Ok(host) = fs::metadata(private)
                && (actual.dev(), actual.ino()) == (host.dev(), host.ino())
            {
                return Err(invalid(format!("sandbox exposes host {private}")));
            }
        }
        for entry in &topology {
            if entry.point == Path::new("/")
                || entry.point == Path::new("/tmp")
                || entry.point.starts_with("/dev")
                || self.mounts.iter().any(|mount| mount.path == entry.point)
            {
                continue;
            }
            return Err(invalid(format!(
                "unexpected sandbox mount: {}",
                entry.point.display()
            )));
        }
        let private_dev = format!("/proc/self/fd/{}/dev", root.as_raw_fd());
        for entry in fs::read_dir(private_dev)? {
            let entry = entry?;
            let name = entry.file_name();
            if name == "uhid" || name.to_string_lossy().starts_with("hidraw") {
                return Err(invalid("unexpected HID device in sandbox"));
            }
        }
        for (mount, source) in self.mounts.iter().zip(&self.pinned_sources) {
            let entries: Vec<_> = topology
                .iter()
                .filter(|entry| entry.point == mount.path)
                .collect();
            let read_only = mount.access != MountAccess::ReadWrite;
            if entries.len() != 1 || entries[0].read_only != read_only {
                return Err(invalid(format!(
                    "sandbox mount access mismatch: {}",
                    mount.path.display()
                )));
            }
            if topology
                .iter()
                .any(|entry| entry.point != mount.path && entry.point.starts_with(&mount.path))
            {
                return Err(invalid(format!(
                    "unexpected sandbox submount below {}",
                    mount.path.display()
                )));
            }
            let actual = open_no_symlinks(root.as_raw_fd(), &mount.path, RESOLVE_IN_ROOT)?;
            let meta = actual.metadata()?;
            if (meta.dev(), meta.ino()) != source.inode() {
                return Err(invalid(format!(
                    "sandbox mount identity mismatch: {}",
                    mount.path.display()
                )));
            }
        }
        Ok(())
    }

    /// Apply the existing hardening to the wrapper, preserving only explicit
    /// payload FDs (already arranged by the caller) and FD-bind sources.
    /// No CLOEXEC flag is cleared in the multithreaded daemon.
    pub fn configure_hardened_child(
        &self,
        command: &mut Command,
        setup: HardenedChildSetup,
        payload_fds: &[RawFd],
    ) -> io::Result<()> {
        setup.validate().map_err(|error| invalid(error.to_string()))?;
        if setup.daemon_uid != 0
            || setup.target_uid == 0
            || setup.target_gid == 0
            || !setup.bind_parent_death
        {
            return Err(invalid("strict sandbox requires root and distinct hardened IDs"));
        }
        let mount_fds = self.mount_fds();
        let mut preserved = vec![0, 1, 2];
        for &fd in payload_fds {
            if fd < 3 || preserved.contains(&fd) || mount_fds.contains(&fd) {
                return Err(invalid("colliding strict sandbox descriptor"));
            }
            preserved.push(fd);
        }
        let inherited: Vec<_> = payload_fds.iter().copied().chain(mount_fds).collect();
        let parent = std::process::id() as libc::pid_t;
        // SAFETY: only async-signal-safe syscalls run after fork. All vectors
        // are allocated before fork, and the plan keeps source FDs alive.
        unsafe {
            command.pre_exec(move || {
                setup.apply(&preserved, parent)?;
                for &fd in &inherited {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        Ok(())
    }

    fn verify_exec_gate(&self, pid: i32, trampoline: &Path) -> io::Result<()> {
        let (mount, source) = self
            .mounts
            .iter()
            .zip(&self.pinned_sources)
            .find(|(mount, _)| mount.path == trampoline)
            .ok_or_else(|| invalid("trusted exec gate is not in the mount plan"))?;
        let source_meta = source.metadata()?;
        if mount.owner != 0
            || mount.access != MountAccess::ReadOnly
            || !source_meta.is_file()
            || source_meta.mode() & 0o111 == 0
        {
            return Err(invalid("exec gate must be a root-owned read-only executable"));
        }
        let actual = fs::metadata(format!("/proc/{pid}/exe"))?;
        if (actual.dev(), actual.ino()) != source.inode() {
            return Err(invalid("sandbox peer is not the pinned trusted exec gate"));
        }
        Ok(())
    }

    fn verify_ready_listener(&self, listener: &UnixListener, target_gid: u32) -> io::Result<()> {
        let address = listener.local_addr()?;
        let socket = address
            .as_pathname()
            .ok_or_else(|| invalid("sandbox ready listener must have a pathname"))?;
        let (mount, source) = self
            .mounts
            .iter()
            .zip(&self.pinned_sources)
            .find(|(mount, _)| mount.path == socket)
            .ok_or_else(|| invalid("ready listener is not in the mount plan"))?;
        if mount.owner != 0 || mount.access != (MountAccess::ConnectSocket { group: target_gid }) {
            return Err(invalid("sandbox ready listener is not explicitly authorized"));
        }
        let actual = fs::symlink_metadata(socket)?;
        if (actual.dev(), actual.ino()) != source.inode() {
            return Err(invalid("sandbox ready listener was replaced"));
        }
        Ok(())
    }

    /// The trusted gate is single-threaded and blocked in the ready handshake.
    /// Require exactly stdio, the intentional control/CDP FDs, and its one
    /// connected Unix socket. Check all descriptor inodes, not just numbers
    /// originally assigned to mounts.
    fn verify_payload_fds(&self, pid: i32, payload_fds: &[RawFd]) -> io::Result<()> {
        let mut expected = HashSet::from([0, 1, 2]);
        for &fd in payload_fds {
            if fd < 3 || !expected.insert(fd) {
                return Err(invalid("invalid expected payload descriptors"));
            }
        }
        let mut handshake_seen = false;
        for entry in fs::read_dir(format!("/proc/{pid}/fd"))? {
            let entry = entry?;
            let fd = entry
                .file_name()
                .to_string_lossy()
                .parse::<RawFd>()
                .map_err(|_| invalid("invalid payload descriptor number"))?;
            let meta = fs::metadata(entry.path())?;
            if self
                .pinned_sources
                .iter()
                .any(|source| source.inode() == (meta.dev(), meta.ino()))
            {
                return Err(invalid(format!("mount descriptor leaked to payload: {fd}")));
            }
            if expected.remove(&fd) {
                continue;
            }
            let target = fs::read_link(entry.path())?;
            if !handshake_seen && target.to_string_lossy().starts_with("socket:[") {
                handshake_seen = true;
            } else {
                return Err(invalid(format!("unexpected payload descriptor: {fd}")));
            }
        }
        if !expected.is_empty() || !handshake_seen {
            return Err(invalid("missing intentional payload or handshake descriptor"));
        }
        Ok(())
    }

    /// Wait for the trusted exec gate. The listener must be a unique,
    /// daemon-created pathname socket included in this mount plan.
    /// A matching UID alone is not sufficient. No payload is released by
    /// this function; the caller must explicitly acknowledge verification.
    pub fn await_ready(
        &self,
        listener: &UnixListener,
        wrapper: &mut Child,
        expectation: SandboxPeerExpectation<'_>,
        timeout: Duration,
    ) -> io::Result<VerifiedSandbox> {
        let SandboxPeerExpectation {
            target_uid,
            target_gid,
            trampoline,
            payload_fds,
        } = expectation;
        if target_uid == 0 || target_gid == 0 {
            return Err(invalid("strict sandbox requires non-root IDs"));
        }
        self.verify_ready_listener(listener, target_gid)?;
        let proc_root = Path::new("/proc");
        let wrapper_pid = wrapper.id() as i32;
        let wrapper_start = read_proc_start_time(wrapper_pid, proc_root)
            .map_err(|error| invalid(error.to_string()))?;
        let deadline = Instant::now() + timeout;
        listener.set_nonblocking(true)?;
        let mut connection = loop {
            match listener.accept() {
                Ok((connection, _)) => break connection,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
            if wrapper.try_wait()?.is_some() {
                return Err(invalid("sandbox wrapper exited before readiness"));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "sandbox readiness"));
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let identity = capture_peer_identity_double_read(connection.as_raw_fd(), proc_root)
            .map_err(|error| invalid(error.to_string()))?;
        if (identity.uid, identity.gid) != (target_uid, target_gid) || identity.pid == wrapper_pid
        {
            return Err(invalid("unexpected sandbox peer credentials"));
        }
        let pidfd = open_pidfd(identity.pid)?;
        let daemon_ns = read_namespace_inodes(std::process::id() as i32, proc_root)
            .map_err(|error| invalid(error.to_string()))?;
        if identity.ns_inodes.mnt == daemon_ns.mnt
            || !read_proc_no_new_privs(identity.pid, proc_root)
                .map_err(|error| invalid(error.to_string()))?
        {
            return Err(invalid("sandbox peer lacks mount isolation or hardening"));
        }
        let ancestors = walk_ancestor_pids(identity.pid, proc_root)
            .map_err(|error| invalid(error.to_string()))?;
        if !ancestors.iter().any(|ancestor| {
            ancestor.pid == wrapper_pid && ancestor.start_time == wrapper_start
        }) {
            return Err(invalid("sandbox peer is not descended from the wrapper"));
        }
        self.verify_mounted_sources(identity.pid)?;

        // Read a fixed-size message with one deadline, not a per-byte timeout.
        connection.set_nonblocking(true)?;
        let mut message = vec![0; READY.len()];
        let mut offset = 0;
        while offset < message.len() {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "sandbox ready message",
                ));
            }
            match connection.read(&mut message[offset..]) {
                Ok(0) => return Err(invalid("sandbox peer disconnected")),
                Ok(count) => offset += count,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        if message != READY {
            return Err(invalid("invalid sandbox ready message"));
        }
        // Verify after the ready marker: the gate has completed dynamic
        // linking and is now blocked before exec of the untrusted payload.
        self.verify_exec_gate(identity.pid, trampoline)?;
        self.verify_payload_fds(identity.pid, payload_fds)?;
        let current = capture_peer_identity_double_read(connection.as_raw_fd(), proc_root)
            .map_err(|error| invalid(error.to_string()))?;
        if current != identity || !pidfd_alive(&pidfd)? {
            return Err(invalid("sandbox peer identity changed"));
        }
        if wrapper.try_wait()?.is_some() {
            return Err(invalid("sandbox wrapper exited during readiness"));
        }
        Ok(VerifiedSandbox {
            identity,
            pidfd,
            connection,
        })
    }

    /// The descriptors intentionally inherited by bwrap, not by the payload.
    fn mount_fds(&self) -> Vec<i32> {
        self.pinned_sources
            .iter()
            .map(PinnedSource::raw_fd)
            .collect()
    }
}

fn open_pidfd(pid: i32) -> io::Result<OwnedFd> {
    // SAFETY: pidfd_open takes only scalar arguments; a successful FD is owned.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn pidfd_alive(fd: &OwnedFd) -> io::Result<bool> {
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll points to a single valid struct, timeout is nonblocking.
    let result = unsafe { libc::poll(&mut poll, 1, 0) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(result == 0)
}

/// Expected identity, exec gate and inherited descriptors for a strict launch.
#[derive(Debug, Clone, Copy)]
pub struct SandboxPeerExpectation<'a> {
    pub target_uid: u32,
    pub target_gid: u32,
    pub trampoline: &'a Path,
    pub payload_fds: &'a [RawFd],
}

/// The verified, blocked payload identity. Dropping this without release
/// closes the connection; the trampoline then refuses to exec.
#[derive(Debug)]
pub struct VerifiedSandbox {
    identity: PeerIdentity,
    pidfd: OwnedFd,
    connection: UnixStream,
}

impl VerifiedSandbox {
    pub fn identity(&self) -> &PeerIdentity {
        &self.identity
    }

    /// Release only after the caller has reserved the corresponding session
    /// or lease. The returned identity and pidfd identify the exec payload,
    /// not the separately supervised Bubblewrap wrapper.
    pub fn release(mut self) -> io::Result<(PeerIdentity, OwnedFd)> {
        if !pidfd_alive(&self.pidfd)? {
            return Err(invalid("sandbox payload exited before release"));
        }
        self.connection.set_nonblocking(false)?;
        self.connection
            .set_write_timeout(Some(Duration::from_secs(2)))?;
        self.connection.write_all(&[ACK])?;
        Ok((self.identity, self.pidfd))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(path: &str, access: MountAccess) -> MountSpec {
        MountSpec {
            path: PathBuf::from(path),
            owner: 0,
            access,
        }
    }

    #[test]
    fn rejects_root_relative_and_non_normalized_paths() {
        for path in ["/", "relative", "/usr/../etc", "/usr/./bin", "/usr//bin"] {
            assert!(
                validate_layout(&[spec(path, MountAccess::ReadOnly)], &[]).is_err(),
                "{path}"
            );
        }
    }

    #[test]
    fn rejects_host_virtual_filesystems() {
        for path in ["/dev", "/dev/uhid", "/proc/1", "/sys", "/tmp/workspace"] {
            assert!(
                validate_layout(&[spec(path, MountAccess::ReadOnly)], &[]).is_err(),
                "{path}"
            );
        }
    }

    #[test]
    fn rejects_both_directions_of_protected_path_overlap() {
        let denied = vec![PathBuf::from("/var/lib/passless")];
        for path in ["/var", "/var/lib/passless", "/var/lib/passless/agent"] {
            assert!(
                validate_layout(&[spec(path, MountAccess::ReadOnly)], &denied).is_err(),
                "{path}"
            );
        }
        assert!(
            validate_layout(
                &[spec("/var/lib/passless-work", MountAccess::ReadOnly)],
                &denied
            )
            .is_ok()
        );
    }

    #[test]
    fn rejects_duplicate_and_nested_mounts() {
        let parent = spec("/opt/agent", MountAccess::ReadOnly);
        let child = spec("/opt/agent/work", MountAccess::ReadWrite);
        assert!(validate_layout(&[parent.clone(), child.clone()], &[]).is_err());
        assert!(validate_layout(&[child, parent.clone()], &[]).is_err());
        assert!(validate_layout(&[parent.clone(), parent], &[]).is_err());
    }

    #[test]
    fn strict_requires_distinct_non_root_identity() {
        assert!(RestrictedMountPlan::new(vec![], &[], 1000, 1001).is_err());
        assert!(RestrictedMountPlan::new(vec![], &[], 0, 0).is_err());
        assert!(RestrictedMountPlan::new(vec![], &[], 0, 1001).is_ok());
    }

    #[test]
    fn refuses_writable_daemon_resource_even_before_mounting() {
        assert!(
            RestrictedMountPlan::new(
                vec![spec("/var/lib/work", MountAccess::ReadWrite)],
                &[],
                0,
                1001,
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_untrusted_ancestor() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("workspace");
        fs::create_dir(&path).unwrap();
        let meta = fs::metadata(&path).unwrap();
        let mount = MountSpec {
            path,
            owner: meta.uid(),
            access: MountAccess::ReadWrite,
        };
        assert!(validate_source(&mount, meta.uid()).is_err());
    }

    #[test]
    fn topology_rejects_recursive_mounts_and_subtree_aliases() {
        let data = b"1 0 8:1 / / rw - ext4 /dev/sda rw\n\
                     2 1 8:1 /protected /alias rw - ext4 /dev/sda rw\n\
                     3 1 0:42 / /allowed/nested\\040mount rw - tmpfs tmpfs rw\n";
        let entries = parse_mountinfo(data).unwrap();
        assert!(validate_topology(Path::new("/allowed"), &entries).is_err());
        assert!(validate_topology(Path::new("/alias/file"), &entries).is_err());
        assert!(validate_topology(Path::new("/safe"), &entries).is_ok());
        assert_eq!(entries[2].point, Path::new("/allowed/nested mount"));
        assert!(parse_mountinfo(b"broken").is_err());
        assert!(mountinfo_path(b"/bad\\123").is_err());
    }

    #[test]
    fn rejects_protected_hardlink_but_accepts_unrelated_inode() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret");
        let allowed = dir.path().join("allowed");
        fs::write(&secret, "protected").unwrap();
        fs::create_dir(&allowed).unwrap();
        fs::write(allowed.join("ordinary"), "allowed").unwrap();
        let mounts = [MountSpec {
            path: allowed.clone(),
            owner: 0,
            access: MountAccess::ReadOnly,
        }];
        assert!(validate_aliases(&mounts, std::slice::from_ref(&secret)).is_ok());
        fs::hard_link(&secret, allowed.join("alias")).unwrap();
        assert!(validate_aliases(&mounts, &[secret]).is_err());
    }

    #[test]
    fn sockets_require_explicit_communication_access() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("socket");
        let _listener = UnixListener::bind(&socket).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o660)).unwrap();
        let meta = fs::symlink_metadata(&socket).unwrap();
        let mut mount = MountSpec {
            path: socket.clone(),
            owner: meta.uid(),
            access: MountAccess::ReadOnly,
        };
        assert!(validate_leaf(&mount).is_err());
        mount.access = MountAccess::ReadWrite;
        assert!(validate_leaf(&mount).is_err());
        mount.access = MountAccess::ConnectSocket { group: meta.gid() };
        assert!(validate_leaf(&mount).is_ok());
        mount.access = MountAccess::ConnectSocket {
            group: meta.gid().wrapping_add(1),
        };
        assert!(validate_leaf(&mount).is_err());
        mount.access = MountAccess::ConnectSocket { group: meta.gid() };
        let pinned = PinnedSource::open(&socket).unwrap();
        let plan = RestrictedMountPlan {
            mounts: vec![mount],
            pinned_sources: vec![pinned],
        };
        let args = plan.bwrap_args();
        assert!(args.contains(&OsString::from("--ro-bind-fd")));
        assert!(args.contains(&OsString::from(plan.mount_fds()[0].to_string())));
        let directory = MountSpec {
            path: dir.path().to_path_buf(),
            owner: meta.uid(),
            access: MountAccess::ReadOnly,
        };
        assert!(validate_aliases(&[directory], &[]).is_err());
    }

    #[test]
    fn bwrap_arguments_have_no_root_bind_or_optional_mount() {
        // Use real temp directories so we can pin them.
        let dir1 = tempfile::tempdir().unwrap();
        let dir2 = tempfile::tempdir().unwrap();
        let path1 = dir1.path().to_path_buf();
        let path2 = dir2.path().to_path_buf();
        let pinned1 = PinnedSource::open(&path1).unwrap();
        let pinned2 = PinnedSource::open(&path2).unwrap();
        let plan = RestrictedMountPlan {
            mounts: vec![
                MountSpec {
                    path: path1.clone(),
                    owner: 0,
                    access: MountAccess::ReadOnly,
                },
                MountSpec {
                    path: path2.clone(),
                    owner: 0,
                    access: MountAccess::ReadWrite,
                },
            ],
            pinned_sources: vec![pinned1, pinned2],
        };
        let args = plan.bwrap_args();
        let args: Vec<_> = args.iter().map(|arg| arg.to_str().unwrap()).collect();
        // Check the structure: prefix, then mount flags with pinned source paths.
        assert_eq!(
            &args[..7],
            [
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
                "--die-with-parent",
                "--chdir",
                "/",
            ]
        );
        // The bind source is an explicitly inherited descriptor.
        let fds = plan.mount_fds();
        assert_eq!(args[7], "--ro-bind-fd");
        assert_eq!(args[8], fds[0].to_string());
        assert_eq!(args[9], path1.to_str().unwrap());
        assert_eq!(args[10], "--bind-fd");
        assert_eq!(args[11], fds[1].to_string());
        assert_eq!(args[12], path2.to_str().unwrap());
        assert!(!args.contains(&"--dev-bind"));
        assert!(!args.iter().any(|arg| arg.ends_with("-try")));
    }

    /// Run explicitly on a Linux host with root and working unprivileged
    /// Bubblewrap and system Python 3. This tests the actual kernel boundary,
    /// not just the argv; the privileged CI step runs it explicitly.
    #[test]
    #[ignore = "requires root and working unprivileged Bubblewrap"]
    fn distinct_uid_mount_boundary() {
        use std::os::unix::fs::{PermissionsExt, chown};
        assert_eq!(unsafe { libc::geteuid() }, 0, "run as root");
        let uid = 65534;
        let gid = 65534;
        let setup = super::super::HardenedChildSetup {
            target_uid: uid,
            target_gid: gid,
            daemon_uid: 0,
            daemon_gid: 0,
            rlimit_nofile: 1024,
            rlimit_nproc: 4096,
            rlimit_core: 0,
            rlimit_as: libc::RLIM_INFINITY,
            bind_parent_death: true,
        };
        let parent = std::process::id() as libc::pid_t;
        let harden = |command: &mut Command| {
            let setup = setup.clone();
            command.env_clear().env("PATH", "/usr/bin:/bin");
            // SAFETY: apply is the same async-signal-safe pre-exec setup
            // used by the real distinct-UID launcher.
            unsafe { command.pre_exec(move || setup.apply(&[0, 1, 2], parent)) };
        };
        let fixture = tempfile::tempdir_in("/run").unwrap();
        fs::set_permissions(fixture.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let workspace = fixture.path().join("workspace");
        fs::create_dir(&workspace).unwrap();
        chown(&workspace, Some(uid), Some(gid)).unwrap();
        fs::set_permissions(&workspace, fs::Permissions::from_mode(0o700)).unwrap();
        let secret = fixture.path().join("forbidden");
        fs::write(&secret, "world-readable control").unwrap();
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
        let other_profile = fixture.path().join("other-profile");
        fs::create_dir(&other_profile).unwrap();
        fs::set_permissions(&other_profile, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(other_profile.join("credential"), "another profile").unwrap();
        fs::set_permissions(
            other_profile.join("credential"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let admin_socket = fixture.path().join("admin.sock");
        let admin_listener = UnixListener::bind(&admin_socket).unwrap();
        fs::set_permissions(&admin_socket, fs::Permissions::from_mode(0o666)).unwrap();
        let ready_socket = fixture.path().join("ready.sock");
        let ready_listener = UnixListener::bind(&ready_socket).unwrap();
        chown(&ready_socket, Some(0), Some(gid)).unwrap();
        fs::set_permissions(&ready_socket, fs::Permissions::from_mode(0o660)).unwrap();
        let trampoline = fixture.path().join("sandbox-exec");
        let built_passless = std::env::var_os("PASSLESS_STRICT_TRAMPOLINE")
            .expect("set PASSLESS_STRICT_TRAMPOLINE to an agent-enabled passless binary");
        fs::copy(built_passless, &trampoline).unwrap();
        fs::set_permissions(&trampoline, fs::Permissions::from_mode(0o755)).unwrap();
        let allowed_socket = fixture.path().join("sign.sock");
        let allowed_listener = UnixListener::bind(&allowed_socket).unwrap();
        chown(&allowed_socket, Some(0), Some(gid)).unwrap();
        fs::set_permissions(&allowed_socket, fs::Permissions::from_mode(0o660)).unwrap();
        let pinned_file = fixture.path().join("pinned");
        fs::write(&pinned_file, "original").unwrap();
        fs::set_permissions(&pinned_file, fs::Permissions::from_mode(0o644)).unwrap();

        // Positive control: DAC alone permits the same UID to read both
        // protected files and connect to the protected socket.
        let mut control = Command::new("/bin/sh");
        control
            .arg("-c")
            .arg("test -r \"$1\" && cat \"$1\" >/dev/null && cat \"$2\" >/dev/null")
            .arg("sh")
            .arg(&secret)
            .arg(other_profile.join("credential"));
        harden(&mut control);
        assert!(control.status().unwrap().success());
        let mut socket_control = Command::new("/usr/bin/python3");
        socket_control
            .args([
                "-c",
                "import socket, sys; s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])",
            ])
            .arg(&admin_socket);
        harden(&mut socket_control);
        assert!(socket_control.status().unwrap().success());
        admin_listener.set_nonblocking(true).unwrap();
        assert!(admin_listener.accept().is_ok());

        let mut mounts = vec![
            spec("/usr", MountAccess::ReadOnly),
            MountSpec {
                path: workspace.clone(),
                owner: uid,
                access: MountAccess::ReadWrite,
            },
            MountSpec {
                path: ready_socket.clone(),
                owner: 0,
                access: MountAccess::ConnectSocket { group: gid },
            },
            MountSpec {
                path: trampoline.clone(),
                owner: 0,
                access: MountAccess::ReadOnly,
            },
            MountSpec {
                path: allowed_socket.clone(),
                owner: 0,
                access: MountAccess::ConnectSocket { group: gid },
            },
            MountSpec {
                path: pinned_file.clone(),
                owner: 0,
                access: MountAccess::ReadOnly,
            },
        ];
        // Test fixture only: support both merged-/usr and conventional roots.
        // The real launcher must derive trusted aliases from its runtime inventory.
        let mut aliases = Vec::new();
        for name in ["/bin", "/lib", "/lib64"] {
            match fs::symlink_metadata(name) {
                Ok(meta) if meta.is_dir() => mounts.push(spec(name, MountAccess::ReadOnly)),
                Ok(meta) if meta.file_type().is_symlink() => {
                    let target = fs::read_link(name).unwrap();
                    assert!(
                        target.starts_with("/usr") || target.starts_with("usr"),
                        "unexpected system alias {name}: {target:?}"
                    );
                    aliases.extend([
                        OsString::from("--symlink"),
                        target.into_os_string(),
                        OsString::from(name),
                    ]);
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                other => panic!("unexpected system path {name}: {other:?}"),
            }
        }
        let forbidden = [secret.clone(), other_profile.clone(), admin_socket.clone()];
        let plan = RestrictedMountPlan::new(mounts, &forbidden, 0, uid).unwrap();

        // Substitute the source pathname after planning. The actual bind must
        // still reference the original pinned inode, not this replacement.
        fs::rename(&pinned_file, fixture.path().join("original")).unwrap();
        fs::write(&pinned_file, "replacement").unwrap();

        let bwrap = super::super::find_bwrap(0).expect("trusted Bubblewrap is required");
        let mut command = Command::new(bwrap);
        command
            .args(plan.bwrap_args())
            .args(aliases)
            .arg("--")
            .arg(&trampoline)
            .arg(super::super::sandbox_exec::HIDDEN_ARG)
            .arg(&ready_socket)
            .arg("/usr/bin/python3")
            .arg("-I")
            .arg("-c")
            .arg(
                r#"
import errno, os, pathlib, socket, sys
secret, other, admin, sign, workspace, pinned = sys.argv[1:7]
for path in (secret, other, '/dev/uhid', '/proc/1'):
    assert not os.path.exists(path), path
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError as err:
        assert err.errno in (errno.ENOENT, errno.EACCES), (path, err)
    else:
        os.close(fd)
        raise AssertionError('unexpected access: ' + path)
with socket.socket(socket.AF_UNIX) as sock:
    try:
        sock.connect(admin)
    except OSError as err:
        assert err.errno in (errno.ENOENT, errno.EACCES), err
    else:
        raise AssertionError('admin socket reachable')
with socket.socket(socket.AF_UNIX) as sock:
    sock.settimeout(10)
    sock.connect(sign)
    sock.sendall(b'ok')
assert pathlib.Path(pinned).read_text() == 'original'
pathlib.Path(workspace, 'payload-pid').write_text(str(os.getpid()))
assert os.read(3, 3) == b'fd3', 'control/CDP input descriptor not preserved'
assert os.write(4, b'fd4') == 3, 'CDP output descriptor not preserved'
for descriptor in sys.argv[7:]:
    number, dev, ino = map(int, descriptor.split(':'))
    try:
        meta = os.fstat(number)
    except OSError as err:
        assert err.errno == errno.EBADF, err
    else:
        assert (meta.st_dev, meta.st_ino) != (dev, ino), ('leaked mount fd', number)
pathlib.Path(workspace, 'result').write_text('ok')
"#,
            )
            .arg(&secret)
            .arg(other_profile.join("credential"))
            .arg(&admin_socket)
            .arg(&allowed_socket)
            .arg(&workspace)
            .arg(&pinned_file);
        for source in &plan.pinned_sources {
            let (dev, ino) = source.inode();
            command.arg(format!("{}:{dev}:{ino}", source.raw_fd()));
        }
        use crate::agent::launcher::spawn_on_launcher_thread;
        use std::process::Stdio;

        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // Exercise the fixed payload descriptor numbers used by both real
        // launchers. Duplicate high first so neither dup2 destroys the other
        // source, then let the shared hardening close all unintended FDs.
        let (mut daemon_write, child_read) = UnixStream::pair().unwrap();
        let (child_write, mut daemon_read) = UnixStream::pair().unwrap();
        let child_read = duplicate_above_payload_fds(child_read.as_raw_fd()).unwrap();
        let child_write = duplicate_above_payload_fds(child_write.as_raw_fd()).unwrap();
        unsafe {
            command.pre_exec(move || {
                if libc::dup2(child_read.as_raw_fd(), 3) < 0
                    || libc::dup2(child_write.as_raw_fd(), 4) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        plan.configure_hardened_child(&mut command, setup.clone(), &[3, 4])
            .unwrap();
        daemon_write.write_all(b"fd3").unwrap();
        let mut wrapper = spawn_on_launcher_thread(command).unwrap();
        let verified = match plan.await_ready(
            &ready_listener,
            &mut wrapper,
            SandboxPeerExpectation {
                target_uid: uid,
                target_gid: gid,
                trampoline: &trampoline,
                payload_fds: &[3, 4],
            },
            Duration::from_secs(10),
        ) {
            Ok(verified) => verified,
            Err(error) => {
                let _ = wrapper.kill();
                let output = wrapper.wait_with_output().unwrap();
                panic!(
                    "sandbox readiness failed: {error}; {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        };
        let wrapper_pid = wrapper.id() as i32;
        assert_ne!(verified.identity().pid, wrapper_pid);
        // Input is already available, so any payload output here would mean
        // the program ran before the daemon released the verified gate.
        daemon_read.set_nonblocking(true).unwrap();
        let mut descriptor_output = [0; 3];
        let error = daemon_read.read(&mut descriptor_output).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert!(!workspace.join("payload-pid").exists());

        let (identity, _pidfd) = verified.release().unwrap();
        let output = wrapper.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "restricted child failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            fs::read_to_string(workspace.join("payload-pid"))
                .unwrap()
                .parse::<i32>()
                .unwrap(),
            identity.pid,
            "trampoline must exec the payload without changing PID"
        );
        assert_eq!(fs::read_to_string(workspace.join("result")).unwrap(), "ok");
        daemon_read.set_nonblocking(false).unwrap();
        daemon_read
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        daemon_read.read_exact(&mut descriptor_output).unwrap();
        assert_eq!(&descriptor_output, b"fd4");
        allowed_listener.set_nonblocking(true).unwrap();
        let (mut connection, _) = allowed_listener.accept().unwrap();
        connection.set_nonblocking(false).unwrap();
        connection
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut message = [0; 2];
        connection.read_exact(&mut message).unwrap();
        assert_eq!(&message, b"ok");

        // A hardened same-UID process outside the namespace must not receive
        // acknowledgment just because it connects and sends the right marker.
        let forbidden_result = workspace.join("unverified-exec");
        let mut impostor = Command::new(&trampoline);
        impostor
            .arg(super::super::sandbox_exec::HIDDEN_ARG)
            .arg(&ready_socket)
            .args(["/bin/sh", "-c", "touch \"$1\"", "sh"])
            .arg(&forbidden_result)
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        harden(&mut impostor);
        let mut impostor = impostor.spawn().unwrap();
        let error = plan
            .await_ready(
                &ready_listener,
                &mut impostor,
                SandboxPeerExpectation {
                    target_uid: uid,
                    target_gid: gid,
                    trampoline: &trampoline,
                    payload_fds: &[],
                },
                Duration::from_secs(5),
            )
            .unwrap_err();
        assert!(error.to_string().contains("credentials"), "{error}");
        let output = impostor.wait_with_output().unwrap();
        assert!(!output.status.success());
        assert!(!forbidden_result.exists());
        assert!(admin_listener.accept().is_err());
    }

    #[test]
    fn pinned_source_opens_with_oflag_and_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        fs::write(&file, "content").unwrap();
        let pinned = PinnedSource::open(&file).unwrap();
        assert!(pinned.raw_fd() >= 10);
        assert!(
            pinned
                .bwrap_path()
                .to_str()
                .unwrap()
                .starts_with("/proc/self/fd/")
        );
        assert_eq!(pinned.original_path(), &file);
        let (dev, ino) = pinned.inode();
        let meta = fs::symlink_metadata(&file).unwrap();
        assert_eq!(dev, meta.dev());
        assert_eq!(ino, meta.ino());

        // A symlink is rejected (O_NOFOLLOW).
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let err = PinnedSource::open(&link).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP));

        let real_dir = dir.path().join("real");
        fs::create_dir(&real_dir).unwrap();
        fs::write(real_dir.join("file"), "content").unwrap();
        let dir_link = dir.path().join("dir-link");
        std::os::unix::fs::symlink(&real_dir, &dir_link).unwrap();
        let err = PinnedSource::open(&dir_link.join("file")).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
    }

    #[test]
    fn pinned_source_survives_rename() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("original");
        fs::write(&file, "content").unwrap();
        let pinned = PinnedSource::open(&file).unwrap();
        let (dev, ino) = pinned.inode();

        // Rename the file; the pinned FD still refers to the same inode.
        let renamed = dir.path().join("renamed");
        fs::rename(&file, &renamed).unwrap();
        let meta = fs::symlink_metadata(&renamed).unwrap();
        assert_eq!(dev, meta.dev());
        assert_eq!(ino, meta.ino());
        // The bwrap path still works (it's /proc/self/fd/<n>).
        assert!(pinned.bwrap_path().exists());
        fs::write(&file, "replacement").unwrap();
        let pinned_meta = pinned.metadata().unwrap();
        let replacement = fs::metadata(&file).unwrap();
        assert_eq!((pinned_meta.dev(), pinned_meta.ino()), (dev, ino));
        assert_ne!((replacement.dev(), replacement.ino()), (dev, ino));
    }

    #[test]
    fn protected_inventory_collects_inodes_and_detects_changes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("secret");
        fs::write(&file, "protected").unwrap();
        let mut inventory = ProtectedInventory::new();
        inventory
            .add(&fs::canonicalize(dir.path()).unwrap())
            .unwrap();
        assert!(inventory.paths().count() == 1);

        // The inventory overlaps with itself.
        let meta = fs::symlink_metadata(&file).unwrap();
        let mut inodes = HashSet::new();
        inodes.insert((meta.dev(), meta.ino()));
        assert!(inventory.overlaps(&inodes));

        // An unrelated inode does not overlap.
        let mut other = HashSet::new();
        other.insert((0, 0));
        assert!(!inventory.overlaps(&other));

        // Re-validation succeeds when nothing changed.
        assert!(inventory.revalidate().is_ok());

        // Adding a file changes the inventory.
        fs::write(dir.path().join("new"), "added").unwrap();
        assert!(inventory.revalidate().is_err());
    }

    #[test]
    fn protected_inventory_rejects_non_canonical_paths() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        let mut inventory = ProtectedInventory::new();
        assert!(inventory.add(&link).is_err());
    }
}
