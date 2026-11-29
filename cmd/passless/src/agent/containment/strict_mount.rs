//! First tranche of #459: build a default-deny filesystem mount plan.
//!
//! A separate plan is intentional: native-path HID containment is not a general
//! filesystem sandbox. The existing launcher must not select a strict plan
//! until the principal identity handshake, browser resources and fail-closed
//! lifecycle are integrated and exercised under distinct UIDs.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MountAccess {
    ReadOnly,
    ReadWrite,
    /// A socket grants communication, regardless of bind mount flags.
    ConnectSocket {
        group: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MountSpec {
    /// Preserve the absolute path in the sandbox; no aliases are accepted.
    pub path: PathBuf,
    pub owner: u32,
    pub access: MountAccess,
}

#[derive(Debug)]
pub(super) struct RestrictedMountPlan {
    mounts: Vec<MountSpec>,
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
}

fn parse_mountinfo(data: &[u8]) -> io::Result<Vec<MountEntry>> {
    let mut entries = Vec::new();
    for line in data
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let fields: Vec<_> = line.split(|byte| *byte == b' ').collect();
        if fields.len() < 10 || !fields[6..].contains(&b"-".as_slice()) {
            return Err(invalid("malformed mountinfo"));
        }
        entries.push(MountEntry {
            root: mountinfo_path(fields[3])?,
            point: mountinfo_path(fields[4])?,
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
    pub(super) fn new(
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
        Ok(Self { mounts })
    }

    /// Options for a fresh Bubblewrap root. The launcher still has to supply
    /// a trusted bwrap binary, a controlled environment, a runtime-specific
    /// executable and descriptor policy. No host /proc is mounted here:
    /// process visibility and PID-namespace lifecycle are separate work.
    pub(super) fn bwrap_args(&self) -> Vec<OsString> {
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
        for mount in &self.mounts {
            args.push(OsString::from(match mount.access {
                MountAccess::ReadOnly | MountAccess::ConnectSocket { .. } => "--ro-bind",
                MountAccess::ReadWrite => "--bind",
            }));
            args.push(mount.path.as_os_str().to_owned());
            args.push(mount.path.as_os_str().to_owned());
        }
        args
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
        let plan = RestrictedMountPlan {
            mounts: vec![mount],
        };
        let args = plan.bwrap_args();
        assert!(args.contains(&OsString::from("--ro-bind")));
        assert!(args.contains(&socket.into_os_string()));
        let directory = MountSpec {
            path: dir.path().to_path_buf(),
            owner: meta.uid(),
            access: MountAccess::ReadOnly,
        };
        assert!(validate_aliases(&[directory], &[]).is_err());
    }

    #[test]
    fn bwrap_arguments_have_no_root_bind_or_optional_mount() {
        // Argument compilation is independent of host paths in this unit test.
        let plan = RestrictedMountPlan {
            mounts: vec![
                spec("/usr", MountAccess::ReadOnly),
                spec("/var/lib/agent-work", MountAccess::ReadWrite),
            ],
        };
        let args = plan.bwrap_args();
        let args: Vec<_> = args.iter().map(|arg| arg.to_str().unwrap()).collect();
        assert_eq!(
            args,
            [
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
                "--die-with-parent",
                "--chdir",
                "/",
                "--ro-bind",
                "/usr",
                "/usr",
                "--bind",
                "/var/lib/agent-work",
                "/var/lib/agent-work",
            ]
        );
        assert!(!args.contains(&"--dev-bind"));
        assert!(!args.iter().any(|arg| arg.ends_with("-try")));
    }

    /// Run explicitly on a Linux host with root and working unprivileged
    /// Bubblewrap. This tests the actual kernel boundary, not just the argv.
    /// The ordinary CI runner cannot create a distinct-UID sandbox reliably.
    #[test]
    #[ignore = "requires root and working unprivileged Bubblewrap"]
    fn distinct_uid_mount_boundary() {
        use std::os::unix::fs::{PermissionsExt, chown};
        use std::os::unix::process::CommandExt;
        use std::process::Command;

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

        // Positive control: DAC alone permits the same UID to read this file.
        let mut control = Command::new("/bin/sh");
        control
            .arg("-c")
            .arg("test -r \"$1\" && cat \"$1\" >/dev/null")
            .arg("sh")
            .arg(&secret);
        harden(&mut control);
        assert!(control.status().unwrap().success());

        let mut mounts = vec![
            spec("/usr", MountAccess::ReadOnly),
            MountSpec {
                path: workspace.clone(),
                owner: uid,
                access: MountAccess::ReadWrite,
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
        let plan = RestrictedMountPlan::new(mounts, std::slice::from_ref(&secret), 0, uid).unwrap();
        let bwrap = super::super::find_bwrap(0).expect("trusted Bubblewrap is required");
        let mut command = Command::new(bwrap);
        command
            .args(plan.bwrap_args())
            .args(aliases)
            .arg("--")
            .arg("/bin/sh")
            .arg("-eu")
            .arg("-c")
            .arg("test ! -e \"$1\"; test ! -e /dev/uhid; test ! -e /proc/1; printf ok > \"$2/result\"")
            .arg("sh")
            .arg(&secret)
            .arg(&workspace);
        harden(&mut command);
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "restricted child failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(fs::read_to_string(workspace.join("result")).unwrap(), "ok");
    }
}
