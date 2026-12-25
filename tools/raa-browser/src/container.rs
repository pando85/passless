//! What has to be true of the container before it is offered as a slot. Each check fails closed: a
//! slot that would not keep sessions apart never connects.

use crate::mounts::{self, Mount};
use crate::volumes;

use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Kubernetes puts a file of the node's disk here that everybody may write to. It is emptied like the
/// volumes.
pub const TERMINATION_LOG: &str = "/dev/termination-log";
const CGROUPS: &str = "/sys/fs/cgroup";

/// What the container may use, in bytes.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub memory: u64,
    /// `None`: no limit.
    pub swap: Option<u64>,
}

pub fn check() -> Result<Limits, String> {
    if std::process::id() != 1 {
        return Err(
            "this has to be the first process of a container: without an init (`init: true`) and \
             without a shared process namespace"
                .to_string(),
        );
    }
    // SAFETY: a plain getter.
    if unsafe { libc::geteuid() } == 0 {
        return Err("this must not run as root: give each slot a user of its own".to_string());
    }
    // SAFETY: a plain call.
    if (0..=2).any(|fd| unsafe { libc::isatty(fd) } == 1) {
        return Err(
            "this must not run in a terminal (`tty: true`): a session could stop its output, and with it \
             this launcher"
                .to_string(),
        );
    }
    if let Some(key) = security_keys()?.into_iter().find(|path| is_usable(path)) {
        return Err(format!(
            "the browser could open {}: do not give this device to the container",
            key.display()
        ));
    }
    let mounts = mounts::read()?;
    if let Some(path) = writable_place(&mounts, is_writable) {
        let advice = match path == Path::new("/") {
            true => {
                "make it read-only (`read_only: true` in compose, `readOnlyRootFilesystem: true` in \
                 Kubernetes)"
            }
            // A runtime mounts a volume that the image declares even if nobody asks for it.
            false => {
                "it is a mount, maybe a volume that the image declares: mount nothing there, or an \
                 empty volume, read-only"
            }
        };
        return Err(format!(
            "{} can be written to, so a session could leave something there for the next one: {advice}",
            path.display()
        ));
    }
    limits()
}

/// Devices through which a security key can be reached: a browser that has one signs past the daemon.
fn security_keys() -> Result<Vec<PathBuf>, String> {
    let list = |dir: &Path| -> Vec<PathBuf> {
        let entries = fs::read_dir(dir).into_iter().flatten().flatten();
        entries.map(|entry| entry.path()).collect()
    };
    fs::read_dir("/dev").map_err(|e| format!("cannot read /dev: {e}"))?;
    let mut keys = list(Path::new("/dev"));
    keys.retain(|path| {
        let name = path.file_name().unwrap_or_default();
        name == "uhid" || name.as_bytes().starts_with(b"hidraw")
    });
    for bus in list(Path::new("/dev/bus/usb")) {
        keys.extend(list(&bus));
    }
    Ok(keys)
}

fn may(path: &Path, mode: libc::c_int) -> bool {
    CString::new(path.as_os_str().as_bytes())
        // SAFETY: the string outlives the call.
        .is_ok_and(|path| unsafe { libc::access(path.as_ptr(), mode) == 0 })
}

fn is_usable(path: &Path) -> bool {
    may(path, libc::R_OK) || may(path, libc::W_OK)
}

/// Whether a session can keep something in what is mounted at `path`. A directory can have others
/// inside that everybody may write to, so only those where runtimes put none are judged by themselves.
fn is_writable(path: &Path) -> bool {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_dir() => {
            !["/dev", CGROUPS].map(Path::new).contains(&path) || may(path, libc::W_OK)
        }
        Ok(metadata) => metadata.is_file() && may(path, libc::W_OK),
        Err(e) => e.kind() != io::ErrorKind::NotFound,
    }
}

/// A mount besides the volumes where a session could leave something.
fn writable_place(mounts: &[Mount], is_writable: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    // File systems of the kernel, which keep nothing of a program.
    const KERNEL: [&str; 5] = ["proc", "sysfs", "devpts", "devtmpfs", "mqueue"];
    let writable = mounts.iter().find(|mount| {
        !mount.read_only
            && !KERNEL.contains(&mount.kind.as_str())
            && !mount.path.starts_with("/proc")
            && !volumes::PATHS
                .iter()
                .any(|path| mount.path == Path::new(path))
            && mount.path != Path::new(TERMINATION_LOG)
            && is_writable(&mount.path)
    });
    writable.map(|mount| mount.path.clone())
}

/// The volumes are memory, and so are the empty files in them, which no size counts. Only this limit
/// bounds them.
fn limits() -> Result<Limits, String> {
    let groups = fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| format!("cannot read the control group: {e}"))?;
    let own = groups.lines().find_map(|line| line.strip_prefix("0::/"));
    let group = Path::new(CGROUPS).join(own.unwrap_or_default());
    let limit = fs::read_to_string(group.join("memory.max")).map_err(|e| {
        format!(
            "cannot read the memory limit of the container from {}: {e}; the host needs control \
             groups of version 2",
            group.display()
        )
    })?;
    let memory = limit.trim().parse().map_err(|_| {
        "the container has no memory limit, so a browser could fill up the host: set one \
         (`mem_limit` in compose, `resources.limits.memory` in Kubernetes)"
            .to_string()
    })?;
    // Not in it: `memory.max` counts no swap.
    let swap = match fs::read_to_string("/proc/meminfo") {
        Ok(info) if has_no_swap(&info) => Some(0),
        _ => fs::read_to_string(group.join("memory.swap.max"))
            .ok()
            .and_then(|limit| limit.trim().parse().ok()),
    };
    Ok(Limits { memory, swap })
}

/// Whether the host has no swap at all, by its `/proc/meminfo`.
fn has_no_swap(info: &str) -> bool {
    let total = info.lines().find_map(|l| l.strip_prefix("SwapTotal:"));
    total.is_some_and(|total| total.trim() == "0 kB")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_starts_outside_of_a_container() {
        assert!(check().unwrap_err().contains("first process"));
    }

    #[test]
    fn a_session_can_write_to_the_volumes_only() {
        // As in Docker with `--read-only`.
        let good = "\
1 0 0:1 / / ro,relatime - overlay overlay rw
2 1 0:2 / /proc rw - proc proc rw
3 2 0:3 /null /proc/kcore rw - tmpfs tmpfs rw
4 1 0:3 / /dev rw - tmpfs tmpfs rw,size=65536k,mode=755
5 4 0:4 / /dev/pts rw - devpts devpts rw
6 4 0:5 / /dev/mqueue rw - mqueue mqueue rw
7 4 0:6 / /dev/shm rw - tmpfs shm rw,size=65536k
8 1 0:7 / /sys ro - sysfs sysfs ro
13 8 0:9 / /sys/fs/cgroup rw - cgroup2 cgroup rw
9 1 0:8 / /tmp rw - tmpfs tmpfs rw,size=65536k
10 1 0:9 / /browser rw - tmpfs tmpfs rw,size=65536k
11 1 8:1 /hosts /etc/hosts rw - ext4 /dev/sda rw
12 4 8:1 /log /dev/termination-log rw - ext4 /dev/sda rw
";
        // Root's files, as far as this user can tell.
        let roots = ["/dev", "/etc/hosts", "/sys/fs/cgroup"];
        let judge = |path: &Path| !roots.contains(&path.to_str().unwrap());
        let place = |text: &str| writable_place(&mounts::parse(text), judge);
        assert_eq!(place(good), None);
        for (line, path) in [
            ("1 0 0:1 / / rw - overlay overlay rw", "/"),
            ("1 0 8:1 /x /var/cache rw - ext4 /dev/sda rw", "/var/cache"),
            (
                "1 0 0:9 / /my\\040dir rw - tmpfs tmpfs rw,size=1k",
                "/my dir",
            ),
            ("1 0 0:9 / /cg rw - cgroup2 cgroup rw", "/cg"),
            // What covers a mount is what counts.
            ("1 0 0:9 / /sys rw - tmpfs tmpfs rw,size=1k", "/sys"),
        ] {
            assert_eq!(place(&format!("{good}{line}\n")), Some(PathBuf::from(path)));
        }
    }

    #[test]
    fn a_host_without_swap_is_known() {
        assert!(has_no_swap("MemTotal: 5 kB\nSwapTotal:             0 kB\n"));
        assert!(!has_no_swap("SwapFree: 0 kB\nSwapTotal:       10 kB\n"));
        assert!(!has_no_swap("MemTotal: 5 kB\n"));
    }

    #[test]
    fn a_place_is_judged_by_what_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        fs::write(&file, "").unwrap();
        assert!(is_writable(dir.path()) && is_writable(&file));
        let read_only = std::os::unix::fs::PermissionsExt::from_mode(0o400);
        fs::set_permissions(&file, read_only).unwrap();
        assert!(!is_writable(&file));
        assert!(!is_writable(Path::new("/dev/null")) && !is_writable(&dir.path().join("none")));
        // Not because of its own mode: something in it can still be open for everybody.
        assert!(is_writable(Path::new("/usr")) && !is_writable(Path::new("/dev")));
    }
}
