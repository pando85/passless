//! Take the files of the slot away from a process of it, with the kernel's Landlock. It needs no privilege and no
//! mount, which a slot's container does not allow.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::ptr;

const VERSION: libc::c_uint = 1;
const RULE_PATH_BENEATH: libc::c_int = 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
/// To move or link a file to another directory. Landlock refuses that to everybody whom it restricts at all, unless
/// a rule allows it.
const REFER: u64 = 1 << 13;
/// The first version that has `REFER`, from Linux 5.19 on.
const WITH_REFER: i64 = 2;

/// `struct landlock_ruleset_attr` of the first version, which newer kernels take too.
#[repr(C)]
struct Ruleset {
    handled_access_fs: u64,
}

/// `struct landlock_path_beneath_attr`
#[repr(C, packed)]
struct PathBeneath {
    allowed_access: u64,
    parent_fd: libc::c_int,
}

/// The version of Landlock that this kernel has. `None`: it has none, or the container's seccomp profile
/// refuses it.
fn version() -> io::Result<Option<i64>> {
    // SAFETY: with this flag the call only returns a number.
    let version = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            ptr::null::<Ruleset>(),
            0usize,
            VERSION,
        )
    };
    if version > 0 {
        return Ok(Some(version));
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EPERM) => Ok(None),
        _ => Err(error),
    }
}

/// Whether the proxy can give up its files.
pub fn is_available() -> bool {
    matches!(version(), Ok(Some(_)))
}

/// The version of Landlock that hides processes from the sessions of this slot. `None`: nothing does.
pub fn active() -> Option<u32> {
    for_sessions(version().ok().flatten())
}

/// With the first version no program could move a file to another directory, and working programs come first.
fn for_sessions(version: Option<i64>) -> Option<u32> {
    let version = version.filter(|version| *version >= WITH_REFER)?;
    version.try_into().ok()
}

/// From now on this thread and what it starts open nothing but files below `paths`, and only to read. What is open
/// stays open. Does nothing if there is no Landlock.
pub fn read_only_below(paths: &[&str]) -> io::Result<()> {
    let Some(version) = version()? else {
        return Ok(());
    };
    // Every kind of access to files that this kernel knows.
    let kinds = match version {
        1 => 13,
        2 => 14,
        3 | 4 => 15,
        _ => 16,
    };
    let rules = paths.iter().map(|path| (path.into(), READ_FILE | READ_DIR));
    restrict((1 << kinds) - 1, rules.collect()).map(drop)
}

/// What a program may read of `/proc` beside its own directory: nothing there is about a process.
const GENERAL: [&str; 9] = [
    "cpuinfo",
    "filesystems",
    "loadavg",
    "meminfo",
    "stat",
    "sys",
    "uptime",
    "version",
    "vmstat",
];

/// From now on this process and what it starts read no file about another process: `/proc` names those outside of
/// its PID namespace too, and `/proc/PID/net` has the connections of their network. What it starts cannot read
/// about itself either. Chromium's sandbox lists directories there, which goes on. Does nothing if there is no
/// Landlock for sessions.
///
/// Somebody has to keep what this returns open for as long as the program runs. A rule belongs to an inode, and the
/// kernel makes a new one for an entry of `/proc` that it had dropped from its cache: without a rule, so the program
/// could not read it any more.
pub fn hide_processes() -> io::Result<Vec<OwnedFd>> {
    if for_sessions(version()?).is_none() {
        return Ok(Vec::new());
    }
    // Landlock only knows what is allowed.
    let mut rules = Vec::new();
    for entry in std::fs::read_dir("/")? {
        let path = entry?.path();
        if path != Path::new("/proc") {
            rules.push((path, READ_FILE | REFER));
        }
    }
    let proc = Path::new("/proc");
    let names = GENERAL.iter().chain(&["self"]);
    rules.extend(names.map(|name| (proc.join(name), READ_FILE)));
    restrict(READ_FILE | REFER, rules)
}

/// Refuse the kinds of access in `handled`, but those of each rule below its path. Returns the paths that exist, open.
fn restrict(handled: u64, paths: Vec<(PathBuf, u64)>) -> io::Result<Vec<OwnedFd>> {
    let rules = Ruleset {
        handled_access_fs: handled,
    };
    let check = |result: i64| match result {
        0.. => Ok(result),
        _ => Err(io::Error::last_os_error()),
    };
    // SAFETY: plain calls with valid pointers; the descriptor is new.
    let rules = unsafe {
        let fd = check(libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &raw const rules,
            size_of::<Ruleset>(),
            0,
        ))?;
        OwnedFd::from_raw_fd(fd as i32)
    };
    let mut open = Vec::new();
    for (path, allowed) in paths {
        let entry = match File::options()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(path)
        {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            result => result?,
        };
        // The kernel takes no rule about directories for a file.
        let files_only = !entry.metadata()?.is_dir();
        let rule = PathBeneath {
            allowed_access: if files_only {
                allowed & READ_FILE
            } else {
                allowed
            },
            parent_fd: entry.as_raw_fd(),
        };
        // SAFETY: a plain call with a valid pointer.
        check(unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                rules.as_raw_fd(),
                RULE_PATH_BENEATH,
                &raw const rule,
                0,
            )
        })?;
        open.push(entry.into());
    }
    // SAFETY: plain calls.
    unsafe {
        check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0).into())?;
        check(libc::syscall(
            libc::SYS_landlock_restrict_self,
            rules.as_raw_fd(),
            0,
        ))?;
    }
    Ok(open)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_need_a_landlock_that_lets_them_move_files() {
        let versions = [None, Some(1), Some(2), Some(7)];
        assert_eq!(versions.map(for_sessions), [None, None, Some(2), Some(7)]);
    }
}
