//! Take the files of the slot away from a process of it, with the kernel's Landlock. It needs no privilege and no
//! mount, which a slot's container does not allow.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::ptr;

const VERSION: libc::c_uint = 1;
const RULE_PATH_BENEATH: libc::c_int = 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;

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

pub fn is_available() -> bool {
    matches!(version(), Ok(Some(_)))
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
    let rules = Ruleset {
        handled_access_fs: (1 << kinds) - 1,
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
    for path in paths {
        let dir = match File::options()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(path)
        {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            result => result?,
        };
        let rule = PathBeneath {
            allowed_access: READ_FILE | READ_DIR,
            parent_fd: dir.as_raw_fd(),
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
    Ok(())
}
