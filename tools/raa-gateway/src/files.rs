//! The limit on the files that a process may have open (`ulimit -n`).
//!
//! The usual one, 1024, is for programs that use `select(2)`, and some go through all numbers up to it. The
//! gateway does neither: it takes what it may have, and starts other programs with the limit it had.

use std::io;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::OnceLock;

/// The limit the gateway was started with, if it has raised it.
static STARTED_WITH: OnceLock<libc::rlimit> = OnceLock::new();

fn limit() -> io::Result<libc::rlimit> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit(2) writes the valid struct it is given.
    match unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } {
        0 => Ok(limit),
        _ => Err(io::Error::last_os_error()),
    }
}

fn set_limit(limit: &libc::rlimit) -> io::Result<()> {
    // SAFETY: setrlimit(2) reads the valid struct it is given.
    match unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, limit) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Raise the soft limit of this process to the hard one.
pub fn raise_limit() -> io::Result<()> {
    let old = limit()?;
    if old.rlim_cur < old.rlim_max {
        set_limit(&libc::rlimit {
            rlim_cur: old.rlim_max,
            ..old
        })?;
        let _ = STARTED_WITH.set(old);
    }
    Ok(())
}

/// Start `command` with the limit that this process was started with. Every program needs it.
pub fn restore_limit(command: &mut Command) {
    if let Some(old) = STARTED_WITH.get() {
        // SAFETY: setrlimit(2) is async-signal-safe, and nothing is allocated.
        unsafe { command.pre_exec(move || set_limit(old)) };
    }
}

/// How many files this process may have open.
pub fn open_files() -> u64 {
    // Else what Linux gives a process by default.
    limit().map_or(1024, |limit| limit.rlim_cur)
}
