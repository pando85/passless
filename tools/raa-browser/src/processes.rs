//! The processes of the slot: end all of them, whatever they did to get away.

use std::fs;
use std::io;
use std::time::{Duration, Instant};

/// How long processes may take to be gone after SIGKILL.
const GONE_WITHIN: Duration = Duration::from_secs(10);

/// A child that ended, and how: its exit code or the signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended {
    pub pid: i32,
    pub code: Option<i32>,
    pub signal: Option<i32>,
}

/// Take the children that ended. The launcher is PID 1, so these are also the orphans of others.
pub fn reap() -> Vec<Ended> {
    let mut ended = Vec::new();
    loop {
        let mut status = 0;
        // SAFETY: a plain call with a valid pointer.
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid <= 0 {
            return ended;
        }
        ended.push(Ended {
            pid,
            code: libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status)),
            signal: libc::WIFSIGNALED(status).then(|| libc::WTERMSIG(status)),
        });
    }
}

/// Kill every process of this user but the launcher and `keep`, and wait until they are gone. What
/// ended meanwhile goes to `ended`.
///
/// Only for PID 1 of a container: outside of one it would end all that its user runs.
pub fn kill_all(keep: Option<i32>, ended: &mut Vec<Ended>) -> Result<(), String> {
    assert_eq!(std::process::id(), 1, "only PID 1 may kill everything");
    let deadline = Instant::now() + GONE_WITHIN;
    loop {
        match keep {
            // One call for all of them: a process that forks all the time cannot get past it.
            // SAFETY: plain signals; this is PID 1 of its namespace.
            None => unsafe {
                libc::kill(-1, libc::SIGKILL);
            },
            Some(_) => {
                for pid in others(keep).map_err(|e| e.to_string())? {
                    // SAFETY: as above.
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                }
            }
        }
        ended.extend(reap());
        let left = others(keep).map_err(|e| format!("cannot read /proc: {e}"))?;
        if left.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("{} processes do not end", left.len()));
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// The processes of this user, without the launcher, `keep` and those that only wait to be reaped.
fn others(keep: Option<i32>) -> io::Result<Vec<i32>> {
    // SAFETY: a plain getter.
    let own = unsafe { libc::getuid() };
    let mut pids = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let Some(pid) = entry?.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        if pid == 1 || Some(pid) == keep {
            continue;
        }
        // One that cannot be read has just ended.
        if fs::read_to_string(format!("/proc/{pid}/status")).is_ok_and(|s| is_alive(&s, own)) {
            pids.push(pid);
        }
    }
    Ok(pids)
}

/// Whether `/proc/<pid>/status` is that of a live process of `uid`. Users from outside the container
/// (`docker exec` as root) are none of the slot's.
fn is_alive(status: &str, uid: u32) -> bool {
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|value| value.split_whitespace().next())
    };
    if field("Uid:") != Some(uid.to_string().as_str()) {
        return false;
    }
    // A zombie with other threads is a program whose first thread ended while it goes on.
    field("State:") != Some("Z") || field("Threads:").is_some_and(|threads| threads != "1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_is_alive_until_its_last_thread_ended() {
        let status = |state: &str, uid: u32, threads: u32| {
            format!(
                "Name:\tx\nState:\t{state} (x)\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nThreads:\t{threads}\n"
            )
        };
        assert!(is_alive(&status("S", 7, 1), 7));
        assert!(is_alive(&status("D", 7, 3), 7));
        assert!(!is_alive(&status("Z", 7, 1), 7));
        assert!(is_alive(&status("Z", 7, 2), 7));
        assert!(!is_alive(&status("S", 0, 1), 7));
        assert!(!is_alive("", 7));
    }
}
