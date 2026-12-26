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

/// Kill every process of this user but the launcher, and wait until they are gone. What ended meanwhile
/// goes to `ended`.
///
/// Only for PID 1 of a container: outside of one it would end all that its user runs.
pub fn kill_all(ended: &mut Vec<Ended>) -> Result<(), String> {
    assert_eq!(std::process::id(), 1, "only PID 1 may kill everything");
    until_gone(ended, |left| {
        // One call for all of them: a process that forks all the time cannot get past it.
        // SAFETY: a plain signal; this is PID 1 of its namespace.
        unsafe { libc::kill(-1, libc::SIGKILL) };
        left.retain(|process| process.is_alive);
    })
}

/// Kill the children of the launcher but those in `keep`, and wait until they are gone. Each program is in a
/// PID namespace whose first process is such a child, and which the kernel ends with it: nothing that
/// the program started is left either.
pub fn kill_children_but(keep: &[Option<i32>], ended: &mut Vec<Ended>) -> Result<(), String> {
    until_gone(ended, |left| {
        left.retain(|process| process.is_child && !keep.contains(&Some(process.pid)));
        for process in left {
            // SAFETY: a plain signal to a child that is not reaped yet, so its PID is still its own.
            unsafe { libc::kill(process.pid, libc::SIGKILL) };
        }
    })
}

/// Repeat `kill`, which gets all processes and leaves in the list those that have to go, until there are
/// none. It never waits for a process: they have until the deadline.
fn until_gone(ended: &mut Vec<Ended>, kill: impl Fn(&mut Vec<Process>)) -> Result<(), String> {
    let deadline = Instant::now() + GONE_WITHIN;
    let list = || processes().map_err(|e| format!("cannot read /proc: {e}"));
    // Once before the first look: a list made while processes fork can miss one.
    kill(&mut list()?);
    loop {
        ended.extend(reap());
        let mut left = list()?;
        kill(&mut left);
        if left.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("{} processes do not end", left.len()));
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

struct Process {
    pid: i32,
    is_child: bool,
    is_alive: bool,
}

/// The processes of this user, without the launcher.
fn processes() -> io::Result<Vec<Process>> {
    // SAFETY: a plain getter.
    let own = unsafe { libc::getuid() };
    let mut processes = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let Some(pid) = entry?.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        // One that cannot be read has just ended.
        if pid != 1
            && let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status"))
        {
            processes.extend(process(pid, &status, own));
        }
    }
    Ok(processes)
}

/// A process of `uid` by its `/proc/<pid>/status`. Users from outside the container (`docker exec` as
/// root) are none of the slot's.
fn process(pid: i32, status: &str, uid: u32) -> Option<Process> {
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|value| value.split_whitespace().next())
    };
    (field("Uid:") == Some(uid.to_string().as_str())).then(|| Process {
        pid,
        is_child: field("PPid:") == Some("1"),
        // A zombie only waits to be reaped, unless it has other threads: then it is a program whose first
        // thread ended while it goes on.
        is_alive: field("State:") != Some("Z")
            || field("Threads:").is_some_and(|threads| threads != "1"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_is_known_by_its_status() {
        let read = |state: &str, uid: u32, parent: u32, threads: u32| {
            let status = format!(
                "Name:\tx\nState:\t{state} (x)\nPPid:\t{parent}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n\
                 Threads:\t{threads}\n"
            );
            process(5, &status, 7).map(|p| (p.is_child, p.is_alive))
        };
        assert_eq!(read("S", 7, 1, 1), Some((true, true)));
        assert_eq!(read("D", 7, 12, 3), Some((false, true)));
        assert_eq!(read("Z", 7, 1, 1), Some((true, false)));
        // Alive until its last thread ended.
        assert_eq!(read("Z", 7, 1, 2), Some((true, true)));
        assert_eq!(read("S", 0, 1, 1), None);
        assert!(process(5, "", 7).is_none());
    }
}
