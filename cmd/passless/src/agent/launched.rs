//! The browsers that run, so that a daemon that stops can end them whatever holds the browser manager.
//!
//! A browser that hangs ignores SIGTERM, which is also what the kernel sends it when the daemon dies: it
//! would go on, signed in. Nothing here logs or waits for a lock that is held for long, as the stop
//! limit relies on it.

use super::browser::{
    ProcessIdentity, kill_descendants, read_process_identity, reverify_identity,
    signal_process_group,
};

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How long browsers have to end by themselves when the daemon stops.
pub const STOP_GRACE: Duration = Duration::from_secs(2);
const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// The browsers of this process.
pub static LAUNCHED: Launched = Launched::new();

pub struct Launched(Mutex<State>);

struct State {
    stopping: bool,
    /// The leaders of their process groups. Those that ended are forgotten at the next launch.
    browsers: Vec<ProcessIdentity>,
}

impl Launched {
    const fn new() -> Self {
        Self(Mutex::new(State {
            stopping: false,
            browsers: Vec::new(),
        }))
    }

    /// The list of a browser manager of its own, whose browsers another test must not end.
    #[cfg(test)]
    pub fn for_test() -> &'static Self {
        Box::leak(Box::new(Self::new()))
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Record a browser as soon as it is started. After [`Self::end_all`] it is killed at once, which
    /// fails its launch.
    pub fn add(&self, pid: u32) {
        let Some(browser) = read_process_identity(pid) else {
            return;
        };
        let mut state = self.lock();
        if state.stopping {
            kill(&browser);
        }
        state.browsers.retain(is_running);
        state.browsers.push(browser);
    }

    /// End all browsers at the same time: SIGTERM, and SIGKILL to those that are left after `grace`.
    /// The browser manager still has to reap them.
    pub fn end_all(&self, grace: Duration) {
        let mut browsers = {
            let mut state = self.lock();
            state.stopping = true;
            state.browsers.clone()
        };
        browsers.retain(is_running);
        if !grace.is_zero() {
            let deadline = Instant::now() + grace;
            for browser in &browsers {
                signal_process_group(browser.pid, libc::SIGTERM);
            }
            while Instant::now() < deadline && browsers.iter().any(is_running) {
                std::thread::sleep(POLL_INTERVAL);
            }
            browsers.retain(is_running);
        }
        browsers.iter().for_each(kill);
    }
}

fn kill(browser: &ProcessIdentity) {
    // Its descendants in other groups first: they are not found any more once it is dead.
    kill_descendants(browser.pid, libc::SIGKILL);
    signal_process_group(browser.pid, libc::SIGKILL);
}

/// Whether a process of the browser's group is there, and not only waits to be reaped. The leader can
/// be a script that ends before the browser it started.
fn is_running(browser: &ProcessIdentity) -> bool {
    match state_and_group(browser.pid) {
        // Its PID is another process's by now, so its group is empty.
        Some(_) if !reverify_identity(browser.pid, browser) => false,
        Some((state, _)) if is_alive(state) => true,
        _ => std::fs::read_dir("/proc")
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| state_and_group(entry.file_name().to_str()?.parse().ok()?))
            .any(|(state, group)| group == browser.pid && is_alive(state)),
    }
}

fn is_alive(state: char) -> bool {
    !matches!(state, 'Z' | 'X')
}

fn state_and_group(pid: u32) -> Option<(char, u32)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let mut fields = stat.rsplit_once(')')?.1.split_whitespace();
    let state = fields.next()?.chars().next()?;
    Some((state, fields.nth(1)?.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::{BufRead, BufReader};
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::{Child, Command, Stdio};

    /// A process group whose leader runs `script`, once that has printed a line.
    fn start(script: &str) -> Child {
        let mut child = Command::new("sh")
            .args(["-c", script])
            .process_group(0)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        child
    }

    const HANGS: &str = "trap '' TERM; echo; while :; do sleep 0.1; done";

    #[test]
    fn browsers_that_hang_are_killed_together_after_one_grace() {
        let launched = Launched::new();
        let mut hanging: Vec<Child> = (0..4).map(|_| start(HANGS)).collect();
        let mut quick = start("echo; exec sleep 60");
        for child in hanging.iter().chain([&quick]) {
            launched.add(child.id());
        }
        let grace = Duration::from_millis(500);
        let started = Instant::now();
        launched.end_all(grace);
        assert!(started.elapsed() >= grace);
        assert!(started.elapsed() < grace * 3, "{:?}", started.elapsed());
        assert_eq!(quick.wait().unwrap().signal(), Some(libc::SIGTERM));
        for child in &mut hanging {
            assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
        }
    }

    #[test]
    fn a_browser_that_outlives_the_script_that_started_it_is_killed() {
        let launched = Launched::new();
        let mut script = start(&format!("({HANGS}) & wait"));
        let browser = read_process_identity(script.id()).unwrap();
        launched.add(script.id());
        launched.end_all(Duration::from_millis(500));
        assert_eq!(script.wait().unwrap().signal(), Some(libc::SIGTERM));
        let deadline = Instant::now() + Duration::from_secs(5);
        while is_running(&browser) {
            assert!(Instant::now() < deadline, "the browser runs");
            std::thread::sleep(POLL_INTERVAL);
        }
    }

    #[test]
    fn nobody_waits_for_browsers_that_end() {
        let launched = Launched::new();
        let mut child = start("echo; exec sleep 60");
        launched.add(child.id());
        let started = Instant::now();
        // It is not reaped meanwhile.
        launched.end_all(Duration::from_secs(20));
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGTERM));
    }

    #[test]
    fn a_browser_that_starts_while_the_daemon_stops_is_killed() {
        let launched = Launched::new();
        launched.end_all(Duration::ZERO);
        let mut child = start(HANGS);
        launched.add(child.id());
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
    }
}
