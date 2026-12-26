//! A browser whose process stands still, and the others that go on.

use super::session_end::{in_own_process, own_process, sleeping_session, start_runtime};
use super::*;

use std::process::{Child, Stdio};
use std::sync::mpsc;

/// More than a pipe takes.
const REQUESTS: usize = 20;
const TIMEOUT_MS: u32 = 200;
/// Far above what an answer takes, and below what a test may wait for.
const LIMIT: Duration = Duration::from_secs(20);

/// A session of `profile` with a browser that sends back what it gets.
struct Echoing {
    session: PrincipalSessionId,
    browser: Child,
}

impl Echoing {
    fn start(runtime: &AgentRuntime, profile: &ProfileId, config: &BrowserConfig) -> Self {
        let managed = sleeping_session(profile);
        let session = managed.session_id.clone();
        let (lease_id, commands, answers) = {
            let mut manager = runtime.manager();
            let lease = manager.launch(config, profile.clone()).unwrap();
            let (commands, answers) = manager.set_silent_cdp(&lease);
            manager.expect_the_extension(&lease);
            (lease, commands, answers)
        };
        let browser = std::process::Command::new("cat")
            .stdin(commands)
            .stdout(answers)
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let active = ActiveBrowserLease {
            lease_id,
            session_id: session.clone(),
            ended: None,
        };
        let profile_runtime = runtime.profiles.get(profile).unwrap();
        let browsers = &profile_runtime.active_browser;
        browsers.lock().unwrap().insert(session.clone(), active);
        let slot = &profile_runtime.sessions;
        slot.lock().unwrap().push(managed);
        Self { session, browser }
    }

    fn signal(&self, signal: libc::c_int) {
        // SAFETY: a plain system call, and the child is not reaped yet.
        assert_eq!(
            unsafe { libc::kill(self.browser.id() as libc::pid_t, signal) },
            0
        );
    }
}

impl Drop for Echoing {
    fn drop(&mut self) {
        let _ = self.browser.kill();
        let _ = self.browser.wait();
    }
}

fn control(
    runtime: &AgentRuntime,
    profile: &ProfileId,
    session: &PrincipalSessionId,
) -> Result<PrincipalResponse, ProtocolError> {
    let request = serde_json::json!({
        "id": 1,
        "method": "Runtime.evaluate",
        "params": {"expression": "x".repeat(7000)},
    })
    .to_string();
    let profile_runtime = &runtime.profiles.get(profile).unwrap();
    runtime.handle_browser_control(
        profile,
        session,
        None,
        &request,
        TIMEOUT_MS,
        profile_runtime,
    )
}

/// `what`, unless it takes longer than [`LIMIT`].
fn in_time<T: Send + 'static>(what: &str, work: impl FnOnce() -> T + Send + 'static) -> T {
    let (done, result) = mpsc::channel();
    std::thread::spawn(move || done.send(work()));
    result
        .recv_timeout(LIMIT)
        .unwrap_or_else(|e| panic!("{what}: {e}"))
}

#[test]
fn a_stopped_browser_holds_up_neither_another_session_nor_the_end() {
    const NAME: &str = "agent::runtime::tests::stopped_browser::a_stopped_browser_holds_up_neither_another_session_nor_the_end";
    let Some((_, dir)) = own_process() else {
        in_own_process(NAME, "stopped").unwrap_or_else(|output| panic!("{output}"));
        return;
    };
    let (runtime, _) = start_runtime(&dir);
    *runtime.manager() = BrowserProcessManager::with_spawner(
        Arc::new(SystemClock),
        Arc::new(super::super::super::browser::DirectExecSpawner),
    );
    let profile = ProfileId::new("one").unwrap();
    let config = sleeping_browser(&dir);
    let stopped = Echoing::start(&runtime, &profile, &config);
    let other = Echoing::start(&runtime, &profile, &config);
    let ask = |what: &str, session: &PrincipalSessionId, times: usize| {
        let (runtime, profile, session) = (runtime.clone(), profile.clone(), session.clone());
        in_time(what, move || {
            (0..times)
                .map(|_| control(&runtime, &profile, &session))
                .collect::<Vec<_>>()
        })
    };
    for session in [&stopped.session, &other.session] {
        ask("a browser that runs", session, 1).remove(0).unwrap();
    }

    stopped.signal(libc::SIGSTOP);
    let busy = {
        let (runtime, profile, session) =
            (runtime.clone(), profile.clone(), stopped.session.clone());
        std::thread::spawn(move || {
            for _ in 0..REQUESTS {
                control(&runtime, &profile, &session).unwrap_err();
            }
        })
    };
    let started = Instant::now();
    while !busy.is_finished() {
        ask("the other session", &other.session, 1)
            .remove(0)
            .unwrap();
        assert!(started.elapsed() < LIMIT, "the requests to it do not end");
        std::thread::sleep(Duration::from_millis(20));
    }
    busy.join().unwrap();

    // It gets the requests that waited, each of them whole.
    stopped.signal(libc::SIGCONT);
    let started = Instant::now();
    while ask("the browser goes on", &stopped.session, 1)[0].is_err() {
        assert!(started.elapsed() < LIMIT, "its browser is lost");
    }

    stopped.signal(libc::SIGSTOP);
    ask("a stopped browser", &stopped.session, REQUESTS);
    in_time("the end", move || runtime.shutdown());
}
