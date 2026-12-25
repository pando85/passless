//! A software TPM for a test. It ends with the test, also when the test fails or is killed. The kernel
//! ends it with the thread that started it, so start it in the thread of the test.

use std::io;
use std::net::TcpListener;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use tempfile::TempDir;

const START_LIMIT: Duration = Duration::from_secs(20);
const PORT_TRIES: usize = 5;

pub struct Swtpm {
    process: Child,
    pub port: u16,
    _state: TempDir,
}

impl Swtpm {
    pub fn new() -> Self {
        Self::start(tempfile::tempdir().expect("create temp dir"), &[])
    }

    /// Start it with the state in `state`, on free ports.
    pub fn start(state: TempDir, args: &[&str]) -> Self {
        // Another program can take a free port before swtpm does. Then swtpm ends.
        for _ in 0..PORT_TRIES {
            let port = free_port();
            let mut process = spawn(&state, port, args);
            if is_ready(&mut process, &state) {
                return Self {
                    process,
                    port,
                    _state: state,
                };
            }
        }
        panic!("swtpm did not start; its errors are above");
    }

    pub fn tcti(&self) -> String {
        format!("swtpm:host=127.0.0.1,port={}", self.port)
    }
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        // SIGKILL: swtpm 0.10 sometimes survives a SIGTERM that comes when a connection has just
        // been closed, and then uses a whole CPU.
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// The TCTI of swtpm expects the control channel on the port after it.
fn free_port() -> u16 {
    let bind = |port: u16| TcpListener::bind(("127.0.0.1", port));
    loop {
        let server = bind(0).expect("find a free port");
        let port = server.local_addr().expect("read the port").port();
        if port.checked_add(1).is_some_and(|next| bind(next).is_ok()) {
            return port;
        }
    }
}

fn spawn(state: &TempDir, port: u16, args: &[&str]) -> Child {
    let parent = std::process::id();
    let state = state.path().display();
    let mut command = Command::new("swtpm");
    command
        .args(["socket", "--tpm2", "--tpmstate", &format!("dir={state}")])
        .args(["--ctrl", &format!("type=tcp,port={}", port + 1)])
        .args(["--server", &format!("type=tcp,port={port}")])
        .args(["--flags", "not-need-init,startup-clear"])
        .args(["--pid", &format!("file={state}/swtpm.pid")])
        .args(args);
    // SAFETY: the closure only calls the async-signal-safe `prctl` and `getppid`.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                return Err(io::Error::last_os_error());
            }
            // The parent ended before the call above.
            if libc::getppid() as u32 != parent {
                return Err(io::ErrorKind::NotConnected.into());
            }
            Ok(())
        });
    }
    command.spawn().expect("spawn swtpm")
}

/// swtpm writes its PID when it listens on both ports, so what answers there is this swtpm and not
/// one of another test.
fn is_ready(process: &mut Child, state: &TempDir) -> bool {
    let started = Instant::now();
    while process.try_wait().expect("wait for swtpm").is_none() {
        let pid = std::fs::read_to_string(state.path().join("swtpm.pid")).unwrap_or_default();
        if pid.trim() == process.id().to_string() {
            return true;
        }
        if started.elapsed() > START_LIMIT {
            let _ = process.kill();
            let _ = process.wait();
            panic!("swtpm does not listen after {START_LIMIT:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}
