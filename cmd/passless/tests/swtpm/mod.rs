//! A software TPM for a test. It ends with the test, also when the test fails or is killed: a shell waits
//! at a pipe that only the test holds open, and kills swtpm when the pipe is closed. `PR_SET_PDEATHSIG`
//! would not do: the kernel clears it when AppArmor has a profile for swtpm, as on Ubuntu.

use std::io::Write;
use std::net::TcpListener;
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;

const START_LIMIT: Duration = Duration::from_secs(20);
const PORT_TRIES: usize = 5;

/// The shell becomes swtpm, so the child's PID is that of swtpm. The part that waits is started before. It
/// does nothing when it reads a line: then swtpm has ended, and another process can have its PID.
const START: &str = r#"
exec 3<&0 </dev/null
{ read -r _ <&3 || kill -KILL $$; } >/dev/null 2>&1 &
exec swtpm "$@" 3<&-
"#;

pub struct Swtpm {
    process: Process,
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
            let mut process = Process::spawn(&state, port, args);
            if process.is_ready(&state) {
                return Self {
                    process,
                    port,
                    _state: state,
                };
            }
        }
        panic!("swtpm did not start; its errors are above");
    }

    #[allow(dead_code)] // only one test needs it
    pub fn pid(&self) -> u32 {
        self.process.child.id()
    }

    pub fn tcti(&self) -> String {
        format!("swtpm:host=127.0.0.1,port={}", self.port)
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

struct Process {
    child: Child,
    /// The end of the pipe that the test holds open.
    pipe: ChildStdin,
}

impl Process {
    fn spawn(state: &TempDir, port: u16, args: &[&str]) -> Self {
        let state = state.path().display();
        let mut child = Command::new("sh")
            .args(["-c", START, "swtpm"])
            .args(["socket", "--tpm2", "--tpmstate", &format!("dir={state}")])
            .args(["--ctrl", &format!("type=tcp,port={}", port + 1)])
            .args(["--server", &format!("type=tcp,port={port}")])
            .args(["--flags", "not-need-init,startup-clear"])
            .args(["--pid", &format!("file={state}/swtpm.pid")])
            .args(args)
            .stdin(Stdio::piped())
            // A signal to the tests, such as Ctrl-C, must not end the part that waits.
            .process_group(0)
            .spawn()
            .expect("spawn swtpm");
        let pipe = child.stdin.take().expect("the pipe");
        Self { child, pipe }
    }

    /// swtpm writes its PID when it listens on both ports, so what answers there is this swtpm and
    /// not one of another test.
    fn is_ready(&mut self, state: &TempDir) -> bool {
        let started = Instant::now();
        while self.child.try_wait().expect("wait for swtpm").is_none() {
            let pid = std::fs::read_to_string(state.path().join("swtpm.pid")).unwrap_or_default();
            if pid.trim() == self.child.id().to_string() {
                return true;
            }
            assert!(
                started.elapsed() < START_LIMIT,
                "swtpm does not listen after {START_LIMIT:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        // SIGKILL: swtpm 0.10 sometimes survives a SIGTERM that comes when a connection has just
        // been closed, and then uses a whole CPU.
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = self.pipe.write_all(b"\n");
    }
}
