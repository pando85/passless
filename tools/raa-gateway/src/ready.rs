//! `/readyz`: whether agents can be sent to this gateway.
//!
//! The daemon answers, and the gateway has had the keys of every identity provider once: until then it
//! can check no access token of theirs. Not whether the providers or Vault answer now: their outage
//! would take every gateway out together, with the sessions that still work.
//!
//! The checks run in the background and a request only reads their result: anyone may ask, so asking
//! costs nothing and tells nothing but yes or no. The reasons go to the log.

use crate::oidc::Oidc;
use crate::server::ServeConfig;
use crate::token::TokenFile;

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use socket2::{Domain, SockAddr, Socket, Type};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::time::Instant;

const CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// How long after its last answer a silent daemon counts as dead. Longer than its longest browser
/// launch, during which it accepts no connection while its other sessions go on.
const DAEMON_SILENCE: Duration = Duration::from_secs(60);
/// How long the token file may take to read.
const TOKENS_TIMEOUT: Duration = Duration::from_secs(5);
/// Between attempts to connect to a daemon whose queue of connections is full.
const QUEUE_RETRY: Duration = Duration::from_secs(1);
/// `AdminRequest::Ping`. Any 1.x daemon knows it, and logs nothing.
const PING: &[u8] = br#"{"role":"admin","v":{"major":1,"minor":0},"seq":1,"action":"ping"}"#;

#[derive(Debug)]
pub struct Readiness(Mutex<State>);

#[derive(Debug)]
struct State {
    daemon: Result<(), String>,
    /// Whether there are static tokens, whose users need no identity provider.
    static_tokens: Result<bool, String>,
    /// What was last logged, if anything: a problem, or that there is none.
    logged: Option<Option<String>>,
}

impl State {
    /// Why the gateway is not ready.
    fn problem(&self, oidc: &Oidc) -> Option<String> {
        if let Err(e) = &self.daemon {
            return Some(format!("the passless daemon: {e}"));
        }
        match &self.static_tokens {
            Err(e) => Some(format!("the token file: {e}")),
            Ok(true) => None,
            Ok(false) => {
                let missing = oidc.without_keys();
                (!missing.is_empty()).then(|| {
                    format!(
                        "no keys yet of the identity providers: {}",
                        missing.join(", ")
                    )
                })
            }
        }
    }
}

impl Default for Readiness {
    fn default() -> Self {
        Self(Mutex::new(State {
            daemon: Err("not asked yet".to_string()),
            static_tokens: Err("not read yet".to_string()),
            logged: None,
        }))
    }
}

impl Readiness {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_ready(&self, oidc: &Oidc) -> bool {
        self.lock().problem(oidc).is_none()
    }

    /// Change the state, and log what that changes.
    fn update(&self, oidc: &Oidc, change: impl FnOnce(&mut State)) {
        let mut state = self.lock();
        change(&mut state);
        let problem = state.problem(oidc);
        if state.logged.as_ref() != Some(&problem) {
            match &problem {
                Some(problem) => log::warn!("not ready: {problem}"),
                None => log::info!("ready"),
            }
            state.logged = Some(problem);
        }
    }

    /// Keep the state current.
    pub async fn watch(&self, config: &ServeConfig) {
        let oidc = &config.oidc;
        tokio::join!(
            self.watch_daemon(oidc, &config.daemon_socket, CHECK_INTERVAL, DAEMON_SILENCE),
            self.watch_tokens(oidc, &config.tokens, CHECK_INTERVAL, TOKENS_TIMEOUT),
        );
    }

    /// Ask the daemon again and again, one question at a time: the next one waits for the answer.
    async fn watch_daemon(&self, oidc: &Oidc, path: &Path, interval: Duration, silence: Duration) {
        let mut answered = Instant::now();
        loop {
            let mut answer = std::pin::pin!(ask_daemon(path));
            let answer = match tokio::time::timeout_at(answered + silence, &mut answer).await {
                Ok(answer) => answer,
                Err(_) => {
                    self.update(oidc, |state| {
                        state.daemon = Err(format!("silent for {} s", silence.as_secs()));
                    });
                    answer.await
                }
            };
            if answer.is_ok() {
                answered = Instant::now();
            }
            self.update(oidc, |state| {
                state.daemon = answer.map_err(|e| format!("{}: {e}", path.display()));
            });
            tokio::time::sleep(interval).await;
        }
    }

    /// Read the token file again and again, also one at a time.
    async fn watch_tokens(&self, oidc: &Oidc, path: &Path, interval: Duration, limit: Duration) {
        loop {
            let file = path.to_path_buf();
            let mut read = tokio::task::spawn_blocking(move || TokenFile::load(&file));
            let read = match tokio::time::timeout(limit, &mut read).await {
                Ok(read) => read,
                Err(_) => {
                    self.update(oidc, |state| {
                        state.static_tokens = Err("reading it takes too long".to_string());
                    });
                    read.await
                }
            };
            self.update(oidc, |state| {
                state.static_tokens = match read {
                    Ok(Ok(file)) => Ok(!file.tokens.is_empty()),
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(e) => Err(e.to_string()),
                };
            });
            tokio::time::sleep(interval).await;
        }
    }
}

/// The daemon's administrative socket, where `passless agent-admin` looks for it.
pub fn daemon_socket() -> PathBuf {
    let base = match std::env::var_os("PASSLESS_AGENT_RUNTIME_DIR") {
        Some(base) => PathBuf::from(base),
        None => std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute())
            .unwrap_or_else(|| {
                // SAFETY: getuid(2) has no preconditions and cannot fail.
                PathBuf::from(format!("/tmp/passless-agent-{}", unsafe { libc::getuid() }))
            })
            .join("agent"),
    };
    base.join("admin/admin.sock")
}

/// Ask whether the daemon is there, and wait for as long as it takes. An error means that nobody listens.
/// Hanging up is an answer: that is how a daemon with many sessions refuses more connections, and
/// those sessions still work.
async fn ask_daemon(path: &Path) -> io::Result<()> {
    let address = SockAddr::unix(path)?;
    let socket = loop {
        let socket = Socket::new(Domain::UNIX, Type::SEQPACKET, None)?;
        socket.set_nonblocking(true)?;
        match socket.connect(&address) {
            // SAFETY: the socket owns its descriptor, and nothing closes or replaces it before the
            // `AsyncFd` is dropped.
            Ok(()) => break unsafe { AsyncFd::register(socket)? },
            // Its queue is full: it is busy.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                tokio::time::sleep(QUEUE_RETRY).await;
            }
            Err(e) => return Err(e),
        }
    };
    if socket.get_ref().send(PING).is_ok() {
        // The answer, or the end of the connection.
        let _ = socket
            .async_io(Interest::READABLE, |mut socket| socket.read(&mut [0; 1]))
            .await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::fs::OpenOptionsExt;

    use passless_core::agent::protocol::{AdminRequest, ProtocolVersion, RequestFrame};

    const TICK: Duration = Duration::from_millis(20);

    fn listen(path: &Path, backlog: i32) -> Socket {
        let socket = Socket::new(Domain::UNIX, Type::SEQPACKET, None).unwrap();
        socket.bind(&SockAddr::unix(path).unwrap()).unwrap();
        socket.listen(backlog).unwrap();
        socket.set_nonblocking(true).unwrap();
        socket
    }

    /// Ready, until the part under test says otherwise.
    fn readiness() -> Readiness {
        let readiness = Readiness::default();
        readiness.lock().daemon = Ok(());
        readiness.lock().static_tokens = Ok(false);
        readiness
    }

    async fn becomes(readiness: &Readiness, ready: bool) {
        let changed = async {
            while readiness.is_ready(&Oidc::default()) != ready {
                tokio::time::sleep(TICK).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), changed)
            .await
            .unwrap_or_else(|_| panic!("does not become {ready}"));
    }

    #[test]
    fn the_ping_is_a_request_the_daemon_knows() {
        let RequestFrame::Admin(frame) = serde_json::from_slice(PING).unwrap() else {
            panic!("not administrative");
        };
        assert_eq!(frame.action, AdminRequest::Ping);
        assert!(ProtocolVersion::negotiate(frame.v).is_ok());
    }

    #[tokio::test]
    async fn a_daemon_that_is_gone_is_noticed_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.sock");
        let error = ask_daemon(&path).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        // Killed: its socket file is still there.
        drop(listen(&path, 8));
        let error = ask_daemon(&path).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[tokio::test]
    async fn an_answer_and_a_hang_up_are_answers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.sock");
        let daemon = listen(&path, 8);
        for busy in [false, true] {
            let mut asked = std::pin::pin!(ask_daemon(&path));
            assert!(tokio::time::timeout(TICK, &mut asked).await.is_err());
            let (connection, _) = daemon.accept().unwrap();
            if !busy {
                let mut request = [0; 256];
                let n = (&connection).read(&mut request).unwrap();
                assert_eq!(&request[..n], PING);
                connection.send(b"{}").unwrap();
            }
            drop(connection);
            asked.await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_full_queue_is_not_a_dead_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.sock");
        let daemon = listen(&path, 0);
        let waiting = Socket::new(Domain::UNIX, Type::SEQPACKET, None).unwrap();
        waiting.connect(&SockAddr::unix(&path).unwrap()).unwrap();
        let mut asked = std::pin::pin!(ask_daemon(&path));
        assert!(tokio::time::timeout(TICK * 5, &mut asked).await.is_err());
        drop(daemon);
        assert!(asked.await.is_err());
    }

    /// As during a browser launch, when the daemon accepts nothing.
    #[tokio::test]
    async fn only_a_long_silence_of_the_daemon_counts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.sock");
        let daemon = listen(&path, 8);
        let readiness = readiness();
        let silence = Duration::from_secs(2);
        let oidc = Oidc::default();
        let test = async {
            tokio::time::sleep(silence / 4).await;
            assert!(readiness.is_ready(&oidc), "a short silence");
            becomes(&readiness, false).await;
            tokio::time::sleep(TICK * 10).await;
            // One question waited all the time, and its answer ends the silence.
            drop(daemon.accept().unwrap());
            assert!(daemon.accept().is_err(), "more than one question");
            becomes(&readiness, true).await;
            // Asked again, and gone meanwhile: no silence to wait for.
            drop(daemon);
            let gone = Instant::now();
            becomes(&readiness, false).await;
            assert!(gone.elapsed() < silence / 2);
        };
        tokio::select! {
            () = readiness.watch_daemon(&oidc, &path, TICK, silence) => {}
            () = test => {}
        }
    }

    #[tokio::test]
    async fn a_token_file_that_hangs_or_is_broken_is_not_ready() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.toml");
        let readiness = readiness();
        let oidc = Oidc::default();
        let test = async {
            std::fs::write(&path, "broken").unwrap();
            becomes(&readiness, false).await;
            std::fs::remove_file(&path).unwrap();
            becomes(&readiness, true).await;
            // Opening a pipe that nobody writes to hangs.
            let pipe = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
            // SAFETY: `pipe` is a valid C string for the whole call.
            assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
            becomes(&readiness, false).await;
            let writer = std::fs::File::options()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&path)
                .unwrap();
            std::fs::remove_file(&path).unwrap();
            drop(writer);
            becomes(&readiness, true).await;
        };
        tokio::select! {
            () = readiness.watch_tokens(&oidc, &path, TICK, TICK * 5) => {}
            () = test => {}
        }
    }
}
