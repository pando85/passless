//! `/readyz`: whether agents can be sent to this gateway.
//!
//! The daemon answers, and the gateway has had the keys of an identity provider once: until then it can
//! check no access token. One is enough, or a provider that is down would keep out the users of all
//! others; the log names those that are missing. Not whether the providers or Vault answer now: their
//! outage would take every gateway out together, with the sessions that still work.
//!
//! At its start, a gateway with peers also waits until it has reached them, but not for long
//! ([`crate::peer::forward::Others::reach`]). What becomes of them later does not count.
//!
//! The checks run in the background and a request only reads their result: anyone may ask, so asking
//! costs nothing and tells nothing but yes or no. The reasons go to the log.

use crate::oidc::Oidc;
use crate::server::ServeConfig;
use crate::token::TokenFile;

use std::collections::BTreeSet;
use std::future::Future;
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use socket2::{Domain, SockAddr, Socket, Type};
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;
use tokio::time::Instant;

const CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// How long after its last answer a silent daemon counts as dead. Long, as the sessions it has may go
/// on meanwhile.
const DAEMON_SILENCE: Duration = Duration::from_secs(90);
/// How long the token file may take to read.
const TOKENS_TIMEOUT: Duration = Duration::from_secs(5);
/// Between attempts to connect to a daemon whose queue of connections is full.
const QUEUE_RETRY: Duration = Duration::from_secs(1);
/// `AdminRequest::Ping`. Any 1.x daemon knows it, and logs nothing. A test of passless-core
/// (`the_ping_of_raa_gateway_is_valid`) has a copy.
const PING: &[u8] = br#"{"role":"admin","v":{"major":1,"minor":0},"seq":1,"action":"ping"}"#;

#[derive(Debug, Default)]
pub struct Readiness(Mutex<State>);

#[derive(Debug, Default)]
struct State {
    /// `None` until the first check has ended; the same below.
    daemon: Option<Result<(), String>>,
    /// Whether there are static tokens, whose users need no identity provider.
    static_tokens: Option<Result<bool, String>>,
    /// Whether the gateway has just started and still tries to reach its peers.
    reaches_peers: bool,
    /// What was last logged, if anything: a problem, or that there is none.
    logged: Option<Option<String>>,
    /// The providers that were logged as missing while the gateway was ready.
    missing: BTreeSet<String>,
}

impl State {
    /// Why the gateway is not ready.
    fn problem(&self, oidc: &Oidc) -> Option<String> {
        let (Some(daemon), Some(static_tokens)) = (&self.daemon, &self.static_tokens) else {
            return Some("not checked yet".to_string());
        };
        if let Err(e) = daemon {
            return Some(format!("the passless daemon: {e}"));
        }
        let problem = match static_tokens {
            Ok(true) => None,
            Err(e) if oidc.is_empty() => Some(format!("the token file: {e}")),
            // The users of the identity providers do not need the file.
            Ok(false) | Err(_) if oidc.is_empty() || oidc.has_keys() => None,
            Ok(false) | Err(_) => Some(format!(
                "no keys yet of the identity providers: {}",
                oidc.without_keys().join(", ")
            )),
        };
        let reaching = || "the other gateways are not reached yet".to_string();
        problem.or_else(|| self.reaches_peers.then(reaching))
    }

    /// The providers without which the gateway is ready, each of them once.
    fn newly_missing(&mut self, oidc: &Oidc) -> Vec<String> {
        if self.problem(oidc).is_some() {
            return Vec::new();
        }
        let failing = oidc.failing().into_iter().map(str::to_string);
        failing
            .filter(|name| self.missing.insert(name.clone()))
            .collect()
    }
}

impl Readiness {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_ready(&self, oidc: &Oidc) -> bool {
        self.lock().problem(oidc).is_none()
    }

    /// Not ready until `reached` completes.
    pub async fn wait_for_peers(&self, oidc: &Oidc, reached: impl Future<Output = ()>) {
        self.update(oidc, |state| state.reaches_peers = true);
        reached.await;
        self.update(oidc, |state| state.reaches_peers = false);
    }

    /// Change the state, and log what that changes.
    fn update(&self, oidc: &Oidc, change: impl FnOnce(&mut State)) {
        let mut state = self.lock();
        change(&mut state);
        if state.daemon.is_none() || state.static_tokens.is_none() {
            return;
        }
        let problem = state.problem(oidc);
        if state.logged.as_ref() != Some(&problem) {
            match &problem {
                Some(problem) => log::warn!("not ready: {problem}"),
                None => log::info!("ready"),
            }
            state.logged = Some(problem);
        }
        for name in state.newly_missing(oidc) {
            log::warn!(
                "ready without the keys of the identity provider '{name}': its users are refused until \
                 it answers"
            );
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
                        state.daemon = Some(Err(format!("silent for {} s", silence.as_secs())));
                    });
                    answer.await
                }
            };
            if answer.is_ok() {
                answered = Instant::now();
            }
            self.update(oidc, |state| {
                state.daemon = Some(answer.map_err(|e| format!("{}: {e}", path.display())));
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
                        state.static_tokens = Some(Err("reading it takes too long".to_string()));
                    });
                    read.await
                }
            };
            self.update(oidc, |state| {
                state.static_tokens = Some(match read {
                    Ok(Ok(file)) => Ok(!file.tokens.is_empty()),
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(e) => Err(e.to_string()),
                });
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
            Ok(()) => break socket,
            // Its queue is full: it is busy.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                tokio::time::sleep(QUEUE_RETRY).await;
            }
            Err(e) => return Err(e),
        }
    };
    if socket.send(PING).is_ok() {
        // Reading is the same for a stream.
        let mut socket = UnixStream::from_std(OwnedFd::from(socket).into())?;
        // The answer, or the end of the connection.
        let _ = socket.read(&mut [0; 1]).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::oidc::IssuerSettings;

    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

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
        readiness.lock().daemon = Some(Ok(()));
        readiness.lock().static_tokens = Some(Ok(false));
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

    /// With an identity provider only its keys decide: its users do not need the token file.
    #[test]
    fn a_broken_token_file_counts_only_without_an_identity_provider() {
        let oidc = providers(&["idp"]);
        let readiness = readiness();
        readiness.lock().static_tokens = Some(Err("broken".into()));
        let problem = |oidc: &Oidc| readiness.lock().problem(oidc);
        assert!(problem(&Oidc::default()).unwrap().contains("token file"));
        assert!(problem(&oidc).unwrap().contains("no keys yet"));
        oidc.pretend_asked("idp", true);
        assert_eq!(problem(&oidc), None);
    }

    #[test]
    fn one_provider_is_enough_and_the_others_are_logged_once() {
        let oidc = providers(&["people", "cluster", "ci"]);
        let readiness = readiness();
        let missing = || readiness.lock().newly_missing(&oidc);
        oidc.pretend_asked("cluster", false);
        let problem = readiness.lock().problem(&oidc).unwrap();
        assert!(problem.ends_with(": people, cluster, ci"), "{problem}");
        assert!(missing().is_empty(), "not ready: {problem}");
        oidc.pretend_asked("people", true);
        assert_eq!(readiness.lock().problem(&oidc), None);
        // The third has not answered yet, which is no failure.
        assert_eq!(missing(), ["cluster"]);
        oidc.pretend_asked("ci", false);
        assert_eq!(missing(), ["ci"]);
        assert!(missing().is_empty());
        readiness.lock().static_tokens = Some(Ok(true));
        assert_eq!(readiness.lock().problem(&providers(&["down"])), None);
    }

    fn providers(names: &[&str]) -> Oidc {
        let provider = |name: &&str| IssuerSettings {
            name: name.to_string(),
            issuer: format!("https://{name}.example"),
            audiences: vec!["mcp".into()],
            sole_audience: false,
            required_scopes: Vec::new(),
            jwks_url: None,
            resource: None,
            advertised_scopes: Vec::new(),
            unlock_store: false,
            users: Vec::new(),
            rules: Vec::new(),
        };
        Oidc::new(names.iter().map(provider).collect()).unwrap()
    }

    #[test]
    fn nothing_is_logged_before_both_checks_have_ended() {
        let readiness = Readiness::default();
        let oidc = Oidc::default();
        assert!(!readiness.is_ready(&oidc));
        readiness.update(&oidc, |state| state.static_tokens = Some(Ok(false)));
        assert_eq!(readiness.lock().logged, None);
        assert!(!readiness.is_ready(&oidc));
        readiness.update(&oidc, |state| state.daemon = Some(Ok(())));
        assert_eq!(readiness.lock().logged, Some(None));
        assert!(readiness.is_ready(&oidc));
    }

    #[tokio::test]
    async fn a_daemon_that_is_gone_is_noticed_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.sock");
        let error = ask_daemon(&path).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        // Killed: its socket file is still there.
        drop(listen(&path, 8));
        // A process that another test starts just now may still hold the socket, until its exec.
        let mut asked = ask_daemon(&path).await;
        for _ in 0..100 {
            if asked.is_err() {
                break;
            }
            tokio::time::sleep(TICK).await;
            asked = ask_daemon(&path).await;
        }
        assert_eq!(asked.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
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
