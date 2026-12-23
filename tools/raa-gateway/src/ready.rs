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
use std::net::Shutdown;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use socket2::{Domain, SockAddr, Socket, Type};

const CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// How long the daemon has to react.
const DAEMON_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Default)]
pub struct Readiness {
    daemon_answers: AtomicBool,
    /// There are static tokens, whose users need no identity provider.
    static_tokens: AtomicBool,
}

impl Readiness {
    pub fn is_ready(&self, oidc: &Oidc) -> bool {
        self.daemon_answers.load(Ordering::Relaxed)
            && (self.static_tokens.load(Ordering::Relaxed) || oidc.without_keys().is_empty())
    }

    /// Keep the state current and log its changes.
    pub async fn watch(&self, config: &ServeConfig) {
        let mut logged = None;
        loop {
            let problem = self.check(config).await.err();
            if logged.as_ref() != Some(&problem) {
                match &problem {
                    Some(problem) => log::warn!("not ready: {problem}"),
                    None => log::info!("ready"),
                }
                logged = Some(problem);
            }
            tokio::time::sleep(CHECK_INTERVAL).await;
        }
    }

    /// Check once; the error says why the gateway is not ready.
    async fn check(&self, config: &ServeConfig) -> Result<(), String> {
        let (socket, tokens) = (config.daemon_socket.clone(), config.tokens.clone());
        let (daemon, tokens) =
            tokio::task::spawn_blocking(move || (daemon_reacts(&socket), TokenFile::load(&tokens)))
                .await
                .map_err(|e| e.to_string())?;
        self.daemon_answers.store(daemon.is_ok(), Ordering::Relaxed);
        // An unreadable file changes nothing here: requests report it.
        if let Ok(file) = tokens {
            self.static_tokens
                .store(!file.tokens.is_empty(), Ordering::Relaxed);
        }
        if let Err(e) = daemon {
            let socket = config.daemon_socket.display();
            return Err(format!(
                "the passless daemon does not answer ({socket}: {e})"
            ));
        }
        if self.is_ready(&config.oidc) {
            return Ok(());
        }
        Err(format!(
            "no keys yet of the identity providers: {}",
            config.oidc.without_keys().join(", ")
        ))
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

/// Whether the daemon reacts to a connection that asks nothing. Hanging up counts: that is how a daemon
/// with many sessions refuses more connections, and those sessions still work.
fn daemon_reacts(path: &Path) -> io::Result<()> {
    let mut socket = Socket::new(Domain::UNIX, Type::SEQPACKET, None)?;
    socket.connect_timeout(&SockAddr::unix(path)?, DAEMON_TIMEOUT)?;
    socket.set_read_timeout(Some(DAEMON_TIMEOUT))?;
    let reaction = socket
        .shutdown(Shutdown::Write)
        .and_then(|()| socket.read(&mut [0; 1]));
    match reaction {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(io::ErrorKind::TimedOut.into()),
        // An answer, or the end of the connection.
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listen(path: &Path) -> Socket {
        let socket = Socket::new(Domain::UNIX, Type::SEQPACKET, None).unwrap();
        socket.bind(&SockAddr::unix(path).unwrap()).unwrap();
        socket.listen(4).unwrap();
        socket
    }

    #[test]
    fn a_daemon_that_is_gone_or_silent_does_not_react() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.sock");
        assert_eq!(
            daemon_reacts(&path).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        let silent = listen(&path);
        assert_eq!(
            daemon_reacts(&path).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        // Killed: its socket file is still there.
        drop(silent);
        assert_eq!(
            daemon_reacts(&path).unwrap_err().kind(),
            io::ErrorKind::ConnectionRefused
        );
    }

    #[test]
    fn a_daemon_that_answers_or_hangs_up_reacts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.sock");
        let daemon = listen(&path);
        let served = std::thread::spawn(move || {
            let (answers, _) = daemon.accept().unwrap();
            answers.send(b"{}").unwrap();
            let (busy, _) = daemon.accept().unwrap();
            drop(busy);
        });
        daemon_reacts(&path).unwrap();
        daemon_reacts(&path).unwrap();
        served.join().unwrap();
    }
}
