//! What the daemon counts, asked for at its administrative socket when somebody reads the metrics.

use passless_core::metrics::{DaemonMetrics, QUESTION, parse_answer};

use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use socket2::{Domain, SockAddr, Socket, Type};
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;
use tokio::time::timeout;

/// How long a reader of the metrics waits for the daemon.
const PATIENCE: Duration = Duration::from_secs(2);
/// How long a question may take. A daemon that is starting a browser may answer after that only: its
/// limits add up to about 85 s.
const ANSWER_LIMIT: Duration = Duration::from_secs(90);

/// `MAX_MESSAGE_SIZE` of the protocol.
const MAX_ANSWER: usize = 16_384;

pub struct Daemon {
    socket: PathBuf,
    /// The last answer, or why there is none. `None`: not asked yet, or the first answer is not there.
    last: Mutex<Option<Result<DaemonMetrics, String>>>,
    asking: Arc<tokio::sync::Mutex<()>>,
}

impl Daemon {
    pub fn new(socket: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            socket,
            last: Mutex::new(None),
            asking: Arc::default(),
        })
    }

    /// The daemon's numbers. A daemon that is busy gives them later: until then these are the last ones,
    /// and it gets no second question.
    pub async fn metrics(self: &Arc<Self>) -> Option<Result<DaemonMetrics, String>> {
        if let Ok(turn) = self.asking.clone().try_lock_owned() {
            let daemon = self.clone();
            let question = tokio::spawn(async move {
                let answer = match timeout(ANSWER_LIMIT, ask(&daemon.socket)).await {
                    Ok(answer) => answer.map_err(|e| e.to_string()).transpose(),
                    Err(_) => Some(Err("no answer".to_string())),
                };
                if let Some(Err(e)) = &answer {
                    log::debug!("no metrics from {}: {e}", daemon.socket.display());
                }
                if answer.is_some() {
                    *daemon.last.lock().unwrap_or_else(PoisonError::into_inner) = answer;
                }
                drop(turn);
            });
            // The question goes on without its reader.
            let _ = timeout(PATIENCE, question).await;
        }
        self.last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// `None`: the daemon is there, but has too many connections to answer.
async fn ask(path: &Path) -> io::Result<Option<DaemonMetrics>> {
    let socket = Socket::new(Domain::UNIX, Type::SEQPACKET, None)?;
    socket.set_nonblocking(true)?;
    match socket.connect(&SockAddr::unix(path)?) {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
        connected => connected?,
    }
    if socket.send(QUESTION).is_err() {
        return Ok(None);
    }
    // Reading is the same for a stream, and one read is one message.
    let mut socket = UnixStream::from_std(OwnedFd::from(socket).into())?;
    let mut answer = vec![0; MAX_ANSWER];
    match socket.read(&mut answer).await {
        // It hung up.
        Ok(0) | Err(_) => Ok(None),
        Ok(length) => Ok(Some(parse_answer(&answer[..length])?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::Read;

    use serde_json::json;

    fn listen(path: &Path) -> Socket {
        let socket = Socket::new(Domain::UNIX, Type::SEQPACKET, None).unwrap();
        socket.bind(&SockAddr::unix(path).unwrap()).unwrap();
        socket.listen(8).unwrap();
        socket.set_nonblocking(true).unwrap();
        socket
    }

    /// Take the question that waits at `daemon`, and answer it.
    fn answer(daemon: &Socket, action: serde_json::Value) {
        let (connection, _) = daemon.accept().unwrap();
        let mut question = [0; 256];
        let length = (&connection).read(&mut question).unwrap();
        assert_eq!(&question[..length], QUESTION);
        let answer = json!({ "role": "admin", "status": "ok", "action": action });
        connection.send(answer.to_string().as_bytes()).unwrap();
    }

    fn numbers(browser_starts: u64) -> DaemonMetrics {
        DaemonMetrics {
            browser_starts,
            ..DaemonMetrics::default()
        }
    }

    /// Until the question that is on its way has ended.
    async fn asked(daemon: &Daemon) {
        drop(daemon.asking.lock().await);
    }

    #[tokio::test]
    async fn a_busy_daemon_keeps_nobody_waiting_and_gets_one_question() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.sock");
        let listener = listen(&path);
        let daemon = Daemon::new(path);
        // Nothing is known before the first answer, not even that there is none.
        assert_eq!(daemon.metrics().await, None);
        assert_eq!(daemon.metrics().await, None);
        answer(&listener, json!({ "metrics": numbers(1) }));
        assert!(listener.accept().is_err(), "a second question");
        asked(&daemon).await;

        assert_eq!(
            daemon.metrics().await,
            Some(Ok(numbers(1))),
            "the last ones"
        );
        answer(&listener, json!({ "metrics": numbers(2) }));
        asked(&daemon).await;

        assert_eq!(daemon.metrics().await, Some(Ok(numbers(2))));
        drop(listener.accept().unwrap());
        asked(&daemon).await;
        assert!(
            matches!(daemon.last.lock().unwrap().as_ref(), Some(Ok(_))),
            "it hung up, and is still there"
        );
        drop(listener);
        assert!(matches!(daemon.metrics().await, Some(Err(_))), "it is gone");
    }

    #[tokio::test]
    async fn another_answer_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.sock");
        let listener = listen(&path);
        let daemon = Daemon::new(path);
        let (_, ()) = tokio::join!(daemon.metrics(), async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            answer(&listener, json!("pong"));
        });
        let last = daemon.last.lock().unwrap().clone();
        assert!(matches!(last, Some(Err(_))), "{last:?}");
    }
}
