//! What the daemon counts, asked for at its administrative socket when somebody reads the metrics.

use crate::files::restore_limit;

use passless_core::metrics::{DaemonMetrics, QUESTION, parse_answer};

use std::collections::BTreeSet;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use socket2::{Domain, SockAddr, Socket, Type};
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;
use tokio::time::timeout;

/// How long a reader of the metrics waits for the daemon.
const PATIENCE: Duration = Duration::from_secs(2);
/// How long a question may take. A daemon from before protocol 1.5 that is starting a browser may
/// answer after that only: its limits add up to about 85 s.
const ANSWER_LIMIT: Duration = Duration::from_secs(90);
/// How long an answer stands in for the next one.
const SHELF_LIFE: Duration = ANSWER_LIMIT;

/// `MAX_MESSAGE_SIZE` of the protocol.
const MAX_ANSWER: usize = 16_384;

pub struct Daemon {
    socket: PathBuf,
    /// The last answer and its time. `None`: the daemon is not there, or has not answered yet.
    last: Mutex<Option<(Instant, DaemonMetrics)>>,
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

    /// The daemon's numbers, if it gives any. A daemon that is busy gives them later: until then these
    /// are the last ones, for a while, and it gets no second question.
    pub async fn metrics(self: &Arc<Self>) -> Option<DaemonMetrics> {
        if let Ok(turn) = self.asking.clone().try_lock_owned() {
            let daemon = self.clone();
            let question = tokio::spawn(async move {
                let answer = timeout(ANSWER_LIMIT, ask(&daemon.socket)).await;
                let answer = answer.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
                let keep =
                    |last| *daemon.last.lock().unwrap_or_else(PoisonError::into_inner) = last;
                match answer {
                    Ok(Some(metrics)) => keep(Some((Instant::now(), metrics))),
                    Ok(None) => {}
                    Err(e) => {
                        log::debug!("no metrics from {}: {e}", daemon.socket.display());
                        keep(None);
                    }
                }
                drop(turn);
            });
            // The question goes on without its reader.
            let _ = timeout(PATIENCE, question).await;
        }
        let last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        let (answered, metrics) = last.as_ref()?;
        (answered.elapsed() < SHELF_LIFE).then(|| metrics.clone())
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

/// The IDs of the daemon's enabled profiles; `None` when it does not answer.
pub fn daemon_profiles(passless: &Path) -> Option<BTreeSet<String>> {
    let mut command = Command::new(passless);
    command
        .args(["agent-admin", "profile", "list"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    restore_limit(&mut command);
    let mut child = command.spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut text = String::new();
        let read = stdout.read_to_string(&mut text);
        let _ = sender.send(read.map(|_| text));
    });
    let text = receiver.recv_timeout(Duration::from_secs(5));
    let _ = child.kill();
    let _ = child.wait();
    let answer: serde_json::Value = serde_json::from_str(&text.ok()?.ok()?).ok()?;
    let profiles = answer.pointer("/data/profiles")?.as_array()?;
    Some(
        profiles
            .iter()
            .filter(|profile| profile["enabled"] == true)
            .filter_map(|profile| Some(profile["profile_id"].as_str()?.to_string()))
            .collect(),
    )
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
        assert_eq!(daemon.metrics().await, None);
        assert_eq!(daemon.metrics().await, None);
        answer(&listener, json!({ "metrics": numbers(1) }));
        assert!(listener.accept().is_err(), "a second question");
        asked(&daemon).await;

        assert_eq!(daemon.metrics().await, Some(numbers(1)), "the last ones");
        answer(&listener, json!({ "metrics": numbers(2) }));
        asked(&daemon).await;

        assert_eq!(daemon.metrics().await, Some(numbers(2)));
        drop(listener.accept().unwrap());
        asked(&daemon).await;
        assert_eq!(
            daemon.metrics().await,
            Some(numbers(2)),
            "it hung up, and is still there"
        );
        drop(listener.accept().unwrap());
        asked(&daemon).await;
        daemon.last.lock().unwrap().as_mut().unwrap().0 -= SHELF_LIFE;
        assert_eq!(daemon.metrics().await, None, "it hangs up all the time");
        answer(&listener, json!({ "metrics": numbers(3) }));
        asked(&daemon).await;
        drop(listener);
        assert_eq!(daemon.metrics().await, None, "it is gone");
    }

    #[tokio::test]
    async fn another_answer_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.sock");
        let listener = listen(&path);
        let daemon = Daemon::new(path);
        for (action, expected) in [
            (json!({ "metrics": numbers(1) }), Some(numbers(1))),
            (json!("pong"), None),
        ] {
            let (metrics, ()) = tokio::join!(daemon.metrics(), async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                answer(&listener, action);
            });
            assert_eq!(metrics, expected);
        }
    }
}
