//! One MCP session: a wrapper process (`passless agent mcp playwright --profile P`) spoken to over
//! newline-delimited JSON-RPC on its stdio.
//!
//! Requests are serialized: one is in flight at a time, and lines are read until the response
//! with the same `id`. Other server messages are not forwarded: notifications are dropped, and
//! requests (the client cannot answer them without a stream) are answered by the gateway.

use crate::allowlist::error_response;
use crate::token::Principal;

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;

/// After a forced SIGTERM, how long the wrapper has before SIGKILL.
const KILL_GRACE: Duration = Duration::from_secs(2);
/// JSON-RPC "method not found", for server requests the gateway cannot relay.
const METHOD_NOT_FOUND: i64 = -32601;

/// How to start a wrapper.
#[derive(Debug, Clone)]
pub struct Wrapper {
    /// The `passless` executable (overridable, e.g. for tests).
    pub program: PathBuf,
    pub with_access_tool: bool,
}

impl Wrapper {
    pub fn args(&self, profile: &str) -> Vec<String> {
        let mut args = ["agent", "mcp", "playwright", "--profile", profile]
            .map(String::from)
            .to_vec();
        if self.with_access_tool {
            args.push("--with-access-tool".to_string());
        }
        args
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum BridgeError {
    /// The wrapper is gone (exited, closed its stdout or ended by the gateway).
    Lost,
    /// A line from the wrapper exceeded the size bound while a response was awaited.
    TooLarge,
}

struct Reader {
    stdout: BufReader<ChildStdout>,
}

pub struct Session {
    pub id: String,
    pub principal: Principal,
    pid: Option<u32>,
    max_line: usize,
    /// Held for the whole of a request: serializes requests and owns the wrapper's stdout.
    turn: Mutex<Reader>,
    stdin: Mutex<Option<ChildStdin>>,
    child: Mutex<Option<Child>>,
    last_used: StdMutex<Instant>,
    closed: AtomicBool,
}

impl Session {
    /// Start the wrapper. Its stderr goes to the gateway's stderr; its environment is inherited.
    pub fn spawn(
        id: String,
        principal: Principal,
        wrapper: &Wrapper,
        max_line: usize,
    ) -> std::io::Result<Self> {
        let mut child = Command::new(&wrapper.program)
            .args(wrapper.args(&principal.profile))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            // Own process group: a terminal Ctrl+C reaches the gateway, which ends the sessions,
            // and a forced end reaches everything the wrapper started in its group.
            .process_group(0)
            .kill_on_drop(true)
            .spawn()?;
        let stdin = child.stdin.take();
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("wrapper stdout is not piped"))?;
        Ok(Self {
            id,
            principal,
            pid: child.id(),
            max_line,
            turn: Mutex::new(Reader {
                stdout: BufReader::new(stdout),
            }),
            stdin: Mutex::new(stdin),
            child: Mutex::new(Some(child)),
            last_used: StdMutex::new(Instant::now()),
            closed: AtomicBool::new(false),
        })
    }

    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Mark the session closed; true only for the first caller.
    pub fn mark_closed(&self) -> bool {
        !self.closed.swap(true, Ordering::SeqCst)
    }

    fn touch(&self) {
        *self.last_used.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    /// Idle: no request in flight and none for `timeout`.
    pub fn is_idle(&self, timeout: Duration) -> bool {
        if self.turn.try_lock().is_err() {
            return false;
        }
        self.last_used
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .elapsed()
            >= timeout
    }

    /// Whether the wrapper has exited (without waiting).
    pub fn has_exited(&self) -> bool {
        match self.child.try_lock() {
            Ok(mut child) => match child.as_mut() {
                Some(child) => !matches!(child.try_wait(), Ok(None)),
                None => true,
            },
            // Someone is ending it.
            Err(_) => false,
        }
    }

    /// Forward a notification (or a client response): only the write is serialized, so it does
    /// not wait for a request in flight.
    pub async fn notify(&self, message: &Value) -> Result<(), BridgeError> {
        if self.is_closed() {
            return Err(BridgeError::Lost);
        }
        self.touch();
        self.write(message).await
    }

    /// Send a request and wait for the response with the same `id`.
    pub async fn request(&self, message: &Value, id: &Value) -> Result<Value, BridgeError> {
        let mut reader = self.turn.lock().await;
        if self.is_closed() {
            return Err(BridgeError::Lost);
        }
        self.touch();
        self.write(message).await?;
        let result = self.read_response(&mut reader, id).await;
        self.touch();
        result
    }

    async fn write(&self, message: &Value) -> Result<(), BridgeError> {
        // Re-serialized compact JSON never contains a raw newline.
        let mut line = serde_json::to_vec(message).map_err(|_| BridgeError::Lost)?;
        line.push(b'\n');
        let mut stdin = self.stdin.lock().await;
        let stdin = stdin.as_mut().ok_or(BridgeError::Lost)?;
        stdin
            .write_all(&line)
            .await
            .map_err(|_| BridgeError::Lost)?;
        stdin.flush().await.map_err(|_| BridgeError::Lost)
    }

    async fn read_response(&self, reader: &mut Reader, id: &Value) -> Result<Value, BridgeError> {
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match read_line(&mut reader.stdout, &mut buf, self.max_line).await {
                Line::Eof => return Err(BridgeError::Lost),
                Line::Oversize => {
                    // One request is in flight, so this is almost certainly its response; it
                    // cannot be inspected (and filtered), so it is not returned.
                    log::warn!(
                        "session {}: dropped a wrapper line over {} bytes",
                        short(&self.id),
                        self.max_line
                    );
                    return Err(BridgeError::TooLarge);
                }
                Line::Complete => {}
            }
            let Ok(Value::Object(message)) = serde_json::from_slice::<Value>(&buf) else {
                log::debug!("session {}: dropped a non JSON-RPC line", short(&self.id));
                continue;
            };
            let message_id = message.get("id").filter(|id| !id.is_null());
            match (message.get("method").and_then(Value::as_str), message_id) {
                (Some(method), Some(request_id)) => {
                    log::debug!(
                        "session {}: answering wrapper request '{}' with an error",
                        short(&self.id),
                        crate::allowlist::shorten(method)
                    );
                    let reply = if method == "ping" {
                        json!({ "jsonrpc": "2.0", "id": request_id, "result": {} })
                    } else {
                        error_response(
                            request_id,
                            METHOD_NOT_FOUND,
                            "The MCP gateway does not relay server requests",
                        )
                    };
                    self.write(&reply).await?;
                }
                (Some(method), None) => log::debug!(
                    "session {}: dropped wrapper notification '{}'",
                    short(&self.id),
                    crate::allowlist::shorten(method)
                ),
                (None, Some(response_id)) if response_id == id => {
                    return Ok(Value::Object(message));
                }
                (None, _) => log::debug!(
                    "session {}: dropped a response to another request",
                    short(&self.id)
                ),
            }
        }
    }

    /// End the wrapper: close its stdin, wait `grace`, then SIGTERM and finally SIGKILL its
    /// process group.
    pub async fn shutdown(&self, grace: Duration) {
        self.closed.store(true, Ordering::SeqCst);
        match tokio::time::timeout(grace, self.stdin.lock()).await {
            Ok(mut stdin) => drop(stdin.take()),
            Err(_) => log::warn!("session {}: stdin is busy; ending anyway", short(&self.id)),
        }
        let Some(mut child) = self.child.lock().await.take() else {
            return;
        };
        if tokio::time::timeout(grace, child.wait()).await.is_ok() {
            return;
        }
        log::warn!(
            "session {}: wrapper did not exit within {:?}; terminating it",
            short(&self.id),
            grace
        );
        signal_group(self.pid, libc::SIGTERM);
        if tokio::time::timeout(KILL_GRACE, child.wait())
            .await
            .is_err()
        {
            signal_group(self.pid, libc::SIGKILL);
            let _ = child.kill().await;
        }
    }
}

/// Signal the wrapper's process group (its pid: it was started with `process_group(0)`). Only
/// called before the leader is reaped, so the group ID cannot have been reused.
fn signal_group(pid: Option<u32>, signal: libc::c_int) {
    let Some(pid) = pid.and_then(|pid| libc::pid_t::try_from(pid).ok()) else {
        return;
    };
    // SAFETY: kill(2) with a negative pid signals that process group; it has no memory effects.
    unsafe {
        libc::kill(-pid, signal);
    }
}

/// A session ID prefix for logs (the full ID is a credential-like handle).
pub fn short(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

#[derive(Debug, PartialEq, Eq)]
enum Line {
    Complete,
    Oversize,
    Eof,
}

/// Read one line (without the newline) into `buf`, holding at most `max` bytes. A longer line is
/// consumed and discarded up to its newline. A final line without a newline counts as complete.
async fn read_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> Line {
    let mut oversize = false;
    loop {
        let chunk = match reader.fill_buf().await {
            Ok(chunk) => chunk,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Line::Eof,
        };
        if chunk.is_empty() {
            return if oversize {
                Line::Oversize
            } else if buf.is_empty() {
                Line::Eof
            } else {
                Line::Complete
            };
        }
        let (take, done) = match chunk.iter().position(|byte| *byte == b'\n') {
            Some(at) => (at, true),
            None => (chunk.len(), false),
        };
        if !oversize {
            if buf.len() + take > max {
                oversize = true;
                buf.clear();
            } else {
                buf.extend_from_slice(&chunk[..take]);
            }
        }
        reader.consume(if done { take + 1 } else { take });
        if done {
            return if oversize {
                Line::Oversize
            } else {
                Line::Complete
            };
        }
    }
}

/// The program `serve` starts by default.
pub fn default_program() -> &'static Path {
    Path::new("passless")
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn lines(input: &[u8], max: usize) -> Vec<(Line, Vec<u8>)> {
        let mut reader = BufReader::with_capacity(4, input);
        let mut out = Vec::new();
        loop {
            let mut buf = Vec::new();
            let line = read_line(&mut reader, &mut buf, max).await;
            if line == Line::Eof {
                return out;
            }
            out.push((line, buf));
        }
    }

    #[tokio::test]
    async fn reads_bounded_lines() {
        let got = lines(b"{\"a\":1}\nthis line is too long\nok\nlast", 8).await;
        assert_eq!(
            got,
            vec![
                (Line::Complete, b"{\"a\":1}".to_vec()),
                (Line::Oversize, vec![]),
                (Line::Complete, b"ok".to_vec()),
                (Line::Complete, b"last".to_vec()),
            ]
        );
        let got = lines(b"0123456789", 8).await;
        assert_eq!(got, vec![(Line::Oversize, vec![])]);
        assert!(lines(b"", 8).await.is_empty());
    }

    #[test]
    fn wrapper_arguments() {
        let wrapper = Wrapper {
            program: default_program().to_path_buf(),
            with_access_tool: false,
        };
        assert_eq!(
            wrapper.args("remote"),
            ["agent", "mcp", "playwright", "--profile", "remote"]
        );
        let wrapper = Wrapper {
            with_access_tool: true,
            ..wrapper
        };
        assert_eq!(
            wrapper.args("remote").last().map(String::as_str),
            Some("--with-access-tool")
        );
    }
}
