//! One MCP session: a wrapper process (`passless agent mcp <server> --profile P`) spoken to over
//! newline-delimited JSON-RPC on its stdio.
//!
//! Requests are serialized: one is in flight at a time, and lines are read until the response
//! with the same `id`. Other server messages are not forwarded: notifications are dropped, and
//! requests (the client cannot answer them without a stream) are answered by the gateway.
//!
//! Each wrapper runs in a fresh private directory (mode 0700, removed when the session ends) with
//! an environment reduced to [`WRAPPER_ENV`] and the operator's `pass_env` names.

use crate::allowlist::{Allowlist, McpServer, error_response};
use crate::files::restore_limit;
use crate::handle::Handle;
use crate::share::{Full, Share};
use crate::temp_files::SessionDir;
use crate::token::Principal;

use std::ffi::{OsStr, OsString};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{Mutex, watch};

/// After a forced SIGTERM, how long the wrapper has before SIGKILL.
const KILL_GRACE: Duration = Duration::from_secs(2);
/// JSON-RPC "method not found", for server requests the gateway cannot relay.
const METHOD_NOT_FOUND: i64 = -32601;

/// Environment variable through which the wrapper learns the external principal it launches its
/// principal sessions for (RAA V1-A). Older wrappers ignore it.
pub const EXTERNAL_PRINCIPAL_ENV: &str = "PASSLESS_AGENT_EXTERNAL_PRINCIPAL";
/// The directory for the temporary files of an MCP server that the daemon starts, which does not inherit the
/// wrapper's environment. Older wrappers ignore it.
pub const TEMP_DIR_ENV: &str = "PASSLESS_AGENT_TEMP_DIR";

/// The gateway's environment variables a wrapper gets (when set), besides `LC_*` and the
/// operator's `pass_env`: what `passless agent mcp` needs to find its configuration, the daemon,
/// npx and the browser MCP server. Anything else (the gateway's own settings, credentials of
/// the backend, `PLAYWRIGHT_MCP_*` options that would reconfigure Playwright MCP) is not passed.
pub const WRAPPER_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LANGUAGE",
    "TZ",
    "TMPDIR",
    "XDG_RUNTIME_DIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "PASSLESS_CONFIG",
    // For the wrapper's `passless_scrape`; it keeps the key from the MCP server and the browser.
    "PASSLESS_FIRECRAWL_API_KEY",
    "PASSLESS_AGENT_RUNTIME_DIR",
    "PASSLESS_LOG_LEVEL",
    "PASSLESS_LOG_STYLE",
    "PLAYWRIGHT_BROWSERS_PATH",
    "CHROME_DEVTOOLS_MCP_NO_USAGE_STATISTICS",
    "CHROME_DEVTOOLS_MCP_NO_UPDATE_CHECKS",
];
/// Prefix of further variables a wrapper gets (locale categories).
const WRAPPER_ENV_PREFIX: &str = "LC_";

/// Check a `pass_env` name: a non-empty variable name other than the external principal, which
/// the gateway alone sets.
pub fn check_pass_env(name: &str) -> Result<(), String> {
    if name.is_empty() || name.contains(['=', '\0']) {
        return Err(format!("pass_env: invalid variable name '{name}'"));
    }
    if name == EXTERNAL_PRINCIPAL_ENV {
        return Err(format!("pass_env: {name} is set by the gateway"));
    }
    Ok(())
}

/// How to start a wrapper.
#[derive(Debug, Clone)]
pub struct Wrapper {
    /// The `passless` executable (overridable, e.g. for tests).
    pub program: PathBuf,
    /// Adds `passless_request_access` (Playwright only: `agent mcp chrome-devtools` has no such
    /// option).
    pub with_access_tool: bool,
    /// Further environment variables passed to the wrapper when the gateway has them.
    pub pass_env: Vec<String>,
}

impl Wrapper {
    /// The wrapper's environment out of the gateway's `vars`: [`WRAPPER_ENV`], `LC_*` and
    /// `pass_env` (the external principal is added by [`Session::spawn`]).
    pub fn environment(
        &self,
        vars: impl IntoIterator<Item = (OsString, OsString)>,
    ) -> Vec<(OsString, OsString)> {
        let passed = |name: &OsStr| {
            name.to_str().is_some_and(|name| {
                name != EXTERNAL_PRINCIPAL_ENV
                    && (WRAPPER_ENV.contains(&name)
                        || name.starts_with(WRAPPER_ENV_PREFIX)
                        || self.pass_env.iter().any(|passed| passed == name))
            })
        };
        vars.into_iter().filter(|(name, _)| passed(name)).collect()
    }

    /// The wrapper's arguments. It gets the site tools if `allowlist` lets a client use one.
    pub fn args(&self, server: McpServer, profile: &str, allowlist: &Allowlist) -> Vec<String> {
        let mut args = ["agent", "mcp", server.as_str(), "--profile", profile]
            .map(String::from)
            .to_vec();
        if self.with_access_tool && server == McpServer::Playwright {
            args.push("--with-access-tool".to_string());
        }
        if allowlist.has_site_tools() {
            args.push("--with-site-tools".to_string());
        }
        args
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum BridgeError {
    /// The wrapper is gone (exited, closed its stdout or ended by the gateway).
    Lost,
    /// The same after the request was written: it may have been carried out.
    BrokeOff,
    /// A line from the wrapper exceeded the size bound while a response was awaited.
    TooLarge,
    /// Nobody waited for the answer any more when the request's turn came: it was not written.
    GivenUp,
    /// There is no room for its text: it was not written.
    Full(Full),
    /// The same call was made before, and whoever asked for it did not get its answer: not written.
    Repeated,
}

/// `message` as the wrapper reads it.
fn line(message: &Value) -> Result<Vec<u8>, BridgeError> {
    // Re-serialized compact JSON never contains a raw newline.
    let mut line = serde_json::to_vec(message).map_err(|_| BridgeError::Lost)?;
    line.push(b'\n');
    line.shrink_to_fit();
    Ok(line)
}

/// What a session was opened for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// The `initialize` of a client, which names it in a header.
    Client,
    /// A call that opens a browser. Agents name it in their calls.
    Browser,
    /// To read the list of tools: it ends at once.
    List,
}

/// How long after a call whose answer was lost others can still be repetitions, by the client, of calls that were
/// lost with it. Later ones come from the agent, which has gone on.
const RESENT_WITHIN: Duration = Duration::from_secs(10);

struct Reader {
    stdout: BufReader<ChildStdout>,
    unheard: Unheard,
}

/// The calls that ended when whoever asked for them was gone.
#[derive(Default)]
struct Unheard(Vec<Lost>);

struct Lost {
    key: u64,
    /// When it ended or, once its repetition was refused, when that was.
    since: Instant,
    /// A repetition was refused, so the agent knows.
    told: bool,
}

impl Unheard {
    fn remember(&mut self, key: u64, since: Instant) {
        self.0.push(Lost {
            key,
            since,
            told: false,
        });
    }

    /// Whether the call with this `key`, which arrived at `arrived`, repeats one of these.
    fn is_repeated(&mut self, key: Option<u64>, arrived: Instant, now: Instant) -> bool {
        if let Some(at) = self.0.iter().position(|lost| key == Some(lost.key)) {
            let lost = &mut self.0[at];
            if !lost.told {
                (lost.told, lost.since) = (true, now);
                return true;
            }
            // What waited for its turn when the agent was told says nothing about what it wants.
            if arrived <= lost.since {
                return true;
            }
            self.0.remove(at);
        }
        // Not a repetition, so the agent has gone on.
        self.0.retain(|lost| arrived <= lost.since + RESENT_WITHIN);
        false
    }
}

pub struct Session {
    /// The random part of the handle: names the session in the logs and the audit.
    pub id: String,
    /// What the client names the session by. Never logged.
    pub handle: String,
    pub principal: Principal,
    /// The browser MCP server the wrapper runs.
    pub server: McpServer,
    pub purpose: Purpose,
    /// The protocol version the wrapper answered `initialize` with.
    protocol_version: OnceLock<String>,
    pid: Option<u32>,
    /// The wrapper's working directory, removed when the session ends.
    workdir: StdMutex<Option<SessionDir>>,
    max_line: usize,
    /// Held for the whole of a request: serializes requests and owns the wrapper's stdout.
    turn: Mutex<Reader>,
    stdin: Mutex<Option<ChildStdin>>,
    child: Mutex<Option<Child>>,
    last_used: StdMutex<Instant>,
    closed: AtomicBool,
    /// The agent knows that the browser is new.
    introduced: AtomicBool,
    /// [`Self::shutdown`] has ended the wrapper.
    gone: watch::Sender<bool>,
}

impl Session {
    /// Start the wrapper in a fresh private directory. Its stderr goes to the gateway's stderr;
    /// its environment is [`Wrapper::environment`] plus the external principal of the token.
    ///
    /// The directory confines the files that a same-user MCP server writes, its output and its temporary
    /// files: they do not mix with those of another session, and none survive the session. chrome-devtools-mcp
    /// takes file arguments below its `TMPDIR` only, so this also bounds them for tools that an operator
    /// allows. No `--output-dir` is passed: the wrapper's command line is `passless agent mcp`'s, and a server that runs as another Unix user (inside
    /// the principal session) could not write to a 0700 directory of the gateway's user anyway.
    pub fn spawn(
        handle: Handle,
        principal: Principal,
        server: McpServer,
        purpose: Purpose,
        wrapper: &Wrapper,
        allowlist: &Allowlist,
        max_line: usize,
    ) -> std::io::Result<Self> {
        let workdir = SessionDir::new()?;
        let mut command = Command::new(&wrapper.program);
        command
            .args(wrapper.args(server, &principal.profile, allowlist))
            .current_dir(workdir.path())
            .env_clear()
            .envs(wrapper.environment(std::env::vars_os()))
            .env(EXTERNAL_PRINCIPAL_ENV, principal.external())
            .env("TMPDIR", workdir.path())
            .env(TEMP_DIR_ENV, workdir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            // Own process group: a terminal Ctrl+C reaches the gateway, which ends the sessions,
            // and a forced end reaches everything the wrapper started in its group.
            .process_group(0)
            .kill_on_drop(true);
        restore_limit(command.as_std_mut());
        let mut child = command.spawn()?;
        let stdin = child.stdin.take();
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("wrapper stdout is not piped"))?;
        Ok(Self {
            id: handle.id,
            handle: handle.text,
            principal,
            server,
            purpose,
            protocol_version: OnceLock::new(),
            pid: child.id(),
            workdir: StdMutex::new(Some(workdir)),
            max_line,
            turn: Mutex::new(Reader {
                stdout: BufReader::new(stdout),
                unheard: Unheard::default(),
            }),
            stdin: Mutex::new(stdin),
            child: Mutex::new(Some(child)),
            last_used: StdMutex::new(Instant::now()),
            closed: AtomicBool::new(false),
            // Whoever opens a browser with a call knows it.
            introduced: AtomicBool::new(purpose != Purpose::Client),
            gone: watch::Sender::new(false),
        })
    }

    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// The wrapper's working directory, until the session ends.
    pub fn workdir(&self) -> Option<PathBuf> {
        self.workdir
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|dir| dir.path().to_path_buf())
    }

    /// Remove the wrapper's working directory (once it has exited).
    fn remove_workdir(&self) {
        let dir = self
            .workdir
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(dir) = dir
            && let Err(e) = dir.remove()
        {
            log::warn!(
                "session {}: cannot remove its working directory: {e}",
                short(&self.id)
            );
        }
    }

    /// Record the protocol version the wrapper negotiated (the first call wins).
    pub fn set_protocol_version(&self, version: &str) {
        let _ = self.protocol_version.set(version.to_string());
    }

    pub fn protocol_version(&self) -> Option<&str> {
        self.protocol_version.get().map(String::as_str)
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

    /// How long since the last request, or `None` while one is in flight.
    pub fn idle_for(&self) -> Option<Duration> {
        let _turn = self.turn.try_lock().ok()?;
        let last_used = self.last_used.lock().unwrap_or_else(|e| e.into_inner());
        Some(last_used.elapsed())
    }

    /// Idle: no request in flight and none for `timeout`.
    pub fn is_idle(&self, timeout: Duration) -> bool {
        self.idle_for().is_some_and(|idle| idle >= timeout)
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
    pub async fn notify(&self, message: Value) -> Result<(), BridgeError> {
        if self.is_closed() {
            return Err(BridgeError::Lost);
        }
        self.touch();
        let line = line(&message)?;
        drop(message);
        self.write(line).await
    }

    /// Whether the agent has to be told that the browser is new. True once.
    pub fn introduce(&self) -> bool {
        !self.introduced.swap(true, Ordering::SeqCst)
    }

    /// Send a request and wait for the response with the same `id`. If it is `given_up` before its turn comes,
    /// it is not sent. If it is after that, nobody hears the answer, and a repetition with the same `key` is not
    /// sent either, until the agent was told so or has gone on with something else.
    ///
    /// The message, and its share of the `memory`, are given back as soon as the server has it, or when it is not sent:
    /// a call that hangs does not keep them. While it waits, only its text is there: a message can take many times
    /// that. The text can be longer than the one that came, as some numbers are written in full.
    pub async fn request(
        &self,
        message: Value,
        id: &Value,
        mut memory: Option<Share>,
        key: Option<u64>,
        given_up: impl Future<Output = ()>,
    ) -> Result<Value, BridgeError> {
        let arrived = Instant::now();
        let line = line(&message)?;
        drop(message);
        if let Some(memory) = &mut memory {
            memory.grow_to(line.len()).map_err(BridgeError::Full)?;
        }
        let mut given_up = std::pin::pin!(given_up);
        let mut reader = tokio::select! {
            biased;
            () = &mut given_up => return Err(BridgeError::GivenUp),
            reader = self.turn.lock() => reader,
        };
        if self.is_closed() {
            return Err(BridgeError::Lost);
        }
        self.touch();
        if reader.unheard.is_repeated(key, arrived, Instant::now()) {
            return Err(BridgeError::Repeated);
        }
        // If this fails, the server has no whole line.
        self.write(line).await?;
        drop(memory);
        let result = self.read_response(&mut reader, id).await;
        self.touch();
        tokio::select! {
            biased;
            () = given_up => if let Some(key) = key {
                reader.unheard.remember(key, Instant::now());
            },
            () = std::future::ready(()) => {}
        }
        result
    }

    async fn write(&self, line: Vec<u8>) -> Result<(), BridgeError> {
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
                Line::Eof => return Err(BridgeError::BrokeOff),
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
                    // The request itself was written before.
                    let written = self.write(line(&reply)?).await;
                    written.map_err(|_| BridgeError::BrokeOff)?;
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
    /// process group; then remove its working directory.
    pub async fn shutdown(&self, grace: Duration) {
        self.end(grace).await;
        self.remove_workdir();
        self.gone.send_replace(true);
    }

    /// Wait until [`Self::shutdown`], which another task runs with the same `grace`, is done; no longer
    /// than it may take.
    pub async fn wait_gone(&self, grace: Duration) {
        let mut gone = self.gone.subscribe();
        if tokio::time::timeout(longest_end(grace), gone.wait_for(|gone| *gone))
            .await
            .is_err()
        {
            log::warn!("session {}: its wrapper may still run", short(&self.id));
        }
    }

    async fn end(&self, grace: Duration) {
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

/// How long [`Session::shutdown`] may take: for the wrapper's standard input, its exit, SIGTERM and SIGKILL.
pub fn longest_end(grace: Duration) -> Duration {
    2 * (grace + KILL_GRACE)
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

/// A prefix of [`Session::id`] for logs; the audit has the whole ID. Never of a handle, which begins with
/// its owner's address.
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

/// One line of wrapper output, as the bridge frames it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// A complete line, without its newline.
    Line(Vec<u8>),
    /// A line over the size bound, discarded.
    Oversize,
}

/// Frame `input` exactly as the bridge reads a wrapper's stdout, with a read buffer of
/// `capacity` bytes and lines bounded by `max` bytes. For fuzzing and tests.
pub fn frames(input: &[u8], max: usize, capacity: usize) -> Vec<Frame> {
    let mut reader = BufReader::with_capacity(capacity.max(1), input);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let mut out = Vec::new();
    loop {
        let mut buf = Vec::new();
        let line = {
            let mut read = std::pin::pin!(read_line(&mut reader, &mut buf, max));
            match std::future::Future::poll(read.as_mut(), &mut cx) {
                std::task::Poll::Ready(line) => line,
                // Reading a slice never waits.
                std::task::Poll::Pending => unreachable!("reading a slice never waits"),
            }
        };
        match line {
            Line::Eof => return out,
            Line::Oversize => out.push(Frame::Oversize),
            Line::Complete => out.push(Frame::Line(buf)),
        }
    }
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
    fn frames_like_the_bridge() {
        assert_eq!(
            frames(b"{\"a\":1}\nthis line is too long\nok\nlast", 8, 3),
            vec![
                Frame::Line(b"{\"a\":1}".to_vec()),
                Frame::Oversize,
                Frame::Line(b"ok".to_vec()),
                Frame::Line(b"last".to_vec()),
            ]
        );
        assert_eq!(
            frames(b"\n\n", 8, 0),
            vec![Frame::Line(vec![]), Frame::Line(vec![])]
        );
        assert!(frames(b"", 8, 1).is_empty());
    }

    #[test]
    fn wrapper_arguments() {
        let wrapper = Wrapper {
            program: default_program().to_path_buf(),
            with_access_tool: false,
            pass_env: Vec::new(),
        };
        let none = Allowlist::new([]);
        assert_eq!(
            wrapper.args(McpServer::Playwright, "remote", &none),
            ["agent", "mcp", "playwright", "--profile", "remote"]
        );
        assert_eq!(
            wrapper.args(McpServer::ChromeDevtools, "remote", &none),
            ["agent", "mcp", "chrome-devtools", "--profile", "remote"]
        );
        let wrapper = Wrapper {
            with_access_tool: true,
            ..wrapper
        };
        assert_eq!(
            wrapper
                .args(McpServer::Playwright, "remote", &none)
                .last()
                .map(String::as_str),
            Some("--with-access-tool")
        );
        // `agent mcp chrome-devtools` has no access tool option.
        assert_eq!(
            wrapper.args(McpServer::ChromeDevtools, "remote", &none),
            ["agent", "mcp", "chrome-devtools", "--profile", "remote"]
        );
        for server in McpServer::ALL {
            let args = wrapper.args(server, "remote", &Allowlist::for_server(server, None));
            assert_eq!(args.last().map(String::as_str), Some("--with-site-tools"));
        }
    }

    #[test]
    fn wrapper_environment_is_an_allowlist() {
        let vars = [
            ("PATH", "/usr/bin"),
            ("HOME", "/data"),
            ("LC_TIME", "C"),
            ("PASSLESS_CONFIG", "/etc/passless/config.toml"),
            ("XDG_RUNTIME_DIR", "/run/passless"),
            ("RAA_GATEWAY_TOKENS", "/data/tokens.toml"),
            ("GNUPGHOME", "/data/gnupg"),
            ("PASSLESS_PASS_STORE_PATH", "/data/store"),
            ("PLAYWRIGHT_MCP_ALLOW_UNRESTRICTED_FILE_ACCESS", "1"),
            ("HTTPS_PROXY", "http://proxy:3128"),
            (EXTERNAL_PRINCIPAL_ENV, "token:forged"),
        ]
        .map(|(name, value)| (OsString::from(name), OsString::from(value)));
        let names = |wrapper: &Wrapper| {
            wrapper
                .environment(vars.clone())
                .into_iter()
                .map(|(name, _)| name.into_string().unwrap())
                .collect::<Vec<_>>()
        };
        let mut wrapper = Wrapper {
            program: default_program().to_path_buf(),
            with_access_tool: false,
            pass_env: Vec::new(),
        };
        assert_eq!(
            names(&wrapper),
            [
                "PATH",
                "HOME",
                "LC_TIME",
                "PASSLESS_CONFIG",
                "XDG_RUNTIME_DIR"
            ]
        );
        wrapper.pass_env = vec!["HTTPS_PROXY".into(), EXTERNAL_PRINCIPAL_ENV.into()];
        assert_eq!(
            names(&wrapper).last().map(String::as_str),
            Some("HTTPS_PROXY")
        );
        assert!(
            !names(&wrapper)
                .iter()
                .any(|name| name == EXTERNAL_PRINCIPAL_ENV)
        );

        assert!(check_pass_env("HTTPS_PROXY").is_ok());
        for bad in ["", "A=B", "A\0", EXTERNAL_PRINCIPAL_ENV] {
            assert!(check_pass_env(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_lost_call_is_refused_until_the_agent_knows_or_has_gone_on() {
        let start = Instant::now();
        let at = |seconds: u64| start + Duration::from_secs(seconds);
        let (click, other, look) = (Some(1), Some(2), None);
        // Each step: the call, when it arrived, when its turn came, and whether it is refused.
        type Step = (Option<u64>, u64, u64, bool);
        let check = |keys: &[u64], steps: &[Step]| {
            // The first was lost at 100, the second at 105.
            let mut unheard = Unheard::default();
            for (key, since) in keys.iter().zip([100, 105]) {
                unheard.remember(*key, at(since));
            }
            for (key, arrived, now, refused) in steps {
                let is_repeated = unheard.is_repeated(*key, at(*arrived), at(*now));
                assert_eq!(is_repeated, *refused, "{key:?} at {arrived} of {steps:?}");
            }
        };
        // Refused once, however late it comes, then it is meant.
        check(
            &[1],
            &[
                (click, 101, 101, true),
                (click, 102, 102, false),
                (click, 103, 103, false),
            ],
        );
        check(&[1], &[(click, 900, 900, true), (click, 901, 901, false)]);
        // What was sent before the agent was told is refused as well. It does not prolong that.
        check(
            &[1],
            &[
                (click, 101, 105, true),
                (click, 104, 106, true),
                (click, 106, 107, false),
            ],
        );
        // Others that waited, or were lost with it, do not let it through.
        check(
            &[1],
            &[
                (other, 90, 101, false),
                (other, 102, 102, false),
                (look, 103, 103, false),
                (click, 104, 104, true),
            ],
        );
        // Once the agent has gone on it is a new call.
        check(&[1], &[(look, 111, 111, false), (click, 112, 112, false)]);
        // Each lost call is remembered, and the repetition of one says nothing about the others.
        check(
            &[1, 2],
            &[
                (other, 113, 113, true),
                (click, 114, 114, true),
                (other, 115, 115, false),
                (click, 116, 116, false),
            ],
        );
        // Also one that is lost a second time.
        let mut unheard = Unheard::default();
        for ended in [100, 110] {
            unheard.remember(1, at(ended));
            assert!(unheard.is_repeated(click, at(ended + 1), at(ended + 1)));
            assert!(!unheard.is_repeated(click, at(ended + 2), at(ended + 2)));
        }
    }
}
