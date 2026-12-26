//! `passless agent mcp` when browsers run in slots (docs/raa/slots.md): the MCP server runs in the slot of
//! its browser, started by the daemon, and not as a child of this process.
//!
//! ```text
//! MCP client ── stdio ──> wrapper (this process) ── three pipes ──> MCP server, in a slot
//!                           │                                        └── the port of the browser's relay
//!                           ├── link ──> daemon: "which browser?" and snapshots
//!                           └── holder link ──> the principal session, as without slots
//! ```
//!
//! The server never gets the client's own stdio, only pipes, and what it writes is relayed. When this process
//! ends, however it does, the link closes, and the daemon ends the slot with all that runs there.

use super::agent_browser::path_with;
use super::mcp_relay::{RelayHandle, Snapshots, Tools, start_relay};
use super::mcp_session::{
    AdminDaemon, Health, POLL_INTERVAL, SessionKeeper, StopRequest, lock, poll, shutdown,
};

use std::io::{BufReader, PipeReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use passless_core::agent::protocol::ErrorCode;
use passless_core::slot::{EXIT_NO_SLOT, RELAY_PORT, SERVER_DIR};
use passless_core::{Error, McpAdapterKind, Result};

use crate::agent::client::ClientError;
use crate::agent::slot_link::{self, Reader, ToDaemon, ToWrapper, Writer};

/// How much of what the server writes to its standard error is passed on. It can write without an end.
const MAX_ERRORS: u64 = 1024 * 1024;
/// How long the daemon may take to read a snapshot from the slot.
const SNAPSHOT_WITHIN: Duration = Duration::from_secs(30);
/// How often this looks whether the server or the session is over.
const LOOK: Duration = Duration::from_millis(100);
/// Variables that the server gets from this process, besides those of `PLAYWRIGHT_MCP_*` and
/// `CHROME_DEVTOOLS_MCP_*`.
const KEPT_ENV: [&str; 3] = ["LANG", "LC_ALL", "TZ"];

/// Run the MCP server `command` in a slot until it or the session ends, or this process is told to stop.
pub(super) fn run(
    kind: McpAdapterKind,
    command: &[PathBuf],
    keeper: &Arc<Mutex<SessionKeeper<AdminDaemon>>>,
    mut tools: Tools,
) -> Result<()> {
    let stop = StopRequest::register()?;
    let failed = |e: std::io::Error| Error::Other(format!("failed to prepare the MCP server: {e}"));
    let (their_input, input) = std::io::pipe().map_err(failed)?;
    let (output, their_output) = std::io::pipe().map_err(failed)?;
    let (errors, their_errors) = std::io::pipe().map_err(failed)?;
    let (link, their_link) = UnixStream::pair().map_err(failed)?;
    let (label, args) = arguments(kind, command)?;
    let stdio = [
        their_input.as_raw_fd(),
        their_output.as_raw_fd(),
        their_errors.as_raw_fd(),
    ];
    let env = environment(command, std::env::vars_os());
    let started = lock(keeper).start_server(args, env, stdio, their_link.as_raw_fd());
    if let Err(e) = started {
        shutdown(keeper, true);
        if let ClientError::Protocol(refusal) = &e
            && refusal.code == ErrorCode::Busy
        {
            eprintln!("Error: {}", refusal.message);
            std::process::exit(EXIT_NO_SLOT);
        }
        return Err(Error::Other(format!(
            "failed to start {label} in a browser slot: {e}"
        )));
    }
    // Only the server has these now: its end is the end of what comes from them.
    drop((their_input, their_output, their_errors, their_link));

    let (reader, writer) = slot_link::split(link).map_err(failed)?;
    let writer = Arc::new(writer);
    let (listener, snapshots) = answer_daemon(reader, writer.clone(), keeper.clone())?;
    tools.has_slot_proxy = true;
    if kind == McpAdapterKind::Playwright {
        tools.snapshots = Some(Arc::new(SlotSnapshots {
            writer: writer.clone(),
            snapshots: Mutex::new(snapshots),
        }));
    }
    spawn("passless-mcp-errors", move || pass_on_errors(errors))?;
    let relay = start_relay(
        tools,
        BufReader::new(std::io::stdin()),
        std::io::stdout(),
        input,
        BufReader::new(output),
    );
    let result = supervise(label, keeper, &stop, &relay, &listener);
    writer.close();
    result
}

fn supervise(
    label: &str,
    keeper: &Mutex<SessionKeeper<AdminDaemon>>,
    stop: &StopRequest,
    relay: &RelayHandle,
    listener: &thread::JoinHandle<()>,
) -> Result<()> {
    let mut last_poll = Instant::now();
    loop {
        // With the link, the daemon has ended the server; the client still gets what it wrote before.
        if relay.is_over() || listener.is_finished() {
            let end = Instant::now() + POLL_INTERVAL;
            while !relay.is_over() && Instant::now() < end {
                thread::sleep(LOOK);
            }
            shutdown(keeper, true);
            return match relay.has_client_left() {
                true => Ok(()),
                false => Err(Error::Other(format!(
                    "{label} has ended, or its browser slot was lost: the log of the daemon says which"
                ))),
            };
        }
        if stop.is_made() {
            shutdown(keeper, true);
            return Err(Error::Other("terminated by signal".to_string()));
        }
        if last_poll.elapsed() >= POLL_INTERVAL {
            last_poll = Instant::now();
            if let Health::Ended(message) = poll(keeper) {
                shutdown(keeper, false);
                return Err(Error::Other(format!("{message}; stopped {label}")));
            }
        }
        thread::sleep(LOOK);
    }
}

/// Answer what the daemon asks over the link, in threads of their own: a browser may take a while. The first
/// ends with the link. The receiver gets the snapshots that this process asked for.
#[allow(clippy::type_complexity)]
fn answer_daemon(
    mut reader: Reader,
    writer: Arc<Writer>,
    keeper: Arc<Mutex<SessionKeeper<AdminDaemon>>>,
) -> Result<(thread::JoinHandle<()>, Receiver<Option<String>>)> {
    let (ask, asked) = mpsc::channel::<()>();
    spawn("passless-mcp-browser", move || {
        for () in asked {
            let answer = match lock(&keeper).ensure() {
                Ok(endpoint) => ToDaemon::Browser { endpoint },
                Err(e) => ToDaemon::NoBrowser {
                    class: e.report().to_string(),
                },
            };
            if writer.send(&answer).is_err() {
                return;
            }
        }
    })?;
    let (sender, snapshots) = mpsc::channel();
    let listener = spawn("passless-mcp-link", move || {
        while let Ok(Some(message)) = reader.receive() {
            let _ = match message {
                ToWrapper::EnsureBrowser => ask.send(()).is_ok(),
                ToWrapper::Snapshot { content } => sender.send(content).is_ok(),
            };
        }
    })?;
    Ok((listener, snapshots))
}

fn spawn(name: &str, run: impl FnOnce() + Send + 'static) -> Result<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name(name.to_string())
        .spawn(run)
        .map_err(|e| Error::Other(format!("failed to start a thread: {e}")))
}

struct SlotSnapshots {
    writer: Arc<Writer>,
    snapshots: Mutex<Receiver<Option<String>>>,
}

impl Snapshots for SlotSnapshots {
    fn read(&self, stamp: &str) -> Option<String> {
        let snapshots = lock(&self.snapshots);
        // The answer to a question that was given up.
        while snapshots.try_recv().is_ok() {}
        let stamp = stamp.to_string();
        self.writer.send(&ToDaemon::ReadSnapshot { stamp }).ok()?;
        snapshots.recv_timeout(SNAPSHOT_WITHIN).ok()?
    }
}

/// The name of the server, and its command line in the slot: `command` with the address of its browser,
/// which starts when the server first asks for it.
fn arguments(kind: McpAdapterKind, command: &[PathBuf]) -> Result<(&'static str, Vec<String>)> {
    let browser = format!("http://127.0.0.1:{RELAY_PORT}");
    let (label, more) = match kind {
        McpAdapterKind::Playwright => ("Playwright MCP", vec!["--cdp-endpoint".into(), browser]),
        McpAdapterKind::ChromeDevtools => (
            "chrome-devtools-mcp",
            vec![
                "--browserUrl".into(),
                browser,
                "--no-usage-statistics".into(),
            ],
        ),
    };
    let args = command
        .iter()
        .map(|arg| arg.to_str().map(str::to_string))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| Error::Other(format!("an argument of {label} is not UTF-8")))?;
    // `npx --yes <package>`, and then the user's arguments, which can override the ones of chrome-devtools-mcp.
    let at = match kind {
        McpAdapterKind::Playwright => args.len(),
        McpAdapterKind::ChromeDevtools => args.len().min(3),
    };
    let mut all = args[..at].to_vec();
    all.extend(more);
    all.extend_from_slice(&args[at..]);
    Ok((label, all))
}

/// The environment of the server in the slot, which has nothing of this process's own but what is meant for
/// the server.
fn environment(
    command: &[PathBuf],
    own: impl Iterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Vec<(String, String)> {
    let is_kept = |name: &str| {
        let is_servers =
            name.starts_with("PLAYWRIGHT_MCP_") || name.starts_with("CHROME_DEVTOOLS_MCP_");
        // Which browser it uses is not up to the environment.
        KEPT_ENV.contains(&name) || (is_servers && !name.contains("_CDP_"))
    };
    let mut env = vec![("HOME".to_string(), SERVER_DIR.to_string())];
    let path = path_with(command[0].parent()).and_then(|path| path.into_string().ok());
    env.extend(path.map(|path| ("PATH".to_string(), path)));
    env.extend(
        own.filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
            .filter(|(name, _)| is_kept(name)),
    );
    env
}

/// Pass on what the server writes to its standard error, up to [`MAX_ERRORS`].
fn pass_on_errors(mut errors: PipeReader) {
    let _ = std::io::copy(&mut (&mut errors).take(MAX_ERRORS), &mut std::io::stderr());
    let mut byte = [0];
    if matches!(errors.read(&mut byte), Ok(1..)) {
        let _ = writeln!(
            std::io::stderr(),
            "\npassless: the MCP server wrote more than {MAX_ERRORS} bytes of errors; the rest is dropped"
        );
        let _ = std::io::copy(&mut errors, &mut std::io::sink());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command(args: &[&str]) -> Vec<PathBuf> {
        args.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn both_servers_find_their_browser_at_the_same_address() {
        let npx = command(&["/usr/bin/npx", "--yes", "package", "--extra"]);
        let (_, args) = arguments(McpAdapterKind::Playwright, &npx).unwrap();
        assert_eq!(
            args[3..],
            ["--extra", "--cdp-endpoint", "http://127.0.0.1:9222"]
        );
        let (_, args) = arguments(McpAdapterKind::ChromeDevtools, &npx).unwrap();
        assert_eq!(
            args[3..],
            [
                "--browserUrl",
                "http://127.0.0.1:9222",
                "--no-usage-statistics",
                "--extra"
            ]
        );
    }

    #[test]
    fn the_server_gets_no_other_variable() {
        let own = [
            ("LANG", "C"),
            ("PASSLESS_FIRECRAWL_API_KEY", "secret"),
            ("PATH", "/own"),
            ("HOME", "/home/user"),
            ("PLAYWRIGHT_MCP_CAPS", "pdf"),
            ("PLAYWRIGHT_MCP_CDP_ENDPOINT", "http://elsewhere"),
            ("PLAYWRIGHT_MCP_CDP_HEADERS", "secret"),
        ];
        let own = own.map(|(name, value)| (name.into(), value.into()));
        let env = environment(&command(&["/opt/node/npx"]), own.into_iter());
        let names: Vec<_> = env.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["HOME", "PATH", "LANG", "PLAYWRIGHT_MCP_CAPS"]);
        assert_eq!(env[0].1, SERVER_DIR);
        assert!(env[1].1.starts_with("/opt/node"));
    }
}
