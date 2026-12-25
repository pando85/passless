//! `passless agent mcp playwright` started by an MCP client outside a principal session: the
//! process the client spawned keeps the MCP stdio connection, and the Playwright MCP server, across
//! daemon restarts (ADR 0014 §4.3).
//!
//! ```text
//! MCP client ── stdio ──> wrapper (this process, the client's child)
//!                           ├── Playwright MCP server (its child; inherits the stdio)
//!                           │     └── GET /json/version (bearer) ──> discovery bootstrap (in the wrapper)
//!                           └── holder link (socketpair) ──> `passless agent mcp-session-holder`
//!                                 a principal session the daemon launched; it alone holds fd 3
//! ```
//!
//! The holder is this wrapper's helper process and nothing more. The session broker of ADR 0015,
//! which will keep and lend signed-in browser sessions, is another thing.
//!
//! Before, the daemon ran the Playwright MCP server inside the principal session with the client's
//! stdio, and the wrapper only waited for the session over the admin socket. Stopping the daemon
//! ended the session tree that held the client's stdio (the principal is bound to the daemon by
//! `PR_SET_PDEATHSIG`, the daemon's shutdown terminates its sessions, and systemd stops the
//! unit's whole cgroup), and the wrapper exited 1 on the admin socket's EOF: the MCP connection
//! was gone, and a client that does not restart MCP servers (opencode) lost the tools.
//!
//! Principal binding is unchanged:
//! - every principal session, the first one and each re-established one, is launched with the same
//!   admin request as `agent run` (`LaunchPrincipal`): the peer checks, the profile's
//!   authorization and limits and the same-user / distinct-UID rules are the daemon's, and grants
//!   and policy come from whichever daemon launches it;
//! - the capability descriptor never leaves the holder, and the wrapper holds no daemon-issued
//!   capability or bearer: it never sees fd 3 and never caches an endpoint, each discovery asks
//!   the current holder. The bootstrap bearer is the wrapper's own, given only to its child;
//! - the holder answers one request, "ensure the browser" (with `direct_cdp`), and exits on its
//!   stdin's EOF, after a sign that its session is no longer valid, or when its parent (the
//!   daemon) is gone;
//! - why a session ended comes from the daemon that ended it (`AdminRequest::SessionEnd`, a
//!   reason it records before it stops the session's process), never from timing. A session it
//!   revoked, terminated or ended with its profile is not re-established: the wrapper exits, as
//!   it did before; so does one it cannot explain (an older daemon, after the grace period).
//!   Re-established, lazily on the next browser tool call: a session lost with its daemon
//!   instance (the daemon is gone, or another daemon process answers), an expired one (once per
//!   expiry, and not a renewal that expired before its first use), and one the wrapper revoked
//!   itself (its holder did not answer in time, or broke the protocol);
//! - the holder also answers one more request since protocol 2, "request access" (ADR 0014
//!   amendment section 2.3), which it maps one to one to `PrincipalRequest::RequestAccess` on its
//!   own session. The session owns the browser, so a `register` approval binds to the right
//!   ceremonies. The wrapper sends it only for the opt-in `--with-access-tool` relay
//!   ([`super::mcp_relay`]), which is otherwise absent: without the flag the Playwright MCP server
//!   inherits the client's stdio and the holder never sees that request;
//! - this applies only when the session runs as the wrapper's own Unix user. A profile whose
//!   sessions run as another user needs the MCP server to run as that user, inside the session, so
//!   the wrapper falls back to the in-session server, which does not survive a restart.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use passless_core::agent::protocol::{
    AccessRequestStatus, AdminRequest, AdminResponse, ErrorCode, GrantAction,
    PrincipalCredentialList, ProtocolError, RecommendedAction,
};
use passless_core::agent::{
    BrowserCookie, ExternalPrincipal, PrincipalRequest, PrincipalResponse, PrincipalSessionId,
    ProfileId, SessionEndReason,
};
use passless_core::{Error, McpAdapterKind, Result};

use serde::{Deserialize, Serialize};

use crate::agent::cdp_bootstrap::{CdpBootstrap, EnsureError};
use crate::agent::client::{
    AdminClient, ClientError, DaemonInstance, PrincipalClient, resolve_runtime_base,
};

use super::firecrawl::{SignedInBrowser, SignedInScrape};
use super::mcp_relay::{AccessCall, AccessTool, AccountsResult, ScrapeTool, ToolResult, Tools};
use super::site_tools::{self, AsksDaemon, SiteTools};

/// The hidden subcommand the wrapper launches as its principal session.
const HOLDER_SUBCOMMAND: &str = "mcp-session-holder";
/// The holder protocol (one JSON object per line). A holder of another version is refused.
/// Version 2 adds `RequestAccess`; version 3 its `account` and `ListAccounts`. `Cookies` and `Ask` came
/// later without a new version: only a wrapper of the same executable sends them, and a running older one
/// keeps its session after an upgrade.
const HOLDER_PROTOCOL: u32 = 3;
/// Bounds on admin requests: a launch, and the cheap ones (probe, revoke).
const ADMIN_TIMEOUT: Duration = Duration::from_secs(10);
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a new holder may take to say hello.
const HELLO_TIMEOUT: Duration = Duration::from_secs(15);
/// How long one "ensure the browser" may take: a launch waits up to 30 s for the extension.
const ENSURE_TIMEOUT: Duration = Duration::from_secs(90);
/// What a "request access" may take beyond its own `wait_ms`: the daemon answers within it, so
/// this only bounds a holder that stopped answering.
const ACCESS_MARGIN: Duration = Duration::from_secs(30);
/// How long a session lost while its daemon still answers may stay undecided: a daemon that is
/// shutting down stops answering within this time; one that keeps answering ended the session.
const LOST_GRACE: Duration = Duration::from_secs(10);
/// How often the wrapper checks its session, and the holder its parent.
const POLL_INTERVAL: Duration = Duration::from_secs(1);
/// How long the Playwright MCP server gets to exit after SIGTERM.
const STOP_GRACE: Duration = Duration::from_secs(5);
/// The longest line either side accepts.
const MAX_LINE: u64 = 64 * 1024;

/// What the wrapper asks the holder.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum HolderRequest {
    Ensure,
    /// Protocol 2: `PrincipalRequest::RequestAccess` on the holder's own session.
    RequestAccess {
        rp_id: String,
        action: GrantAction,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait_ms: Option<u64>,
        /// Protocol 3: the account to sign in as.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
    },
    /// Protocol 3: `PrincipalRequest::ListCredentials { rp_id }` on the holder's own session.
    ListAccounts {
        rp_id: String,
    },
    /// `PrincipalRequest::BrowserCookies` on the holder's own session.
    Cookies {
        url: String,
    },
    /// A request of the site tools ([`site_tools::is_allowed`]) on the holder's own session.
    Ask {
        request: Box<PrincipalRequest>,
    },
}

/// What the holder says, one line each.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum HolderMessage {
    /// The first line: the protocol and the Unix user the session runs as.
    Hello { protocol: u32, uid: u32, gid: u32 },
    /// The managed browser's CDP websocket endpoint.
    Ensured { endpoint: String },
    /// The daemon's answer to a `RequestAccess` (every state is a normal answer).
    AccessRequest { status: AccessRequestStatus },
    /// The daemon's answer to a `ListAccounts`.
    Accounts { list: PrincipalCredentialList },
    /// The daemon's answer to a `Cookies`.
    Cookies { cookies: Vec<BrowserCookie> },
    /// The daemon's answer to an `Ask`.
    Answer { response: Box<PrincipalResponse> },
    /// Protocol 3: the daemon refused a request other than `Ensure` with this error; the session
    /// is fine. The tool returns the error as the daemon gave it.
    Rejected { error: ProtocolError },
    /// The daemon refused or failed. `session_gone`: the session itself is no longer valid, and
    /// the holder exits after saying so.
    Failed { message: String, session_gone: bool },
}

// ---------------------------------------------------------------------------------------------
// The holder: `passless agent mcp-session-holder`, inside the principal session.
// ---------------------------------------------------------------------------------------------

/// `passless agent mcp-session-holder --profile P [--url U]`.
pub fn serve_holder(profile: &str, url: Option<&str>) -> Result<()> {
    let base = resolve_runtime_base().map_err(client_error)?;
    match PrincipalClient::connect_launched(&base, profile) {
        Ok(_) => {}
        Err(ClientError::NoControlFd) => {
            return Err(Error::Other(format!(
                "`agent {HOLDER_SUBCOMMAND}` is internal to `agent mcp playwright` and only runs \
                 in the principal session that command starts"
            )));
        }
        Err(e) => return Err(client_error(e)),
    }
    // SAFETY: `dup` of this process's own stdin; the new descriptor is owned by the stream.
    let input = unsafe {
        let fd = libc::fcntl(libc::STDIN_FILENO, libc::F_DUPFD_CLOEXEC, 3);
        if fd < 0 {
            return Err(Error::Other(format!(
                "cannot read the wrapper's requests: {}",
                std::io::Error::last_os_error()
            )));
        }
        std::fs::File::from_raw_fd(fd)
    };
    let parent = unsafe { libc::getppid() };
    let identity = own_ids();
    serve(
        input,
        &mut std::io::stdout().lock(),
        identity,
        &|| unsafe { libc::getppid() } == parent,
        &mut |request| match request {
            HolderRequest::Ensure => holder_ensure(profile, url),
            HolderRequest::RequestAccess {
                rp_id,
                action,
                note,
                wait_ms,
                account,
            } => holder_request_access(profile, rp_id, action, note, wait_ms, account),
            HolderRequest::ListAccounts { rp_id } => holder_list_accounts(profile, rp_id),
            HolderRequest::Cookies { url } => holder_cookies(profile, url),
            HolderRequest::Ask { request } => holder_ask(profile, *request),
        },
    )
}

/// The holder's loop: hello, then one answer per request, until the wrapper closes the link (`Ok`)
/// or the session or its daemon is gone (`Err`).
fn serve<R: Read + AsRawFd, W: Write>(
    input: R,
    output: &mut W,
    (uid, gid): (u32, u32),
    parented: &dyn Fn() -> bool,
    handle: &mut dyn FnMut(HolderRequest) -> HolderMessage,
) -> Result<()> {
    let io_error = |e: std::io::Error| Error::Other(format!("holder link: {e}"));
    write_message(
        output,
        &HolderMessage::Hello {
            protocol: HOLDER_PROTOCOL,
            uid,
            gid,
        },
    )
    .map_err(io_error)?;
    let fd = input.as_raw_fd();
    let mut reader = BufReader::new(input);
    loop {
        if reader.buffer().is_empty() && !readable(fd, POLL_INTERVAL) {
            if !parented() {
                return Err(Error::Other(
                    "the daemon that launched this principal session is gone".to_string(),
                ));
            }
            continue;
        }
        let Some(line) = read_line(&mut reader).map_err(io_error)? else {
            return Ok(());
        };
        let request: HolderRequest = serde_json::from_slice(&line)
            .map_err(|e| Error::Other(format!("holder link: malformed request: {e}")))?;
        let reply = handle(request);
        let gone = matches!(
            reply,
            HolderMessage::Failed {
                session_gone: true,
                ..
            }
        );
        write_message(output, &reply).map_err(io_error)?;
        if gone {
            return Err(Error::Other(
                "the principal session is no longer valid".to_string(),
            ));
        }
    }
}

/// `EnsureBrowser` for an endpoint (`direct_cdp`), over this session's capability.
fn holder_ensure(profile: &str, url: Option<&str>) -> HolderMessage {
    let result = resolve_runtime_base()
        .and_then(|base| PrincipalClient::connect_launched(&base, profile))
        .and_then(|mut client| {
            client.request(PrincipalRequest::EnsureBrowser {
                start_url: url.map(ToOwned::to_owned),
                headed: false,
                direct_cdp: true,
            })
        });
    match result {
        Ok(PrincipalResponse::BrowserEnsured(status)) => match status.cdp_endpoint {
            Some(endpoint) => HolderMessage::Ensured { endpoint },
            None => HolderMessage::Failed {
                message: "agent ensured a browser but returned no CDP endpoint".to_string(),
                session_gone: false,
            },
        },
        Ok(_) => HolderMessage::Failed {
            message: "agent returned an unexpected EnsureBrowser response".to_string(),
            session_gone: false,
        },
        Err(e) => HolderMessage::Failed {
            session_gone: session_gone(&e),
            message: e.to_string(),
        },
    }
}

/// `RequestAccess` over this session's capability (ADR 0014 amendment section 2.3): the session
/// that owns the browser asks, so a `register` approval binds to this browser's ceremonies. The
/// daemon answers within `wait_ms`; every state is an answer, a refusal of the request itself
/// (malformed, unauthorized) a `Failed`.
fn holder_request_access(
    profile: &str,
    rp_id: String,
    action: GrantAction,
    note: Option<String>,
    wait_ms: Option<u64>,
    account: Option<String>,
) -> HolderMessage {
    let result = resolve_runtime_base()
        .and_then(|base| PrincipalClient::connect_launched(&base, profile))
        .and_then(|mut client| {
            client.request(PrincipalRequest::RequestAccess {
                rp_id,
                action,
                note,
                wait_ms,
                account,
            })
        });
    match result {
        Ok(PrincipalResponse::AccessRequest(status)) => HolderMessage::AccessRequest { status },
        Ok(_) => HolderMessage::Failed {
            message: "agent returned an unexpected RequestAccess response".to_string(),
            session_gone: false,
        },
        Err(e) => tool_failure(e),
    }
}

/// `BrowserCookies { url }` over this session's capability: the cookies this profile's browser
/// sends to `url`.
fn holder_cookies(profile: &str, url: String) -> HolderMessage {
    let result = resolve_runtime_base()
        .and_then(|base| PrincipalClient::connect_launched(&base, profile))
        .and_then(|mut client| client.request(PrincipalRequest::BrowserCookies { url }));
    match result {
        Ok(PrincipalResponse::BrowserCookies { cookies }) => HolderMessage::Cookies { cookies },
        Ok(_) => HolderMessage::Failed {
            message: "agent returned an unexpected BrowserCookies response".to_string(),
            session_gone: false,
        },
        Err(e) => tool_failure(e),
    }
}

/// A request of the site tools over this session's capability.
fn holder_ask(profile: &str, request: PrincipalRequest) -> HolderMessage {
    if !site_tools::is_allowed(&request) {
        return HolderMessage::Failed {
            message: "the holder does not pass on this request".to_string(),
            session_gone: false,
        };
    }
    let result = resolve_runtime_base()
        .and_then(|base| PrincipalClient::connect_launched(&base, profile))
        .and_then(|mut client| client.request(request));
    match result {
        Ok(response) => HolderMessage::Answer {
            response: Box::new(response),
        },
        Err(e) => tool_failure(e),
    }
}

/// `ListCredentials { rp_id }` over this session's capability: the accounts this profile may sign
/// in as at `rp_id`.
fn holder_list_accounts(profile: &str, rp_id: String) -> HolderMessage {
    // The daemon answers for the session's own profile; the id only names it.
    let profile_id = match ProfileId::new(profile) {
        Ok(profile_id) => profile_id,
        Err(e) => {
            return HolderMessage::Failed {
                message: format!("invalid profile: {e}"),
                session_gone: false,
            };
        }
    };
    let result = resolve_runtime_base()
        .and_then(|base| PrincipalClient::connect_launched(&base, profile))
        .and_then(|mut client| {
            client.request(PrincipalRequest::ListCredentials {
                profile_id,
                rp_id: Some(rp_id),
            })
        });
    match result {
        Ok(PrincipalResponse::CredentialList(list)) => HolderMessage::Accounts { list },
        Ok(_) => HolderMessage::Failed {
            message: "agent returned an unexpected ListCredentials response".to_string(),
            session_gone: false,
        },
        Err(e) => tool_failure(e),
    }
}

/// A failed tool request: the daemon's own refusal is passed on as it is (`Rejected`), unless it
/// means the session is gone.
fn tool_failure(error: ClientError) -> HolderMessage {
    match error {
        error if session_gone(&error) => HolderMessage::Failed {
            message: error.to_string(),
            session_gone: true,
        },
        ClientError::Protocol(error) => HolderMessage::Rejected { error },
        error => HolderMessage::Failed {
            message: error.to_string(),
            session_gone: false,
        },
    }
}

/// Whether a failed principal request means that this session no longer exists for the daemon:
/// it is not running, the socket broke, or the capability is not (or no longer) accepted.
fn session_gone(error: &ClientError) -> bool {
    match error {
        ClientError::DaemonNotRunning { .. }
        | ClientError::Io(_)
        | ClientError::Codec(_)
        | ClientError::NoControlFd
        | ClientError::MissingCapability { .. } => true,
        ClientError::Protocol(e) => e.code == ErrorCode::Unauthorized,
        _ => false,
    }
}

// ---------------------------------------------------------------------------------------------
// The wrapper's view of its session: a small state machine over a daemon and a holder link.
// ---------------------------------------------------------------------------------------------

/// A launched session: the link to its holder, the daemon instance that launched it, its id.
pub(crate) struct Launched<L, S> {
    link: L,
    instance: Option<DaemonInstance>,
    session: S,
}

#[derive(Debug, PartialEq)]
pub(crate) enum LaunchError {
    /// Nothing answers on the admin socket (or it does not answer in time).
    Unreachable(String),
    /// The daemon answered and refused, or the session did not start. `fatal`: the daemon
    /// refused the profile itself (unknown or disabled), which no retry changes.
    Refused { message: String, fatal: bool },
    /// The profile's sessions run as another Unix user.
    ForeignUser { uid: u32, gid: u32 },
}

/// The daemon as the admin socket shows it now.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Probe {
    /// Nothing listens: the daemon that was there is gone.
    Down,
    /// A connection, but no answer in time (a daemon that is shutting down, or busy).
    Silent,
    /// A daemon answers; which process, if the kernel says.
    Answering(Option<DaemonInstance>),
}

/// What the daemon says about a session (`AdminRequest::SessionEnd`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum SessionEnd {
    Running,
    /// It ended, for this recorded reason.
    Ended(SessionEndReason),
    /// The daemon cannot say: it predates the request, or no longer knows the session.
    Unknown,
}

/// Why the link to a holder is unusable.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum LinkLost {
    /// The holder closed it: the session process is gone.
    Closed,
    /// No answer in time, or not one the protocol allows: the holder may still run.
    Broken,
}

/// An answer of a live holder.
#[derive(Debug, PartialEq)]
pub(crate) enum HolderReply {
    Endpoint(String),
    /// The daemon's answer to a request for access.
    Access(AccessRequestStatus),
    /// The daemon's answer to a request for the site's accounts.
    Accounts(PrincipalCredentialList),
    /// The cookies the session's browser would send to a page.
    Cookies(Vec<BrowserCookie>),
    /// The daemon's answer to a request of the site tools.
    Answer(Box<PrincipalResponse>),
    /// The daemon refused or failed; the session is fine.
    Refused(String),
    /// The daemon refused a tool request with this error; the session is fine.
    Rejected(ProtocolError),
    /// The session is no longer valid (the holder exits).
    SessionGone(String),
}

pub(crate) trait Daemon {
    type Link: Link;
    type Session;
    fn launch(&mut self) -> std::result::Result<Launched<Self::Link, Self::Session>, LaunchError>;
    fn probe(&mut self) -> Probe;
    /// Why the daemon ended a session (asked of the daemon that launched it).
    fn session_end(&mut self, session: &Self::Session) -> SessionEnd;
    /// Revoke a session; `true` when this revocation ended it (the daemon still had it).
    fn revoke(&mut self, session: &Self::Session) -> bool;
}

pub(crate) trait Link {
    fn ensure(&mut self) -> std::result::Result<HolderReply, LinkLost>;
    /// Ask the holder's session for access (`RequestAccess`); may wait for the human.
    fn request_access(&mut self, call: &AccessCall) -> std::result::Result<HolderReply, LinkLost>;
    /// Ask the holder's session for the accounts it may sign in as at `rp_id`.
    fn list_accounts(&mut self, rp_id: &str) -> std::result::Result<HolderReply, LinkLost>;
    /// Ask the holder's session for the cookies its browser would send to `url`.
    fn cookies(&mut self, url: &str) -> std::result::Result<HolderReply, LinkLost>;
    /// Pass on a request of the site tools.
    fn ask(&mut self, request: &PrincipalRequest) -> std::result::Result<HolderReply, LinkLost>;
    /// Without blocking: whether the holder went away (`Closed`) or spoke unasked (`Broken`)
    /// since the last request.
    fn lost(&mut self) -> Option<LinkLost>;
}

/// How the current session came to be, for the renewal limit.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Origin {
    /// Launched to replace an expired session.
    renewal: bool,
    /// It handed out an endpoint at least once.
    served: bool,
}

enum State<L, S> {
    Live {
        link: L,
        instance: Option<DaemonInstance>,
        session: S,
        origin: Origin,
    },
    /// The session is gone; `instance` launched it.
    Lost {
        instance: Option<DaemonInstance>,
        session: S,
        origin: Origin,
        since: Instant,
    },
    /// No session, and launching one is allowed: the next browser request does. `renewal`: the
    /// one it replaces expired.
    Idle { renewal: bool },
    /// No new session, for the reason given: the wrapper exits.
    Ended(String),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Health {
    Running,
    /// The live daemon ended the session for good; the wrapper exits with this message.
    Ended(String),
}

enum Resolution {
    /// The daemon is down: the next request launches when it is back.
    Down,
    /// Another daemon instance answers, or the session expired: launch now.
    Relaunch,
    /// Not decided yet (no answer, or the end not recorded yet).
    Pending,
    /// No new session.
    Ended,
}

/// The wrapper's principal session: launched at start, re-established after its daemon went
/// away or after it expired, never after the live daemon ended it on purpose.
pub(crate) struct SessionKeeper<D: Daemon> {
    daemon: D,
    state: State<D::Link, D::Session>,
    grace: Duration,
}

impl<D: Daemon> SessionKeeper<D> {
    /// Launch the first session; failing that, the wrapper does not start.
    pub(crate) fn start(mut daemon: D, grace: Duration) -> std::result::Result<Self, LaunchError> {
        let launched = daemon.launch()?;
        Ok(Self {
            daemon,
            state: live(launched, false),
            grace,
        })
    }

    /// The managed browser's endpoint, from the current session's holder, after re-establishing
    /// the session if its daemon went away or it expired. At most one launch per call, and never
    /// blocks beyond the admin and link timeouts.
    pub(crate) fn ensure(&mut self) -> std::result::Result<String, EnsureError> {
        match self.dispatch(&mut |link| link.ensure())? {
            HolderReply::Endpoint(endpoint) => Ok(endpoint),
            _ => Err(unexpected_reply()),
        }
    }

    /// Ask the current session's daemon for access (`RequestAccess`), after re-establishing the
    /// session like [`Self::ensure`] does. Blocks for the human's decision, up to the call's
    /// `wait_ms` plus [`ACCESS_MARGIN`]; the keeper is held meanwhile, so the wrapper's other
    /// requests to its holder queue behind it.
    /// The daemon's own refusal of the request is the inner error.
    pub(crate) fn request_access(
        &mut self,
        call: &AccessCall,
    ) -> std::result::Result<ToolResult, EnsureError> {
        match self.dispatch(&mut |link| link.request_access(call))? {
            HolderReply::Access(status) => Ok(Ok(status)),
            HolderReply::Rejected(error) => Ok(Err(error)),
            _ => Err(unexpected_reply()),
        }
    }

    /// The accounts the current session may sign in as at `rp_id`, after re-establishing the
    /// session like [`Self::ensure`] does.
    pub(crate) fn list_accounts(
        &mut self,
        rp_id: &str,
    ) -> std::result::Result<AccountsResult, EnsureError> {
        match self.dispatch(&mut |link| link.list_accounts(rp_id))? {
            HolderReply::Accounts(list) => Ok(Ok(list)),
            HolderReply::Rejected(error) => Ok(Err(error)),
            _ => Err(unexpected_reply()),
        }
    }

    /// The cookies the current session's browser would send to `url`. The daemon's refusal is the
    /// inner error.
    pub(crate) fn cookies(
        &mut self,
        url: &str,
    ) -> std::result::Result<std::result::Result<Vec<BrowserCookie>, ProtocolError>, EnsureError>
    {
        match self.dispatch(&mut |link| link.cookies(url))? {
            HolderReply::Cookies(cookies) => Ok(Ok(cookies)),
            HolderReply::Rejected(error) => Ok(Err(error)),
            _ => Err(unexpected_reply()),
        }
    }

    /// The daemon's answer to a request of the site tools, over the current session. Its refusal is the
    /// inner error.
    pub(crate) fn ask(
        &mut self,
        request: &PrincipalRequest,
    ) -> std::result::Result<std::result::Result<PrincipalResponse, ProtocolError>, EnsureError>
    {
        match self.dispatch(&mut |link| link.ask(request))? {
            HolderReply::Answer(response) => Ok(Ok(*response)),
            HolderReply::Rejected(error) => Ok(Err(error)),
            _ => Err(unexpected_reply()),
        }
    }

    /// Run `request` on the current session's link; a lost link is resolved (and the session
    /// re-established when the daemon's answers say so) exactly as for an ensure.
    fn dispatch(
        &mut self,
        request: &mut dyn FnMut(&mut D::Link) -> std::result::Result<HolderReply, LinkLost>,
    ) -> std::result::Result<HolderReply, EnsureError> {
        let mut launched = false;
        // Enough for: a lost link, its resolution, a launch, the request on the new link and,
        // if that one is lost too, its resolution (the single launch bounds the rest).
        for _ in 0..6 {
            match std::mem::replace(&mut self.state, State::Idle { renewal: false }) {
                State::Live {
                    mut link,
                    instance,
                    session,
                    mut origin,
                } => match request(&mut link) {
                    Ok(
                        reply @ (HolderReply::Endpoint(_)
                        | HolderReply::Access(_)
                        | HolderReply::Accounts(_)
                        | HolderReply::Cookies(_)
                        | HolderReply::Answer(_)
                        | HolderReply::Rejected(_)),
                    ) => {
                        if matches!(reply, HolderReply::Endpoint(_)) {
                            origin.served = true;
                        }
                        self.state = State::Live {
                            link,
                            instance,
                            session,
                            origin,
                        };
                        return Ok(reply);
                    }
                    Ok(HolderReply::Refused(message)) => {
                        self.state = State::Live {
                            link,
                            instance,
                            session,
                            origin,
                        };
                        return Err(EnsureError::from(message));
                    }
                    Ok(HolderReply::SessionGone(_)) | Err(LinkLost::Closed) => {
                        self.lose(link, instance, session, origin, false);
                    }
                    Err(LinkLost::Broken) => self.lose(link, instance, session, origin, true),
                },
                lost @ State::Lost { .. } => {
                    self.state = lost;
                    match self.resolve() {
                        Resolution::Relaunch => {}
                        Resolution::Down => return Err(unavailable("it does not answer")),
                        Resolution::Pending => return Err(session_lost()),
                        Resolution::Ended => return Err(self.ended_error()),
                    }
                }
                State::Idle { renewal } if launched => {
                    // A session launched by this very call is gone already: stop here rather
                    // than launch another; the next call decides.
                    self.state = State::Idle { renewal };
                    return Err(session_lost());
                }
                State::Idle { renewal } => {
                    launched = true;
                    match self.daemon.launch() {
                        Ok(new) => self.state = live(new, renewal),
                        Err(LaunchError::Unreachable(detail)) => {
                            self.state = State::Idle { renewal };
                            return Err(unavailable(&detail));
                        }
                        Err(LaunchError::Refused {
                            message,
                            fatal: false,
                        }) => {
                            self.state = State::Idle { renewal };
                            return Err(EnsureError::from(message));
                        }
                        Err(LaunchError::Refused {
                            message,
                            fatal: true,
                        }) => {
                            self.state = State::Ended(format!(
                                "the daemon refuses this MCP server's profile ({message}); it \
                                 is not re-established"
                            ));
                            return Err(self.ended_error());
                        }
                        Err(LaunchError::ForeignUser { uid, gid }) => {
                            // The profile changed under a running wrapper: its server would
                            // have to run as that user now.
                            self.state = State::Ended(format!(
                                "the profile's principal sessions now run as uid {uid} gid \
                                 {gid}, not as this MCP server's user; restart the MCP server"
                            ));
                            return Err(self.ended_error());
                        }
                    }
                }
                ended @ State::Ended(_) => {
                    self.state = ended;
                    return Err(self.ended_error());
                }
            }
        }
        Err(unavailable("the session could not be re-established"))
    }

    /// Notice a lost session between requests (the wrapper polls this), and tell whether the
    /// live daemon ended it for good.
    pub(crate) fn poll(&mut self) -> Health {
        if let State::Live { link, .. } = &mut self.state
            && let Some(how) = link.lost()
            && let State::Live {
                link,
                instance,
                session,
                origin,
            } = std::mem::replace(&mut self.state, State::Idle { renewal: false })
        {
            // Data nobody asked for is a protocol violation: that holder may still run.
            self.lose(link, instance, session, origin, how == LinkLost::Broken);
        }
        if matches!(self.state, State::Lost { .. }) {
            self.resolve();
        }
        match &self.state {
            State::Ended(message) => Health::Ended(message.clone()),
            _ => Health::Running,
        }
    }

    /// Close the link (the holder exits on its EOF), revoking the session too when asked.
    pub(crate) fn shutdown(&mut self, revoke: bool) {
        let ended = State::Ended("this MCP server is stopping".to_string());
        if let State::Live { link, session, .. } = std::mem::replace(&mut self.state, ended) {
            drop(link);
            if revoke {
                let _ = self.daemon.revoke(&session);
            }
        }
    }

    /// Drop a link that is no longer usable. A holder that may still run (`revoke`) is revoked
    /// (closing the link also makes it exit): when that revocation is what ended the session,
    /// the wrapper ended it, and a new one may be launched. Otherwise (the holder closed the
    /// link, or the daemon no longer had the session) the session is lost, and
    /// [`Self::resolve`] asks the daemon why.
    fn lose(
        &mut self,
        link: D::Link,
        instance: Option<DaemonInstance>,
        session: D::Session,
        origin: Origin,
        revoke: bool,
    ) {
        drop(link);
        if revoke && self.daemon.revoke(&session) {
            self.state = State::Idle { renewal: false };
            return;
        }
        self.state = State::Lost {
            instance,
            session,
            origin,
            since: Instant::now(),
        };
    }

    /// Decide what a lost session means from what the daemon says, never from timing alone:
    /// - its daemon is gone, or another daemon process answers: launch a new one;
    /// - the daemon that launched it says it expired: renew it, once per expiry, and not when a
    ///   renewed session expired before it handed out a single endpoint (a `max_session_ttl`
    ///   too short to use: renewing it would only loop);
    /// - it says the session was revoked, terminated, its profile disabled, or it exited: end;
    /// - it says nothing yet (still running, no answer): wait;
    /// - it cannot say (a daemon without `SessionEnd`, a forgotten session): as before reasons
    ///   existed, wait for the grace period, then end. An unknown reason never renews.
    fn resolve(&mut self) -> Resolution {
        let State::Lost {
            instance,
            ref session,
            origin,
            since,
        } = self.state
        else {
            return Resolution::Pending;
        };
        let (resolution, renewal, message) = match self.daemon.probe() {
            Probe::Down => (Resolution::Down, false, None),
            Probe::Answering(Some(now)) if instance != Some(now) => {
                (Resolution::Relaunch, false, None)
            }
            Probe::Silent => (Resolution::Pending, false, None),
            Probe::Answering(_) => match self.daemon.session_end(session) {
                SessionEnd::Ended(SessionEndReason::Expired)
                    if origin.renewal && !origin.served =>
                {
                    (
                        Resolution::Ended,
                        false,
                        Some(
                            "its renewed principal session expired before it was used \
                             (max_session_ttl is too short to use); not renewing it again"
                                .to_string(),
                        ),
                    )
                }
                SessionEnd::Ended(SessionEndReason::Expired) => (Resolution::Relaunch, true, None),
                SessionEnd::Ended(reason) => (
                    Resolution::Ended,
                    false,
                    Some(format!(
                        "the daemon ended this MCP server's principal session ({}); it is not \
                         re-established",
                        describe(reason)
                    )),
                ),
                SessionEnd::Running => (Resolution::Pending, false, None),
                SessionEnd::Unknown if since.elapsed() >= self.grace => (
                    Resolution::Ended,
                    false,
                    Some(
                        "the daemon ended this MCP server's principal session and does not say \
                         why; it is not re-established"
                            .to_string(),
                    ),
                ),
                SessionEnd::Unknown => (Resolution::Pending, false, None),
            },
        };
        match resolution {
            Resolution::Down | Resolution::Relaunch => self.state = State::Idle { renewal },
            Resolution::Ended => {
                self.state = State::Ended(message.unwrap_or_else(|| session_ended().message));
            }
            Resolution::Pending => {}
        }
        resolution
    }

    fn ended_error(&self) -> EnsureError {
        match &self.state {
            State::Ended(message) => EnsureError::new("session_ended", message.clone()),
            _ => session_ended(),
        }
    }

    #[cfg(test)]
    fn state_name(&self) -> &'static str {
        match self.state {
            State::Live { .. } => "live",
            State::Lost { .. } => "lost",
            State::Idle { .. } => "idle",
            State::Ended(_) => "ended",
        }
    }
}

fn live<L, S>(launched: Launched<L, S>, renewal: bool) -> State<L, S> {
    State::Live {
        link: launched.link,
        instance: launched.instance,
        session: launched.session,
        origin: Origin {
            renewal,
            served: false,
        },
    }
}

/// A recorded end reason, as the wrapper's message says it.
fn describe(reason: SessionEndReason) -> &'static str {
    match reason {
        SessionEndReason::Expired => "expired",
        SessionEndReason::Revoked => "revoked",
        SessionEndReason::Terminated => "terminated",
        SessionEndReason::ProfileDisabled => "its profile was disabled",
        SessionEndReason::Exited => "its process exited",
        SessionEndReason::ClientGone => "its client is gone",
        SessionEndReason::DaemonShutdown => "the daemon shut down",
        SessionEndReason::Unknown => "for a reason this passless does not know",
    }
}

fn unexpected_reply() -> EnsureError {
    EnsureError::new(
        "protocol",
        "the holder answered a request with a reply of another kind",
    )
}

fn unavailable(detail: &str) -> EnsureError {
    EnsureError::new(
        "daemon_unreachable",
        format!("passless daemon unavailable, retrying on the next browser tool call: {detail}"),
    )
}

fn session_lost() -> EnsureError {
    EnsureError::new(
        "session_lost",
        "the principal session ended and the daemon has not said why yet; retry in a moment",
    )
}

fn session_ended() -> EnsureError {
    EnsureError::new(
        "session_ended",
        "the daemon ended this MCP server's principal session (revoked, its profile disabled or \
         removed); it is not re-established",
    )
}

// ---------------------------------------------------------------------------------------------
// The real daemon (the admin socket) and holder link (a socketpair).
// ---------------------------------------------------------------------------------------------

pub(crate) struct AdminDaemon {
    profile: ProfileId,
    argv: Vec<String>,
    /// The remote identity the wrapper asserts for its sessions: every launch carries it,
    /// relaunches after a daemon restart included.
    external_principal: Option<ExternalPrincipal>,
    /// The agent runtime directory; `None` resolves it on every call, as every client does.
    base: Option<PathBuf>,
}

impl AdminDaemon {
    fn connect(&self, timeout: Duration) -> std::result::Result<AdminClient, ClientError> {
        let base = match &self.base {
            Some(base) => base.clone(),
            None => resolve_runtime_base()?,
        };
        let client = AdminClient::connect(&base)?;
        client.set_timeout(timeout)?;
        Ok(client)
    }
}

impl Daemon for AdminDaemon {
    type Link = HolderLink;
    type Session = PrincipalSessionId;

    fn launch(
        &mut self,
    ) -> std::result::Result<Launched<HolderLink, PrincipalSessionId>, LaunchError> {
        let mut client = self
            .connect(ADMIN_TIMEOUT)
            .map_err(|e| LaunchError::Unreachable(e.to_string()))?;
        let instance = client.daemon_instance();
        let (ours, theirs) = UnixStream::pair().map_err(|e| LaunchError::Refused {
            message: format!("cannot create the holder link: {e}"),
            fatal: false,
        })?;
        let response = client.launch_principal_with_stdio(
            &self.profile,
            self.argv.clone(),
            self.external_principal.as_ref(),
            [theirs.as_raw_fd(), theirs.as_raw_fd(), libc::STDERR_FILENO],
        );
        // Only the holder holds the other end now: its exit is this link's EOF.
        drop(theirs);
        let session = match response {
            Ok(AdminResponse::PrincipalLaunched(launched)) => launched.session_id,
            Ok(_) => {
                return Err(LaunchError::Refused {
                    message: "the daemon answered the session launch with an unexpected response"
                        .into(),
                    fatal: false,
                });
            }
            Err(ClientError::Protocol(e)) => {
                // An unknown or disabled profile (or an executable the daemon will not run)
                // stays refused; a full session limit may not.
                let fatal = matches!(e.code, ErrorCode::NotFound | ErrorCode::Forbidden);
                return Err(LaunchError::Refused {
                    message: format!("the daemon refused the principal session: {e}"),
                    fatal,
                });
            }
            Err(e) => return Err(LaunchError::Unreachable(e.to_string())),
        };
        let link = HolderLink::new(ours, ENSURE_TIMEOUT);
        let hello = link
            .map_err(|_| LinkLost::Broken)
            .and_then(|mut link| link.hello(HELLO_TIMEOUT).map(|hello| (link, hello)));
        match hello {
            Ok((link, hello)) => match check_hello(hello, own_ids()) {
                Ok(()) => Ok(Launched {
                    link,
                    instance,
                    session,
                }),
                Err(refusal) => {
                    drop(link);
                    let _ = self.revoke(&session);
                    Err(refusal)
                }
            },
            Err(_) => {
                let _ = self.revoke(&session);
                Err(LaunchError::Refused {
                    message: "the principal session started but its holder did not answer"
                        .to_string(),
                    fatal: false,
                })
            }
        }
    }

    fn session_end(&mut self, session: &PrincipalSessionId) -> SessionEnd {
        let Ok(mut client) = self.connect(PROBE_TIMEOUT) else {
            return SessionEnd::Unknown;
        };
        // A daemon that predates `SessionEnd` refuses it (malformed): the reason is unknown.
        match client.request(AdminRequest::SessionEnd {
            session_id: session.clone(),
        }) {
            Ok(AdminResponse::SessionEnd(end)) if end.running => SessionEnd::Running,
            Ok(AdminResponse::SessionEnd(end)) => {
                SessionEnd::Ended(end.reason.unwrap_or(SessionEndReason::Unknown))
            }
            _ => SessionEnd::Unknown,
        }
    }

    fn probe(&mut self) -> Probe {
        let Ok(mut client) = self.connect(PROBE_TIMEOUT) else {
            return Probe::Down;
        };
        match client.request(AdminRequest::Ping) {
            Ok(AdminResponse::Pong) => Probe::Answering(client.daemon_instance()),
            _ => Probe::Silent,
        }
    }

    fn revoke(&mut self, session: &PrincipalSessionId) -> bool {
        let Ok(mut client) = self.connect(PROBE_TIMEOUT) else {
            return false;
        };
        matches!(
            client.request(AdminRequest::RevokeSession {
                session_id: session.clone(),
            }),
            Ok(AdminResponse::SessionRevoked)
        )
    }
}

/// The wrapper's end of the link to a holder.
pub(crate) struct HolderLink {
    writer: UnixStream,
    reader: BufReader<UnixStream>,
    ensure_timeout: Duration,
}

impl HolderLink {
    fn new(stream: UnixStream, ensure_timeout: Duration) -> std::io::Result<Self> {
        Ok(Self {
            reader: BufReader::new(stream.try_clone()?),
            writer: stream,
            ensure_timeout,
        })
    }

    fn receive(&mut self, timeout: Duration) -> std::result::Result<HolderMessage, LinkLost> {
        self.reader
            .get_ref()
            .set_read_timeout(Some(timeout))
            .map_err(|_| LinkLost::Broken)?;
        match read_line(&mut self.reader) {
            Ok(Some(line)) => serde_json::from_slice(&line).map_err(|_| LinkLost::Broken),
            Ok(None) => Err(LinkLost::Closed),
            Err(e) => Err(lost_by(&e)),
        }
    }

    /// The holder's first line: (protocol, uid, gid).
    fn hello(&mut self, timeout: Duration) -> std::result::Result<(u32, u32, u32), LinkLost> {
        match self.receive(timeout)? {
            HolderMessage::Hello { protocol, uid, gid } => Ok((protocol, uid, gid)),
            _ => Err(LinkLost::Broken),
        }
    }
}

impl HolderLink {
    /// Send one request line and read the holder's one answer line within `timeout`.
    fn exchange(
        &mut self,
        request: &HolderRequest,
        timeout: Duration,
    ) -> std::result::Result<HolderMessage, LinkLost> {
        let mut line = serde_json::to_vec(request).map_err(|_| LinkLost::Broken)?;
        line.push(b'\n');
        self.writer.write_all(&line).map_err(|e| lost_by(&e))?;
        self.receive(timeout)
    }
}

impl Link for HolderLink {
    fn ensure(&mut self) -> std::result::Result<HolderReply, LinkLost> {
        match self.exchange(&HolderRequest::Ensure, self.ensure_timeout)? {
            HolderMessage::Ensured { endpoint } => Ok(HolderReply::Endpoint(endpoint)),
            HolderMessage::Failed {
                message,
                session_gone: true,
            } => Ok(HolderReply::SessionGone(message)),
            HolderMessage::Failed { message, .. } => Ok(HolderReply::Refused(message)),
            // An answer of the other kind, or a second hello, is not the protocol.
            HolderMessage::Hello { .. }
            | HolderMessage::AccessRequest { .. }
            | HolderMessage::Accounts { .. }
            | HolderMessage::Cookies { .. }
            | HolderMessage::Answer { .. }
            | HolderMessage::Rejected { .. } => Err(LinkLost::Broken),
        }
    }

    fn request_access(&mut self, call: &AccessCall) -> std::result::Result<HolderReply, LinkLost> {
        let request = HolderRequest::RequestAccess {
            rp_id: call.rp_id.clone(),
            action: call.action.clone(),
            note: call.note.clone(),
            wait_ms: Some(call.wait_ms),
            account: call.account.clone(),
        };
        let timeout = Duration::from_millis(call.wait_ms) + ACCESS_MARGIN;
        match self.exchange(&request, timeout)? {
            HolderMessage::AccessRequest { status } => Ok(HolderReply::Access(status)),
            HolderMessage::Rejected { error } => Ok(HolderReply::Rejected(error)),
            HolderMessage::Failed {
                message,
                session_gone: true,
            } => Ok(HolderReply::SessionGone(message)),
            HolderMessage::Failed { message, .. } => Ok(HolderReply::Refused(message)),
            HolderMessage::Hello { .. }
            | HolderMessage::Ensured { .. }
            | HolderMessage::Cookies { .. }
            | HolderMessage::Answer { .. }
            | HolderMessage::Accounts { .. } => Err(LinkLost::Broken),
        }
    }

    fn list_accounts(&mut self, rp_id: &str) -> std::result::Result<HolderReply, LinkLost> {
        let request = HolderRequest::ListAccounts {
            rp_id: rp_id.to_string(),
        };
        // It reads the store, so it answers about as quickly as an ensure at worst.
        match self.exchange(&request, ACCESS_MARGIN)? {
            HolderMessage::Accounts { list } => Ok(HolderReply::Accounts(list)),
            HolderMessage::Rejected { error } => Ok(HolderReply::Rejected(error)),
            HolderMessage::Failed {
                message,
                session_gone: true,
            } => Ok(HolderReply::SessionGone(message)),
            HolderMessage::Failed { message, .. } => Ok(HolderReply::Refused(message)),
            HolderMessage::Hello { .. }
            | HolderMessage::Ensured { .. }
            | HolderMessage::Cookies { .. }
            | HolderMessage::Answer { .. }
            | HolderMessage::AccessRequest { .. } => Err(LinkLost::Broken),
        }
    }

    fn cookies(&mut self, url: &str) -> std::result::Result<HolderReply, LinkLost> {
        let request = HolderRequest::Cookies {
            url: url.to_string(),
        };
        match self.exchange(&request, ACCESS_MARGIN)? {
            HolderMessage::Cookies { cookies } => Ok(HolderReply::Cookies(cookies)),
            HolderMessage::Rejected { error } => Ok(HolderReply::Rejected(error)),
            HolderMessage::Failed {
                message,
                session_gone: true,
            } => Ok(HolderReply::SessionGone(message)),
            HolderMessage::Failed { message, .. } => Ok(HolderReply::Refused(message)),
            HolderMessage::Hello { .. }
            | HolderMessage::Ensured { .. }
            | HolderMessage::Accounts { .. }
            | HolderMessage::Answer { .. }
            | HolderMessage::AccessRequest { .. } => Err(LinkLost::Broken),
        }
    }

    fn ask(&mut self, request: &PrincipalRequest) -> std::result::Result<HolderReply, LinkLost> {
        let request = HolderRequest::Ask {
            request: Box::new(request.clone()),
        };
        match self.exchange(&request, ACCESS_MARGIN)? {
            HolderMessage::Answer { response } => Ok(HolderReply::Answer(response)),
            HolderMessage::Rejected { error } => Ok(HolderReply::Rejected(error)),
            HolderMessage::Failed {
                message,
                session_gone: true,
            } => Ok(HolderReply::SessionGone(message)),
            HolderMessage::Failed { message, .. } => Ok(HolderReply::Refused(message)),
            HolderMessage::Hello { .. }
            | HolderMessage::Ensured { .. }
            | HolderMessage::Accounts { .. }
            | HolderMessage::Cookies { .. }
            | HolderMessage::AccessRequest { .. } => Err(LinkLost::Broken),
        }
    }

    fn lost(&mut self) -> Option<LinkLost> {
        // Between requests the holder says nothing: EOF or an error means it is gone, data means
        // it broke the protocol.
        if !self.reader.buffer().is_empty() {
            return Some(LinkLost::Broken);
        }
        let fd = self.reader.get_ref().as_raw_fd();
        if !readable(fd, Duration::ZERO) {
            return None;
        }
        let mut byte = 0u8;
        // SAFETY: a one-byte peek into a valid buffer; nothing is consumed.
        let peeked = unsafe {
            libc::recv(
                fd,
                (&mut byte as *mut u8).cast(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        match peeked {
            1.. => Some(LinkLost::Broken),
            0 => Some(LinkLost::Closed),
            _ if std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock => None,
            _ => Some(LinkLost::Closed),
        }
    }
}

/// Whether a holder's hello (protocol, uid, gid) is one this wrapper can use: its own protocol,
/// and the wrapper's own Unix user. A holder of another protocol (passless was upgraded under a
/// running MCP server, in either direction) is refused for good: restarting the MCP server is the
/// fix.
fn check_hello(
    (protocol, uid, gid): (u32, u32, u32),
    own: (u32, u32),
) -> std::result::Result<(), LaunchError> {
    if protocol != HOLDER_PROTOCOL {
        return Err(LaunchError::Refused {
            message: format!(
                "the principal session speaks holder protocol {protocol}, this MCP server \
                 {HOLDER_PROTOCOL} (passless was upgraded): restart the MCP server"
            ),
            fatal: true,
        });
    }
    if (uid, gid) != own {
        return Err(LaunchError::ForeignUser { uid, gid });
    }
    Ok(())
}

/// A closed socket is a gone holder; anything else (a timeout, bad data) is a broken one.
fn lost_by(error: &std::io::Error) -> LinkLost {
    match error.kind() {
        std::io::ErrorKind::BrokenPipe
        | std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::UnexpectedEof => LinkLost::Closed,
        _ => LinkLost::Broken,
    }
}

// ---------------------------------------------------------------------------------------------
// The wrapper.
// ---------------------------------------------------------------------------------------------

/// Run `agent mcp playwright` for an MCP client outside a principal session (see the module
/// documentation). `Ok(None)`: the profile's sessions run as another Unix user; the caller runs the
/// server inside a session instead.
pub(super) fn run_playwright(
    profile: &str,
    url: Option<&str>,
    command: &[PathBuf],
    with_access_tool: bool,
    with_site_tools: bool,
    external_principal: Option<&ExternalPrincipal>,
) -> Result<Option<()>> {
    let executable = super::playwright_mcp::check_command(command)?;
    let daemon = AdminDaemon {
        profile: ProfileId::new(profile).map_err(|e| Error::Other(e.to_string()))?,
        argv: holder_argv(&holder_executable()?, profile, url),
        external_principal: external_principal.cloned(),
        base: None,
    };
    let keeper = match SessionKeeper::start(daemon, LOST_GRACE) {
        Ok(keeper) => keeper,
        Err(LaunchError::ForeignUser { uid, gid }) => {
            eprintln!(
                "passless: profile '{profile}' runs its principal sessions as uid {uid} gid {gid}: \
                 the Playwright MCP server runs inside the session as that user, and does not \
                 survive a daemon restart"
            );
            return Ok(None);
        }
        Err(LaunchError::Unreachable(message) | LaunchError::Refused { message, .. }) => {
            return Err(Error::Other(message));
        }
    };
    let keeper = Arc::new(Mutex::new(keeper));
    let token = super::playwright_mcp::bootstrap_token()?;
    let for_bootstrap = Arc::clone(&keeper);
    let bootstrap = CdpBootstrap::start(token.clone(), move || lock(&for_bootstrap).ensure())
        .map_err(|e| Error::Other(e.to_string()))?;
    let child_command = super::playwright_mcp::server_command(
        profile,
        command,
        &bootstrap.endpoint(),
        &token,
        false,
    );
    // The relay, when a tool is enabled (`--with-access-tool`, `--with-site-tools`, `[agents.firecrawl]`): the server's
    // stdio goes through it; otherwise the server inherits the client's.
    let for_scrape = Arc::clone(&keeper);
    let tools = Tools {
        access: with_access_tool.then(|| {
            Arc::new(KeeperTool {
                keeper: Arc::clone(&keeper),
            }) as Arc<dyn AccessTool>
        }),
        scrape: SignedInScrape::configured(profile, KeeperTool { keeper: for_scrape })
            .map(|tool| Arc::new(tool) as Arc<dyn ScrapeTool>),
        sites: with_site_tools.then(|| {
            Arc::new(SiteTools::new(
                KeeperTool {
                    keeper: Arc::clone(&keeper),
                },
                McpAdapterKind::Playwright,
            ))
        }),
    };
    let result = supervise(child_command, executable, &keeper, tools.any());
    drop(bootstrap);
    result.map(Some)
}

/// `passless_request_access` through the wrapper's own principal session (its holder).
struct KeeperTool {
    keeper: Arc<Mutex<SessionKeeper<AdminDaemon>>>,
}

impl SignedInBrowser for KeeperTool {
    fn endpoint(&self) -> std::result::Result<String, String> {
        lock(&self.keeper).ensure().map_err(|e| e.message)
    }

    fn cookies(&self, url: &str) -> std::result::Result<Vec<BrowserCookie>, String> {
        lock(&self.keeper)
            .cookies(url)
            .map_err(|e| e.message)?
            .map_err(|e| e.message)
    }
}

impl AsksDaemon for KeeperTool {
    fn ask(
        &self,
        request: PrincipalRequest,
    ) -> std::result::Result<PrincipalResponse, ProtocolError> {
        lock(&self.keeper)
            .ask(&request)
            .map_err(|e| {
                ProtocolError::new(ErrorCode::Internal, e.message, RecommendedAction::Retry)
            })
            .and_then(|answer| answer)
    }
}

impl AccessTool for KeeperTool {
    fn call(&self, call: AccessCall) -> ToolResult {
        lock(&self.keeper)
            .request_access(&call)
            .map_err(|e| {
                ProtocolError::new(ErrorCode::Internal, e.message, RecommendedAction::Retry)
            })
            .and_then(|answer| answer)
    }

    fn list_accounts(&self, rp_id: String) -> AccountsResult {
        lock(&self.keeper)
            .list_accounts(&rp_id)
            .map_err(|e| {
                ProtocolError::new(ErrorCode::Internal, e.message, RecommendedAction::Retry)
            })
            .and_then(|answer| answer)
    }
}

/// This executable, by the path it was started from: after an upgrade replaced the file, a new
/// session runs the new one (`/proc/self/exe` would name the deleted file).
fn holder_executable() -> Result<PathBuf> {
    let exe = std::env::current_exe()
        .map_err(|e| Error::Other(format!("failed to resolve the passless executable: {e}")))?;
    let text = exe.to_string_lossy();
    Ok(match text.strip_suffix(" (deleted)") {
        Some(original) => PathBuf::from(original),
        None => exe,
    })
}

/// The holder's command line: the profile and start URL, nothing secret.
fn holder_argv(executable: &Path, profile: &str, url: Option<&str>) -> Vec<String> {
    let mut argv = vec![
        executable.to_string_lossy().into_owned(),
        "agent".to_string(),
        HOLDER_SUBCOMMAND.to_string(),
        "--profile".to_string(),
        profile.to_string(),
    ];
    if let Some(url) = url {
        argv.extend(["--url".to_string(), url.to_string()]);
    }
    argv
}

/// Run the Playwright MCP server until it exits (its status is ours), this process is told to
/// stop or loses its parent, or the live daemon ends the session.
fn supervise<D: Daemon>(
    mut child_command: Command,
    executable: &Path,
    keeper: &Mutex<SessionKeeper<D>>,
    relay: Option<Tools>,
) -> Result<()> {
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        signal_hook::flag::register(signal, Arc::clone(&stop))
            .map_err(|e| Error::Other(format!("failed to register a signal handler: {e}")))?;
    }
    let parent = unsafe { libc::getppid() };
    let spawned = match relay {
        Some(tools) => super::mcp_relay::spawn_relayed(&mut child_command, tools)
            .map(|(child, handle)| (child, Some(handle))),
        None => child_command.spawn().map(|child| (child, None)),
    };
    let (mut child, relay) = spawned.map_err(|e| {
        Error::Other(format!(
            "failed to start Playwright MCP executable '{}': {e}",
            executable.display()
        ))
    })?;
    let mut last_poll = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                shutdown(keeper, false);
                // The server's last output still reaches the client.
                if let Some(relay) = relay {
                    relay.finish();
                }
                return super::playwright_mcp::exit_result("Playwright MCP", status);
            }
            Ok(None) => {}
            Err(e) => {
                stop_child(&mut child);
                shutdown(keeper, true);
                return Err(Error::Other(format!(
                    "failed waiting for Playwright MCP: {e}"
                )));
            }
        }
        if stop.load(Ordering::SeqCst) || unsafe { libc::getppid() } != parent {
            stop_child(&mut child);
            shutdown(keeper, true);
            return Err(Error::Other("terminated by signal".to_string()));
        }
        if last_poll.elapsed() >= POLL_INTERVAL {
            last_poll = Instant::now();
            // A discovery in progress holds the keeper; it notices a lost session itself.
            let health = match keeper.try_lock() {
                Ok(mut keeper) => keeper.poll(),
                Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner().poll(),
                Err(TryLockError::WouldBlock) => Health::Running,
            };
            if let Health::Ended(message) = health {
                stop_child(&mut child);
                shutdown(keeper, false);
                return Err(Error::Other(format!("{message}; stopped Playwright MCP")));
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn shutdown<D: Daemon>(keeper: &Mutex<SessionKeeper<D>>, revoke: bool) {
    // Never wait for a discovery in progress: this process's exit closes the link anyway.
    match keeper.try_lock() {
        Ok(mut keeper) => keeper.shutdown(revoke),
        Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner().shutdown(revoke),
        Err(TryLockError::WouldBlock) => {}
    }
}

/// SIGTERM, then SIGKILL after [`STOP_GRACE`].
fn stop_child(child: &mut Child) {
    // SAFETY: a plain signal to our own, not yet reaped, child.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let deadline = Instant::now() + STOP_GRACE;
    while Instant::now() < deadline {
        if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
}

// ---------------------------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------------------------

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn own_ids() -> (u32, u32) {
    // SAFETY: plain getters.
    unsafe { (libc::getuid(), libc::getgid()) }
}

fn client_error(error: ClientError) -> Error {
    Error::Other(error.to_string())
}

/// Whether `fd` has something to read (data, EOF, an error) within `timeout`.
fn readable(fd: RawFd, timeout: Duration) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN | libc::POLLRDHUP,
        revents: 0,
    };
    let millis = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
    // SAFETY: one valid pollfd.
    unsafe { libc::poll(&mut pfd, 1, millis) > 0 }
}

/// One `\n`-terminated line of at most [`MAX_LINE`] bytes, without the `\n`; `None` at EOF.
fn read_line<R: BufRead>(reader: &mut R) -> std::io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    let read = reader
        .by_ref()
        .take(MAX_LINE)
        .read_until(b'\n', &mut line)?;
    if read == 0 {
        return Ok(None);
    }
    if line.pop() != Some(b'\n') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            if read as u64 >= MAX_LINE {
                "line too long"
            } else {
                "truncated line"
            },
        ));
    }
    Ok(Some(line))
}

fn write_message<W: Write>(output: &mut W, message: &HolderMessage) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(message).map_err(std::io::Error::other)?;
    line.push(b'\n');
    output.write_all(&line)?;
    output.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::VecDeque;

    const A: DaemonInstance = DaemonInstance {
        pid: 100,
        start_time: 1,
    };
    const B: DaemonInstance = DaemonInstance {
        pid: 200,
        start_time: 2,
    };

    /// What every fake link and the fake daemon record.
    #[derive(Default)]
    struct Journal {
        /// `ensure@<session>` per request, in order.
        calls: Vec<String>,
        launched: Vec<u32>,
        revoked: Vec<u32>,
        probes: usize,
    }

    struct FakeLink {
        session: u32,
        journal: Arc<Mutex<Journal>>,
        gone: Arc<AtomicBool>,
        replies: VecDeque<std::result::Result<HolderReply, LinkLost>>,
    }

    impl Link for FakeLink {
        fn ensure(&mut self) -> std::result::Result<HolderReply, LinkLost> {
            lock(&self.journal)
                .calls
                .push(format!("ensure@{}", self.session));
            if self.gone.load(Ordering::SeqCst) {
                return Err(LinkLost::Closed);
            }
            self.replies.pop_front().unwrap_or_else(|| {
                Ok(HolderReply::Endpoint(format!(
                    "ws://127.0.0.1:9/devtools/browser/{}",
                    self.session
                )))
            })
        }

        fn request_access(
            &mut self,
            call: &AccessCall,
        ) -> std::result::Result<HolderReply, LinkLost> {
            lock(&self.journal)
                .calls
                .push(format!("access@{}:{}", self.session, call.rp_id));
            if self.gone.load(Ordering::SeqCst) {
                return Err(LinkLost::Closed);
            }
            self.replies.pop_front().unwrap_or_else(|| {
                Ok(HolderReply::Access(AccessRequestStatus {
                    state: passless_core::agent::protocol::AccessRequestState::Approved,
                    rp_id: call.rp_id.clone(),
                    action: call.action.clone(),
                    expires_in_secs: None,
                    retry_after_secs: None,
                    message: format!("approved through session {}", self.session),
                }))
            })
        }

        fn list_accounts(&mut self, rp_id: &str) -> std::result::Result<HolderReply, LinkLost> {
            lock(&self.journal)
                .calls
                .push(format!("list@{}:{rp_id}", self.session));
            if self.gone.load(Ordering::SeqCst) {
                return Err(LinkLost::Closed);
            }
            self.replies.pop_front().unwrap_or_else(|| {
                Ok(HolderReply::Accounts(PrincipalCredentialList {
                    credentials: Vec::new(),
                    total: 0,
                }))
            })
        }

        fn cookies(&mut self, url: &str) -> std::result::Result<HolderReply, LinkLost> {
            lock(&self.journal)
                .calls
                .push(format!("cookies@{}:{url}", self.session));
            if self.gone.load(Ordering::SeqCst) {
                return Err(LinkLost::Closed);
            }
            self.replies
                .pop_front()
                .unwrap_or_else(|| Ok(HolderReply::Cookies(Vec::new())))
        }

        fn ask(
            &mut self,
            request: &PrincipalRequest,
        ) -> std::result::Result<HolderReply, LinkLost> {
            lock(&self.journal)
                .calls
                .push(format!("ask@{}:{request:?}", self.session));
            if self.gone.load(Ordering::SeqCst) {
                return Err(LinkLost::Closed);
            }
            let pong = || Ok(HolderReply::Answer(Box::new(PrincipalResponse::Pong)));
            self.replies.pop_front().unwrap_or_else(pong)
        }

        fn lost(&mut self) -> Option<LinkLost> {
            self.gone.load(Ordering::SeqCst).then_some(LinkLost::Closed)
        }
    }

    /// A daemon whose availability, identity and launches the test controls.
    struct FakeDaemon {
        journal: Arc<Mutex<Journal>>,
        /// `None`: down. `Some(i)`: instance `i` answers.
        up: Option<DaemonInstance>,
        silent: bool,
        foreign: bool,
        /// The daemon already ended the sessions it handed out (a revocation finds nothing).
        forgot: bool,
        /// A launch refusal and whether it is fatal.
        refuse: Option<(String, bool)>,
        /// What `SessionEnd` answers (an old daemon: `Unknown`).
        end: SessionEnd,
        next: u32,
        /// The `gone` switch of every link handed out, by session.
        links: Vec<Arc<AtomicBool>>,
        replies: VecDeque<std::result::Result<HolderReply, LinkLost>>,
    }

    impl FakeDaemon {
        fn new(journal: &Arc<Mutex<Journal>>) -> Self {
            Self {
                journal: Arc::clone(journal),
                up: Some(A),
                silent: false,
                foreign: false,
                forgot: false,
                refuse: None,
                end: SessionEnd::Unknown,
                next: 1,
                links: Vec::new(),
                replies: VecDeque::new(),
            }
        }
    }

    impl Daemon for FakeDaemon {
        type Link = FakeLink;
        type Session = u32;

        fn launch(&mut self) -> std::result::Result<Launched<FakeLink, u32>, LaunchError> {
            let Some(instance) = self.up.filter(|_| !self.silent) else {
                return Err(LaunchError::Unreachable(
                    "the passless daemon is not running".into(),
                ));
            };
            if let Some((message, fatal)) = &self.refuse {
                return Err(LaunchError::Refused {
                    message: message.clone(),
                    fatal: *fatal,
                });
            }
            if self.foreign {
                return Err(LaunchError::ForeignUser {
                    uid: 4242,
                    gid: 4242,
                });
            }
            let session = self.next;
            self.next += 1;
            lock(&self.journal).launched.push(session);
            let gone = Arc::new(AtomicBool::new(false));
            self.links.push(Arc::clone(&gone));
            Ok(Launched {
                link: FakeLink {
                    session,
                    journal: Arc::clone(&self.journal),
                    gone,
                    replies: std::mem::take(&mut self.replies),
                },
                instance: Some(instance),
                session,
            })
        }

        fn probe(&mut self) -> Probe {
            lock(&self.journal).probes += 1;
            match (self.up, self.silent) {
                (None, _) => Probe::Down,
                (Some(_), true) => Probe::Silent,
                (Some(instance), false) => Probe::Answering(Some(instance)),
            }
        }

        fn session_end(&mut self, _session: &u32) -> SessionEnd {
            self.end
        }

        fn revoke(&mut self, session: &u32) -> bool {
            lock(&self.journal).revoked.push(*session);
            // A live daemon knows its sessions unless it ended them itself.
            self.up.is_some() && !self.silent && !self.forgot
        }
    }

    fn keeper(grace: Duration) -> (SessionKeeper<FakeDaemon>, Arc<Mutex<Journal>>) {
        let journal = Arc::new(Mutex::new(Journal::default()));
        let keeper = SessionKeeper::start(FakeDaemon::new(&journal), grace)
            .unwrap_or_else(|_| panic!("the first launch succeeds"));
        (keeper, journal)
    }

    /// The holder of `session` exits (its daemon went away with it).
    fn holder_exits(keeper: &SessionKeeper<FakeDaemon>, session: u32) {
        keeper.daemon.links[session as usize - 1].store(true, Ordering::SeqCst);
    }

    fn calls_to(journal: &Arc<Mutex<Journal>>, session: u32) -> usize {
        let tag = format!("ensure@{session}");
        lock(journal).calls.iter().filter(|c| **c == tag).count()
    }

    /// Present, gone, back: the wrapper keeps running, fails fast and clearly while the daemon is
    /// down, and the next request after it is back launches a new session through the daemon and
    /// never touches the old one.
    #[test]
    fn the_session_is_re_established_after_its_daemon_restarts() {
        let (mut keeper, journal) = keeper(LOST_GRACE);
        assert_eq!(
            keeper.ensure().unwrap(),
            "ws://127.0.0.1:9/devtools/browser/1"
        );
        assert_eq!(keeper.state_name(), "live");

        // The daemon stops: its session's holder exits with it.
        keeper.daemon.up = None;
        holder_exits(&keeper, 1);
        assert_eq!(keeper.poll(), Health::Running, "the wrapper keeps running");
        assert_eq!(
            keeper.state_name(),
            "idle",
            "a gone daemon allows a new session"
        );
        let calls_before = calls_to(&journal, 1);

        for _ in 0..3 {
            let started = Instant::now();
            let err = keeper.ensure().unwrap_err();
            assert!(started.elapsed() < Duration::from_secs(1), "fails fast");
            assert_eq!(err.class, Some("daemon_unreachable"), "{err:?}");
            assert!(
                err.message
                    .contains("passless daemon unavailable, retrying"),
                "{err:?}"
            );
        }
        assert_eq!(keeper.poll(), Health::Running);

        // A new daemon instance: the next request launches a new session and uses it.
        keeper.daemon.up = Some(B);
        assert_eq!(
            keeper.ensure().unwrap(),
            "ws://127.0.0.1:9/devtools/browser/2"
        );
        assert_eq!(
            lock(&journal).launched,
            [1, 2],
            "two launches, both through the daemon"
        );
        assert_eq!(
            calls_to(&journal, 1),
            calls_before,
            "the old session is never used again"
        );
        assert_eq!(calls_to(&journal, 2), 1);
        assert!(
            lock(&journal).revoked.is_empty(),
            "nothing to revoke: the holder had exited"
        );
    }

    /// The holder's exit is noticed during a request too (no poll in between), and a daemon that
    /// is back already serves that same request.
    #[test]
    fn a_request_on_a_lost_session_re_establishes_it_when_the_daemon_changed() {
        let (mut keeper, journal) = keeper(LOST_GRACE);
        holder_exits(&keeper, 1);
        keeper.daemon.up = Some(B);
        assert_eq!(
            keeper.ensure().unwrap(),
            "ws://127.0.0.1:9/devtools/browser/2"
        );
        assert_eq!(lock(&journal).launched, [1, 2]);
    }

    /// A holder that says its session is no longer valid (its capability is refused: a daemon
    /// that restarted while the holder survived) is dropped; the new daemon launches a new one.
    #[test]
    fn a_holder_whose_capability_is_refused_is_replaced_not_reused() {
        let journal = Arc::new(Mutex::new(Journal::default()));
        let mut daemon = FakeDaemon::new(&journal);
        daemon.replies.push_back(Ok(HolderReply::SessionGone(
            "capability proof does not match an active principal session".into(),
        )));
        let mut keeper = SessionKeeper::start(daemon, LOST_GRACE).unwrap_or_else(|_| panic!());
        keeper.daemon.up = Some(B);
        assert_eq!(
            keeper.ensure().unwrap(),
            "ws://127.0.0.1:9/devtools/browser/2"
        );
        assert_eq!(
            calls_to(&journal, 1),
            1,
            "the old holder was asked once, never again"
        );
        keeper.ensure().unwrap();
        assert_eq!(calls_to(&journal, 1), 1);
        assert_eq!(calls_to(&journal, 2), 2);
    }

    /// A daemon that cannot say why the session ended (it predates `SessionEnd`, or forgot the
    /// session) keeps the earlier behaviour: undecided (`session_lost`) for the grace period,
    /// then the wrapper ends. An unknown reason never renews.
    #[test]
    fn an_unknown_end_reason_ends_the_wrapper_after_the_grace_period() {
        let (mut keeper, journal) = keeper(Duration::from_millis(200));
        assert_eq!(keeper.daemon.end, SessionEnd::Unknown);
        holder_exits(&keeper, 1);
        assert_eq!(keeper.poll(), Health::Running);
        assert_eq!(keeper.state_name(), "lost");
        assert_eq!(keeper.ensure().unwrap_err().class, Some("session_lost"));

        std::thread::sleep(Duration::from_millis(250));
        assert!(matches!(keeper.poll(), Health::Ended(m) if m.contains("does not say why")));
        let err = keeper.ensure().unwrap_err();
        assert_eq!(err.class, Some("session_ended"), "{err:?}");
        // Even if the daemon later restarts, an ended wrapper stays ended.
        keeper.daemon.up = Some(B);
        assert_eq!(keeper.ensure().unwrap_err().class, Some("session_ended"));
        assert_eq!(lock(&journal).launched, [1], "no second session");
    }

    /// The daemon says the session expired: the next browser request launches a new one through
    /// the daemon (no grace period, no guessing), and nothing of the old one is used again.
    #[test]
    fn an_expired_session_is_renewed_on_the_next_request() {
        let (mut keeper, journal) = keeper(LOST_GRACE);
        keeper.ensure().unwrap();
        keeper.daemon.end = SessionEnd::Ended(SessionEndReason::Expired);
        holder_exits(&keeper, 1);
        assert_eq!(
            keeper.poll(),
            Health::Running,
            "expiry does not end the wrapper"
        );
        assert_eq!(keeper.state_name(), "idle");
        assert_eq!(lock(&journal).launched, [1], "renewal is lazy");
        let calls_before = calls_to(&journal, 1);

        assert_eq!(
            keeper.ensure().unwrap(),
            "ws://127.0.0.1:9/devtools/browser/2"
        );
        assert_eq!(lock(&journal).launched, [1, 2]);
        assert_eq!(
            calls_to(&journal, 1),
            calls_before,
            "the expired session is never reused"
        );
        assert!(lock(&journal).revoked.is_empty());

        // The renewed session served, so its own expiry is renewed too (once per expiry).
        holder_exits(&keeper, 2);
        keeper.ensure().unwrap();
        assert_eq!(lock(&journal).launched, [1, 2, 3]);
    }

    /// The expiry is also noticed during a request (no poll in between): that request renews.
    #[test]
    fn a_request_on_an_expired_session_renews_it() {
        let (mut keeper, journal) = keeper(LOST_GRACE);
        keeper.daemon.end = SessionEnd::Ended(SessionEndReason::Expired);
        holder_exits(&keeper, 1);
        assert_eq!(
            keeper.ensure().unwrap(),
            "ws://127.0.0.1:9/devtools/browser/2"
        );
        assert_eq!(lock(&journal).launched, [1, 2]);
    }

    /// Every deliberate end the daemon records (revoked, terminated, profile disabled), and an
    /// exit or a reason this build does not know, ends the wrapper at once, with no new session.
    #[test]
    fn a_deliberate_end_ends_the_wrapper() {
        for (reason, says) in [
            (SessionEndReason::Revoked, "revoked"),
            (SessionEndReason::Terminated, "terminated"),
            (SessionEndReason::ProfileDisabled, "profile was disabled"),
            (SessionEndReason::Exited, "process exited"),
            (SessionEndReason::ClientGone, "client is gone"),
            (SessionEndReason::Unknown, "does not know"),
        ] {
            let (mut keeper, journal) = keeper(LOST_GRACE);
            keeper.daemon.end = SessionEnd::Ended(reason);
            holder_exits(&keeper, 1);
            match keeper.poll() {
                Health::Ended(message) => assert!(message.contains(says), "{reason:?}: {message}"),
                other => panic!("{reason:?}: {other:?}"),
            }
            let err = keeper.ensure().unwrap_err();
            assert_eq!(err.class, Some("session_ended"), "{reason:?}");
            keeper.daemon.up = Some(B);
            assert_eq!(keeper.ensure().unwrap_err().class, Some("session_ended"));
            assert_eq!(lock(&journal).launched, [1], "{reason:?}: no new session");
        }
    }

    /// A session the daemon still lists as running (its end not recorded yet) is undecided; once
    /// the daemon records the expiry, it is renewed.
    #[test]
    fn an_end_not_recorded_yet_waits_for_the_reason() {
        let (mut keeper, journal) = keeper(LOST_GRACE);
        keeper.daemon.end = SessionEnd::Running;
        holder_exits(&keeper, 1);
        assert_eq!(keeper.poll(), Health::Running);
        assert_eq!(keeper.state_name(), "lost");
        assert_eq!(keeper.ensure().unwrap_err().class, Some("session_lost"));
        keeper.daemon.end = SessionEnd::Ended(SessionEndReason::Expired);
        keeper.ensure().unwrap();
        assert_eq!(lock(&journal).launched, [1, 2]);
    }

    /// Loop protection: a renewed session that expires before it handed out a single endpoint
    /// (a `max_session_ttl` too short to use) is not renewed again; the wrapper stops. And one
    /// request never launches more than one session.
    #[test]
    fn a_renewal_that_expires_before_use_is_not_renewed_again() {
        let (mut keeper, journal) = keeper(LOST_GRACE);
        keeper.daemon.end = SessionEnd::Ended(SessionEndReason::Expired);
        holder_exits(&keeper, 1);
        // The renewal's holder is gone before it answers its first request.
        keeper.daemon.replies.push_back(Err(LinkLost::Closed));
        let err = keeper.ensure().unwrap_err();
        assert_eq!(err.class, Some("session_ended"), "{err:?}");
        assert!(err.message.contains("too short"), "{err:?}");
        assert_eq!(lock(&journal).launched, [1, 2], "one renewal, then stop");
        assert!(matches!(keeper.poll(), Health::Ended(_)));
        assert_eq!(keeper.ensure().unwrap_err().class, Some("session_ended"));
        assert_eq!(lock(&journal).launched, [1, 2]);
    }

    /// A request whose fresh session is gone at once (the daemon has not said why yet) does not
    /// launch a second one in the same request.
    #[test]
    fn one_request_launches_at_most_one_session() {
        let (mut keeper, journal) = keeper(LOST_GRACE);
        keeper.daemon.up = None;
        holder_exits(&keeper, 1);
        keeper.poll();
        keeper.daemon.up = Some(B);
        keeper.daemon.end = SessionEnd::Running;
        keeper.daemon.replies.push_back(Err(LinkLost::Closed));
        assert_eq!(keeper.ensure().unwrap_err().class, Some("session_lost"));
        assert_eq!(lock(&journal).launched, [1, 2]);
    }

    /// A daemon that accepts the connection but does not answer (shutting down) is undecided,
    /// even past the grace period; once it is gone a new session is allowed.
    #[test]
    fn a_silent_daemon_is_undecided_until_it_is_gone() {
        let (mut keeper, journal) = keeper(Duration::ZERO);
        holder_exits(&keeper, 1);
        keeper.daemon.silent = true;
        assert_eq!(keeper.poll(), Health::Running);
        assert_eq!(keeper.state_name(), "lost");
        assert_eq!(keeper.ensure().unwrap_err().class, Some("session_lost"));
        keeper.daemon.silent = false;
        keeper.daemon.up = None;
        assert_eq!(keeper.poll(), Health::Running);
        assert_eq!(keeper.state_name(), "idle");
        assert_eq!(lock(&journal).launched, [1]);
    }

    /// A link that broke (no answer in time, garbage) may still have a live holder: its session
    /// is revoked first. The wrapper ended that session itself, so it launches a new one.
    #[test]
    fn a_broken_link_revokes_its_session_and_starts_a_new_one() {
        let journal = Arc::new(Mutex::new(Journal::default()));
        let mut daemon = FakeDaemon::new(&journal);
        daemon.replies.push_back(Err(LinkLost::Broken));
        let mut keeper = SessionKeeper::start(daemon, Duration::ZERO).unwrap_or_else(|_| panic!());
        assert_eq!(
            keeper.ensure().unwrap(),
            "ws://127.0.0.1:9/devtools/browser/2"
        );
        assert_eq!(lock(&journal).revoked, [1]);
        assert_eq!(lock(&journal).launched, [1, 2]);
        assert_eq!(
            calls_to(&journal, 1),
            1,
            "the broken link is never used again"
        );
    }

    /// ...but when the daemon no longer had that session (it ended it itself), the live daemon
    /// decided, and no new session is launched.
    #[test]
    fn a_broken_link_to_a_session_the_daemon_ended_ends_the_wrapper() {
        let journal = Arc::new(Mutex::new(Journal::default()));
        let mut daemon = FakeDaemon::new(&journal);
        daemon.replies.push_back(Err(LinkLost::Broken));
        daemon.forgot = true;
        let mut keeper = SessionKeeper::start(daemon, Duration::ZERO).unwrap_or_else(|_| panic!());
        assert_eq!(keeper.ensure().unwrap_err().class, Some("session_ended"));
        assert_eq!(lock(&journal).revoked, [1]);
        assert_eq!(lock(&journal).launched, [1]);
    }

    /// A refusal (a shared pipe-mode browser, a held port) keeps the session; the message is the
    /// daemon's.
    #[test]
    fn a_refusal_keeps_the_session() {
        let journal = Arc::new(Mutex::new(Journal::default()));
        let mut daemon = FakeDaemon::new(&journal);
        daemon.replies.push_back(Ok(HolderReply::Refused(
            "protocol error: an MCP server cannot use a browser that sessions share".into(),
        )));
        let mut keeper = SessionKeeper::start(daemon, LOST_GRACE).unwrap_or_else(|_| panic!());
        let err = keeper.ensure().unwrap_err();
        assert_eq!(err.class, None, "classified from the daemon's text");
        assert!(
            err.message
                .contains("cannot use a browser that sessions share"),
            "{err:?}"
        );
        assert_eq!(keeper.state_name(), "live");
        keeper.ensure().unwrap();
        assert_eq!(lock(&journal).launched, [1]);
    }

    /// A relaunch the daemon refuses for now (its session limit is full) says so and retries on
    /// the next request.
    #[test]
    fn a_refused_relaunch_is_reported_and_retried() {
        let (mut keeper, journal) = keeper(LOST_GRACE);
        keeper.daemon.up = None;
        holder_exits(&keeper, 1);
        keeper.poll();
        keeper.daemon.up = Some(B);
        keeper.daemon.refuse = Some(("session limit reached".into(), false));
        let err = keeper.ensure().unwrap_err();
        assert!(err.message.contains("session limit"), "{err:?}");
        keeper.daemon.refuse = None;
        keeper.ensure().unwrap();
        assert_eq!(lock(&journal).launched, [1, 2]);
    }

    /// A relaunch refused for the profile itself (disabled or removed while the daemon was
    /// restarting) ends the wrapper.
    #[test]
    fn a_relaunch_refused_for_the_profile_ends_the_wrapper() {
        let (mut keeper, journal) = keeper(LOST_GRACE);
        keeper.daemon.up = None;
        holder_exits(&keeper, 1);
        keeper.poll();
        keeper.daemon.up = Some(B);
        keeper.daemon.refuse = Some(("profile 'agent' is disabled".into(), true));
        let err = keeper.ensure().unwrap_err();
        assert_eq!(err.class, Some("session_ended"), "{err:?}");
        assert!(err.message.contains("disabled"), "{err:?}");
        assert!(matches!(keeper.poll(), Health::Ended(_)));
        keeper.daemon.refuse = None;
        assert_eq!(keeper.ensure().unwrap_err().class, Some("session_ended"));
        assert_eq!(lock(&journal).launched, [1]);
    }

    #[test]
    fn a_profile_run_as_another_user_is_not_kept_here() {
        let journal = Arc::new(Mutex::new(Journal::default()));
        let mut daemon = FakeDaemon::new(&journal);
        daemon.foreign = true;
        assert!(matches!(
            SessionKeeper::start(daemon, LOST_GRACE),
            Err(LaunchError::ForeignUser { .. })
        ));
    }

    #[test]
    fn shutdown_closes_the_link_and_revokes_when_asked() {
        let (mut keeper, journal) = keeper(LOST_GRACE);
        keeper.shutdown(true);
        assert_eq!(lock(&journal).revoked, [1]);
        assert_eq!(keeper.ensure().unwrap_err().class, Some("session_ended"));
    }

    /// The real admin daemon over a runtime directory where nothing listens: the launch and the
    /// probe fail at once.
    #[test]
    fn a_missing_daemon_fails_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut daemon = AdminDaemon {
            profile: ProfileId::new("agent").unwrap(),
            argv: holder_argv(Path::new("/usr/bin/passless"), "agent", None),
            external_principal: None,
            base: Some(dir.path().to_path_buf()),
        };
        let started = Instant::now();
        assert!(matches!(daemon.launch(), Err(LaunchError::Unreachable(_))));
        assert_eq!(daemon.probe(), Probe::Down);
        assert!(!daemon.revoke(&PrincipalSessionId::new()));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// Records the external principal of every `LaunchPrincipal` and answers it as launched; the
    /// holder never says hello (the stdio ends close with the context), so each launch fails
    /// after the request reached the daemon.
    struct RecordingAdmin(Arc<Mutex<Vec<Option<ExternalPrincipal>>>>);

    impl crate::agent::ipc::AdminHandler for RecordingAdmin {
        fn handle_admin(
            &self,
            request: &AdminRequest,
            _cred: &passless_core::agent::PeerCred,
            _ctx: &crate::agent::ipc::AdminRequestContext,
        ) -> std::result::Result<AdminResponse, ProtocolError> {
            match request {
                AdminRequest::LaunchPrincipal {
                    profile_id,
                    external_principal,
                    ..
                } => {
                    lock(&self.0).push(external_principal.clone());
                    Ok(AdminResponse::PrincipalLaunched(
                        passless_core::agent::protocol::PrincipalLaunchedResponse {
                            session_id: PrincipalSessionId::new(),
                            pid: 1,
                            profile_id: profile_id.to_string(),
                        },
                    ))
                }
                AdminRequest::RevokeSession { .. } => Ok(AdminResponse::SessionRevoked),
                _ => Ok(AdminResponse::Pong),
            }
        }
    }

    /// Every launch the wrapper makes, the relaunch after a lost session included, asserts the
    /// same external principal over the real admin socket.
    #[test]
    fn every_launch_carries_the_external_principal() {
        use std::collections::BTreeMap;
        use std::sync::atomic::{AtomicBool, Ordering};

        use crate::agent::ipc::{IpcServer, RuntimeDir};

        let dir = tempfile::tempdir().unwrap();
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let runtime_dir = RuntimeDir::create(dir.path(), uid, gid, &BTreeMap::new()).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let server = IpcServer::bind(
            runtime_dir,
            BTreeMap::new(),
            cancel.clone(),
            PathBuf::from("/proc"),
        )
        .unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let handler = RecordingAdmin(seen.clone());
        let serving = std::thread::spawn(move || {
            loop {
                match server.accept_admin_connection() {
                    Ok(Some(fd)) => {
                        let _ = server.handle_one_admin(fd, &handler);
                    }
                    Ok(None) => std::thread::sleep(Duration::from_millis(2)),
                    Err(_) => return,
                }
            }
        });

        let label: ExternalPrincipal = "token:laptop".parse().unwrap();
        let mut daemon = AdminDaemon {
            profile: ProfileId::new("agent").unwrap(),
            argv: holder_argv(Path::new("/usr/bin/passless"), "agent", None),
            external_principal: Some(label.clone()),
            base: Some(dir.path().to_path_buf()),
        };
        for _ in 0..2 {
            assert!(matches!(
                daemon.launch(),
                Err(LaunchError::Refused { fatal: false, .. })
            ));
        }
        daemon.external_principal = None;
        assert!(daemon.launch().is_err());
        cancel.store(true, Ordering::Release);
        serving.join().unwrap();
        assert_eq!(*lock(&seen), [Some(label.clone()), Some(label), None]);
    }

    #[test]
    fn the_holder_command_line_names_the_profile_and_url_only() {
        assert_eq!(
            holder_argv(
                Path::new("/usr/bin/passless"),
                "coding",
                Some("https://a.test/")
            ),
            [
                "/usr/bin/passless",
                "agent",
                "mcp-session-holder",
                "--profile",
                "coding",
                "--url",
                "https://a.test/"
            ]
        );
        assert_eq!(
            holder_argv(Path::new("/usr/bin/passless"), "coding", None).len(),
            5
        );
    }

    /// A holder on one end of a socketpair, the real link on the other.
    fn holder_pair(
        mut handle_request: impl FnMut(HolderRequest) -> HolderMessage + Send + 'static,
    ) -> (HolderLink, std::thread::JoinHandle<Result<()>>) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let handle = std::thread::spawn(move || {
            let mut output = theirs.try_clone().unwrap();
            serve(theirs, &mut output, (7, 8), &|| true, &mut handle_request)
        });
        (
            HolderLink::new(ours, Duration::from_secs(5)).unwrap(),
            handle,
        )
    }

    #[test]
    fn the_link_and_the_holder_speak_the_same_protocol() {
        let mut answers = vec![
            HolderMessage::Failed {
                message: "policy denied".into(),
                session_gone: false,
            },
            HolderMessage::Ensured {
                endpoint: "ws://127.0.0.1:9/devtools/browser/x".into(),
            },
        ];
        let (mut link, holder) = holder_pair(move |_| answers.pop().unwrap());
        assert_eq!(
            link.hello(Duration::from_secs(5)),
            Ok((HOLDER_PROTOCOL, 7, 8))
        );
        assert_eq!(link.lost(), None);
        assert_eq!(
            link.ensure(),
            Ok(HolderReply::Endpoint(
                "ws://127.0.0.1:9/devtools/browser/x".into()
            ))
        );
        assert_eq!(
            link.ensure(),
            Ok(HolderReply::Refused("policy denied".into()))
        );
        // The wrapper closes the link: the holder exits cleanly.
        drop(link);
        holder.join().unwrap().unwrap();
    }

    #[test]
    fn a_holder_whose_session_is_gone_says_so_and_exits() {
        let (mut link, holder) = holder_pair(|_| HolderMessage::Failed {
            message: "the passless daemon is not running".into(),
            session_gone: true,
        });
        link.hello(Duration::from_secs(5)).unwrap();
        assert_eq!(
            link.ensure(),
            Ok(HolderReply::SessionGone(
                "the passless daemon is not running".into()
            ))
        );
        assert!(holder.join().unwrap().is_err());
        // Its exit is the link's EOF, seen without a request. (A process forked by another test
        // at this very moment may hold the holder's end of the socket until its exec: wait it
        // out.)
        let deadline = Instant::now() + Duration::from_secs(5);
        while link.lost().is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(link.lost(), Some(LinkLost::Closed));
        assert_eq!(link.ensure(), Err(LinkLost::Closed));
    }

    /// Between requests: silence is fine, data nobody asked for is a broken link (whose session
    /// gets revoked), EOF a gone holder.
    #[test]
    fn the_link_tells_a_gone_holder_from_a_broken_one() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mut link = HolderLink::new(ours, Duration::from_secs(1)).unwrap();
        assert_eq!(link.lost(), None);
        (&theirs).write_all(b"{}\n").unwrap();
        assert_eq!(link.lost(), Some(LinkLost::Broken));

        let (ours, theirs) = UnixStream::pair().unwrap();
        let mut link = HolderLink::new(ours, Duration::from_secs(1)).unwrap();
        drop(theirs);
        assert_eq!(link.lost(), Some(LinkLost::Closed));
    }

    /// A holder that never answers costs at most the link's timeout.
    #[test]
    fn an_unanswered_request_is_bounded() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mut link = HolderLink::new(ours, Duration::from_millis(300)).unwrap();
        let started = Instant::now();
        assert_eq!(link.ensure(), Err(LinkLost::Broken));
        assert!(started.elapsed() < Duration::from_secs(3));
        drop(theirs);
    }

    #[test]
    fn the_holder_refuses_garbage_and_watches_its_parent() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let handle = std::thread::spawn(move || {
            let mut output = theirs.try_clone().unwrap();
            serve(theirs, &mut output, (1, 1), &|| true, &mut |_| {
                unreachable!("no request is valid")
            })
        });
        let mut writer = ours.try_clone().unwrap();
        writer.write_all(b"{\"op\":\"exec\"}\n").unwrap();
        assert!(
            handle.join().unwrap().is_err(),
            "an unknown request ends the holder"
        );

        // An orphaned holder (its daemon is gone) exits on its own.
        let (_ours, theirs) = UnixStream::pair().unwrap();
        let started = Instant::now();
        let mut output = theirs.try_clone().unwrap();
        let err = serve(
            theirs,
            &mut output,
            (1, 1),
            &|| false,
            &mut |_| unreachable!(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("daemon that launched"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(3));
        drop(ours);
    }

    fn access_call(rp_id: &str) -> AccessCall {
        AccessCall {
            rp_id: rp_id.into(),
            action: GrantAction::Register,
            note: Some("why".into()),
            wait_ms: 5_000,
            account: None,
        }
    }

    fn access_status(
        state: passless_core::agent::protocol::AccessRequestState,
    ) -> AccessRequestStatus {
        AccessRequestStatus {
            state,
            rp_id: "example.org".into(),
            action: GrantAction::Register,
            expires_in_secs: Some(597),
            retry_after_secs: None,
            message: "m".into(),
        }
    }

    /// Holder protocol 2: a request for access crosses the link as one line each way and maps to
    /// the same `PrincipalRequest` fields; every state is an answer, a refusal is not.
    #[test]
    fn a_request_for_access_crosses_the_link_and_every_state_is_an_answer() {
        use passless_core::agent::protocol::AccessRequestState;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_by_holder = Arc::clone(&seen);
        let rejected = ProtocolError::new(
            ErrorCode::BadRequest,
            "request_access: no such account",
            RecommendedAction::FixRequest,
        );
        let mut answers = vec![
            HolderMessage::Rejected {
                error: rejected.clone(),
            },
            HolderMessage::Failed {
                message: "malformed".into(),
                session_gone: false,
            },
            HolderMessage::AccessRequest {
                status: access_status(AccessRequestState::Pending),
            },
            HolderMessage::AccessRequest {
                status: access_status(AccessRequestState::Approved),
            },
        ];
        let (mut link, holder) = holder_pair(move |request| {
            lock(&seen_by_holder).push(request);
            answers.pop().unwrap()
        });
        link.hello(Duration::from_secs(5)).unwrap();
        assert_eq!(
            link.request_access(&access_call("example.org")),
            Ok(HolderReply::Access(access_status(
                AccessRequestState::Approved
            )))
        );
        assert_eq!(
            link.request_access(&access_call("example.org")),
            Ok(HolderReply::Access(access_status(
                AccessRequestState::Pending
            )))
        );
        assert_eq!(
            link.request_access(&access_call("example.org")),
            Ok(HolderReply::Refused("malformed".into()))
        );
        assert_eq!(
            link.list_accounts("example.org"),
            Ok(HolderReply::Rejected(rejected))
        );
        // The holder got the call's fields, with the wait in milliseconds, and the same link
        // still serves an ensure.
        assert_eq!(
            lock(&seen)[0],
            HolderRequest::RequestAccess {
                rp_id: "example.org".into(),
                action: GrantAction::Register,
                note: Some("why".into()),
                wait_ms: Some(5_000),
                account: None,
            }
        );
        drop(link);
        holder.join().unwrap().unwrap();
    }

    /// The wire form of the new request, and that a version 1 wrapper's `"ensure"` is unchanged.
    #[test]
    fn the_holder_requests_have_a_stable_wire_form() {
        assert_eq!(
            serde_json::to_string(&HolderRequest::Ensure).unwrap(),
            r#""ensure""#
        );
        let request = HolderRequest::RequestAccess {
            rp_id: "example.org".into(),
            action: GrantAction::Authenticate,
            note: None,
            wait_ms: Some(0),
            account: None,
        };
        let json = serde_json::to_string(&request).unwrap();
        assert_eq!(
            json,
            r#"{"request_access":{"rp_id":"example.org","action":"authenticate","wait_ms":0}}"#
        );
        assert_eq!(
            serde_json::from_str::<HolderRequest>(&json).unwrap(),
            request
        );
        // Protocol 3: the chosen account, and the request for the site's accounts.
        let chosen = HolderRequest::RequestAccess {
            rp_id: "example.org".into(),
            action: GrantAction::Authenticate,
            note: None,
            wait_ms: None,
            account: Some("bob".into()),
        };
        let json = serde_json::to_string(&chosen).unwrap();
        assert_eq!(
            json,
            r#"{"request_access":{"rp_id":"example.org","action":"authenticate","account":"bob"}}"#
        );
        assert_eq!(
            serde_json::from_str::<HolderRequest>(&json).unwrap(),
            chosen
        );
        let list = HolderRequest::ListAccounts {
            rp_id: "example.org".into(),
        };
        let json = serde_json::to_string(&list).unwrap();
        assert_eq!(json, r#"{"list_accounts":{"rp_id":"example.org"}}"#);
        assert_eq!(serde_json::from_str::<HolderRequest>(&json).unwrap(), list);
        let cookies = HolderRequest::Cookies {
            url: "https://example.org/".into(),
        };
        let json = serde_json::to_string(&cookies).unwrap();
        assert_eq!(json, r#"{"cookies":{"url":"https://example.org/"}}"#);
        for bad in [
            r#"{"request_access":{"rp_id":"a.b","action":"authenticate","extra":1}}"#,
            r#"{"request_access":{"action":"authenticate"}}"#,
            r#"{"exec":{}}"#,
        ] {
            assert!(serde_json::from_str::<HolderRequest>(bad).is_err(), "{bad}");
        }
    }

    /// The daemon's cookies, or its refusal, which keeps the session; a lost link renews it.
    #[test]
    fn cookies_come_from_the_current_session() {
        let journal = Arc::new(Mutex::new(Journal::default()));
        let mut daemon = FakeDaemon::new(&journal);
        let cookie = BrowserCookie {
            name: "sid".into(),
            value: "1".into(),
        };
        daemon
            .replies
            .push_back(Ok(HolderReply::Cookies(vec![cookie.clone()])));
        daemon
            .replies
            .push_back(Ok(HolderReply::Rejected(ProtocolError::new(
                ErrorCode::Forbidden,
                "not in [agents.firecrawl]",
                RecommendedAction::FixRequest,
            ))));
        let mut keeper = SessionKeeper::start(daemon, LOST_GRACE).unwrap_or_else(|_| panic!());
        let url = "https://example.org/";
        assert_eq!(keeper.cookies(url).unwrap().unwrap(), [cookie]);
        let refused = keeper.cookies(url).unwrap().unwrap_err();
        assert_eq!(refused.code, ErrorCode::Forbidden);
        assert_eq!(keeper.state_name(), "live");
        assert_eq!(lock(&journal).calls.len(), 2);
        assert!(
            lock(&journal)
                .calls
                .iter()
                .all(|call| call.starts_with("cookies@") && call.ends_with(url))
        );
    }

    /// The daemon's answer to a site tool, or its refusal, which keeps the session. The holder passes on no
    /// other request.
    #[test]
    fn site_tools_ask_over_the_current_session() {
        let journal = Arc::new(Mutex::new(Journal::default()));
        let mut daemon = FakeDaemon::new(&journal);
        daemon
            .replies
            .push_back(Ok(HolderReply::Rejected(ProtocolError::new(
                ErrorCode::Forbidden,
                "no",
                RecommendedAction::Abort,
            ))));
        let mut keeper = SessionKeeper::start(daemon, LOST_GRACE).unwrap_or_else(|_| panic!());
        let refused = keeper.ask(&PrincipalRequest::Sites).unwrap().unwrap_err();
        assert_eq!(refused.code, ErrorCode::Forbidden);
        let answer = keeper.ask(&PrincipalRequest::Sites).unwrap();
        assert_eq!(answer.unwrap(), PrincipalResponse::Pong);
        assert_eq!(keeper.state_name(), "live");
        assert_eq!(lock(&journal).calls.len(), 2);

        let ask = HolderRequest::Ask {
            request: Box::new(PrincipalRequest::Sites),
        };
        let json = serde_json::to_string(&ask).unwrap();
        assert_eq!(json, r#"{"ask":{"request":"sites"}}"#);
        assert!(matches!(
            holder_ask("one", PrincipalRequest::Status),
            HolderMessage::Failed { session_gone: false, message } if message.contains("does not pass on")
        ));
    }

    /// A holder of protocol 1 (an older passless under a running MCP server, or the reverse) is
    /// refused for good with a message that says what to do; so is a foreign Unix user.
    #[test]
    fn a_holder_of_another_protocol_is_refused_cleanly() {
        assert_eq!(check_hello((HOLDER_PROTOCOL, 5, 6), (5, 6)), Ok(()));
        let Err(LaunchError::Refused { message, fatal }) = check_hello((1, 5, 6), (5, 6)) else {
            panic!("a protocol 1 holder is refused");
        };
        assert!(fatal);
        assert!(message.contains("holder protocol 1"), "{message}");
        assert!(message.contains("restart the MCP server"), "{message}");
        assert!(matches!(
            check_hello((HOLDER_PROTOCOL + 1, 5, 6), (5, 6)),
            Err(LaunchError::Refused { fatal: true, .. })
        ));
        assert_eq!(
            check_hello((HOLDER_PROTOCOL, 7, 8), (5, 6)),
            Err(LaunchError::ForeignUser { uid: 7, gid: 8 })
        );
        // A hello of the old protocol is read as one: the wrapper learns the version, whatever
        // else the line says.
        let (mut link, holder) = holder_pair(|_| unreachable!());
        link.hello(Duration::from_secs(5)).unwrap();
        drop(link);
        holder.join().unwrap().unwrap();
    }

    /// A request for access goes through the same session handling as an ensure: it uses the live
    /// session, and a session that expired or whose daemon restarted is re-established by it.
    #[test]
    fn a_request_for_access_uses_and_re_establishes_the_session_like_an_ensure() {
        use passless_core::agent::protocol::AccessRequestState;
        let (mut keeper, journal) = keeper(LOST_GRACE);
        let status = keeper
            .request_access(&access_call("example.org"))
            .unwrap()
            .unwrap();
        assert_eq!(status.state, AccessRequestState::Approved);
        assert_eq!(status.message, "approved through session 1");
        assert_eq!(keeper.state_name(), "live");
        // It did not count as handing out an endpoint: `served` is for the renewal limit.
        assert_eq!(calls_to(&journal, 1), 0, "no ensure was sent");

        // The holder's daemon is replaced: the next request re-establishes the session.
        holder_exits(&keeper, 1);
        keeper.daemon.up = Some(B);
        let status = keeper
            .request_access(&access_call("example.org"))
            .unwrap()
            .unwrap();
        assert_eq!(status.message, "approved through session 2");
        assert_eq!(lock(&journal).launched, [1, 2]);

        // A refusal keeps the session, and an ensure after it still works.
        keeper.daemon.replies = VecDeque::new();
        if let State::Live { link, .. } = &mut keeper.state {
            link.replies
                .push_back(Ok(HolderReply::Refused("the daemon said no".into())));
        }
        let error = keeper
            .request_access(&access_call("example.org"))
            .unwrap_err();
        assert_eq!(error.message, "the daemon said no");
        assert_eq!(keeper.state_name(), "live");
        assert!(keeper.ensure().is_ok());

        // The daemon's own refusal of a tool request reaches the tool as it is, and keeps the
        // session too.
        let forbidden = ProtocolError::new(
            ErrorCode::Forbidden,
            "list_credentials: no",
            RecommendedAction::Abort,
        );
        if let State::Live { link, .. } = &mut keeper.state {
            link.replies
                .push_back(Ok(HolderReply::Rejected(forbidden.clone())));
        }
        assert_eq!(keeper.list_accounts("example.org").unwrap(), Err(forbidden));
        assert_eq!(keeper.state_name(), "live");
        assert_eq!(
            keeper.list_accounts("example.org").unwrap(),
            Ok(PrincipalCredentialList {
                credentials: Vec::new(),
                total: 0
            })
        );
    }

    #[test]
    fn an_ensure_that_gets_an_access_answer_is_a_protocol_error() {
        let (mut keeper, _journal) = keeper(LOST_GRACE);
        if let State::Live { link, .. } = &mut keeper.state {
            link.replies.push_back(Ok(HolderReply::Access(access_status(
                passless_core::agent::protocol::AccessRequestState::Approved,
            ))));
        }
        let error = keeper.ensure().unwrap_err();
        assert!(error.message.contains("another kind"), "{}", error.message);
    }

    #[test]
    fn lines_are_bounded() {
        let long = vec![b'a'; MAX_LINE as usize + 10];
        let mut reader = BufReader::new(&long[..]);
        assert!(read_line(&mut reader).is_err());
        let mut reader = BufReader::new(&b"no newline"[..]);
        assert!(read_line(&mut reader).is_err());
        let mut reader = BufReader::new(&b"\"ensure\"\n"[..]);
        assert_eq!(read_line(&mut reader).unwrap().unwrap(), b"\"ensure\"");
        assert_eq!(read_line(&mut reader).unwrap(), None);
    }

    #[test]
    fn a_session_is_gone_only_for_errors_that_say_so() {
        use passless_core::agent::protocol::{ProtocolError, RecommendedAction};
        let protocol =
            |code| ClientError::Protocol(ProtocolError::new(code, "x", RecommendedAction::Abort));
        assert!(session_gone(&ClientError::DaemonNotRunning {
            socket: PathBuf::from("/x")
        }));
        assert!(session_gone(&protocol(ErrorCode::Unauthorized)));
        assert!(!session_gone(&protocol(ErrorCode::Forbidden)));
        assert!(!session_gone(&protocol(ErrorCode::Conflict)));
        assert!(!session_gone(&ClientError::Timeout));
    }
}
