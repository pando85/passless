//! The CDP relay of a pipe-mode browser: MCP servers reach the browser through the daemon.
//!
//! The daemon starts the browser with `--remote-debugging-pipe`, so nothing listens for CDP, and
//! keeps the pipes. Playwright MCP and chrome-devtools-mcp only speak CDP over a WebSocket, so the
//! relay serves one, and every message of either direction passes the extension filter
//! (`cdp_filter.rs`, through [`session::ClientSession`]).
//!
//! - It serves **one client at a time**, and a second one is refused. A client gets a browser
//!   session of its own (`Target.attachToBrowserTarget`), which is detached when it leaves, and the
//!   browser contexts it created end with it. The next client is served after the browser confirmed
//!   that. It finds the pages that the last one opened in the default context.
//! - The endpoint has a **secret path**. A request with an `Origin` header comes from a web page
//!   and is refused, and so is a process that does not belong to the principal session
//!   ([`ClientCheck`]): the path is an argument of chrome-devtools-mcp, which other local processes
//!   can read.
//! - The daemon's own commands ([`DaemonChannel::call`]) run on the browser's root session with IDs
//!   the filter keeps from agents, next to the client.
//! - These are bounded: the size of a message and the memory it takes once it is parsed, the queues
//!   in both directions (the side that sends too fast is not read meanwhile), handshakes, the checks
//!   of processes a second, and the time the browser and a client may take. A message over the size
//!   limit ends the client, or the relay if it is the browser's. One that would take too much memory
//!   is refused, or dropped if it is the browser's.
//! - Logs name methods at most, never a message, the path or a cookie.
//!
//! Clients connect to a listener of the relay's own, so they take no connection of the administrative
//! or the principal sockets. They do use descriptors of the daemon: close to its limit new ones wait,
//! like those of agents elsewhere (`capacity::descriptors_low`).
//!
//! One thread per relay does all the work, holds no lock of the daemon and waits in `poll`. It ends
//! with the lease ([`CdpRelay`] is dropped, or the lease's time is over) or with the browser; the
//! daemon then launches a new browser on the next `EnsureBrowser`.

mod session;

use session::{ClientSession, Parsed, parse_from_browser};

use crate::agent::cdp_filter::{AGENT_ID_LIMIT, ExtensionCdpFilter};
use crate::util::constant_time_eq;

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

use passless_core::slot::RELAY_PORT;
use serde_json::value::RawValue;
use serde_json::{Value, json};
use tungstenite::handshake::server::{ErrorResponse, Request, Response, ServerHandshake};
use tungstenite::handshake::{HandshakeError, MidHandshake};
use tungstenite::protocol::frame::coding::CloseCode;
use tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tungstenite::{Message, WebSocket};
use zeroize::Zeroizing;

/// The daemon's own command IDs: from here up to the filter's. `AGENT_ID_LIMIT` + 1 opens the start
/// URL before there is a relay.
const DAEMON_ID_BASE: u64 = AGENT_ID_LIMIT + 1000;
const DAEMON_ID_MAX: u64 = AGENT_ID_LIMIT + 99_999_999;
/// How many commands of the daemon may be without an answer.
const MAX_DAEMON_CALLS: usize = 16;
/// How many connections may be in their handshake.
const MAX_HANDSHAKES: usize = 8;
/// How many connections of processes that may not be the client wait for their refusal. The oldest
/// one goes when there are more, so they never take the place of the client's process.
const MAX_STRANGERS: usize = 8;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the browser may take to open or close a client's session.
const BROWSER_TIMEOUT: Duration = Duration::from_secs(10);
/// The most client messages handled before the other side gets its turn.
const MESSAGES_PER_TURN: usize = 64;
/// How often the timeouts are checked.
const TICK: Duration = Duration::from_millis(500);
/// How many connections a second have their process checked: a check reads much of `/proc`. The
/// others of the client's user wait; those of other users are refused before.
const CHECKS_PER_SECOND: usize = 10;
/// How many refused connections are logged.
const MAX_LOGGED_REFUSALS: u32 = 20;

/// The bounds of a relay.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// The largest message of the browser. Screenshots, PDFs and response bodies are one message
    /// each.
    pub message: usize,
    /// The largest message of the client. A file that it uploads is one message, in base64.
    pub request: usize,
    /// A side is not read while more than this waits for the other one, and the client neither
    /// while more than this waits for itself.
    pub queue: usize,
    /// How long the client may take to read what is queued for it, plus a second for every `pace`
    /// bytes of it. What comes meanwhile gets its own time.
    pub stall: Duration,
    pub pace: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            message: 64 * 1024 * 1024,
            request: 16 * 1024 * 1024,
            queue: 4 * 1024 * 1024,
            stall: Duration::from_secs(30),
            pace: 256 * 1024,
        }
    }
}

impl Limits {
    /// How long the client may take to read `bytes`.
    fn time_for(&self, bytes: usize) -> Duration {
        self.stall + Duration::from_secs(bytes as u64 / u64::from(self.pace))
    }
}

/// The first part of the endpoint's path; the secret follows.
const PATH_PREFIX: &str = "/passless/";

/// Whether the daemon's CDP `endpoint` is a relay's, not a browser's own.
pub fn is_relay_endpoint(endpoint: &str) -> bool {
    url::Url::parse(endpoint).is_ok_and(|url| is_relay_path(url.path()))
}

pub fn is_relay_path(path: &str) -> bool {
    path.starts_with(PATH_PREFIX)
}

/// Whether the process at the other end of a connection (its address, then the relay's) may be a
/// client. The error is for the log.
pub type ClientCheck = Arc<dyn Fn(SocketAddr, SocketAddr) -> Result<(), String> + Send + Sync>;

/// How clients come to a relay.
pub enum Clients {
    /// They connect to this loopback socket.
    At(TcpListener),
    /// Whoever has the [`RelayDoor`] hands over their connections, which came in at [`RELAY_PORT`] of an MCP
    /// server's own network.
    Handed,
}

/// Where to hand over the connections of a relay's clients.
#[derive(Clone)]
pub struct RelayDoor {
    path: Arc<Zeroizing<String>>,
    clients: mpsc::SyncSender<TcpStream>,
    shared: Arc<Shared>,
}

impl RelayDoor {
    /// Hand over the connection of a client that asks for `path`. The relay reads all that it sent, and refuses
    /// it if it must. The connection comes back if the relay has another path, has ended, or has too many.
    pub fn admit(&self, path: &str, client: TcpStream) -> Result<(), TcpStream> {
        if !constant_time_eq(path.as_bytes(), self.path.as_bytes()) || self.shared.is_over() {
            return Err(client);
        }
        self.clients.try_send(client).map_err(|e| match e {
            mpsc::TrySendError::Full(client) | mpsc::TrySendError::Disconnected(client) => client,
        })?;
        self.shared.wake();
        Ok(())
    }
}

/// Where the relay finds new connections.
enum Knocks {
    Listener(TcpListener),
    Handed(mpsc::Receiver<TcpStream>),
}

/// The daemon's end of the browser's CDP pipes, as they are when the relay takes over.
pub struct BrowserPipes {
    pub to_browser: File,
    pub from_browser: File,
    /// What was read and is not a whole message yet.
    pub unread: Vec<u8>,
    /// What comes first is the rest of a message that nobody wants.
    pub skip_first: bool,
    /// The filter that saw the traffic so far.
    pub filter: ExtensionCdpFilter,
}

pub struct RelayOptions {
    /// Names the lease in logs.
    pub label: String,
    /// Whether the connection belongs to a user that may be the client: quick, it comes first.
    pub user_check: ClientCheck,
    pub client_check: ClientCheck,
    /// Called with the method of every request the filter refused, from the relay's thread.
    pub on_refused: Box<dyn Fn(&str) + Send>,
    /// Whether the daemon has only the descriptors left that it keeps for administrative requests.
    /// New connections wait then.
    pub descriptors_low: fn() -> bool,
    pub limits: Limits,
}

/// A running relay. Dropping it ends the relay and closes the browser's pipes.
pub struct CdpRelay {
    endpoint: Zeroizing<String>,
    channel: DaemonChannel,
    door: Option<RelayDoor>,
}

impl fmt::Debug for CdpRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CdpRelay")
            .field("endpoint", &"<redacted>")
            .field("running", &self.is_running())
            .finish()
    }
}

/// What the relay's thread and its handles share.
struct Shared {
    /// An eventfd that wakes the thread.
    wake: OwnedFd,
    stop: AtomicBool,
    /// When the relay ends by itself. Held for a moment, and nothing is locked under it.
    deadline: Mutex<Option<Instant>>,
    ended: AtomicBool,
    suspended: AtomicBool,
}

impl Shared {
    fn deadline(&self) -> Option<Instant> {
        *self.deadline.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the relay has to end: nothing may reach the browser any more.
    fn is_over(&self) -> bool {
        self.stop.load(Ordering::Acquire)
            || self
                .deadline()
                .is_some_and(|deadline| Instant::now() >= deadline)
    }

    fn wake(&self) {
        let one = 1u64.to_ne_bytes();
        // A full counter already wakes the thread.
        // SAFETY: the descriptor is owned by `self` and the buffer is 8 bytes.
        let _ = unsafe { libc::write(self.wake.as_raw_fd(), one.as_ptr().cast(), one.len()) };
    }
}

/// A command of the daemon.
struct DaemonCommand {
    method: &'static str,
    params: Value,
    deadline: Instant,
    answer: mpsc::Sender<Result<Value, String>>,
}

/// Sends the daemon's own commands to a relayed browser. Independent of the lease, so that a call
/// waits without the browser manager.
#[derive(Clone)]
pub struct DaemonChannel {
    shared: Arc<Shared>,
    commands: mpsc::Sender<DaemonCommand>,
}

impl DaemonChannel {
    /// The `result` of one command on the browser's root session. An error never carries the
    /// browser's message, which may hold what the page or a cookie says. Refused like the client's
    /// requests while the relay is suspended.
    pub fn call(
        &self,
        method: &'static str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, String> {
        if self.shared.suspended.load(Ordering::Acquire) {
            return Err(session::SUSPENDED.to_string());
        }
        let gone = || format!("the managed browser did not answer {method}");
        let (answer, answered) = mpsc::channel();
        self.commands
            .send(DaemonCommand {
                method,
                params,
                deadline: Instant::now() + timeout,
                answer,
            })
            .map_err(|_| gone())?;
        self.shared.wake();
        answered.recv_timeout(timeout).map_err(|_| gone())?
    }
}

impl CdpRelay {
    /// Serve the browser behind `pipes` to `clients`.
    pub fn start(
        clients: Clients,
        pipes: BrowserPipes,
        options: RelayOptions,
    ) -> Result<Self, String> {
        let failed = |what: &str, e: io::Error| format!("cannot start the CDP relay: {what}: {e}");
        let (hand_over, handed) = mpsc::sync_channel(MAX_HANDSHAKES);
        let (address, knocks) = match clients {
            Clients::At(listener) => {
                let address = listener
                    .local_addr()
                    .map_err(|e| failed("listener address", e))?;
                listener
                    .set_nonblocking(true)
                    .map_err(|e| failed("listener", e))?;
                (address, Knocks::Listener(listener))
            }
            Clients::Handed => (
                (Ipv4Addr::LOCALHOST, RELAY_PORT).into(),
                Knocks::Handed(handed),
            ),
        };
        for fd in [pipes.to_browser.as_raw_fd(), pipes.from_browser.as_raw_fd()] {
            set_nonblocking(fd).map_err(|e| failed("pipe", e))?;
        }
        // SAFETY: no preconditions; the result is checked.
        let wake = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if wake < 0 {
            return Err(failed("eventfd", io::Error::last_os_error()));
        }
        let shared = Arc::new(Shared {
            // SAFETY: a new descriptor that nothing else owns.
            wake: unsafe { OwnedFd::from_raw_fd(wake) },
            stop: AtomicBool::new(false),
            deadline: Mutex::new(None),
            ended: AtomicBool::new(false),
            suspended: AtomicBool::new(false),
        });
        let path: Arc<Zeroizing<String>> = Arc::new(Zeroizing::new(format!(
            "{PATH_PREFIX}{}",
            crate::agent::sign::generate_bearer_token()
                .map_err(|e| format!("cannot start the CDP relay: {e}"))?
        )));
        let endpoint = Zeroizing::new(format!("ws://{address}{}", path.as_str()));
        let (commands, daemon_commands) = mpsc::channel();
        let door = matches!(knocks, Knocks::Handed(_)).then(|| RelayDoor {
            path: Arc::clone(&path),
            clients: hand_over,
            shared: Arc::clone(&shared),
        });
        let relay = Relay {
            knocks,
            address,
            path,
            shared: Arc::clone(&shared),
            daemon_commands,
            daemon_calls: HashMap::new(),
            next_daemon_id: DAEMON_ID_BASE,
            to_browser: pipes.to_browser,
            from_browser: pipes.from_browser,
            outgoing: VecDeque::new(),
            incoming: pipes.unread,
            skipping: pipes.skip_first,
            scanned: 0,
            filter: pipes.filter,
            handshakes: Vec::new(),
            knocked: false,
            accept_from: Instant::now(),
            unchecked: None,
            check_from: Instant::now(),
            checks: VecDeque::new(),
            taken: Arc::new(AtomicBool::new(false)),
            client: Client::None,
            logged_refusals: 0,
            options,
        };
        std::thread::Builder::new()
            .name("passless-cdp-relay".to_string())
            .spawn(move || relay.run())
            .map_err(|e| failed("thread", e))?;
        Ok(Self {
            endpoint,
            channel: DaemonChannel { shared, commands },
            door,
        })
    }

    /// `ws://<address>/<secret path>`. A secret: whoever has it may be the client.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Where to hand over clients, if the relay has no socket of its own.
    pub fn door(&self) -> Option<RelayDoor> {
        self.door.clone()
    }

    /// False once the browser's pipes are closed or a limit ended the relay.
    pub fn is_running(&self) -> bool {
        !self.channel.shared.ended.load(Ordering::Acquire)
    }

    /// Refuse the client's requests while the browser's WebAuthn interception is not confirmed.
    pub fn set_suspended(&self, suspended: bool) {
        self.channel
            .shared
            .suspended
            .store(suspended, Ordering::Release);
    }

    /// End the relay at `deadline` at the latest, whoever is there to do it.
    pub fn set_deadline(&self, deadline: Instant) {
        let shared = &self.channel.shared;
        *shared
            .deadline
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(deadline);
        shared.wake();
    }

    pub fn channel(&self) -> DaemonChannel {
        self.channel.clone()
    }

    /// End the relay, without waiting for it.
    pub fn end(self) -> EndingRelay {
        EndingRelay(Arc::clone(&self.channel.shared))
    }
}

/// A relay that was told to end.
#[derive(Clone)]
pub struct EndingRelay(Arc<Shared>);

impl fmt::Debug for EndingRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EndingRelay")
    }
}

impl EndingRelay {
    /// Wait until the relay writes nothing more to its browser. `false`: it still may at `until`.
    pub fn wait(&self, until: Instant) -> bool {
        loop {
            if self.0.ended.load(Ordering::Acquire) {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

impl Drop for CdpRelay {
    fn drop(&mut self) {
        self.channel.shared.stop.store(true, Ordering::Release);
        self.channel.shared.wake();
    }
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: plain fcntl on a descriptor the caller owns.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Write what `queue` holds until `sink` takes no more or it `is_over`.
fn write_queue(
    queue: &mut VecDeque<u8>,
    sink: &mut impl Write,
    is_over: impl Fn() -> bool,
) -> io::Result<()> {
    while !queue.is_empty() && !is_over() {
        let written = match sink.write(queue.as_slices().0) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(written) => written,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        queue.drain(..written);
    }
    // A large message does not keep its memory.
    if queue.capacity() > 1024 * 1024 {
        queue.shrink_to(0);
    }
    Ok(())
}

/// A client's socket: what is written is queued here, and the relay writes it when the socket takes
/// it, so that the size of the queue is known.
struct Connection {
    socket: TcpStream,
    queue: VecDeque<u8>,
    /// How many bytes the socket has taken.
    taken: u64,
}

impl Connection {
    fn new(socket: TcpStream) -> Self {
        Self {
            socket,
            queue: VecDeque::new(),
            taken: 0,
        }
    }

    /// Where the queue ends, counted as `taken` is.
    fn end(&self) -> u64 {
        self.taken + self.queue.len() as u64
    }
}

impl Read for Connection {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket.read(buf)
    }
}

impl Write for Connection {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.queue.extend(buf);
        Ok(buf.len())
    }

    /// Write what the socket takes now. The rest stays in the queue and is no error.
    fn flush(&mut self) -> io::Result<()> {
        let end = self.end();
        let result = write_queue(&mut self.queue, &mut self.socket, || false);
        self.taken = end - self.queue.len() as u64;
        match result {
            Err(e) if e.kind() != ErrorKind::WouldBlock => Err(e),
            _ => Ok(()),
        }
    }
}

type Admission = Box<dyn FnOnce(&Request, Response) -> Result<Response, ErrorResponse> + Send>;

struct Handshake {
    state: MidHandshake<ServerHandshake<Connection, Admission>>,
    fd: RawFd,
    since: Instant,
    /// This connection passed every check and took the place of the client.
    admitted: Arc<AtomicBool>,
    /// The process at the other end may not be the client: this only waits for its refusal.
    stranger: bool,
}

/// The one client, by what the browser still has to answer.
enum Client {
    None,
    /// `Target.attachToBrowserTarget` was sent.
    Opening {
        socket: Box<WebSocket<Connection>>,
        since: Instant,
    },
    Open(Box<OpenClient>),
    /// The client left and its session is being detached.
    Closing {
        since: Instant,
    },
}

struct OpenClient {
    socket: WebSocket<Connection>,
    session: ClientSession,
    /// The session's ID, to detach it.
    session_id: String,
    /// How far the socket has to take the queue ([`Connection::end`]) within `due_in` of
    /// `due_since` ([`Limits::time_for`]). A client that takes a little now and then does not move
    /// the deadline.
    due: u64,
    due_since: Instant,
    due_in: Duration,
    /// Messages may be waiting inside `socket`, which `poll` does not see.
    unread: bool,
}

impl OpenClient {
    fn queued(&self) -> usize {
        self.socket.get_ref().queue.len()
    }
}

/// What a command of the daemon's was for.
enum DaemonCall {
    Open,
    Close,
    Command {
        answer: mpsc::Sender<Result<Value, String>>,
        method: &'static str,
        deadline: Instant,
    },
    /// Nobody waits for the answer.
    Tidy,
}

struct Relay {
    knocks: Knocks,
    address: SocketAddr,
    path: Arc<Zeroizing<String>>,
    options: RelayOptions,
    shared: Arc<Shared>,
    daemon_commands: mpsc::Receiver<DaemonCommand>,
    daemon_calls: HashMap<u64, DaemonCall>,
    next_daemon_id: u64,
    to_browser: File,
    from_browser: File,
    /// What the browser has not taken yet.
    outgoing: VecDeque<u8>,
    /// What the browser wrote and is not a whole message yet.
    incoming: Vec<u8>,
    /// How much of `incoming` is known to hold no end of a message.
    scanned: usize,
    /// What comes up to the end of a message is dropped.
    skipping: bool,
    /// The filter for the next client.
    filter: ExtensionCdpFilter,
    handshakes: Vec<Handshake>,
    /// A connection waits to be accepted.
    knocked: bool,
    accept_from: Instant,
    /// A connection whose process is checked at `check_from`.
    unchecked: Option<(TcpStream, SocketAddr)>,
    check_from: Instant,
    /// When the processes of the latest connections were checked.
    checks: VecDeque<Instant>,
    /// Someone is the client, or is becoming it.
    taken: Arc<AtomicBool>,
    client: Client,
    logged_refusals: u32,
}

/// Why the relay ends.
type End = String;

impl Relay {
    fn run(mut self) {
        let label = self.options.label.clone();
        self.tidy();
        let end = loop {
            if self.shared.is_over() {
                break None;
            }
            if let Err(reason) = self.turn() {
                break Some(reason);
            }
        };
        self.shared.ended.store(true, Ordering::Release);
        match end {
            Some(reason) => log::warn!("{label}: the CDP relay ended: {reason}"),
            None => log::debug!("{label}: the CDP relay ended"),
        }
    }

    /// Undo what `browser-control` left on the root session: its sessions, whose events nobody
    /// reads any more, and auto-attach, which could leave new pages waiting for a debugger.
    fn tidy(&mut self) {
        for command in self.filter.take_commands() {
            self.send_to_browser(&command);
        }
        for session in self.filter.root_sessions() {
            self.send_command(
                "Target.detachFromTarget",
                json!({ "sessionId": session }),
                DaemonCall::Tidy,
            );
        }
        self.send_command(
            "Target.setAutoAttach",
            json!({"autoAttach": false, "waitForDebuggerOnStart": false, "flatten": true}),
            DaemonCall::Tidy,
        );
        self.send_command(
            "Target.setDiscoverTargets",
            json!({"discover": false}),
            DaemonCall::Tidy,
        );
        self.filter = self.filter.for_next_client();
    }

    /// Wait for something to do and do it.
    fn turn(&mut self) -> Result<(), End> {
        self.wait()?;
        self.take_daemon_commands();
        self.read_browser()?;
        self.read_client();
        self.shake_hands();
        self.accept();
        self.write_browser()?;
        self.write_client();
        // After writing: a turn may be long, and what it queued was not offered to the client yet.
        self.check_time(Instant::now())
    }

    fn may_read_browser(&self) -> bool {
        match &self.client {
            Client::Open(client) => client.queued() < self.options.limits.queue,
            _ => true,
        }
    }

    fn may_read_client(&self) -> bool {
        match &self.client {
            Client::Open(client) => {
                client.queued() < self.options.limits.queue
                    && client.session.waiting() < session::MAX_WAITING
                    && client.session.waiting_memory() + self.outgoing.len()
                        < self.options.limits.queue
            }
            _ => false,
        }
    }

    /// A new client is not looked at while the last one's session is being opened or closed.
    fn may_shake_hands(&self) -> bool {
        matches!(self.client, Client::None | Client::Open(_))
    }

    fn wait(&mut self) -> Result<(), End> {
        let now = Instant::now();
        let mut timeout = TICK;
        let check = self.unchecked.as_ref().map(|_| self.check_from);
        for next in [self.shared.deadline(), Some(self.accept_from), check] {
            if let Some(next) = next.filter(|next| *next > now) {
                // Rounded up: `poll` counts milliseconds.
                timeout = timeout.min(next - now + Duration::from_millis(1));
            }
        }
        let entry = |fd: RawFd, events: libc::c_short| libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        let mut fds = vec![entry(self.shared.wake.as_raw_fd(), libc::POLLIN)];
        if self.may_read_browser() {
            fds.push(entry(self.from_browser.as_raw_fd(), libc::POLLIN));
        }
        if !self.outgoing.is_empty() {
            fds.push(entry(self.to_browser.as_raw_fd(), libc::POLLOUT));
        }
        let listener = match &self.knocks {
            Knocks::Listener(listener) if self.may_accept() => {
                fds.push(entry(listener.as_raw_fd(), libc::POLLIN));
                Some(fds.len() - 1)
            }
            _ => None,
        };
        if self.may_shake_hands() {
            for handshake in &self.handshakes {
                fds.push(entry(handshake.fd, libc::POLLIN));
            }
        }
        let read_client = self.may_read_client();
        if let Client::Open(client) = &self.client {
            let mut events = 0;
            if read_client {
                events |= libc::POLLIN;
                if client.unread {
                    timeout = Duration::ZERO;
                }
            }
            if client.queued() > 0 {
                events |= libc::POLLOUT;
            }
            if events != 0 {
                fds.push(entry(client.socket.get_ref().socket.as_raw_fd(), events));
            }
        }
        let millis = libc::c_int::try_from(timeout.as_millis()).unwrap_or(0);
        let count = libc::nfds_t::try_from(fds.len()).unwrap_or(0);
        // SAFETY: `fds` holds `count` entries.
        if unsafe { libc::poll(fds.as_mut_ptr(), count, millis) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != ErrorKind::Interrupted {
                return Err(format!("poll: {e}"));
            }
        }
        self.knocked = listener.is_some_and(|index| fds[index].revents != 0);
        if fds[0].revents != 0 {
            let mut count = [0u8; 8];
            // SAFETY: the descriptor is owned and the buffer is 8 bytes.
            let _ = unsafe {
                libc::read(
                    self.shared.wake.as_raw_fd(),
                    count.as_mut_ptr().cast(),
                    count.len(),
                )
            };
        }
        Ok(())
    }

    // -- The daemon's commands ------------------------------------------------------------------

    fn take_daemon_commands(&mut self) {
        while let Ok(command) = self.daemon_commands.try_recv() {
            let waiting = self
                .daemon_calls
                .values()
                .filter(|call| matches!(call, DaemonCall::Command { .. }))
                .count();
            if waiting >= MAX_DAEMON_CALLS {
                let _ = command
                    .answer
                    .send(Err("the managed browser is busy".to_string()));
                continue;
            }
            self.send_command(
                command.method,
                command.params,
                DaemonCall::Command {
                    answer: command.answer,
                    method: command.method,
                    deadline: command.deadline,
                },
            );
        }
    }

    /// Send a command on the browser's root session.
    fn send_command(&mut self, method: &str, params: Value, call: DaemonCall) {
        let id = self.next_daemon_id;
        self.next_daemon_id = if id >= DAEMON_ID_MAX {
            DAEMON_ID_BASE
        } else {
            id + 1
        };
        self.daemon_calls.insert(id, call);
        self.send_to_browser(&json!({"id": id, "method": method, "params": params}).to_string());
    }

    fn send_to_browser(&mut self, message: &str) {
        self.outgoing.extend(message.as_bytes());
        self.outgoing.push_back(0);
    }

    fn daemon_answer(&mut self, call: DaemonCall, mut message: Value) -> Result<(), End> {
        match call {
            DaemonCall::Open => {
                let session = message
                    .pointer("/result/sessionId")
                    .and_then(Value::as_str)
                    .ok_or("the browser opened no session for the client")?
                    .to_string();
                match std::mem::replace(&mut self.client, Client::None) {
                    Client::Opening { socket, .. } => {
                        log::debug!("{}: CDP client connected", self.options.label);
                        self.client = Client::Open(Box::new(OpenClient {
                            socket: *socket,
                            session: ClientSession::new(
                                session.clone(),
                                self.filter.for_next_client(),
                            ),
                            session_id: session,
                            due: 0,
                            due_since: Instant::now(),
                            due_in: self.options.limits.stall,
                            unread: true,
                        }));
                    }
                    other => self.client = other,
                }
            }
            DaemonCall::Close => {
                if matches!(self.client, Client::Closing { .. }) {
                    self.client = Client::None;
                    self.taken.store(false, Ordering::Release);
                }
            }
            DaemonCall::Command { answer, method, .. } => {
                let result = message
                    .get_mut("result")
                    .map(Value::take)
                    .ok_or_else(|| format!("the managed browser refused {method}"));
                let _ = answer.send(result);
            }
            DaemonCall::Tidy => {}
        }
        Ok(())
    }

    // -- The browser ----------------------------------------------------------------------------

    fn read_browser(&mut self) -> Result<(), End> {
        if !self.may_read_browser() {
            return Ok(());
        }
        let mut chunk = [0u8; 64 * 1024];
        match self.from_browser.read(&mut chunk) {
            Ok(0) => return Err("the browser closed its CDP pipe".to_string()),
            Ok(read) => self.incoming.extend_from_slice(&chunk[..read]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
            Err(e) => return Err(format!("read from the browser: {e}")),
        }
        let mut start = 0;
        while let Some(length) = self.incoming[self.scanned..].iter().position(|b| *b == 0) {
            let end = self.scanned + length;
            let message = parse_bytes(&self.incoming[start..end]);
            start = end + 1;
            self.scanned = start;
            if std::mem::take(&mut self.skipping) {
                continue;
            }
            // Never relay what the filter could not read.
            let dropped = match message {
                Parsed::Message(message, _) => {
                    self.browser_message(message, None)?;
                    continue;
                }
                Parsed::LargeAnswer(answer, result) => {
                    self.browser_message(answer, Some(&result))?;
                    continue;
                }
                // Who asked learns that there is no answer.
                Parsed::TooComplex(mut message) if message.get("id").is_some() => {
                    let error = "the answer has too many parts for the CDP relay";
                    message["error"] = json!({"code": -32000, "message": error});
                    self.browser_message(message, None)?;
                    "has too many parts"
                }
                Parsed::TooComplex(_) => "has too many parts",
                Parsed::NotJson => "is not JSON",
            };
            log::warn!(
                "{}: dropped a CDP message of the browser that {dropped}",
                self.options.label
            );
        }
        self.incoming.drain(..start);
        self.scanned = self.incoming.len();
        if self.incoming.len() > self.options.limits.message {
            return Err("a CDP message of the browser is over the size limit".to_string());
        }
        if self.incoming.is_empty() && self.incoming.capacity() > 1024 * 1024 {
            self.incoming.shrink_to(0);
        }
        Ok(())
    }

    /// `result` is what `message` has besides, if it is a [`Parsed::LargeAnswer`].
    fn browser_message(&mut self, message: Value, result: Option<&RawValue>) -> Result<(), End> {
        let id = message.get("id").and_then(Value::as_u64);
        if let Some(call) = id.and_then(|id| self.daemon_calls.remove(&id)) {
            return self.daemon_answer(call, message);
        }
        let Client::Open(client) = &mut self.client else {
            return Ok(());
        };
        // The browser ended the client's session itself: there is nobody to talk to any more.
        let detached = message.get("sessionId").is_none()
            && message.get("method").and_then(Value::as_str) == Some("Target.detachedFromTarget")
            && message.pointer("/params/sessionId").and_then(Value::as_str)
                == Some(&client.session_id);
        if detached {
            self.close_client("the browser ended its session", None);
            return Ok(());
        }
        client.session.suspended = self.shared.suspended.load(Ordering::Acquire);
        let now = Instant::now();
        match result {
            Some(result) => client.session.large_answer(message, result, now),
            None => client.session.browser_message(message, now),
        }
        self.collect();
        Ok(())
    }

    fn write_browser(&mut self) -> Result<(), End> {
        let is_over = || self.shared.is_over();
        match write_queue(&mut self.outgoing, &mut self.to_browser, is_over) {
            Err(e) if e.kind() != ErrorKind::WouldBlock => {
                Err(format!("write to the browser: {e}"))
            }
            _ => Ok(()),
        }
    }

    // -- The client -----------------------------------------------------------------------------

    /// Pass on what the client's session decided.
    fn collect(&mut self) {
        let Client::Open(client) = &mut self.client else {
            return;
        };
        let output = std::mem::take(&mut client.session.output);
        for message in output.client {
            // Queued, whatever its size: the queue is what `poll` waits for.
            if client.socket.write(Message::text(message)).is_err() {
                client.unread = true;
            }
        }
        for method in output.refused {
            log::debug!("{}: refused CDP request {method}", self.options.label);
            (self.options.on_refused)(&method);
        }
        for message in output.browser {
            self.send_to_browser(&message);
        }
    }

    fn read_client(&mut self) {
        for _ in 0..MESSAGES_PER_TURN {
            if self.shared.is_over() || !self.may_read_client() {
                return;
            }
            let Client::Open(client) = &mut self.client else {
                return;
            };
            // More may have come with this message, also if the next one is not read now.
            client.unread = true;
            match client.socket.read() {
                Ok(Message::Text(text)) => {
                    client.session.suspended = self.shared.suspended.load(Ordering::Acquire);
                    client.session.client_message(&text, Instant::now());
                    self.collect();
                }
                Ok(Message::Binary(_)) => {
                    return self
                        .close_client("it sent a binary message", Some(CloseCode::Unsupported));
                }
                // Pings are answered, and a close is confirmed, by `flush`.
                Ok(_) => {
                    let _ = client.socket.flush();
                }
                Err(tungstenite::Error::Io(e)) if e.kind() == ErrorKind::WouldBlock => {
                    client.unread = false;
                    return;
                }
                Err(tungstenite::Error::Capacity(_)) => {
                    return self
                        .close_client("a message is over the size limit", Some(CloseCode::Size));
                }
                Err(tungstenite::Error::ConnectionClosed) => {
                    return self.close_client("it left", None);
                }
                Err(_) => return self.close_client("its connection broke", None),
            }
        }
    }

    fn write_client(&mut self) {
        let Client::Open(client) = &mut self.client else {
            return;
        };
        // Moves what `socket` holds back to the queue; an error of the socket comes again below.
        let _ = client.socket.flush();
        let connection = client.socket.get_mut();
        let result = connection.flush();
        if connection.queue.is_empty() || connection.taken >= client.due {
            client.due = connection.end();
            client.due_since = Instant::now();
            client.due_in = self.options.limits.time_for(connection.queue.len());
        }
        if result.is_err() {
            self.close_client("its connection broke", None);
        }
    }

    /// Let the client go and detach its session, with everything that hangs on it.
    fn close_client(&mut self, why: &str, code: Option<CloseCode>) {
        let Client::Open(mut client) = std::mem::replace(&mut self.client, Client::None) else {
            return;
        };
        log::debug!("{}: CDP client gone: {why}", self.options.label);
        if let Some(code) = code {
            log::warn!("{}: closed the CDP client: {why}", self.options.label);
            let _ = client.socket.close(Some(CloseFrame {
                code,
                reason: why.to_string().into(),
            }));
        }
        let _ = client.socket.flush();
        self.filter = client.session.filter().for_next_client();
        self.client = Client::Closing {
            since: Instant::now(),
        };
        self.send_command(
            "Target.detachFromTarget",
            json!({ "sessionId": client.session_id }),
            DaemonCall::Close,
        );
    }

    // -- New connections ------------------------------------------------------------------------

    fn may_accept(&self) -> bool {
        self.unchecked.is_none()
            && self.handshakes.iter().filter(|h| !h.stranger).count() < MAX_HANDSHAKES
            && Instant::now() >= self.accept_from
    }

    /// Take one connection. Its user and its process are checked before anything is read, so that
    /// another one cannot keep the client out by saying nothing. One a turn: the check reads `/proc`,
    /// and the messages of the client go on in between.
    fn accept(&mut self) {
        let knocked = std::mem::take(&mut self.knocked);
        let handed = match &self.knocks {
            Knocks::Handed(clients) if self.may_accept() => clients
                .try_recv()
                .ok()
                .and_then(|client| Some((client.peer_addr().ok()?, client))),
            _ => None,
        };
        if let Some((peer, socket)) = handed {
            // More may wait, and nothing else tells.
            self.shared.wake();
            self.take_connection(socket, peer);
        } else if knocked && let Knocks::Listener(listener) = &self.knocks {
            if (self.options.descriptors_low)() {
                self.accept_from = Instant::now() + TICK;
                return;
            }
            let Ok((socket, peer)) = listener.accept() else {
                // The connection may still wait, for example at the system's limit of open files.
                self.accept_from = Instant::now() + TICK;
                return;
            };
            self.take_connection(socket, peer);
        }
        self.check_connection();
    }

    fn take_connection(&mut self, socket: TcpStream, peer: SocketAddr) {
        if socket.set_nonblocking(true).is_err() {
            return;
        }
        let _ = socket.set_nodelay(true);
        match (self.options.user_check)(peer, self.address) {
            Ok(()) => self.unchecked = Some((socket, peer)),
            Err(why) => self.start_handshake(socket, Err(why)),
        }
    }

    fn check_connection(&mut self) {
        if Instant::now() >= self.check_from
            && let Some((socket, peer)) = self.unchecked.take()
        {
            self.checks.push_back(Instant::now());
            if self.checks.len() >= CHECKS_PER_SECOND
                && let Some(first) = self.checks.pop_front()
            {
                self.check_from = first + Duration::from_secs(1);
            }
            let checked = (self.options.client_check)(peer, self.address);
            self.start_handshake(socket, checked);
        }
    }

    fn start_handshake(&mut self, socket: TcpStream, checked: Result<(), String>) {
        let stranger = checked.is_err();
        if stranger
            && self.handshakes.iter().filter(|h| h.stranger).count() >= MAX_STRANGERS
            && let Some(oldest) = self.handshakes.iter().position(|h| h.stranger)
        {
            self.handshakes.remove(oldest);
        }
        let admitted = Arc::new(AtomicBool::new(false));
        let admission = admission(
            checked,
            Arc::clone(&self.path),
            Arc::clone(&self.taken),
            Arc::clone(&admitted),
        );
        let limit = self.options.limits.request;
        let config = WebSocketConfig::default()
            .max_message_size(Some(limit))
            .max_frame_size(Some(limit));
        self.handshakes.push(Handshake {
            fd: socket.as_raw_fd(),
            state: ServerHandshake::start(Connection::new(socket), admission, Some(config)),
            since: Instant::now(),
            admitted,
            stranger,
        });
    }

    fn shake_hands(&mut self) {
        if !self.may_shake_hands() {
            return;
        }
        for handshake in std::mem::take(&mut self.handshakes) {
            let Handshake {
                state,
                fd,
                since,
                admitted,
                stranger,
            } = handshake;
            // Connections after the one that became the client wait until its session is open.
            if !self.may_shake_hands() {
                self.handshakes.push(Handshake {
                    state,
                    fd,
                    since,
                    admitted,
                    stranger,
                });
                continue;
            }
            match state.handshake() {
                Ok(socket) => {
                    self.client = Client::Opening {
                        socket: Box::new(socket),
                        since: Instant::now(),
                    };
                    self.send_command("Target.attachToBrowserTarget", json!({}), DaemonCall::Open);
                }
                Err(HandshakeError::Interrupted(state)) if since.elapsed() < HANDSHAKE_TIMEOUT => {
                    self.handshakes.push(Handshake {
                        state,
                        fd,
                        since,
                        admitted,
                        stranger,
                    });
                }
                Err(e) => {
                    if admitted.load(Ordering::Acquire) {
                        self.taken.store(false, Ordering::Release);
                    }
                    self.log_refusal(&e);
                }
            }
        }
    }

    fn log_refusal<S: tungstenite::handshake::HandshakeRole>(&mut self, error: &HandshakeError<S>) {
        if self.logged_refusals >= MAX_LOGGED_REFUSALS {
            return;
        }
        self.logged_refusals += 1;
        // The answer that was given, or nothing: an error of the parser may quote the request.
        let why = match error {
            HandshakeError::Failure(tungstenite::Error::Http(answer)) => answer
                .body()
                .as_deref()
                .map(|body| String::from_utf8_lossy(body).trim().to_string())
                .unwrap_or_default(),
            _ => "it did not finish a WebSocket handshake".to_string(),
        };
        log::warn!(
            "{}: refused a connection to the CDP relay: {why}",
            self.options.label
        );
    }

    // -- Time -----------------------------------------------------------------------------------

    fn check_time(&mut self, now: Instant) -> Result<(), End> {
        let past = |since: Instant, limit: Duration| now.saturating_duration_since(since) >= limit;
        self.daemon_calls.retain(|_, call| match call {
            DaemonCall::Command { deadline, .. } => now < *deadline,
            _ => true,
        });
        let mut stalled = false;
        match &mut self.client {
            Client::Opening { since, .. } | Client::Closing { since }
                if past(*since, BROWSER_TIMEOUT) =>
            {
                return Err("the browser does not answer".to_string());
            }
            Client::Open(client) => {
                client.session.suspended = self.shared.suspended.load(Ordering::Acquire);
                client.session.forward_ready(now);
                stalled = client.queued() > 0 && past(client.due_since, client.due_in);
            }
            _ => {}
        }
        self.collect();
        if stalled {
            self.close_client("it does not read its messages", None);
        }
        Ok(())
    }
}

fn parse_bytes(bytes: &[u8]) -> Parsed {
    match std::str::from_utf8(bytes) {
        Ok(text) => parse_from_browser(text),
        Err(_) => Parsed::NotJson,
    }
}

/// The checks of a WebSocket handshake, in this order: the secret path, no `Origin`, the process at
/// the other end (`checked` when it connected), no other client.
fn admission(
    checked: Result<(), String>,
    path: Arc<Zeroizing<String>>,
    taken: Arc<AtomicBool>,
    admitted: Arc<AtomicBool>,
) -> Admission {
    Box::new(move |request, response| {
        let refuse = |status: u16, why: &str| {
            let mut answer = ErrorResponse::new(Some(format!("{why}\n")));
            *answer.status_mut() = tungstenite::http::StatusCode::from_u16(status)
                .unwrap_or(tungstenite::http::StatusCode::FORBIDDEN);
            Err(answer)
        };
        let asked = request
            .uri()
            .path_and_query()
            .map(|path| path.as_str())
            .unwrap_or_default();
        if !constant_time_eq(asked.as_bytes(), path.as_bytes()) {
            return refuse(404, "no such CDP endpoint");
        }
        if request.headers().contains_key("Origin") {
            return refuse(403, "a web page may not use this CDP endpoint");
        }
        if let Err(why) = checked {
            return refuse(
                403,
                &format!("this process may not use this CDP endpoint: {why}"),
            );
        }
        if taken.swap(true, Ordering::AcqRel) {
            return refuse(503, "the browser already has a CDP client");
        }
        admitted.store(true, Ordering::Release);
        Ok(response)
    })
}

#[cfg(test)]
pub(crate) mod tests;
