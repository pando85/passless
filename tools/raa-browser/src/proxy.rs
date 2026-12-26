//! The only way out of a browser's network: a SOCKS5 proxy, in a process of its own for each browser.
//!
//! The browser is in a network namespace that has a loopback interface and nothing else. This process has the
//! network of the container, and one thing of the browser's: the socket that listens at [`PROXY_PORT`] there.
//!
//! - **It gives connections, no packets.** `CONNECT` over TCP is all it knows.
//! - **It resolves names itself and connects to an address that it checked**, so a name that changes its address
//!   in between gets nowhere. If one address of a name is refused, the name is. No answer means no connection.
//! - **It is hostile input all the way**: whoever took over the browser talks to it. It has a user, PID and IPC
//!   namespace of its own without capabilities, a seccomp filter without programs, Unix sockets and new namespaces, no
//!   files of the session, and nothing of the daemon.
//! - **It never says where a browser went.** Its log has numbers and the kind of an error.
//!
//! [`PROXY_PORT`]: passless_core::slot::PROXY_PORT

mod outside;
mod socks;
#[cfg(test)]
mod tests;

use crate::landlock;
use crate::sandbox::{self, Report};
use crate::seccomp::{self, Filter};

use outside::{Container, Outside};
use socks::{Reply, Target};

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use passless_core::addresses::{AddressRules, IpNet, embedded_v4};
use passless_core::slot::{self, Network};
use tokio::io::{AsyncWriteExt, copy};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};

/// `raa-browser proxy`
pub const PROXY: &str = "proxy";
/// Where this process finds the socket that listens in the browser's network.
pub const LISTENER: RawFd = 3;

/// What the system's resolver reads: its settings, and libraries.
const RESOLVER_FILES: [&str; 4] = ["/etc", "/usr", "/lib", "/lib64"];

/// How many addresses of a name are tried.
const MAX_ADDRESSES: usize = 8;

#[derive(Clone, Copy)]
struct Limits {
    /// Connections at once. More wait until one ends. Chromium itself opens about 270 when pages hang.
    connections: usize,
    /// New connections at once, and then one more each time that `next_connection` passed. The containers of a pod
    /// share the ports that connections come from, and each one is taken for a minute after its end, so a browser
    /// could take a website away from all others. One browser gets 2100 of 28000 this way.
    new_connections: u32,
    next_connection: Duration,
    /// Questions to the resolver at once. Each keeps a thread.
    lookups: usize,
    /// For the browser to say where it wants to go.
    greeting: Duration,
    lookup: Duration,
    /// When the resolver is asked again. It waits 5 seconds itself before it repeats a question that was lost.
    ask_again: Duration,
    /// To connect, over all addresses of a name.
    connect: Duration,
    /// When the next address is tried beside one that does not answer.
    next_address: Duration,
    /// For a server to finish once the browser has closed a connection. A browser never closes one half and
    /// waits for an answer.
    finish: Duration,
    /// Between two lines in the log.
    quiet: Duration,
}

const LIMITS: Limits = Limits {
    connections: 512,
    new_connections: 300,
    next_connection: Duration::from_millis(33),
    lookups: 32,
    greeting: Duration::from_secs(10),
    lookup: Duration::from_secs(6),
    ask_again: Duration::from_secs(2),
    connect: Duration::from_secs(10),
    next_address: Duration::from_millis(300),
    finish: Duration::from_secs(30),
    quiet: Duration::from_secs(60),
};

// --- The process --------------------------------------------------------------------------------------------------

pub fn run() -> ExitCode {
    let Some(channel) = sandbox::take_channel() else {
        eprintln!("raa-browser: `{PROXY}` is only for the launcher itself");
        return ExitCode::from(2);
    };
    match start(channel.as_fd()) {
        // This process ends. The next one, a child of the launcher then, serves until it is killed.
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some((runtime, listener, proxy))) => {
            // The launcher waits for this.
            drop(channel);
            runtime.block_on(Arc::new(proxy).serve(listener))
        }
        Err(why) => {
            let _ = slot::send(channel.as_fd(), &Report::Failed(why), &[]);
            ExitCode::FAILURE
        }
    }
}

type Ready = (Runtime, TcpListener, Proxy<Container>);

/// Make the proxy's process. Returns in both: `None` in the one that has to end.
fn start(channel: BorrowedFd) -> Result<Option<Ready>, String> {
    let network = slot::recv::<Network>(channel)
        .map_err(|e| format!("cannot read the settings of the proxy: {e}"))?;
    let (network, _) = network.ok_or("the settings of the proxy are missing")?;
    let rules = network.rules()?;
    sandbox::leave_launcher()?;
    sandbox::enter_user_namespace()?;
    // For the children of this process.
    sandbox::unshare(libc::CLONE_NEWPID | libc::CLONE_NEWIPC)?;
    // SAFETY: this process has one thread.
    match unsafe { libc::fork() } {
        -1 => Err(format!(
            "cannot start a process: {}",
            io::Error::last_os_error()
        )),
        0 => prepare(rules).map(Some),
        pid => slot::send(channel, &Report::Listening { pid }, &[])
            .map(|()| None)
            .map_err(|e| format!("cannot report the proxy: {e}")),
    }
}

/// Give up what a proxy does not need, for good: whoever took over the browser talks to it.
fn confine() -> Result<(), String> {
    // Those of its user namespace, which it has for no other reason than to have one.
    sandbox::drop_capabilities()?;
    sandbox::protect()?;
    // The files of the session, with its cookies, are not among them.
    landlock::read_only_below(&RESOLVER_FILES)
        .map_err(|e| format!("cannot give up the files of the slot: {e}"))?;
    seccomp::install(Filter::Proxy).map_err(|e| format!("cannot install the seccomp filter: {e}"))
}

fn prepare(rules: AddressRules) -> Result<Ready, String> {
    // First: with a feature that another program of the same build may turn on, it makes a pair of Unix sockets. It
    // starts no thread yet, so whatever runs here later is confined.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(LIMITS.lookups)
        .build()
        .map_err(|e| format!("cannot start the proxy: {e}"))?;
    confine()?;
    // SAFETY: the launcher put the socket there, and nothing else in this process owns it.
    let listener = std::net::TcpListener::from(unsafe { OwnedFd::from_raw_fd(LISTENER) });
    let entered = runtime.enter();
    let listener = listener
        .set_nonblocking(true)
        .and_then(|()| TcpListener::from_std(listener))
        .map_err(|e| format!("cannot listen for the browser: {e}"))?;
    drop(entered);
    Ok((runtime, listener, Proxy::new(rules, Container, LIMITS)))
}

/// The networks of this container that `rules` leave open.
pub fn own_networks(rules: AddressRules) -> Vec<IpNet> {
    let mut networks = Vec::new();
    for (ip, prefix) in outside::interfaces().unwrap_or_default() {
        let bits = if ip.is_ipv4() { 32 } else { 128 };
        let network = IpNet::around(ip, prefix);
        // A pod often has a network for itself alone.
        if prefix < bits && rules.check(ip, None).is_ok() && !networks.contains(&network) {
            networks.push(network);
        }
    }
    networks
}

// --- The proxy ----------------------------------------------------------------------------------------------------

/// Why the browser gets no connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// The address is private, blocked or the container's own.
    Address,
    /// There is no such name.
    NoName,
    /// The resolver has no answer.
    NoAnswer,
    /// Nobody answers at the address.
    Unreachable,
    /// The other side said no.
    Closed,
}

impl From<Refusal> for Reply {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            // All the same: a page must not learn which names lead to a private network.
            Refusal::Address | Refusal::NoName | Refusal::NoAnswer | Refusal::Unreachable => {
                Reply::HostUnreachable
            }
            Refusal::Closed => Reply::ConnectionRefused,
        }
    }
}

struct Proxy<O> {
    rules: AddressRules,
    outside: Arc<O>,
    limits: Limits,
    connections: Arc<Semaphore>,
    lookups: Arc<Semaphore>,
    log: Mutex<Log>,
}

/// What happened since the last line in the container's log.
#[derive(Default)]
struct Log {
    refused: u64,
    no_answer: u64,
    written: Option<Instant>,
}

impl Log {
    /// The line to write now, if there is one.
    fn note(&mut self, refusal: Refusal, quiet: Duration) -> Option<String> {
        match refusal {
            Refusal::Address => self.refused += 1,
            Refusal::NoAnswer => self.no_answer += 1,
            _ => return None,
        }
        if self.written.is_some_and(|at| at.elapsed() < quiet) {
            return None;
        }
        let line = format!(
            "raa-browser: the browser's proxy refused {} connections to private or blocked addresses (if browsers \
             need such sites, list them in `allow_private`), and {} because DNS did not answer",
            self.refused, self.no_answer
        );
        *self = Self {
            written: Some(Instant::now()),
            ..Self::default()
        };
        Some(line)
    }
}

/// Limits new connections, see [`Limits::new_connections`].
#[derive(Default)]
struct Pace {
    /// When all connections so far would have been let through one after the other.
    until: Option<Instant>,
}

impl Pace {
    /// Until the next connection may come.
    async fn wait(&self, limits: &Limits) {
        if let Some(until) = self.until {
            let ahead = limits.next_connection * (limits.new_connections - 1);
            sleep(
                until
                    .saturating_duration_since(Instant::now())
                    .saturating_sub(ahead),
            )
            .await;
        }
    }

    fn count(&mut self, limits: &Limits) {
        let now = Instant::now();
        self.until = Some(self.until.map_or(now, |until| until.max(now)) + limits.next_connection);
    }
}

impl<O: Outside> Proxy<O> {
    fn new(rules: AddressRules, outside: O, limits: Limits) -> Self {
        Self {
            rules,
            outside: Arc::new(outside),
            limits,
            connections: Arc::new(Semaphore::new(limits.connections)),
            lookups: Arc::new(Semaphore::new(limits.lookups)),
            log: Mutex::default(),
        }
    }

    async fn serve(self: Arc<Self>, listener: TcpListener) -> ! {
        let mut pace = Pace::default();
        loop {
            let place = self.connections.clone().acquire_owned().await;
            pace.wait(&self.limits).await;
            match listener.accept().await {
                Ok((client, _)) => {
                    pace.count(&self.limits);
                    let proxy = self.clone();
                    tokio::spawn(async move {
                        proxy.serve_client(client).await;
                        drop(place);
                    });
                }
                // Out of descriptors, or the client has gone already.
                Err(_) => sleep(Duration::from_millis(50)).await,
            }
        }
    }

    async fn serve_client(&self, mut client: TcpStream) {
        let _ = client.set_nodelay(true);
        let target = match timeout(self.limits.greeting, socks::read_request(&mut client)).await {
            Ok(Ok(target)) => target,
            // It said something else, or nothing.
            Ok(Err(_)) | Err(_) => return,
        };
        let mut server = match self.open(target).await {
            Ok(server) => server,
            Err(refusal) => {
                self.log(refusal);
                let _ = client.write_all(&socks::reply(refusal.into())).await;
                return;
            }
        };
        if client.write_all(&socks::reply(Reply::Done)).await.is_ok() {
            self.pass_on(&mut client, &mut server).await;
        }
    }

    fn log(&self, refusal: Refusal) {
        let mut log = self.log.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(line) = log.note(refusal, self.limits.quiet) {
            eprintln!("{line}");
        }
    }

    /// Pass on everything until both sides are done.
    async fn pass_on(&self, client: &mut TcpStream, server: &mut TcpStream) {
        let result = {
            let (mut from_client, mut to_client) = client.split();
            let (mut from_server, mut to_server) = server.split();
            let up = async {
                copy(&mut from_client, &mut to_server).await?;
                to_server.shutdown().await
            };
            let down = async {
                copy(&mut from_server, &mut to_client).await?;
                to_client.shutdown().await
            };
            tokio::pin!(up, down);
            tokio::select! {
                result = &mut up => match result {
                    Ok(()) => timeout(self.limits.finish, down)
                        .await
                        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())),
                    failed => failed,
                },
                result = &mut down => match result {
                    Ok(()) => up.await,
                    failed => failed,
                },
            }
        };
        if result.is_err() {
            // The browser must not take what it has for all of it.
            let _ = client.set_zero_linger();
        }
    }

    async fn open(&self, target: Target) -> Result<TcpStream, Refusal> {
        let (name, port, addresses) = match target {
            Target::Address(address) => (None, address.port(), vec![address.ip()]),
            Target::Name(name, port) => {
                let addresses = self.look_up(&name).await?;
                (Some(name), port, addresses)
            }
        };
        let addresses = self.checked(name.as_deref(), addresses)?;
        self.connect(addresses, port).await
    }

    /// The addresses to connect to, if none of them is refused.
    fn checked(&self, name: Option<&str>, addresses: Vec<IpAddr>) -> Result<Vec<IpAddr>, Refusal> {
        // The containers of a pod share their addresses, and what listens there: the gateway, metrics.
        let own = self.outside.own_addresses().map_err(|_| Refusal::Address)?;
        let is_own =
            |ip: IpAddr| own.contains(&ip.to_canonical()) || own.contains(&embedded_v4(ip));
        let mut checked = Vec::new();
        for ip in addresses {
            if is_own(ip) {
                return Err(Refusal::Address);
            }
            self.rules.check(ip, name).map_err(|_| Refusal::Address)?;
            let ip = ip.to_canonical();
            if !checked.contains(&ip) {
                checked.push(ip);
            }
        }
        checked.truncate(MAX_ADDRESSES);
        if checked.is_empty() {
            return Err(Refusal::NoName);
        }
        Ok(checked)
    }

    /// Ask the resolver, and once more if it takes long. The first answer with addresses counts.
    async fn look_up(&self, name: &str) -> Result<Vec<IpAddr>, Refusal> {
        let ask = |questions: &mut JoinSet<_>, place| {
            let (outside, name) = (self.outside.clone(), name.to_string());
            questions.spawn_blocking(move || {
                let answer = outside.look_up(&name);
                // The thread is free only now, also if nobody waits for the answer any more.
                drop(place);
                answer
            });
        };
        let answer = async {
            let mut questions = JoinSet::new();
            let place = self.lookups.clone().acquire_owned().await;
            ask(&mut questions, place);
            let mut asked_again = false;
            let mut refusal = Refusal::NoAnswer;
            loop {
                tokio::select! {
                    answer = questions.join_next() => match answer {
                        Some(Ok(Ok(addresses))) => return Ok(addresses),
                        Some(Ok(Err(error))) => refusal = error,
                        Some(Err(_)) => {}
                        None => return Err(refusal),
                    },
                    () = sleep(self.limits.ask_again), if !asked_again => {
                        asked_again = true;
                        if let Ok(place) = self.lookups.clone().try_acquire_owned() {
                            ask(&mut questions, Ok(place));
                        }
                    }
                }
            }
        };
        timeout(self.limits.lookup, answer)
            .await
            .unwrap_or(Err(Refusal::NoAnswer))
    }

    /// Connect to the first of `addresses` that answers. The next one is tried soon beside it: a container often
    /// has no way to IPv6 addresses, and nobody says so.
    async fn connect(&self, addresses: Vec<IpAddr>, port: u16) -> Result<TcpStream, Refusal> {
        let attempt = async {
            let mut attempts = JoinSet::new();
            let mut addresses = addresses.into_iter();
            let mut refusal = Refusal::Unreachable;
            loop {
                let next = addresses.next();
                let more = next.is_some();
                if let Some(ip) = next {
                    let outside = self.outside.clone();
                    let address = SocketAddr::new(ip, port);
                    attempts.spawn(async move { outside.connect(address).await });
                } else if attempts.is_empty() {
                    return Err(refusal);
                }
                tokio::select! {
                    Some(result) = attempts.join_next() => match result {
                        Ok(Ok(server)) => return Ok(server),
                        Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {
                            refusal = Refusal::Closed;
                        }
                        _ => {}
                    },
                    () = sleep(self.limits.next_address), if more => {}
                }
            }
        };
        timeout(self.limits.connect, attempt)
            .await
            .unwrap_or(Err(Refusal::Unreachable))
    }
}
