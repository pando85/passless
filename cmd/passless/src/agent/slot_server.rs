//! An MCP server that runs in a slot, seen from the daemon.
//!
//! The slot belongs to the MCP session: to the `passless agent mcp` that asked for it, as long as its
//! link ([`super::slot_link`]) is open. The daemon's own session, which has a time limit, can end meanwhile and
//! be followed by another one. Its browser then ends, and the next one starts in the same slot.
//!
//! The server reaches one thing, the port [`passless_core::slot::RELAY_PORT`] of its own network, which is
//! served here:
//!
//! - `/json/version` asks the wrapper for a browser, which asks the daemon for it in its current session,
//!   and answers with the address of the browser's relay.
//! - The address of the relay leads to the relay of the browser that the session has now
//!   ([`super::cdp_relay`]).
//!
//! Nothing here asks who connects: nobody else is in that network. All that the server may do with a browser
//! is decided in the relay.

use super::cdp_bootstrap::{handle_connection, is_unavailable_path, known_class};
use super::cdp_relay::{RelayDoor, is_relay_path};
use super::slot_link::{self, Reader, ToDaemon, ToWrapper, Writer};
use super::slots::{Slot, SlotEvent, SlotFd};

use std::io;
use std::net::TcpStream;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use passless_core::agent::{ExternalPrincipal, ProfileId};
use passless_core::slot::Part;

use log::{debug, info, warn};

/// How many connections of a server are served at once, besides the client of the relay.
const MAX_CONNECTIONS: usize = 8;
/// How long a connection may take to say what it wants.
const ASK_WITHIN: Duration = Duration::from_secs(5);
/// How long the wrapper may take to get a browser. It has limits of its own, which come first.
const BROWSER_WITHIN: Duration = Duration::from_secs(150);
/// How often a thread looks whether the server is over.
const TICK: Duration = Duration::from_millis(200);
/// The start of a request that holds its path.
const REQUEST_LINE: usize = 1024;

/// Why a server is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Over {
    /// Its wrapper has closed the link, or was killed.
    WrapperGone,
    /// The server itself ended.
    Exited,
    SlotLost,
}

pub struct SlotServer {
    /// Names it to the wrapper.
    pub number: u64,
    /// Whose it is. No other session can take it over.
    pub profile_id: ProfileId,
    pub external_principal: Option<ExternalPrincipal>,
    slot: Arc<Slot>,
    listener: SlotFd,
    link: Writer,
    /// The wrapper's answers. Whoever asks holds it until there is one.
    browsers: Mutex<Receiver<Result<String, &'static str>>>,
    /// The relay of the browser that there is now, or was last.
    relay: Mutex<Option<RelayDoor>>,
    connections: AtomicUsize,
    over: OnceLock<Over>,
}

impl SlotServer {
    /// Serve the server that runs in `slot` and reaches `listener`.
    pub fn serve(
        number: u64,
        (profile_id, external_principal): (ProfileId, Option<ExternalPrincipal>),
        (slot, events): (Arc<Slot>, Receiver<SlotEvent>),
        listener: SlotFd,
        link: UnixStream,
    ) -> io::Result<Arc<Self>> {
        let (reader, link) = slot_link::split(link)?;
        let (answers, browsers) = mpsc::channel();
        let server = Arc::new(Self {
            number,
            profile_id,
            external_principal,
            slot,
            listener,
            link,
            browsers: Mutex::new(browsers),
            relay: Mutex::new(None),
            connections: AtomicUsize::new(0),
            over: OnceLock::new(),
        });
        let uid = server.slot.uid();
        let run = |name: &str, run: Box<dyn FnOnce() + Send>| {
            thread::Builder::new()
                .name(format!("agent-{name}-{uid}"))
                .spawn(run)
                .map(drop)
        };
        let theirs = server.clone();
        run("server", Box::new(move || theirs.accept_all(&events)))?;
        let theirs = server.clone();
        run(
            "server-link",
            Box::new(move || theirs.listen(reader, &answers)),
        )
        // The other thread ends.
        .inspect_err(|_| server.set_over(Over::WrapperGone))?;
        Ok(server)
    }

    /// The slot, for the browser of the session.
    pub fn slot(&self) -> Arc<Slot> {
        self.slot.clone()
    }

    /// The session has a new browser, and this leads to its relay.
    pub fn set_relay(&self, relay: RelayDoor) {
        *lock(&self.relay) = Some(relay);
    }

    /// Why it is over; `None` as long as it is not.
    pub fn over(&self) -> Option<Over> {
        self.over.get().copied()
    }

    fn set_over(&self, over: Over) {
        if self.over.set(over).is_ok() {
            info!(
                "the MCP server in the browser slot of user {} is over: {over:?}",
                self.slot.uid()
            );
        }
    }

    /// End the server and its slot, with all that runs there. This does not wait.
    pub fn end(&self) {
        self.set_over(Over::WrapperGone);
        lock(&self.relay).take();
        // SAFETY: a plain call on an open descriptor. A thread may wait in `accept`.
        unsafe { libc::shutdown(self.listener.as_fd().as_raw_fd(), libc::SHUT_RDWR) };
        self.link.close();
        self.slot.end();
    }

    /// Take the connections of the server until it is over.
    fn accept_all(self: &Arc<Self>, events: &Receiver<SlotEvent>) {
        while self.over().is_none() {
            match events.try_recv() {
                Ok(SlotEvent::Exited(exit)) if exit.part == Part::Server => {
                    self.set_over(Over::Exited)
                }
                Err(TryRecvError::Disconnected) => self.set_over(Over::SlotLost),
                _ => {}
            }
            match self.listener.accept(TICK) {
                Ok(Some(connection)) => self.admit(connection),
                Ok(None) => {}
                Err(e) => {
                    debug!("the port of an MCP server: {e}");
                    // Such as no descriptor left, or it was shut down by its other holder.
                    thread::sleep(TICK);
                }
            }
        }
    }

    fn admit(self: &Arc<Self>, connection: OwnedFd) {
        // The slot may have set this for its listener, and then a close would wait for it.
        if let Err(e) = no_linger(&connection) {
            // Closed like all that a slot has a say in.
            self.slot.close(connection);
            debug!("a connection of an MCP server: {e}");
            return;
        }
        if self.connections.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            self.connections.fetch_sub(1, Ordering::SeqCst);
            return;
        }
        let server = self.clone();
        let started = thread::Builder::new()
            .name("agent-server-request".to_string())
            .spawn(move || {
                if let Err(e) = server.answer(TcpStream::from(connection)) {
                    debug!("a request of an MCP server: {e}");
                }
                server.connections.fetch_sub(1, Ordering::SeqCst);
            });
        if let Err(e) = started {
            self.connections.fetch_sub(1, Ordering::SeqCst);
            warn!("cannot start a thread for an MCP server: {e}");
        }
    }

    fn answer(&self, mut connection: TcpStream) -> io::Result<()> {
        let path = asked_path(&connection)?;
        if is_relay_path(&path) && !is_unavailable_path(&path) {
            let relay = lock(&self.relay).clone();
            if let Some(relay) = relay {
                match relay.admit(&path, connection) {
                    Ok(()) => return Ok(()),
                    // That of a browser that is gone. It gets an answer below.
                    Err(refused) => connection = refused,
                }
            }
        }
        handle_connection(connection, None, &|| self.ensure_browser())
    }

    /// Where the browser is, which is started if there is none. An error is a class.
    fn ensure_browser(&self) -> Result<String, &'static str> {
        let browsers = lock(&self.browsers);
        if self.link.send(&ToWrapper::EnsureBrowser).is_err() {
            self.set_over(Over::WrapperGone);
            return Err("session_ended");
        }
        browsers
            .recv_timeout(BROWSER_WITHIN)
            .unwrap_or_else(|e| match e {
                RecvTimeoutError::Disconnected => Err("session_ended"),
                RecvTimeoutError::Timeout => {
                    // Its answer would be taken for that to the next question.
                    self.set_over(Over::WrapperGone);
                    Err("session_ended")
                }
            })
    }

    /// Take what the wrapper says until it is gone.
    fn listen(&self, mut reader: Reader, answers: &Sender<Result<String, &'static str>>) {
        loop {
            match reader.receive() {
                Ok(Some(ToDaemon::Browser { endpoint })) => {
                    let _ = answers.send(Ok(endpoint));
                }
                Ok(Some(ToDaemon::NoBrowser { class })) => {
                    let _ = answers.send(Err(known_class(&class)));
                }
                Ok(Some(ToDaemon::ReadSnapshot { stamp })) => {
                    let content = self
                        .slot
                        .read_snapshot(&stamp)
                        .unwrap_or_else(|e| {
                            debug!("a snapshot of an MCP server: {e}");
                            None
                        })
                        .and_then(|content| String::from_utf8(content).ok());
                    if self.link.send(&ToWrapper::Snapshot { content }).is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    debug!("the link of an MCP server: {e}");
                    break;
                }
            }
        }
        self.set_over(Over::WrapperGone);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Let a close of `socket` not wait for what the other side has not taken.
fn no_linger(socket: &OwnedFd) -> io::Result<()> {
    let off = libc::linger {
        l_onoff: 0,
        l_linger: 0,
    };
    // SAFETY: the pointer is to a value of the given length, and outlives the call.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const off).cast(),
            size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    match result {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// The path that a connection asks for, which stays to be read: the relay reads the request itself.
fn asked_path(connection: &TcpStream) -> io::Result<String> {
    let invalid = |why: &str| io::Error::new(io::ErrorKind::InvalidData, why.to_string());
    let until = Instant::now() + ASK_WITHIN;
    connection.set_read_timeout(Some(ASK_WITHIN))?;
    let mut start = [0; REQUEST_LINE];
    loop {
        let size = connection.peek(&mut start)?;
        if let Some(end) = start[..size].iter().position(|byte| *byte == b'\r') {
            let line = std::str::from_utf8(&start[..end]).map_err(|_| invalid("no request"))?;
            let path = line.split(' ').nth(1).ok_or(invalid("no path"))?;
            return Ok(path.to_string());
        }
        if size == 0 || size == start.len() || Instant::now() >= until {
            return Err(invalid("no request line"));
        }
        // What is there already ends `peek` at once.
        thread::sleep(Duration::from_millis(10));
    }
}
