//! Sockets whose other end is not trusted: an agent, or a browser that runs as another user.
//!
//! Such a peer can send descriptors that take their time to close. The last close of a TCP connection,
//! for example, waits until its data is sent, for as long as its owner chose (`SO_LINGER`). The
//! kernel also closes what is in a message that nobody read, together with the socket. So:
//!
//! - the daemon takes no descriptor from such a peer: [`peek`] finds a message that has some without
//!   taking it, and the connection ends;
//! - a [`PeerFd`] closes on a thread of its own, so nothing else waits for it.

use std::io::{self, ErrorKind, Read};
use std::ops::Deref;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use log::warn;

#[cfg(test)]
pub(crate) mod tests;

/// How many connections of one listener may be stuck while they are closed, before it gets no new
/// ones. In normal use a close takes no time.
const MAX_CLOSING: usize = 8;

/// How often the log may say that peers of one listener sent descriptors.
const REFUSED_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// Closes the descriptors of one listener.
#[derive(Default)]
pub struct Closer {
    /// The listener, for the log.
    name: String,
    /// When the log last said that a peer sent descriptors.
    refused_logged: Mutex<Option<Instant>>,
    /// How many are being closed or wait for it.
    closing: AtomicUsize,
    /// Those for which no thread could be started.
    waiting: Mutex<Vec<OwnedFd>>,
    /// As if no thread can be started.
    #[cfg(test)]
    no_threads: std::sync::atomic::AtomicBool,
}

impl Closer {
    pub fn new(name: String) -> Arc<Self> {
        Arc::new(Self {
            name,
            ..Self::default()
        })
    }

    /// Log `error` of [`peek`] or [`PlainReader`] if descriptors came. A peer can send them all the
    /// time, so not each of them.
    pub fn log_refused(&self, error: &io::Error) -> bool {
        if error.kind() != ErrorKind::InvalidData {
            return false;
        }
        let mut logged = self
            .refused_logged
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if logged.is_some_and(|at| at.elapsed() < REFUSED_LOG_INTERVAL) {
            return false;
        }
        *logged = Some(Instant::now());
        warn!(
            "ended a connection to {} that sent descriptors; more of them in the next {} s are not \
             logged",
            self.name,
            REFUSED_LOG_INTERVAL.as_secs()
        );
        true
    }

    /// Whether too much is stuck to take a new connection. Also tries again to close what had to wait.
    pub fn is_stuck(self: &Arc<Self>) -> bool {
        let waiting = std::mem::take(&mut *self.waiting());
        for fd in waiting {
            let _ = self.start(fd);
        }
        self.closing.load(Ordering::Acquire) >= MAX_CLOSING
    }

    fn close(self: &Arc<Self>, fd: OwnedFd) {
        self.closing.fetch_add(1, Ordering::AcqRel);
        if let Err(e) = self.start(fd) {
            warn!("cannot start a thread to close a connection: {e}");
        }
    }

    /// Close `fd`, which is counted, on a thread of its own. Without one it has to wait.
    fn start(self: &Arc<Self>, fd: OwnedFd) -> io::Result<()> {
        let fd = fd.into_raw_fd();
        // SAFETY: it was open and had this one owner, and is used only once.
        let owned = move || unsafe { OwnedFd::from_raw_fd(fd) };
        let closer = self.clone();
        let close = move || {
            drop(owned());
            closer.closing.fetch_sub(1, Ordering::AcqRel);
        };
        self.spawn(close)
            .inspect_err(|_| self.waiting().push(owned()))
    }

    fn spawn(&self, close: impl FnOnce() + Send + 'static) -> io::Result<()> {
        #[cfg(test)]
        if self.no_threads.load(Ordering::SeqCst) {
            return Err(ErrorKind::WouldBlock.into());
        }
        thread::Builder::new()
            .name("agent-close".to_string())
            .spawn(close)
            .map(drop)
    }

    fn waiting(&self) -> MutexGuard<'_, Vec<OwnedFd>> {
        self.waiting.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// A listener of such peers or a connection to one. Dropping it does not wait.
pub struct PeerFd<T: Into<OwnedFd>> {
    /// `None` only while it is dropped.
    fd: Option<T>,
    closer: Arc<Closer>,
}

impl<T: Into<OwnedFd>> PeerFd<T> {
    pub fn new(fd: T, closer: &Arc<Closer>) -> Self {
        Self {
            fd: Some(fd),
            closer: closer.clone(),
        }
    }
}

impl<T: Into<OwnedFd>> Deref for PeerFd<T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.fd.as_ref().expect("it is there until the drop")
    }
}

impl<T: Into<OwnedFd> + AsFd> AsRawFd for PeerFd<T> {
    fn as_raw_fd(&self) -> RawFd {
        self.as_fd().as_raw_fd()
    }
}

impl<T: Into<OwnedFd>> Drop for PeerFd<T> {
    fn drop(&mut self) {
        if let Some(fd) = self.fd.take() {
            self.closer.close(fd.into());
        }
    }
}

/// Copy what comes next on `socket` to `buf` and leave it there, or fail if descriptors came with it.
/// What this returned can then be read, and not more: descriptors may have arrived behind it.
pub fn peek(socket: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: all zeros is a valid `msghdr`, and `iov` outlives the call.
    let (read, flags) = unsafe {
        let mut header: libc::msghdr = std::mem::zeroed();
        header.msg_iov = &mut iov;
        header.msg_iovlen = 1;
        let read = libc::recvmsg(socket.as_raw_fd(), &mut header, libc::MSG_PEEK);
        (read, header.msg_flags)
    };
    let read = usize::try_from(read).map_err(|_| io::Error::last_os_error())?;
    // There was no room for what came with it. Only looked at, it stays open in the message.
    if flags & libc::MSG_CTRUNC != 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "descriptors are not accepted here",
        ));
    }
    Ok(read)
}

/// Reads a stream up to the first descriptor, which is an error.
pub struct PlainReader<'a>(&'a PeerFd<UnixStream>);

impl<'a> PlainReader<'a> {
    pub fn new(stream: &'a PeerFd<UnixStream>) -> io::Result<Self> {
        let on: libc::c_int = 1;
        // Urgent data is otherwise not seen by `peek`, but a read closes what came with it.
        // SAFETY: the option takes an int.
        let set = unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_OOBINLINE,
                (&raw const on).cast(),
                size_of_val(&on) as libc::socklen_t,
            )
        };
        if set < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(stream))
    }
}

impl Read for PlainReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let ready = peek(self.0.as_fd(), buf).inspect_err(|e| {
            self.0.closer.log_refused(e);
        })?;
        if ready == 0 {
            return Ok(0);
        }
        (&**self.0).read(&mut buf[..ready])
    }
}
