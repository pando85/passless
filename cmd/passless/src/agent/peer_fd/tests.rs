//! Descriptors that take their time to close, for the tests of all sockets.

use super::*;

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;

const WAIT: Duration = Duration::from_secs(10);

/// Longer than any of these tests waits.
const LINGER_SECS: libc::c_int = 30;

fn set_option<T: Copy>(socket: &impl AsRawFd, name: libc::c_int, value: T) {
    // SAFETY: the pointer is to a value of the given length; the kernel checks it.
    let set = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            name,
            (&raw const value).cast(),
            size_of::<T>() as libc::socklen_t,
        )
    };
    assert_eq!(set, 0, "{}", io::Error::last_os_error());
}

/// Let connections get stuck in `closer` until it says so. They are as long as the result is there.
pub(crate) fn stick(closer: &Arc<Closer>) -> Vec<TcpStream> {
    let mut deaf = Vec::new();
    loop {
        let (stuck, other_end) = lingering();
        deaf.push(other_end);
        drop(PeerFd::new(stuck, closer));
        if deaf.len() < MAX_CLOSING {
            assert!(!closer.is_stuck());
            continue;
        }
        // One does not get stuck if a child of another test has it too, before its `exec`.
        thread::sleep(Duration::from_millis(50));
        if closer.is_stuck() {
            return deaf;
        }
        assert!(deaf.len() < 4 * MAX_CLOSING, "nothing gets stuck");
    }
}

/// A TCP connection with data that does not get through, and the end that does not read. The last
/// close of the first one waits until the second one is gone.
pub(crate) fn lingering() -> (OwnedFd, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    // Far less than the sender keeps, or all of it could get through.
    set_option(&listener, libc::SO_RCVBUF, 4096);
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (deaf, _) = listener.accept().unwrap();
    // A child of another test may have both until its `exec`, which closes the lower number first. If
    // that were this one, it would wait for the other one, which it has itself.
    // SAFETY: a new descriptor, which only this gets.
    let mut stream = unsafe {
        let above = libc::fcntl(
            stream.as_raw_fd(),
            libc::F_DUPFD_CLOEXEC,
            deaf.as_raw_fd() + 1,
        );
        TcpStream::from(OwnedFd::from_raw_fd(above))
    };
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: LINGER_SECS,
    };
    set_option(&stream, libc::SO_LINGER, linger);
    stream.set_nonblocking(true).unwrap();
    loop {
        match stream.write(&[0; 1 << 16]) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) => panic!("{e}"),
        }
    }
    (stream.into(), deaf)
}

/// Send `bytes` and a copy of `fd` over a Unix socket.
pub(crate) fn send_with(
    socket: impl AsFd,
    bytes: &[u8],
    fd: BorrowedFd<'_>,
    flags: libc::c_int,
) -> io::Result<()> {
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    let fd = fd.as_raw_fd();
    let mut control = [0u64; 4];
    // SAFETY: `control` is aligned and has room for one descriptor; all pointers outlive the call.
    let sent = unsafe {
        let mut header: libc::msghdr = std::mem::zeroed();
        header.msg_iov = &mut iov;
        header.msg_iovlen = 1;
        header.msg_control = control.as_mut_ptr().cast();
        header.msg_controllen = libc::CMSG_SPACE(size_of_val(&fd) as u32) as usize;
        let message = libc::CMSG_FIRSTHDR(&header);
        (*message).cmsg_level = libc::SOL_SOCKET;
        (*message).cmsg_type = libc::SCM_RIGHTS;
        (*message).cmsg_len = libc::CMSG_LEN(size_of_val(&fd) as u32) as usize;
        libc::CMSG_DATA(message)
            .cast::<libc::c_int>()
            .write_unaligned(fd);
        libc::sendmsg(
            socket.as_fd().as_raw_fd(),
            &header,
            flags | libc::MSG_NOSIGNAL,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    assert_eq!(sent as usize, bytes.len());
    Ok(())
}

pub(crate) fn connect_seqpacket(path: &std::path::Path) -> OwnedFd {
    use std::os::unix::ffi::OsStrExt;

    // SAFETY: a new descriptor; all zeros is a valid address, and it outlives the call.
    unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0);
        let socket = OwnedFd::from_raw_fd(fd);
        let mut address: libc::sockaddr_un = std::mem::zeroed();
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (to, from) in address.sun_path.iter_mut().zip(path.as_os_str().as_bytes()) {
            *to = *from as libc::c_char;
        }
        let len = size_of_val(&address) as libc::socklen_t;
        let connected = libc::connect(fd, (&raw const address).cast(), len);
        assert_eq!(connected, 0, "{}", io::Error::last_os_error());
        socket
    }
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < WAIT, "{what}");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn the_reader_stops_before_a_descriptor() {
    for flags in [0, libc::MSG_OOB] {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let (sent, _other) = UnixStream::pair().unwrap();
        let ours = PeerFd::new(ours, &Arc::default());
        let mut reader = PlainReader::new(&ours).unwrap();
        (&theirs).write_all(b"plain").unwrap();
        let mut buf = [0; 16];
        assert_eq!(reader.read(&mut buf[..2]).unwrap(), 2);
        send_with(&theirs, b"!", sent.as_fd(), flags).unwrap();
        (&theirs).write_all(b"more").unwrap();
        // A peek of urgent data ends before it.
        match reader.read(&mut buf) {
            Ok(read) => assert_eq!(&buf[..read], b"ain"),
            Err(e) => assert_eq!(e.kind(), ErrorKind::InvalidData),
        }
        let error = reader.read(&mut buf).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
    }
    let (ours, theirs) = UnixStream::pair().unwrap();
    drop(theirs);
    let ours = PeerFd::new(ours, &Arc::default());
    let mut reader = PlainReader::new(&ours).unwrap();
    assert_eq!(reader.read(&mut [0]).unwrap(), 0);
}

/// The descriptor is sent at a different moment of the read each time, also between its look at what
/// is there and the taking of it.
#[test]
fn a_descriptor_that_comes_during_a_read_is_not_taken() {
    const ROUNDS: usize = 10_000;

    let (sent, _other) = UnixStream::pair().unwrap();
    let closer = Arc::default();
    let reads = AtomicUsize::new(0);
    let (to_sender, sockets) = mpsc::channel::<UnixStream>();
    thread::scope(|scope| {
        let (sent, reads) = (&sent, &reads);
        scope.spawn(move || {
            for (round, socket) in sockets.iter().enumerate() {
                while reads.load(Ordering::Acquire) <= round {
                    thread::yield_now();
                }
                for _ in 0..round % 256 {
                    std::hint::spin_loop();
                }
                send_with(&socket, b"!", sent.as_fd(), 0).unwrap();
            }
        });
        for _ in 0..ROUNDS {
            let (ours, theirs) = UnixStream::pair().unwrap();
            let ours = PeerFd::new(ours, &closer);
            let mut reader = PlainReader::new(&ours).unwrap();
            (&theirs).write_all(b"plain").unwrap();
            to_sender.send(theirs).unwrap();
            reads.fetch_add(1, Ordering::AcqRel);
            let mut buf = [0; 16];
            let error = match reader.read(&mut buf) {
                Ok(read) => {
                    assert_eq!(&buf[..read], b"plain");
                    reader.read(&mut buf).unwrap_err()
                }
                Err(e) => e,
            };
            assert_eq!(error.kind(), ErrorKind::InvalidData);
        }
        drop(to_sender);
    });
}

#[test]
fn descriptors_are_not_logged_each_time() {
    let closer = Closer::new("a socket".to_string());
    assert!(!closer.log_refused(&ErrorKind::WouldBlock.into()));
    let refused = io::Error::from(ErrorKind::InvalidData);
    assert!(closer.log_refused(&refused));
    assert!(!closer.log_refused(&refused));
    let before = Instant::now().checked_sub(REFUSED_LOG_INTERVAL).unwrap();
    *closer.refused_logged.lock().unwrap() = Some(before);
    assert!(closer.log_refused(&refused));
}

#[test]
fn a_listener_with_too_many_stuck_connections_waits_for_them() {
    let closer = Arc::new(Closer::default());
    let deaf = stick(&closer);
    drop(deaf);
    wait_until("it stays stuck", || !closer.is_stuck());
}

#[test]
fn what_no_thread_can_close_is_closed_later() {
    let closer = Arc::new(Closer::default());
    closer.no_threads.store(true, Ordering::SeqCst);
    let (ours, theirs) = UnixStream::pair().unwrap();
    drop(PeerFd::new(ours, &closer));
    assert!(!closer.is_stuck());
    theirs.set_nonblocking(true).unwrap();
    let is_open = || (&theirs).read(&mut [0]).is_err();
    assert!(is_open());
    closer.no_threads.store(false, Ordering::SeqCst);
    wait_until("it stays open", || {
        closer.is_stuck();
        !is_open()
    });
    wait_until("it is still counted", || {
        closer.closing.load(Ordering::SeqCst) == 0
    });
}
