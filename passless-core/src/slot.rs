//! What the daemon and the launcher of a browser slot say to each other.
//!
//! A slot is a container with a Unix user of its own. Its launcher (`raa-browser`, PID 1) runs one
//! session at a time for the daemon: the MCP server and the browser. The two talk over one Unix
//! socket that keeps the borders of messages (`SOCK_SEQPACKET`), one JSON object per message, with
//! descriptors beside it (`SCM_RIGHTS`).
//!
//! ```text
//! launcher ── connects ───────────────────────────────▶ daemon
//!          ◀─ Challenge ──────────────────────────────
//!          ── Hello ─────────────────────────────────▶  the slot is free
//!          ◀─ Start (server, then browser) + pipes ───
//!          ── Started + one listening socket ────────▶
//!          ── Alive ─────────────────────────────────▶  every second, from Hello on
//!          ── Exited, OverLimit ─────────────────────▶
//!          ◀─ ReadSnapshot + an empty file ───────────
//!          ── Snapshot ──────────────────────────────▶  the file has the content
//!          ◀─ End ────────────────────────────────────
//!          ── Clean ─────────────────────────────────▶  the slot is free again
//! ```
//!
//! The socket type is part of the protection: the processes of a session cannot make a socket of
//! this type, so none of them can pose as a launcher.

use crate::addresses::{AddressRules, IpNet, PrivateSite};

use std::io::{self, ErrorKind};
use std::mem::size_of;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::time::Duration;

use passless_config_doc::ConfigDoc;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// The version of these messages. Both sides are of one release, so another one is refused.
pub const PROTOCOL: u32 = 1;
/// The largest message.
pub const MAX_MESSAGE: usize = 128 * 1024;
/// The most descriptors that a message carries.
pub const MAX_FDS: usize = 3;
/// `SCM_MAX_FD`: the kernel sends no message with more.
const MOST_FDS: usize = 253;

/// How often the launcher says `Alive`.
pub const ALIVE_EVERY: Duration = Duration::from_secs(1);

/// Where a slot keeps the files of the MCP server: its home and working directory.
pub const SERVER_DIR: &str = "/browser/server";
/// Where a slot keeps the files of the browser: its home and working directory. Empty before each
/// start.
pub const BROWSER_DIR: &str = "/browser/browser";
/// The sign transport's socket, in [`BROWSER_DIR`].
pub const SIGN_SOCKET: &str = "/browser/browser/sign.sock";

/// Where the MCP server reaches the daemon, on the loopback of its own network namespace, in which nothing
/// else listens.
pub const RELAY_PORT: u16 = 9222;
/// Where the browser finds its proxy, on the loopback of its own network namespace: the only way out of it.
pub const PROXY_PORT: u16 = 1080;
/// Where Playwright MCP puts its snapshots, in [`SERVER_DIR`].
pub const SNAPSHOT_DIR: &str = ".playwright-mcp";
/// The largest snapshot that is read.
pub const MAX_SNAPSHOT: u64 = 4 * 1024 * 1024;

/// The exit code of `passless agent mcp` when no slot is free for its MCP server (`EX_TEMPFAIL`).
pub const EXIT_NO_SLOT: i32 = 75;

/// The name of a snapshot's file in [`SNAPSHOT_DIR`]. `None`: Playwright MCP writes no such `stamp`. It
/// cannot lead to another directory.
pub fn snapshot_file(stamp: &str) -> Option<String> {
    let fits = (1..=64).contains(&stamp.len())
        && stamp
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
    fits.then(|| format!("page-{stamp}.yml"))
}

/// A program that the launcher runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    /// The MCP server. `Start` brings its standard input, output and error; `Started` brings a TCP
    /// socket that listens at [`RELAY_PORT`] of its network namespace, for the CDP relay.
    Server,
    /// Chromium. `Start` brings the pipe it reads CDP from and the one it writes to, which it gets
    /// as descriptors 3 and 4; `Started` brings the listening Unix socket at [`SIGN_SOCKET`].
    Browser,
}

impl Part {
    /// How many descriptors `Start` brings.
    pub fn pipes(self) -> usize {
        match self {
            Part::Server => 3,
            Part::Browser => 2,
        }
    }

    pub fn dir(self) -> &'static Path {
        Path::new(match self {
            Part::Server => SERVER_DIR,
            Part::Browser => BROWSER_DIR,
        })
    }
}

/// What the browser's proxy lets through beside the public Internet, and what it does not. The texts are those of
/// [`PrivateSite`] and [`IpNet`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ConfigDoc)]
#[serde(deny_unknown_fields)]
pub struct Network {
    /// Private sites that a browser may open: IP networks, or names with their subdomains. The addresses of the
    /// machine and of the slot itself stay closed.
    #[serde(default)]
    pub allow_private: Vec<String>,
    /// IP networks that are treated as private ones: those of a cluster's nodes, pods and services, if they have
    /// public addresses.
    #[serde(default)]
    pub blocked_networks: Vec<String>,
}

impl Network {
    pub fn rules(&self) -> Result<AddressRules, String> {
        let allow_private: Result<Vec<PrivateSite>, _> =
            self.allow_private.iter().map(|site| site.parse()).collect();
        let blocked: Result<Vec<IpNet>, _> = self
            .blocked_networks
            .iter()
            .map(|net| net.parse())
            .collect();
        Ok(AddressRules::new(allow_private?, blocked?))
    }
}

/// A file to write before a start.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotFile {
    /// Below [`Part::dir`].
    pub path: String,
    pub content: String,
}

/// The content may hold the session's bearer, so it never reaches a log.
impl std::fmt::Debug for SlotFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlotFile")
            .field("path", &self.path)
            .field("content", &"<redacted>")
            .finish()
    }
}

/// What the daemon says.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ToSlot {
    /// The first message.
    Challenge { protocol: u32, nonce: String },
    /// The daemon does not take this launcher, and closes the connection.
    Refused { why: String },
    /// Run a program, once `files` are written. `args` starts with the program's path. The
    /// environment is `env` and nothing else. `limit`: how many bytes `/browser` may hold before the
    /// launcher says `OverLimit`, below the size of the volume. `network` is for the browser, which does not
    /// start without it. The MCP server has no network.
    Start {
        part: Part,
        args: Vec<String>,
        env: Vec<(String, String)>,
        files: Vec<SlotFile>,
        limit: Option<u64>,
        network: Option<Network>,
    },
    /// Kill the browser. The answer is `Exited`.
    StopBrowser,
    /// Copy the MCP server's [`snapshot_file`] of this `stamp` into the empty file that comes with this.
    /// The answer is `Snapshot`.
    ReadSnapshot { stamp: String },
    /// The session is over: kill everything and empty the volumes. The answer is `Clean`.
    End,
}

/// The command line and the environment may hold a secret of the session.
impl std::fmt::Debug for ToSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ToSlot::Challenge { .. } => "Challenge",
            ToSlot::Refused { .. } => "Refused",
            ToSlot::Start { part, .. } => return write!(f, "Start({part:?})"),
            ToSlot::StopBrowser => "StopBrowser",
            ToSlot::ReadSnapshot { .. } => "ReadSnapshot",
            ToSlot::End => "End",
        })
    }
}

/// A memory volume of a slot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Volume {
    /// Its hard size in bytes.
    pub size: u64,
    /// The kernel's number of the file system (`st_dev`). Whoever has the same one shares the volume,
    /// also in another container.
    pub device: u64,
}

/// `/browser`, `/tmp` and `/dev/shm` of a slot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Volumes {
    pub browser: Volume,
    pub tmp: Volume,
    pub shm: Volume,
}

/// What the launcher says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum FromSlot {
    /// The answer to `Challenge`: the slot is empty and free.
    Hello {
        protocol: u32,
        version: String,
        nonce: String,
        volumes: Volumes,
        /// The memory limit of the container in bytes. The volumes count towards it.
        memory: u64,
        /// How much it may swap out on top, in bytes. `None`: no limit.
        swap: Option<u64>,
        /// The version of the kernel's Landlock. `None`: a part of the protection is missing
        /// (docs/raa/slots.md, "The network").
        landlock: Option<u32>,
    },
    /// The program runs. Brings one listening socket.
    Started { part: Part },
    /// The program does not run.
    StartFailed { part: Part, why: String },
    /// The program ended with this exit code: 128 and the number of the signal, if one ended it. A program
    /// can also exit with such a code itself, so nothing may depend on it. `signal`
    /// is set when the launcher killed it.
    Exited {
        part: Part,
        code: Option<i32>,
        signal: Option<i32>,
    },
    /// Whether there is such a snapshot, and all of it is in the file that came with `ReadSnapshot`.
    Snapshot { found: bool },
    /// The browser's files take more than the limit that it was started with. Said once for each start.
    OverLimit,
    /// The launcher works. Said every [`ALIVE_EVERY`], unless it is starting or cleaning up.
    Alive,
    /// The launcher was told to stop. It finishes its session if it has one, and must not get another.
    Leaving,
    /// Nothing is left of the session.
    Clean,
}

fn invalid(what: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, what.into())
}

/// Send one message.
pub fn send<T: Serialize>(socket: BorrowedFd, message: &T, fds: &[BorrowedFd]) -> io::Result<()> {
    let bytes = serde_json::to_vec(message)?;
    if bytes.len() > MAX_MESSAGE {
        return Err(invalid(format!(
            "a message of {} bytes is over the limit of {MAX_MESSAGE}",
            bytes.len()
        )));
    }
    if fds.len() > MAX_FDS {
        return Err(invalid("too many descriptors for one message"));
    }
    let raw: Vec<RawFd> = fds.iter().map(AsRawFd::as_raw_fd).collect();
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr() as *mut libc::c_void,
        iov_len: bytes.len(),
    };
    let mut control = ControlBuffer::default();
    // SAFETY: a zeroed msghdr is valid; every pointer set below outlives the call, and the control
    // buffer has room for MAX_FDS descriptors.
    let sent = unsafe {
        let mut header: libc::msghdr = std::mem::zeroed();
        header.msg_iov = &mut iov;
        header.msg_iovlen = 1;
        if !raw.is_empty() {
            let len = size_of_val(raw.as_slice()) as libc::c_uint;
            header.msg_control = control.0.as_mut_ptr().cast();
            header.msg_controllen = libc::CMSG_SPACE(len) as _;
            let cmsg = libc::CMSG_FIRSTHDR(&header);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(len) as _;
            std::ptr::copy_nonoverlapping(raw.as_ptr(), libc::CMSG_DATA(cmsg).cast(), raw.len());
        }
        retry(|| libc::sendmsg(socket.as_raw_fd(), &header, libc::MSG_NOSIGNAL))?
    };
    if sent != bytes.len() {
        return Err(invalid("a message was sent in part"));
    }
    Ok(())
}

/// Receive one message and its descriptors, which are closed on exec. `None`: the other side closed
/// the connection. A message that was cut, or has more than [`MAX_FDS`] descriptors, is an error.
pub fn recv<T: DeserializeOwned>(socket: BorrowedFd) -> io::Result<Option<(T, Vec<OwnedFd>)>> {
    let mut fds = Vec::new();
    Ok(recv_into(socket, &mut fds)?.map(|message| (message, fds)))
}

/// [`recv`] that adds the descriptors to `fds`, also when it fails, and all that were sent. Closing one can
/// block for as long as its sender likes (`SO_LINGER`), so where and when is up to the caller.
pub fn recv_into<T: DeserializeOwned>(
    socket: BorrowedFd,
    fds: &mut Vec<OwnedFd>,
) -> io::Result<Option<T>> {
    let mut bytes = vec![0u8; MAX_MESSAGE];
    let mut iov = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    // The kernel closes what does not fit, and would block here.
    let mut control = [0u64; 130];
    const {
        // SAFETY: plain arithmetic.
        let most = unsafe { libc::CMSG_SPACE((MOST_FDS * size_of::<RawFd>()) as libc::c_uint) };
        assert!(most as usize <= size_of::<[u64; 130]>());
    }
    // SAFETY: as in `send`. Every descriptor in the control data is new and owned by nobody else;
    // all of them are taken before anything can fail, so none leaks.
    let (received, flags) = unsafe {
        let mut header: libc::msghdr = std::mem::zeroed();
        header.msg_iov = &mut iov;
        header.msg_iovlen = 1;
        header.msg_control = control.as_mut_ptr().cast();
        header.msg_controllen = size_of_val(&control) as _;
        let received =
            retry(|| libc::recvmsg(socket.as_raw_fd(), &mut header, libc::MSG_CMSG_CLOEXEC))?;
        let mut cmsg = libc::CMSG_FIRSTHDR(&header);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let len = (*cmsg).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                let data = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                for i in 0..len / size_of::<RawFd>() {
                    fds.push(OwnedFd::from_raw_fd(data.add(i).read_unaligned()));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&header, cmsg);
        }
        (received, header.msg_flags)
    };
    if flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 || fds.len() > MAX_FDS {
        return Err(invalid(
            "a message is too large or has too many descriptors",
        ));
    }
    if received == 0 {
        return Ok(None);
    }
    // The error could quote the message, which may hold a secret.
    let message = serde_json::from_slice(&bytes[..received])
        .map_err(|_| invalid("a message is not one of the protocol"))?;
    Ok(Some(message))
}

/// Control data for [`MAX_FDS`] descriptors, aligned as `cmsghdr` needs.
#[derive(Default)]
struct ControlBuffer([u64; 8]);

const _: () = assert!(
    // SAFETY: plain arithmetic.
    unsafe { libc::CMSG_SPACE((MAX_FDS * size_of::<RawFd>()) as libc::c_uint) } as usize
        <= size_of::<ControlBuffer>()
);

/// The result of a system call, repeated while a signal interrupts it.
fn retry(mut call: impl FnMut() -> isize) -> io::Result<usize> {
    loop {
        let result = call();
        if result >= 0 {
            return Ok(result as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() != ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// A connected pair of sockets of the launcher's type.
pub fn socketpair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1; 2];
    let kind = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC;
    // SAFETY: `fds` has room for two descriptors, which are new when the call succeeds.
    unsafe {
        if libc::socketpair(libc::AF_UNIX, kind, 0, fds.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::fd::AsFd;

    fn start(content: String) -> ToSlot {
        ToSlot::Start {
            part: Part::Browser,
            args: vec!["/bin/true".into()],
            env: vec![("HOME".into(), BROWSER_DIR.into())],
            files: vec![SlotFile {
                path: "worker.js".into(),
                content,
            }],
            limit: None,
            network: Some(Network {
                allow_private: vec!["wiki.example".into()],
                blocked_networks: vec!["203.0.113.0/24".into()],
            }),
        }
    }

    fn open_fds() -> usize {
        std::fs::read_dir("/proc/self/fd").unwrap().count()
    }

    #[test]
    fn a_message_arrives_with_its_descriptors() {
        let (a, b) = socketpair().unwrap();
        let sent = start("x".repeat(100 * 1024));
        send(a.as_fd(), &sent, &[a.as_fd(), b.as_fd()]).unwrap();
        let (got, fds) = recv::<ToSlot>(b.as_fd()).unwrap().unwrap();
        assert_eq!(got, sent);
        assert_eq!(fds.len(), 2);
        for fd in &fds {
            // SAFETY: plain fcntl on an owned descriptor.
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
            assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
        }
        drop(a);
        // The copies that came with the message still hold the other end.
        drop(fds);
        assert!(recv::<ToSlot>(b.as_fd()).unwrap().is_none());
    }

    #[test]
    fn a_message_over_the_limit_is_not_sent() {
        let (a, _b) = socketpair().unwrap();
        let error = send(a.as_fd(), &start("x".repeat(MAX_MESSAGE)), &[]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
    }

    /// Send raw bytes with any number of descriptors, as a hostile peer could.
    fn send_raw(socket: &OwnedFd, bytes: &[u8], fds: &[RawFd]) {
        let mut control = [0u64; 130];
        let mut iov = libc::iovec {
            iov_base: bytes.as_ptr() as *mut _,
            iov_len: bytes.len(),
        };
        // SAFETY: as in `send`; the words are enough for `MOST_FDS` descriptors.
        let sent = unsafe {
            let mut header: libc::msghdr = std::mem::zeroed();
            header.msg_iov = &mut iov;
            header.msg_iovlen = 1;
            if !fds.is_empty() {
                let len = size_of_val(fds) as libc::c_uint;
                header.msg_control = control.as_mut_ptr().cast();
                header.msg_controllen = libc::CMSG_SPACE(len) as _;
                let cmsg = libc::CMSG_FIRSTHDR(&header);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(len) as _;
                std::ptr::copy_nonoverlapping(
                    fds.as_ptr(),
                    libc::CMSG_DATA(cmsg).cast(),
                    fds.len(),
                );
            }
            libc::sendmsg(socket.as_raw_fd(), &header, 0)
        };
        assert_eq!(sent, bytes.len() as isize);
    }

    #[test]
    fn hostile_messages_are_errors_and_leak_no_descriptor() {
        let (a, b) = socketpair().unwrap();
        let clean = serde_json::to_vec(&FromSlot::Clean).unwrap();
        let before = open_fds();
        for (bytes, fds) in [
            (clean.clone(), MAX_FDS + 1),
            (clean.clone(), 16),
            (clean.clone(), MOST_FDS),
            (vec![b' '; MAX_MESSAGE + 1], 1),
            (b"{\"clean\":1}".to_vec(), 1),
            (b"\"unknown\"".to_vec(), 2),
            (b"\xff".to_vec(), 0),
        ] {
            send_raw(&a, &bytes, &vec![a.as_raw_fd(); fds]);
            let mut received = Vec::new();
            let result = recv_into::<FromSlot>(b.as_fd(), &mut received);
            assert!(result.is_err(), "{fds} descriptors");
            // The caller gets all of them, and closes them where it likes.
            assert_eq!(received.len(), fds);
        }
        // Other tests open descriptors meanwhile; hundreds of leaked ones would still show.
        assert!(open_fds() < before + 20);
        send_raw(&a, &clean, &[]);
        assert!(matches!(
            recv(b.as_fd()).unwrap(),
            Some((FromSlot::Clean, fds)) if fds.is_empty()
        ));
    }

    #[test]
    fn a_snapshot_has_one_kind_of_name() {
        let name = snapshot_file("2026-12-25T10-11-12-345Z");
        assert_eq!(name.as_deref(), Some("page-2026-12-25T10-11-12-345Z.yml"));
        for stamp in [
            "",
            ".",
            "../x",
            "a/b",
            "a.b",
            "a b",
            "é",
            "a\0",
            &"a".repeat(65),
        ] {
            assert_eq!(snapshot_file(stamp), None, "{stamp:?}");
        }
    }

    #[test]
    fn secrets_are_not_in_debug_output() {
        let text = format!("{:?}", start("the bearer".into()));
        assert_eq!(text, "Start(Browser)");
        let file = SlotFile {
            path: "worker.js".into(),
            content: "the bearer".into(),
        };
        assert!(!format!("{file:?}").contains("bearer"));
    }
}
