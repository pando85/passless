//! The seccomp filter of everything that runs in a session. A process cannot remove it, and passes
//! it on to its children.
//!
//! - **No socket but Unix, IP and netlink.** VM sockets (`AF_VSOCK`) ignore network namespaces and
//!   reach the host, and other kinds are not needed.
//! - **No Unix socket of the launcher's type.** The daemon's launcher socket is `SOCK_SEQPACKET`, and
//!   the kernel connects only sockets of the same type. The browser runs as the launcher's user and
//!   can see the socket's file, so this is what keeps it from posing as a free slot, also while the
//!   launcher or the daemon is stopped, slow or gone. `socketpair` stays: Chromium needs such pairs,
//!   and one that is connected cannot be connected again.
//! - **No io_uring**, which makes sockets without the `socket` call.
//! - **No kernel keyrings.** The session keyring comes from the launcher and would outlive a session.
//! - **No extended attributes and access rules.** Those of a volume's own directory would outlive a
//!   session, and there can be too many to list them.
//! - **The proxy also starts no program, traces no process, makes no namespace and has no Unix sockets.** A page
//!   sends it input, and it is outside of the browser's network namespace.
//! - **No system calls of another architecture** (32-bit, x32), whose numbers mean something else.

use std::io;

use libc::{BPF_ABS, BPF_ALU, BPF_AND, BPF_JEQ, BPF_JGE, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W};

#[cfg(target_arch = "x86_64")]
const ARCH: Option<u32> = Some(0xc000_003e);
#[cfg(target_arch = "aarch64")]
const ARCH: Option<u32> = Some(0xc000_00b7);
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const ARCH: Option<u32> = None;

/// From here on, x86_64 has the numbers of x32. No other architecture has numbers this high.
const X32: u32 = 0x4000_0000;

/// Newer than `libc`, with the same number on every architecture.
const SYS_SETXATTRAT: u32 = 463;

/// Offsets in `struct seccomp_data`. The arguments are 64-bit and little-endian, and those looked
/// at here are an `int` for the kernel, so their low half is all of them.
const NUMBER: u32 = 0;
const ARCHITECTURE: u32 = 4;
const ARG0: u32 = 16;
const ARG1: u32 = 24;

/// The flags of `clone` that make namespaces.
const NAMESPACES: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET) as u32;

/// Who gets the filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    /// The MCP server and the browser.
    Session,
    Proxy,
}

/// Where a jump goes.
#[derive(Clone, Copy, PartialEq)]
enum To {
    Next,
    Socket,
    UnixSocket,
    SocketPair,
    Allow,
    /// As if the kernel had no such call.
    Missing,
    Family,
    Unsupported,
    Refuse,
    Clone,
}

enum Step {
    Label(To),
    Load(u32),
    And(u32),
    /// Jump to the target if the value equals (or is at least) the constant.
    Equal(u32, To),
    AtLeast(u32, To),
    /// Jump if the value does not equal the constant.
    Unless(u32, To),
    Return(u32),
}

fn steps(arch: u32, whose: Filter) -> Vec<Step> {
    use Step::*;
    let errno = |code: i32| libc::SECCOMP_RET_ERRNO | code as u32;
    let family = |family: i32| family as u32;
    let mut steps = vec![
        Load(ARCHITECTURE),
        Unless(arch, To::Missing),
        Load(NUMBER),
        AtLeast(X32, To::Missing),
    ];
    if whose == Filter::Proxy {
        for call in [
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_socketpair,
            // A new user namespace has all capabilities, and with them much more of the kernel.
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_mount,
            libc::SYS_fsopen,
            libc::SYS_open_tree,
            libc::SYS_bpf,
            libc::SYS_perf_event_open,
            libc::SYS_userfaultfd,
        ] {
            steps.push(Equal(call as u32, To::Refuse));
        }
        // The flags of the newer call are behind a pointer. The C library takes the older one then.
        steps.push(Equal(libc::SYS_clone3 as u32, To::Missing));
        steps.push(Equal(libc::SYS_clone as u32, To::Clone));
    }
    let unix_socket = match whose {
        Filter::Session => To::UnixSocket,
        Filter::Proxy => To::Family,
    };
    steps.extend([
        Equal(libc::SYS_io_uring_setup as u32, To::Missing),
        Equal(libc::SYS_io_uring_enter as u32, To::Missing),
        Equal(libc::SYS_io_uring_register as u32, To::Missing),
        Equal(libc::SYS_add_key as u32, To::Missing),
        Equal(libc::SYS_request_key as u32, To::Missing),
        Equal(libc::SYS_keyctl as u32, To::Missing),
        Equal(libc::SYS_setxattr as u32, To::Unsupported),
        Equal(libc::SYS_lsetxattr as u32, To::Unsupported),
        Equal(libc::SYS_fsetxattr as u32, To::Unsupported),
        Equal(SYS_SETXATTRAT, To::Unsupported),
        Equal(libc::SYS_socket as u32, To::Socket),
        Equal(libc::SYS_socketpair as u32, To::SocketPair),
        Return(libc::SECCOMP_RET_ALLOW),
        Label(To::Clone),
        Load(ARG0),
        And(NAMESPACES),
        Unless(0, To::Refuse),
        Return(libc::SECCOMP_RET_ALLOW),
        Label(To::Socket),
        Load(ARG0),
        Equal(family(libc::AF_UNIX), unix_socket),
        Equal(family(libc::AF_INET), To::Allow),
        Equal(family(libc::AF_INET6), To::Allow),
        Equal(family(libc::AF_NETLINK), To::Allow),
        Return(errno(libc::EAFNOSUPPORT)),
        Label(To::UnixSocket),
        Load(ARG1),
        // The type without its flags (SOCK_CLOEXEC, SOCK_NONBLOCK): the kernel's SOCK_TYPE_MASK.
        And(0xf),
        Equal(libc::SOCK_SEQPACKET as u32, To::Refuse),
        Return(libc::SECCOMP_RET_ALLOW),
        Label(To::SocketPair),
        Load(ARG0),
        Unless(family(libc::AF_UNIX), To::Family),
        Label(To::Allow),
        Return(libc::SECCOMP_RET_ALLOW),
        Label(To::Missing),
        Return(errno(libc::ENOSYS)),
        Label(To::Family),
        Return(errno(libc::EAFNOSUPPORT)),
        Label(To::Unsupported),
        Return(errno(libc::ENOTSUP)),
        Label(To::Refuse),
        Return(errno(libc::EPERM)),
    ]);
    steps
}

/// The steps as instructions. Every jump goes forward.
fn assemble(steps: &[Step]) -> Vec<libc::sock_filter> {
    let position = |label: To| {
        let at = steps
            .iter()
            .position(|step| matches!(step, Step::Label(to) if *to == label))
            .expect("every label is in the program");
        steps[..at]
            .iter()
            .filter(|step| !matches!(step, Step::Label(_)))
            .count()
    };
    let mut program = Vec::new();
    for step in steps {
        let from = program.len() + 1;
        let distance = |to: To| match to {
            To::Next => 0,
            to => u8::try_from(position(to) - from).expect("jumps are short and forward"),
        };
        let (code, jt, jf, k) = match *step {
            Step::Label(_) => continue,
            Step::Load(offset) => (BPF_LD | BPF_W | BPF_ABS, 0, 0, offset),
            Step::And(mask) => (BPF_ALU | BPF_AND | BPF_K, 0, 0, mask),
            Step::Equal(k, to) => (
                BPF_JMP | BPF_JEQ | BPF_K,
                distance(to),
                distance(To::Next),
                k,
            ),
            Step::AtLeast(k, to) => (
                BPF_JMP | BPF_JGE | BPF_K,
                distance(to),
                distance(To::Next),
                k,
            ),
            Step::Unless(k, to) => (
                BPF_JMP | BPF_JEQ | BPF_K,
                distance(To::Next),
                distance(to),
                k,
            ),
            Step::Return(value) => (BPF_RET | BPF_K, 0, 0, value),
        };
        program.push(libc::sock_filter {
            code: code as u16,
            jt,
            jf,
            k,
        });
    }
    program
}

/// Put the filter on this process and all it starts.
pub fn install(whose: Filter) -> io::Result<()> {
    let arch = ARCH.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "there is no seccomp filter for this architecture",
        )
    })?;
    let mut program = assemble(&steps(arch, whose));
    let filter = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_mut_ptr(),
    };
    // SAFETY: plain prctl calls; the program outlives the second one, which copies it.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &filter as *const libc::sock_fprog,
            ) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::{Ipv4Addr, TcpListener, TcpStream, ToSocketAddrs};
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    /// The filter holds for the thread that installs it.
    #[test]
    fn the_proxy_has_a_network_and_nothing_else() {
        let filtered = std::thread::spawn(|| {
            install(Filter::Proxy).unwrap();
            let code = |error: io::Error| error.raw_os_error();
            let refused = Some(libc::EPERM);
            // There is no such program: one that starts would take the place of the tests, and look like success.
            assert_eq!(code(Command::new("/none").exec()), refused);
            assert_eq!(code(UnixStream::pair().unwrap_err()), refused);
            let unix = UnixStream::connect("/none").unwrap_err();
            assert_eq!(code(unix), Some(libc::EAFNOSUPPORT));
            // SAFETY: a plain call; it is refused before it looks at anything.
            let traced = unsafe { libc::ptrace(libc::PTRACE_SEIZE, 1, 0, 0) };
            assert_eq!((traced, code(io::Error::last_os_error())), (-1, refused));
            // SAFETY: plain calls. A child that should not be there ends at once.
            unsafe {
                assert_eq!(libc::unshare(libc::CLONE_NEWUSER), -1);
                assert_eq!(code(io::Error::last_os_error()), refused);
                let flags = libc::CLONE_NEWUSER | libc::SIGCHLD;
                let child = libc::syscall(libc::SYS_clone, flags, 0, 0, 0, 0);
                if child == 0 {
                    libc::_exit(0);
                }
                assert_eq!((child, code(io::Error::last_os_error())), (-1, refused));
            }

            let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            TcpStream::connect(server.local_addr().unwrap()).unwrap();
            assert!(("127.0.0.1", 1).to_socket_addrs().is_ok());
            // The resolver has threads, and netlink sockets.
            std::thread::spawn(|| ("localhost", 1).to_socket_addrs().unwrap().count())
                .join()
                .unwrap();
        });
        filtered.join().unwrap();
    }
}
