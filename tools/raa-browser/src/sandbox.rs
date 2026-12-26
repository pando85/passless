//! Between the launcher and the program of a session: this executable again, in three processes.
//!
//! 1. The helper leaves the launcher's session and process group, makes the namespaces, opens the
//!    program's listening sockets and hands them up. It ends as soon as the next one is there, which then
//!    is a child of the launcher.
//! 2. The first process of the new PID namespace waits for the program and ends with its exit code. The
//!    kernel then ends all that the program started. Until then it keeps open what the program's Landlock rules
//!    are about. From inside the namespace nobody can name a
//!    process outside of it: not to stop it, and not to change its limits or its priority.
//! 3. The program.

use crate::landlock;
use crate::seccomp::{self, Filter};

use std::ffi::OsString;
use std::io;
use std::net::{Ipv4Addr, TcpListener};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode};

use passless_core::slot::{self, MAX_FDS, PROXY_PORT, Part, RELAY_PORT, SIGN_SOCKET};
use serde::{Deserialize, Serialize};

/// `raa-browser inner server|browser PROGRAM [ARG...]`
pub const INNER: &str = "inner";
/// `raa-browser nested`: what Chromium's own sandbox does, for the check at the start.
pub const NESTED: &str = "nested";
/// Where [`inner`] and the proxy find their socket to the launcher.
pub const CHANNEL: RawFd = 5;

pub fn part_name(part: Part) -> &'static str {
    match part {
        Part::Server => "server",
        Part::Browser => "browser",
    }
}

/// What the helper tells the launcher. After `Listening` the launcher sees the channel close when the
/// program runs.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Report {
    /// Brings the [`listening sockets`](sockets). `pid` is the first process of the program's PID namespace,
    /// as the launcher sees it.
    Listening {
        pid: i32,
    },
    Failed(String),
}

/// How many sockets listen for a program: that of the daemon, and for the browser that of its proxy.
pub fn sockets(part: Part) -> usize {
    match part {
        Part::Server => 1,
        Part::Browser => 2,
    }
}

/// The socket to the launcher. `None`: somebody else started this process.
pub fn take_channel() -> Option<OwnedFd> {
    // SAFETY: the launcher put its socket there, and nothing else in this process owns it.
    unsafe {
        (libc::fcntl(CHANNEL, libc::F_SETFD, libc::FD_CLOEXEC) == 0)
            .then(|| OwnedFd::from_raw_fd(CHANNEL))
    }
}

pub fn inner(part: &str, program: &[OsString]) -> ExitCode {
    let Some(channel) = take_channel() else {
        eprintln!("raa-browser: `{INNER}` is only for the launcher itself");
        return ExitCode::from(2);
    };
    match start_program(part, program, channel.as_fd()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            let _ = slot::send(channel.as_fd(), &Report::Failed(why), &[]);
            ExitCode::FAILURE
        }
    }
}

fn start_program(part: &str, program: &[OsString], channel: BorrowedFd) -> Result<(), String> {
    leave_launcher()?;
    enter_user_namespace()?;
    // For the children of this process.
    unshare(libc::CLONE_NEWPID)?;
    let failed = |what: &str, e: io::Error| format!("{what}: {e}");
    // A network with a loopback interface and nothing else. Abstract Unix sockets belong to it too.
    unshare(libc::CLONE_NEWIPC | libc::CLONE_NEWNET)?;
    loopback_up()?;
    let listen = |port, what| {
        TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .map(OwnedFd::from)
            .map_err(|e| failed(what, e))
    };
    let listeners = if part == part_name(Part::Server) {
        vec![listen(RELAY_PORT, "cannot listen for the relay")?]
    } else {
        let sign = UnixListener::bind(SIGN_SOCKET)
            .map_err(|e| failed("cannot listen for the sign transport", e))?;
        vec![
            sign.into(),
            listen(PROXY_PORT, "cannot listen for the proxy")?,
        ]
    };
    // SAFETY: this process has one thread.
    match unsafe { libc::fork() } {
        -1 => Err(failed("cannot start a process", io::Error::last_os_error())),
        0 => {
            // The daemon and the proxy get the only copies.
            drop(listeners);
            let why = match run_program(program) {
                Ok(code) => exit(code),
                Err(why) => why,
            };
            let _ = slot::send(channel, &Report::Failed(why), &[]);
            exit(1)
        }
        pid => {
            let listeners: Vec<BorrowedFd> = listeners.iter().map(AsFd::as_fd).collect();
            slot::send(channel, &Report::Listening { pid }, &listeners)
                .map_err(|e| failed("cannot hand over the sockets", e))
        }
    }
}

/// Take over nothing of the launcher that a program could use against it, or that would confuse one.
pub fn leave_launcher() -> Result<(), String> {
    // A session of its own, with its own process group, scheduler group and no terminal. The program
    // reaches these without a number, so the PID namespace does not protect the launcher's.
    // SAFETY: a plain call.
    if unsafe { libc::setsid() } == -1 {
        return Err(format!(
            "cannot make a session: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: plain calls with a valid pointer. There is no handler that anything here needs.
    unsafe {
        for signal in 1..=libc::SIGRTMAX() {
            // Fails for those that cannot be changed.
            libc::signal(signal, libc::SIG_DFL);
        }
        let mut none: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut none);
        if libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut()) != 0 {
            return Err(format!(
                "cannot unblock signals: {}",
                io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

/// Let no other process of this user look into this one.
pub fn protect() -> Result<(), String> {
    // SAFETY: a plain call.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) } != 0 {
        return Err(format!(
            "cannot protect a process: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Give up all capabilities. One that the program could give back does not count: it is for a process that executes
/// nothing.
pub fn drop_capabilities() -> Result<(), String> {
    /// `struct __user_cap_header_struct`
    #[repr(C)]
    struct Header {
        version: u32,
        pid: libc::c_int,
    }
    const VERSION_3: u32 = 0x2008_0522;
    let header = Header {
        version: VERSION_3,
        pid: 0,
    };
    // Effective, permitted and inheritable, twice 32 bits each.
    let none = [0u32; 6];
    // SAFETY: a plain call with valid pointers; this version of the header goes with two sets of three words.
    if unsafe { libc::syscall(libc::SYS_capset, &raw const header, none.as_ptr()) } != 0 {
        return Err(format!(
            "cannot give up capabilities: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Run the program as the first process of a PID namespace. Returns its exit code: 128 and the number of
/// the signal, if one ended it.
fn run_program(program: &[OsString]) -> Result<i32, String> {
    let failed = |what: &str| format!("{what}: {}", io::Error::last_os_error());
    seccomp::install(Filter::Session)
        .map_err(|e| format!("cannot install the seccomp filter: {e}"))?;
    // The program must not trace this process, which has the channel for a moment more. A program that is
    // executed starts without this mark.
    protect()?;
    let (to_keep, kept) = UnixStream::pair().map_err(|e| format!("cannot make a socket: {e}"))?;
    // Nobody reads it. What the program puts in there stays open until this process ends.
    let _kept = above_channel(kept.into()).map_err(|e| format!("cannot copy a socket: {e}"))?;
    // SAFETY: this process has one thread.
    let child = match unsafe { libc::fork() } {
        -1 => return Err(failed("cannot start a process")),
        0 => {
            landlock::hide_processes()
                .and_then(|entries| {
                    let entries: Vec<_> = entries.iter().map(AsFd::as_fd).collect();
                    let mut some = entries.chunks(MAX_FDS);
                    some.try_for_each(|some| slot::send(to_keep.as_fd(), &(), some))
                })
                .map_err(|e| format!("cannot hide the processes of the slot: {e}"))?;
            let error = Command::new(&program[0]).args(&program[1..]).exec();
            return Err(format!("cannot run {}: {error}", program[0].display()));
        }
        child => child,
    };
    drop(to_keep);
    // The program has them. A pipe ends only when nobody has it, and the launcher waits for the end of
    // the channel.
    for fd in 0..=CHANNEL {
        // SAFETY: nothing here uses them any more. All others were closed when this program began.
        unsafe { libc::close(fd) };
    }
    loop {
        let mut status = 0;
        // SAFETY: a plain call with a valid pointer. What the program left behind is reaped too.
        match unsafe { libc::waitpid(-1, &mut status, 0) } {
            pid if pid != child => {}
            // It made this process its tracer, and stopped.
            _ if libc::WIFSTOPPED(status) => {}
            _ if libc::WIFSIGNALED(status) => return Ok(128 + libc::WTERMSIG(status)),
            _ => return Ok(libc::WEXITSTATUS(status)),
        }
    }
}

/// The same with a number that is not among the descriptors of a program.
fn above_channel(fd: OwnedFd) -> io::Result<OwnedFd> {
    // SAFETY: a plain call; the descriptor is new.
    unsafe {
        match libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, CHANNEL + 1) {
            -1 => Err(io::Error::last_os_error()),
            copy => Ok(OwnedFd::from_raw_fd(copy)),
        }
    }
}

/// End this process at once, without what the launcher's executable does at its end.
fn exit(code: i32) -> ! {
    // SAFETY: a plain call.
    unsafe { libc::_exit(code) }
}

pub fn nested() -> ExitCode {
    let check = || {
        // SAFETY: a plain call.
        if unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0) } != -1 {
            return Err("the seccomp filter does not work on this host".to_string());
        }
        enter_user_namespace()?;
        unshare(libc::CLONE_NEWPID | libc::CLONE_NEWNET)?;
        // SAFETY: a plain call with a constant string.
        if unsafe { libc::chroot(c"/".as_ptr()) } != 0 {
            return Err(format!(
                "chroot in a user namespace is refused ({}); {SECCOMP_HINT}",
                io::Error::last_os_error()
            ));
        }
        Ok(())
    };
    match check() {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            let why: String = why;
            eprintln!("raa-browser: a browser would not be safe here: {why}");
            ExitCode::FAILURE
        }
    }
}

const SECCOMP_HINT: &str = "the container needs the seccomp profile that comes with passless \
     (contrib/raa/seccomp.json)";

/// A user namespace that knows this user alone.
pub fn enter_user_namespace() -> Result<(), String> {
    // SAFETY: plain getters.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    // SAFETY: a plain call; this process has one thread.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
        let error = io::Error::last_os_error();
        let hint = match error.raw_os_error() {
            Some(libc::ENOSPC | libc::EUSERS) => {
                "raise user.max_user_namespaces on the host".to_string()
            }
            _ => format!(
                "{SECCOMP_HINT}, and the host has to allow them (kernel.unprivileged_userns_clone=1 \
                 where that setting exists)"
            ),
        };
        return Err(format!("user namespaces are refused ({error}); {hint}"));
    }
    for (file, content) in [
        ("setgroups", "deny".to_string()),
        ("uid_map", format!("{uid} {uid} 1")),
        ("gid_map", format!("{gid} {gid} 1")),
    ] {
        std::fs::write(format!("/proc/self/{file}"), content)
            .map_err(|e| format!("cannot write {file} of a user namespace: {e}"))?;
    }
    Ok(())
}

pub fn unshare(namespaces: libc::c_int) -> Result<(), String> {
    // SAFETY: a plain call.
    if unsafe { libc::unshare(namespaces) } != 0 {
        return Err(unusable(
            "cannot make namespaces",
            io::Error::last_os_error(),
        ));
    }
    Ok(())
}

/// Ubuntu lets a program make a user namespace, and then refuses what it is good for.
fn unusable(what: &str, error: io::Error) -> String {
    format!(
        "{what} in a user namespace ({error}); on hosts with AppArmor, such as Ubuntu, set \
         kernel.apparmor_restrict_unprivileged_userns=0. Otherwise {SECCOMP_HINT}"
    )
}

fn loopback_up() -> Result<(), String> {
    // SAFETY: a zeroed ifreq is valid, its name is terminated, and both outlive the calls.
    let up = unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(unusable("cannot open a socket", io::Error::last_os_error()));
        }
        let socket = OwnedFd::from_raw_fd(fd);
        let mut request: libc::ifreq = std::mem::zeroed();
        request.ifr_name[0] = b'l' as libc::c_char;
        request.ifr_name[1] = b'o' as libc::c_char;
        request.ifr_ifru.ifru_flags = libc::IFF_UP as libc::c_short;
        let result = libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &request);
        let error = io::Error::last_os_error();
        drop(socket);
        if result == 0 { Ok(()) } else { Err(error) }
    };
    up.map_err(|e| unusable("cannot start the loopback interface", e))
}
