//! Between the launcher and the program of a session: this executable again, which makes the
//! namespaces, opens the program's listening socket, hands it up and becomes the program.

use crate::seccomp;

use std::ffi::OsString;
use std::io;
use std::net::TcpListener;
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode};

use passless_core::slot::{self, Part, SIGN_SOCKET};
use serde::{Deserialize, Serialize};

/// `raa-browser inner server|browser PROGRAM [ARG...]`
pub const INNER: &str = "inner";
/// `raa-browser nested`: what Chromium's own sandbox does, for the check at the start.
pub const NESTED: &str = "nested";
/// Where [`inner`] finds its socket to the launcher.
pub const CHANNEL: RawFd = 5;

pub fn part_name(part: Part) -> &'static str {
    match part {
        Part::Server => "server",
        Part::Browser => "browser",
    }
}

/// What [`inner`] tells the launcher. After `Listening` the launcher sees the channel close when the
/// program runs.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Report {
    /// Brings the listening socket.
    Listening,
    Failed(String),
}

pub fn inner(part: &str, program: &[OsString]) -> ExitCode {
    // SAFETY: the launcher put its socket there, and nothing else in this process owns it.
    let channel = unsafe {
        if libc::fcntl(CHANNEL, libc::F_SETFD, libc::FD_CLOEXEC) != 0 {
            eprintln!("raa-browser: `{INNER}` is only for the launcher itself");
            return ExitCode::from(2);
        }
        OwnedFd::from_raw_fd(CHANNEL)
    };
    let why = match become_program(part, program, channel.as_fd()) {
        Ok(never) => match never {},
        Err(why) => why,
    };
    let _ = slot::send(channel.as_fd(), &Report::Failed(why), &[]);
    ExitCode::FAILURE
}

fn become_program(
    part: &str,
    program: &[OsString],
    channel: BorrowedFd,
) -> Result<std::convert::Infallible, String> {
    enter_user_namespace()?;
    let failed = |what: &str, e: io::Error| format!("{what}: {e}");
    let listener: OwnedFd = if part == part_name(Part::Server) {
        unshare(libc::CLONE_NEWIPC | libc::CLONE_NEWNET)?;
        loopback_up()?;
        TcpListener::bind("127.0.0.1:0")
            .map_err(|e| failed("cannot listen for the relay", e))?
            .into()
    } else {
        // No network namespace yet: the browser needs the slot's proxy for that.
        unshare(libc::CLONE_NEWIPC)?;
        UnixListener::bind(SIGN_SOCKET)
            .map_err(|e| failed("cannot listen for the sign transport", e))?
            .into()
    };
    slot::send(channel, &Report::Listening, &[listener.as_fd()])
        .map_err(|e| failed("cannot hand over the socket", e))?;
    // The daemon has the only copy from here on.
    drop(listener);
    seccomp::install().map_err(|e| failed("cannot install the seccomp filter", e))?;
    let error = Command::new(&program[0]).args(&program[1..]).exec();
    Err(format!("cannot run {}: {error}", program[0].display()))
}

pub fn nested() -> ExitCode {
    let check = || {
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
            eprintln!("raa-browser: Chromium's sandbox would not work here: {why}");
            ExitCode::FAILURE
        }
    }
}

const SECCOMP_HINT: &str = "the container needs the seccomp profile that comes with passless \
     (contrib/raa/seccomp.json)";

/// A user namespace that knows this user alone.
fn enter_user_namespace() -> Result<(), String> {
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

fn unshare(namespaces: libc::c_int) -> Result<(), String> {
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
