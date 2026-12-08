//! Trusted, unprivileged exec gate for strict isolation (#459).
//!
//! This hidden entry point does not load configuration, open credential stores
//! or elevate privilege. It connects from inside the sandbox and does not
//! execute the requested program until the daemon explicitly approves it.
//! Disconnect, timeout and malformed acknowledgment all refuse execution.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

pub const HIDDEN_ARG: &str = "--internal-sandbox-exec";
pub const READY: &[u8] = b"passless-sandbox-ready-v1\n";
pub const ACK: u8 = 1;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub fn child_main() -> i32 {
    let error = exec_after_ack().unwrap_err();
    eprintln!("strict sandbox exec refused: {error}");
    125
}

fn exec_after_ack() -> io::Result<()> {
    // This helper must never execute a payload with host-root privileges.
    // SAFETY: these credential and prctl queries have no pointer arguments.
    if unsafe {
        libc::getuid() == 0
            || libc::geteuid() == 0
            || libc::getgid() == 0
            || libc::getegid() == 0
            || libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1
    } {
        return Err(io::Error::other("expected an unprivileged hardened process"));
    }

    let mut args = std::env::args_os().skip(2);
    let socket = args
        .next()
        .ok_or_else(|| io::Error::other("missing ready socket"))?;
    let program = args
        .next()
        .ok_or_else(|| io::Error::other("missing payload executable"))?;
    if !Path::new(&socket).is_absolute() || !Path::new(&program).is_absolute() {
        return Err(io::Error::other("sandbox socket and payload must be absolute"));
    }

    let mut connection = UnixStream::connect(socket)?;
    connection.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    connection.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
    connection.write_all(READY)?;
    let mut ack = [0];
    connection.read_exact(&mut ack)?;
    if ack[0] != ACK {
        return Err(io::Error::other("invalid daemon acknowledgment"));
    }
    // UnixStream is created CLOEXEC; drop it explicitly as well. The payload
    // must not inherit the authorization connection.
    drop(connection);
    Err(Command::new(program).args(args).exec())
}
