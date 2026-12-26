//! `raa-browser`: the launcher of a browser slot, PID 1 of a container of its own.
//!
//! It connects to the passless daemon and runs what the daemon says, one agent session at a time:
//! the MCP server and the browser, each in namespaces of its own, and the proxy that is the browser's only
//! way to the network. After a session it kills
//! everything and empties the volumes, and only then is the slot free again. The messages are in
//! `passless_core::slot`; docs/raa/slots.md explains the whole.
//!
//! It opens no port and has one setting, the path of the daemon's socket.

mod container;
mod landlock;
mod launcher;
mod mounts;
mod processes;
mod proxy;
mod sandbox;
mod seccomp;
mod volumes;

use std::ffi::OsString;
use std::process::ExitCode;

const USAGE: &str = "usage: raa-browser SOCKET\n\n\
    The launcher of a browser slot. It has to be the first process of a container, and connects to \
    the launcher socket of the passless daemon at SOCKET.";

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let words: Vec<Option<&str>> = args.iter().map(|arg| arg.to_str()).collect();
    match words.as_slice() {
        [Some(sandbox::INNER), Some(part), _, ..] => sandbox::inner(part, &args[2..]),
        [Some(sandbox::NESTED)] => sandbox::nested(),
        [Some(proxy::PROXY)] => proxy::run(),
        [Some(path)] if path.starts_with('/') => match launcher::run(path.as_ref()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(why) => {
                eprintln!("raa-browser: error: {why}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
