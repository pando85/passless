//! What the daemon and `passless agent mcp` say to each other about an MCP server that runs in a slot.
//!
//! They talk over a pair of connected sockets, of which the daemon gets one end with
//! `AdminRequest::StartServer`: one JSON object per line. The end of the connection is the end of the
//! server, so a wrapper that is killed leaves nothing behind.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// The longest line: a snapshot of 4 MiB in which each byte needs an escape.
const MAX_LINE: u64 = 32 * 1024 * 1024;
/// How long the other side may take to read. It does nothing else.
const WRITE_WITHIN: Duration = Duration::from_secs(20);

/// What the daemon says.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToWrapper {
    /// The MCP server asks for its browser. The answer is `Browser` or `NoBrowser`.
    EnsureBrowser,
    /// The answer to `ReadSnapshot`. `None`: there is no such one.
    Snapshot { content: Option<String> },
}

/// What the wrapper says.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToDaemon {
    /// Where the MCP server finds its browser.
    Browser { endpoint: String },
    /// Why there is none: a class of `cdp_bootstrap.rs`.
    NoBrowser { class: String },
    /// Ask for a snapshot of the MCP server, by its `passless_core::slot::snapshot_file`.
    ReadSnapshot { stamp: String },
}

/// The writing half of an end. Several threads may use it.
pub struct Writer(Mutex<UnixStream>);

impl Writer {
    pub fn send(&self, message: &impl Serialize) -> io::Result<()> {
        let mut line = serde_json::to_vec(message)?;
        line.push(b'\n');
        // A leaf: only this write is under it.
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write_all(&line)
    }

    #[cfg(test)]
    pub(crate) fn try_clone(&self) -> io::Result<UnixStream> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .try_clone()
    }

    /// End the connection for both sides.
    pub fn close(&self) {
        let stream = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = stream.shutdown(std::net::Shutdown::Both);
    }
}

/// The reading half.
pub struct Reader(BufReader<UnixStream>);

impl Reader {
    /// The next message. `None`: the other side closed the connection.
    pub fn receive<T: DeserializeOwned>(&mut self) -> io::Result<Option<T>> {
        let mut line = Vec::new();
        if (&mut self.0).take(MAX_LINE).read_until(b'\n', &mut line)? == 0 {
            return Ok(None);
        }
        Ok(Some(serde_json::from_slice(&line)?))
    }
}

pub fn split(stream: UnixStream) -> io::Result<(Reader, Writer)> {
    stream.set_write_timeout(Some(WRITE_WITHIN))?;
    let reader = Reader(BufReader::new(stream.try_clone()?));
    Ok((reader, Writer(Mutex::new(stream))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_largest_snapshot_fits_in_a_line() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let (_, writer) = split(ours).unwrap();
        let (mut reader, _theirs) = split(theirs).unwrap();
        let content = "\u{1}".repeat(passless_core::slot::MAX_SNAPSHOT as usize);
        let sent = ToWrapper::Snapshot {
            content: Some(content),
        };
        std::thread::scope(|scope| {
            scope.spawn(|| writer.send(&sent).unwrap());
            assert!(reader.receive::<ToWrapper>().unwrap().unwrap() == sent);
        });
        writer.close();
        assert_eq!(reader.receive::<ToWrapper>().unwrap(), None);
    }
}
