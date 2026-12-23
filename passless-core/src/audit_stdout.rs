//! Audit records on standard output, for a log collector, besides the audit file.
//!
//! The file is authoritative. The daemon queues a record here only once its file has it; the gateway
//! also queues one that its file did not take. An output that blocks, fails or is slow never holds up
//! whoever records. [`AuditStdout::push`] puts the
//! record in a bounded queue that a thread of its own writes. When the queue is full, records are
//! counted instead, until the output has taken what was queued; then one line tells how many are
//! missing.
//!
//! Several processes may share one standard output, as the daemon and the gateway of a container do.
//! On a pipe, Linux keeps a write in one piece only up to `PIPE_BUF`: longer lines of two processes
//! end up inside each other. So no line is longer than [`MAX_LINE`].

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, ErrorKind, Write};
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Longest line, its newline included: `PIPE_BUF` on Linux.
pub const MAX_LINE: usize = 4096;
/// How long a process that stops waits for the output to take the last records.
pub const FLUSH_TIMEOUT: Duration = Duration::from_secs(1);
pub const MAX_QUEUED_BYTES: usize = 4 * 1024 * 1024;
const RETRY: Duration = Duration::from_secs(1);

/// A line of `source` (which process wrote it) on `pod`.
#[derive(Serialize)]
struct Line<'a, T: Serialize> {
    audit: &'a str,
    pod: &'a str,
    #[serde(flatten)]
    fields: &'a T,
}

/// Where a record is in a hash chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainPosition {
    pub chain: String,
    pub sequence: u64,
}

/// The line that stands for records the output did not get.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dropped {
    /// Records missing here. The audit file has them.
    pub dropped: u64,
    /// All that were dropped since the process started.
    pub dropped_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_sequence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sequence: Option<u64>,
}

struct Record {
    /// Whole lines, each with its newline.
    lines: String,
    position: Option<ChainPosition>,
}

#[derive(Default)]
struct Lost {
    count: u64,
    first: Option<ChainPosition>,
    last: Option<ChainPosition>,
}

impl Lost {
    fn add(&mut self, position: Option<ChainPosition>) {
        self.count += 1;
        if self.first.is_none() {
            self.first.clone_from(&position);
        }
        self.last = position;
    }
}

#[derive(Default)]
struct Queue {
    records: VecDeque<Record>,
    bytes: usize,
    /// Records that found the queue full. They come after all of `records`.
    lost: Lost,
    writing: bool,
    closed: bool,
}

struct Shared {
    source: &'static str,
    pod: String,
    max_queued_bytes: usize,
    queue: Mutex<Queue>,
    changed: Condvar,
    dropped: AtomicU64,
}

pub struct AuditStdout {
    shared: Arc<Shared>,
}

impl AuditStdout {
    /// Write to this process's standard output, as `source`.
    pub fn start(source: &'static str) -> io::Result<Self> {
        // A descriptor of its own, so that a write that blocks holds no lock of `std::io::stdout`.
        let output = File::from(io::stdout().as_fd().try_clone_to_owned()?);
        Self::with_output(source, pod_name(), output, MAX_QUEUED_BYTES)
    }

    pub fn with_output(
        source: &'static str,
        pod: String,
        output: impl Write + Send + 'static,
        max_queued_bytes: usize,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            source,
            pod,
            max_queued_bytes,
            queue: Mutex::default(),
            changed: Condvar::new(),
            dropped: AtomicU64::new(0),
        });
        let writer = shared.clone();
        std::thread::Builder::new()
            .name("audit-stdout".to_string())
            .spawn(move || writer.run(output))?;
        Ok(Self { shared })
    }

    /// `fields` as one line of this process, with its newline. The caller keeps it within
    /// [`MAX_LINE`].
    pub fn line(&self, fields: &impl Serialize) -> serde_json::Result<String> {
        self.shared.line(fields)
    }

    /// Queue the lines of one record. Never waits for the output.
    pub fn push(&self, lines: String, position: Option<ChainPosition>) {
        let mut queue = self.shared.lock();
        if queue.lost.count > 0 || queue.bytes + lines.len() > self.shared.max_queued_bytes {
            queue.lost.add(position);
            self.shared.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        queue.bytes += lines.len();
        queue.records.push_back(Record { lines, position });
        drop(queue);
        self.shared.changed.notify_all();
    }

    /// Records that the output did not get since the process started.
    pub fn dropped(&self) -> u64 {
        self.shared.dropped.load(Ordering::Relaxed)
    }

    /// Wait until everything is written, `timeout` at most. Returns whether it is.
    pub fn flush(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut queue = self.shared.lock();
        while queue.writing || !queue.records.is_empty() || queue.lost.count > 0 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            queue = self
                .shared
                .changed
                .wait_timeout(queue, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        true
    }
}

impl Drop for AuditStdout {
    fn drop(&mut self) {
        self.shared.lock().closed = true;
        self.shared.changed.notify_all();
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn line(&self, fields: &impl Serialize) -> serde_json::Result<String> {
        let mut line = serde_json::to_string(&Line {
            audit: self.source,
            pod: &self.pod,
            fields,
        })?;
        line.push('\n');
        Ok(line)
    }

    fn run(&self, mut output: impl Write) {
        loop {
            let mut queue = self.lock();
            queue.writing = false;
            let (record, lost) = loop {
                if let Some(record) = queue.records.pop_front() {
                    queue.bytes -= record.lines.len();
                    break (Some(record), Lost::default());
                }
                if queue.lost.count > 0 {
                    break (None, std::mem::take(&mut queue.lost));
                }
                self.changed.notify_all();
                if queue.closed {
                    return;
                }
                queue = self
                    .changed
                    .wait(queue)
                    .unwrap_or_else(PoisonError::into_inner);
            };
            queue.writing = true;
            drop(queue);

            let Some(record) = record else {
                self.announce(&mut output, lost, false);
                continue;
            };
            if let Err(torn) = write_lines(&mut output, &record.lines) {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                let mut lost = Lost::default();
                lost.add(record.position);
                self.announce(&mut output, lost, torn);
            }
        }
    }

    /// Tell of lost records, as soon as the output takes a line again.
    fn announce(&self, output: &mut impl Write, lost: Lost, mut torn: bool) {
        loop {
            let notice = self.line(&Dropped {
                dropped: lost.count,
                dropped_total: self.dropped.load(Ordering::Relaxed),
                chain: lost.first.as_ref().map(|position| position.chain.clone()),
                first_sequence: lost.first.as_ref().map(|position| position.sequence),
                last_sequence: lost.last.as_ref().map(|position| position.sequence),
            });
            let Ok(mut notice) = notice else { return };
            if torn {
                notice.insert(0, '\n');
            }
            match write_lines(output, &notice) {
                Ok(()) => return,
                Err(again) => torn |= again,
            }
            let queue = self.lock();
            if queue.closed {
                return;
            }
            let _ = self
                .changed
                .wait_timeout_while(queue, RETRY, |queue| !queue.closed);
        }
    }
}

/// Each line in one write, which a pipe keeps in one piece. The error tells whether part of a line
/// is out.
fn write_lines(output: &mut impl Write, lines: &str) -> Result<(), bool> {
    for line in lines.split_inclusive('\n') {
        let mut rest = line.as_bytes();
        while !rest.is_empty() {
            match output.write(rest) {
                Ok(0) => return Err(rest.len() < line.len()),
                Ok(written) => rest = &rest[written..],
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                // Another process may have made the shared output non-blocking.
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return Err(rest.len() < line.len()),
            }
        }
    }
    Ok(())
}

/// The longest start of `text` that takes at most `max` bytes inside a JSON string.
pub fn escaped_prefix(text: &str, max: usize) -> &str {
    let mut length = 0;
    for (at, c) in text.char_indices() {
        length += match c {
            '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
            c if c < ' ' => 6,
            c => c.len_utf8(),
        };
        if length > max {
            return &text[..at];
        }
    }
    text
}

/// `POD_NAME`, which the Helm chart sets, else the host name, which is the container's ID in Docker.
/// The host name alone is not enough in Kubernetes: it is cut to 63 characters, and with
/// `hostNetwork` it is the node's.
fn pod_name() -> String {
    std::env::var("POD_NAME")
        .ok()
        .filter(|name| !name.is_empty())
        .or_else(|| std::fs::read_to_string("/proc/sys/kernel/hostname").ok())
        .map(|name| escaped_prefix(name.trim(), 253).to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::mpsc::{Receiver, Sender, channel};

    use serde_json::Value;

    const LIMIT: usize = 100_000;

    /// An output that takes one write for each permit, and fails when the permit says so.
    struct Gated {
        permits: Receiver<bool>,
        written: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for Gated {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            // Without a sender every write passes.
            if !self.permits.recv().unwrap_or(true) {
                return Err(ErrorKind::BrokenPipe.into());
            }
            self.written.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn gated() -> (AuditStdout, Sender<bool>, Arc<Mutex<Vec<u8>>>) {
        let (permit, permits) = channel();
        let written = Arc::new(Mutex::new(Vec::new()));
        let output = Gated {
            permits,
            written: written.clone(),
        };
        let stdout =
            AuditStdout::with_output("daemon", "pod-1".to_string(), output, LIMIT).unwrap();
        (stdout, permit, written)
    }

    fn push(stdout: &AuditStdout, sequence: u64, size: usize) {
        #[derive(Serialize)]
        struct Fields {
            sequence: u64,
            text: String,
        }
        let line = stdout
            .line(&Fields {
                sequence,
                text: "x".repeat(size),
            })
            .unwrap();
        let chain = "c".to_string();
        stdout.push(line, Some(ChainPosition { chain, sequence }));
    }

    fn lines(written: &Mutex<Vec<u8>>) -> Vec<Value> {
        String::from_utf8(written.lock().unwrap().clone())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn lines_name_the_process_and_the_pod() {
        let (stdout, permit, written) = gated();
        drop(permit);
        push(&stdout, 1, 3);
        assert!(stdout.flush(Duration::from_secs(10)));
        assert_eq!(
            String::from_utf8(written.lock().unwrap().clone()).unwrap(),
            "{\"audit\":\"daemon\",\"pod\":\"pod-1\",\"sequence\":1,\"text\":\"xxx\"}\n"
        );
    }

    #[test]
    fn a_blocked_output_delays_nobody_and_tells_what_it_missed() {
        let (stdout, permit, written) = gated();
        let started = Instant::now();
        let size = 3000;
        let sent = 2 * (LIMIT / size) as u64;
        for sequence in 1..=sent {
            push(&stdout, sequence, size);
        }
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(!stdout.flush(Duration::from_millis(20)));
        let dropped = stdout.dropped();
        assert!(dropped > 0 && dropped < sent);

        drop(permit);
        assert!(stdout.flush(Duration::from_secs(10)));
        push(&stdout, sent + 1, 1);
        assert!(stdout.flush(Duration::from_secs(10)));

        let lines = lines(&written);
        let kept = sent - dropped;
        assert_eq!(lines.len() as u64, kept + 2);
        for (at, line) in lines[..kept as usize].iter().enumerate() {
            assert_eq!(line["sequence"], at as u64 + 1);
        }
        let notice: Dropped = serde_json::from_value(lines[kept as usize].clone()).unwrap();
        assert_eq!(
            notice,
            Dropped {
                dropped,
                dropped_total: dropped,
                chain: Some("c".to_string()),
                first_sequence: Some(kept + 1),
                last_sequence: Some(sent),
            }
        );
        assert_eq!(lines.last().unwrap()["sequence"], sent + 1);
    }

    #[test]
    fn a_failed_write_is_counted_and_told_in_its_place() {
        let (stdout, permit, written) = gated();
        for allowed in [true, false, true, true] {
            permit.send(allowed).unwrap();
        }
        for sequence in 1..=3 {
            push(&stdout, sequence, 1);
        }
        assert!(stdout.flush(Duration::from_secs(10)));
        let lines = lines(&written);
        assert_eq!(lines[0]["sequence"], 1);
        assert_eq!(
            (&lines[1]["dropped"], &lines[1]["first_sequence"]),
            (&1.into(), &2.into())
        );
        assert_eq!(lines[2]["sequence"], 3);
        assert_eq!(stdout.dropped(), 1);
    }

    #[test]
    fn a_torn_line_is_ended_before_the_next() {
        struct Torn(u8, Arc<Mutex<Vec<u8>>>);
        impl Write for Torn {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.0 = self.0.saturating_add(1);
                let taken = match self.0 {
                    1 => 5,
                    2 => return Err(ErrorKind::BrokenPipe.into()),
                    _ => data.len(),
                };
                self.1.lock().unwrap().extend_from_slice(&data[..taken]);
                Ok(taken)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let written = Arc::new(Mutex::new(Vec::new()));
        let output = Torn(0, written.clone());
        let stdout =
            AuditStdout::with_output("daemon", "pod-1".to_string(), output, LIMIT).unwrap();
        push(&stdout, 1, 1);
        assert!(stdout.flush(Duration::from_secs(10)));
        let text = String::from_utf8(written.lock().unwrap().clone()).unwrap();
        assert!(text.starts_with("{\"aud\n{\"audit\":\"daemon\""), "{text}");
    }

    #[test]
    fn the_escaped_length_is_what_json_writes() {
        let text = "a\"\\\n\r\t\u{8}\u{c}\u{1}\u{1f}\u{7f}é€😀/";
        for max in 0..60 {
            let start = escaped_prefix(text, max);
            let length = |text: &str| serde_json::to_string(text).unwrap().len() - 2;
            assert!(length(start) <= max);
            if let Some(next) = text[start.len()..].chars().next() {
                assert!(length(&format!("{start}{next}")) > max);
            }
        }
    }
}
