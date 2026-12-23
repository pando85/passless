//! Audit records as lines of standard output (`audit_stdout`), and the verification of those lines
//! once a log collector has them (`agent-admin audit verify-lines`).
//!
//! A line has everything that a record's hash covers, with the exact payload as a string, so it can
//! be verified without the audit files. A record that does not fit in one line is split in parts,
//! each with a piece of the payload. `chain` names the chain: the start of its first record's hash.

use super::audit::{DecodedFrame, compute_record_hash};

use passless_core::audit_stdout::{AuditStdout, Dropped, MAX_LINE, escaped_prefix};

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, BufRead};

use serde::{Deserialize, Serialize};
use serde_json::Value;

const CHAIN_ID_LEN: usize = 16;
const DAEMON_STOP: &str = "daemon.stop";
/// How every line of the daemon starts, wherever a collector puts it in a line of its own.
const DAEMON_LINE: &str = "{\"audit\":\"daemon\"";

/// The name of the chain that starts with the record of this hash.
pub fn chain_id(first_hash: &[u8; 32]) -> String {
    hex::encode(first_hash)[..CHAIN_ID_LEN].to_string()
}

#[derive(Clone, Serialize, Deserialize)]
struct RecordLine<'a> {
    chain: Cow<'a, str>,
    sequence: u64,
    wall_time_ms: u64,
    monotonic_ms: u64,
    previous_hash: String,
    hash: String,
    /// This part and how many there are, from 1; absent when the record is one line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    part: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parts: Option<u32>,
    payload: Cow<'a, str>,
}

/// `record` as one or more whole lines, none longer than [`MAX_LINE`].
pub(super) fn to_lines(
    stdout: &AuditStdout,
    chain: &str,
    record: &DecodedFrame,
) -> serde_json::Result<String> {
    // The payload is what `serde_json` wrote, so it is UTF-8.
    let payload = String::from_utf8_lossy(&record.payload);
    let mut line = RecordLine {
        chain: chain.into(),
        sequence: record.sequence,
        wall_time_ms: record.wall_time_ms,
        monotonic_ms: record.monotonic_ms,
        previous_hash: hex::encode(record.previous_hash),
        hash: hex::encode(record.current_hash),
        part: None,
        parts: None,
        payload: payload.as_ref().into(),
    };
    let whole = stdout.line(&line)?;
    if whole.len() <= MAX_LINE {
        return Ok(whole);
    }

    line.part = Some(u32::MAX);
    line.parts = Some(u32::MAX);
    line.payload = "".into();
    // Room for at least one character, whatever the rest of the line takes.
    let room = MAX_LINE.saturating_sub(stdout.line(&line)?.len()).max(6);
    let mut pieces = Vec::new();
    let mut rest = payload.as_ref();
    while !rest.is_empty() {
        let piece = escaped_prefix(rest, room);
        pieces.push(piece);
        rest = &rest[piece.len()..];
    }
    line.parts = Some(pieces.len() as u32);
    let mut lines = String::new();
    for (at, piece) in pieces.into_iter().enumerate() {
        line.part = Some(at as u32 + 1);
        line.payload = piece.into();
        lines.push_str(&stdout.line(&line)?);
    }
    Ok(lines)
}

/// Records that are not in the input, between two that are or where the daemon says so.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Gap {
    pub first_sequence: u64,
    pub last_sequence: u64,
    /// How many of them the daemon reported as dropped, because its output blocked or failed.
    pub reported_dropped: u64,
}

impl Gap {
    pub fn records(&self) -> u64 {
        self.last_sequence - self.first_sequence + 1
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChainReport {
    pub chain: String,
    pub pods: BTreeSet<String>,
    pub records: u64,
    /// More than 1: the input does not have the chain's start.
    pub first_sequence: u64,
    pub last_sequence: u64,
    pub last_wall_time_ms: u64,
    /// Whether the last record is the daemon's stop. If not, the daemon still runs, it was killed, or
    /// its last lines are missing.
    pub ends_with_stop: bool,
    /// Records whose content does not match their hash, that do not follow from the record before
    /// them, or that exist in two versions.
    pub altered: Vec<u64>,
    pub gaps: Vec<Gap>,
    /// What this means, in words.
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinesReport {
    /// No record is altered and no line damaged.
    pub integrity_ok: bool,
    /// No record is missing between the first and the last one of each chain.
    pub complete: bool,
    /// Lines of the daemon that cannot be read.
    pub damaged_lines: u64,
    pub chains: Vec<ChainReport>,
}

impl fmt::Display for LinesReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for chain in &self.chains {
            chain.fmt(f)?;
        }
        if self.damaged_lines > 0 {
            writeln!(
                f,
                "damaged lines: {}. They start like the daemon's but cannot be read, or two of them \
                 contradict each other.",
                self.damaged_lines
            )?;
        }
        writeln!(f, "integrity_ok: {}", self.integrity_ok)?;
        writeln!(f, "complete: {}", self.complete)
    }
}

impl fmt::Display for ChainReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pods: Vec<_> = self.pods.iter().map(String::as_str).collect();
        writeln!(f, "chain {} (pods: {})", self.chain, pods.join(", "))?;
        writeln!(
            f,
            "  records: {}, from sequence {} to {}",
            self.records, self.first_sequence, self.last_sequence
        )?;
        for note in &self.notes {
            writeln!(f, "  {note}")?;
        }
        Ok(())
    }
}

impl ChainReport {
    /// What the result means, for people.
    fn explain(&self) -> Vec<String> {
        let mut notes = Vec::new();
        if self.first_sequence > 1 {
            notes.push(format!(
                "start: records 1 to {} are not in the input. Normal if the collector no longer keeps \
                 them, or audit_stdout was turned on later.",
                self.first_sequence - 1
            ));
        }
        if !self.altered.is_empty() {
            notes.push(format!(
                "ALTERED: {:?}. These records do not match their hash, do not follow from the record \
                 before, or exist in two versions. A lost line does not cause this.",
                self.altered
            ));
        }
        for gap in &self.gaps {
            notes.push(format!(
                "MISSING: {} to {} ({} records, {} of them reported as dropped by the daemon). \
                 Anything else was lost on its way to the collector, or removed: the lines cannot tell. \
                 The pod's audit files have them.",
                gap.first_sequence,
                gap.last_sequence,
                gap.records(),
                gap.reported_dropped
            ));
        }
        notes.push(if self.ends_with_stop {
            "end: the daemon stopped after the last record.".to_string()
        } else {
            format!(
                "end: no stop of the daemon after sequence {}. It still runs, or it was killed, or its \
                 last lines are missing: the lines cannot tell. While the pod lives, `passless \
                 agent-admin audit status` shows the sequence it is at (entry_count).",
                self.last_sequence
            )
        });
        notes
    }
}

/// One version of a record: what its lines say about it.
struct Collected {
    line: RecordLine<'static>,
    pieces: BTreeMap<u32, String>,
}

impl Collected {
    /// The payload, once every part is there.
    fn payload(&self) -> Option<String> {
        let parts = self.line.parts.unwrap_or(1);
        (self.pieces.len() as u64 == u64::from(parts) && self.pieces.contains_key(&parts))
            .then(|| self.pieces.values().map(String::as_str).collect())
    }

    fn hash_matches(&self, payload: &str) -> bool {
        let mut previous = [0u8; 32];
        hex::decode_to_slice(&self.line.previous_hash, &mut previous).is_ok()
            && self.line.hash
                == hex::encode(compute_record_hash(
                    &previous,
                    self.line.sequence,
                    self.line.wall_time_ms,
                    self.line.monotonic_ms,
                    payload.as_bytes(),
                ))
    }
}

#[derive(Default)]
struct Chain {
    pods: BTreeSet<String>,
    /// By sequence and hash, so that a line collected twice counts once.
    records: BTreeMap<(u64, String), Collected>,
    /// First and last sequence of what the daemon reported as dropped.
    dropped: BTreeSet<(u64, u64)>,
}

/// The daemon's audit lines in what a collector has. Other lines are ignored, and so is what
/// `kubectl logs --timestamps`, a container runtime or Compose puts before each line.
#[derive(Default)]
pub struct CollectedLines {
    chains: BTreeMap<String, Chain>,
    damaged: u64,
}

impl CollectedLines {
    pub fn read(&mut self, mut input: impl BufRead) -> io::Result<()> {
        let mut line = Vec::new();
        while input.read_until(b'\n', &mut line)? > 0 {
            self.add(String::from_utf8_lossy(&line).trim());
            line.clear();
        }
        Ok(())
    }

    fn add(&mut self, text: &str) {
        let value = match serde_json::from_str::<Value>(text) {
            // The collector may have written the keys in another order.
            Ok(value) if value["audit"] == "daemon" => value,
            Ok(value) if value["audit"].is_string() => return,
            _ => {
                let Some(at) = text.find(DAEMON_LINE) else {
                    return;
                };
                let mut values = serde_json::Deserializer::from_str(&text[at..]).into_iter();
                match values.next() {
                    Some(Ok(value)) => value,
                    _ => {
                        self.damaged += 1;
                        return;
                    }
                }
            }
        };
        let pod = value["pod"].as_str().unwrap_or_default().to_string();
        if value.get("dropped").is_some() {
            match serde_json::from_value(value) {
                Ok(Dropped {
                    chain: Some(chain),
                    first_sequence: Some(first),
                    last_sequence: Some(last),
                    ..
                }) if first <= last => {
                    let chain = self.chains.entry(chain).or_default();
                    chain.pods.insert(pod);
                    chain.dropped.insert((first, last));
                }
                _ => self.damaged += 1,
            }
            return;
        }
        let Ok(mut line) = serde_json::from_value::<RecordLine<'static>>(value) else {
            self.damaged += 1;
            return;
        };
        let piece = std::mem::take(&mut line.payload).into_owned();
        let part = line.part.unwrap_or(1);
        let chain = self.chains.entry(line.chain.to_string()).or_default();
        chain.pods.insert(pod);
        let record = chain
            .records
            .entry((line.sequence, line.hash.clone()))
            .or_insert_with(|| Collected {
                line: line.clone(),
                pieces: BTreeMap::new(),
            });
        let same = record.line.parts == line.parts
            && record.line.previous_hash == line.previous_hash
            && record.line.wall_time_ms == line.wall_time_ms
            && record.line.monotonic_ms == line.monotonic_ms;
        // Two lines that claim to be the same one must say the same.
        if !same || *record.pieces.entry(part).or_insert_with(|| piece.clone()) != piece {
            self.damaged += 1;
        }
    }

    pub fn report(&self) -> LinesReport {
        let chains: Vec<_> = self
            .chains
            .iter()
            .filter_map(|(id, chain)| chain.report(id))
            .collect();
        LinesReport {
            integrity_ok: self.damaged == 0 && chains.iter().all(|chain| chain.altered.is_empty()),
            complete: chains.iter().all(|chain| chain.gaps.is_empty()),
            damaged_lines: self.damaged,
            chains,
        }
    }
}

impl Chain {
    /// `None` when there is nothing of this chain, not even a report of what was dropped.
    fn report(&self, id: &str) -> Option<ChainReport> {
        let mut altered = BTreeSet::new();
        let mut gaps = Vec::new();
        let mut first = None;
        let mut last: Option<(&Collected, String)> = None;
        let mut records = 0;
        for record in self.records.values() {
            // A record without all its parts is a missing one.
            let Some(payload) = record.payload() else {
                continue;
            };
            let sequence = record.line.sequence;
            records += 1;
            first.get_or_insert(sequence);
            let previous = last.as_ref().map(|(previous, _)| &previous.line);
            let follows = match previous {
                Some(previous) if previous.sequence == sequence => false,
                Some(previous) if sequence - previous.sequence > 1 => {
                    gaps.push(self.gap(previous.sequence + 1, sequence - 1));
                    true
                }
                Some(previous) => previous.hash == record.line.previous_hash,
                None if sequence == 1 => {
                    record.line.hash.starts_with(id)
                        && record.line.previous_hash.bytes().all(|digit| digit == b'0')
                }
                None => true,
            };
            if !follows || !record.hash_matches(&payload) {
                altered.insert(sequence);
            }
            last = Some((record, payload));
        }

        let end = last.as_ref().map(|(record, _)| record.line.sequence);
        let dropped = self.dropped.iter().map(|(_, dropped)| *dropped).max();
        let incomplete = self.records.keys().map(|(sequence, _)| *sequence).max();
        // After the last record, only what the daemon itself says can show that some are missing.
        if let Some(known) = dropped.max(incomplete)
            && end.is_none_or(|end| known > end)
        {
            let from = match end {
                Some(end) => end + 1,
                None => self
                    .dropped
                    .iter()
                    .map(|(first, _)| *first)
                    .chain(self.records.keys().map(|(sequence, _)| *sequence))
                    .min()?,
            };
            gaps.push(self.gap(from, known));
        }
        if records == 0 && gaps.is_empty() {
            return None;
        }

        let mut report = ChainReport {
            chain: id.to_string(),
            pods: self.pods.clone(),
            records,
            first_sequence: first.unwrap_or(0),
            last_sequence: end.unwrap_or(0),
            last_wall_time_ms: last
                .as_ref()
                .map_or(0, |(record, _)| record.line.wall_time_ms),
            ends_with_stop: last.is_some_and(|(_, payload)| {
                serde_json::from_str::<Value>(&payload)
                    .is_ok_and(|event| event["kind"] == DAEMON_STOP)
            }),
            altered: altered.into_iter().collect(),
            gaps,
            notes: Vec::new(),
        };
        report.notes = report.explain();
        Some(report)
    }

    fn gap(&self, first: u64, last: u64) -> Gap {
        let mut reported_dropped = 0;
        let mut from = first;
        for (dropped_first, dropped_last) in &self.dropped {
            let start = from.max(*dropped_first);
            let end = last.min(*dropped_last);
            if start <= end {
                reported_dropped += end - start + 1;
                from = end + 1;
            }
        }
        Gap {
            first_sequence: first,
            last_sequence: last,
            reported_dropped,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::agent::audit::AuditGate;
    use crate::agent::audit::test_support::read_audit_events;
    use crate::agent::audit_events::{
        AuditEvent, BackendKind, DaemonStartBuilder, DaemonStopBuilder, StopReason,
    };

    use std::io::Write;
    use std::path::Path;
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use passless_core::audit_stdout::MAX_QUEUED_BYTES;
    use tempfile::TempDir;

    #[derive(Clone, Default)]
    struct Output(Arc<Mutex<Vec<u8>>>);

    impl Output {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    impl Write for Output {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().write(data)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn event() -> AuditEvent {
        DaemonStartBuilder::new(7, BackendKind::Local).build()
    }

    fn stop() -> AuditEvent {
        DaemonStopBuilder::new(StopReason::GracefulShutdown, 0).build()
    }

    fn gate(dir: &Path, pod: &str, output: impl Write + Send + 'static) -> AuditGate {
        let stdout = AuditStdout::with_output("daemon", pod.to_string(), output, 20_000).unwrap();
        AuditGate::open_with_stdout(dir, Some(stdout)).unwrap()
    }

    /// What a daemon that writes `records` start records and stops leaves on its standard output.
    fn run(dir: &Path, pod: &str, records: usize) -> String {
        let output = Output::default();
        let gate = gate(dir, pod, output.clone());
        for _ in 0..records {
            gate.record(event()).unwrap();
        }
        gate.record(stop()).unwrap();
        gate.flush_stdout();
        output.text()
    }

    fn verify(text: &str) -> LinesReport {
        let mut lines = CollectedLines::default();
        lines.read(text.as_bytes()).unwrap();
        lines.report()
    }

    fn without(text: &str, dropped: &[usize]) -> String {
        text.lines()
            .enumerate()
            .filter(|(at, _)| !dropped.contains(&(at + 1)))
            .map(|(_, line)| format!("{line}\n"))
            .collect()
    }

    #[test]
    fn lines_have_the_records_of_the_file_and_verify() {
        let dir = TempDir::new().unwrap();
        let audit = dir.path().join("audit");
        let text = run(&audit, "pod-1", 3);
        let payloads: Vec<Value> = text
            .lines()
            .map(|line| {
                let line: Value = serde_json::from_str(line).unwrap();
                assert_eq!(
                    (&line["audit"], &line["pod"]),
                    (&"daemon".into(), &"pod-1".into())
                );
                serde_json::from_str(line["payload"].as_str().unwrap()).unwrap()
            })
            .collect();
        assert_eq!(payloads, read_audit_events(&audit));

        let report = verify(&text);
        assert!(report.integrity_ok && report.complete);
        let chain = &report.chains[0];
        assert_eq!(
            (chain.records, chain.first_sequence, chain.last_sequence),
            (4, 1, 4)
        );
        assert!(chain.ends_with_stop);
    }

    #[test]
    fn a_chain_goes_on_in_the_next_pod_and_two_chains_stay_apart() {
        let dir = TempDir::new().unwrap();
        let first = run(&dir.path().join("a"), "pod-1", 2);
        let second = run(&dir.path().join("a"), "pod-2", 2);
        let other = run(&dir.path().join("b"), "pod-1", 1);
        // Out of order, twice, and among other lines.
        let report = verify(&format!(
            "{second}{other}starting\n{first}{{\"audit\":\"gateway\",\"pod\":\"pod-1\"}}\n{first}"
        ));
        assert!(report.integrity_ok && report.complete, "{report}");
        let mut chains: Vec<_> = report
            .chains
            .iter()
            .map(|chain| (chain.records, chain.pods.len()))
            .collect();
        chains.sort_unstable();
        assert_eq!(chains, [(2, 1), (6, 2)]);
    }

    #[test]
    fn collectors_may_add_a_prefix_or_reorder_the_keys() {
        let dir = TempDir::new().unwrap();
        let text = run(&dir.path().join("a"), "pod-1", 2);
        let collected: String = text
            .lines()
            .enumerate()
            .map(|(at, line)| match at {
                0 => format!("raa-1  | {line}\n"),
                1 => format!("2026-12-23T10:00:00.123456789Z stdout F {line}\n"),
                _ => {
                    let value: Value = serde_json::from_str(line).unwrap();
                    let keys = value.as_object().unwrap();
                    let keys: Vec<_> = keys
                        .iter()
                        .rev()
                        .map(|(key, value)| format!("\"{key}\": {value}"))
                        .collect();
                    format!("{{{}}}\n", keys.join(", "))
                }
            })
            .collect();
        let report = verify(&collected);
        assert!(report.integrity_ok && report.complete, "{report}");
        assert_eq!(report.chains[0].records, 3);
    }

    #[test]
    fn a_gap_is_missing_not_altered() {
        let dir = TempDir::new().unwrap();
        let text = run(&dir.path().join("a"), "pod-1", 9);
        let report = verify(&without(&text, &[1, 2, 5, 6, 10]));
        assert!(report.integrity_ok && !report.complete);
        let chain = &report.chains[0];
        assert_eq!(
            chain.gaps,
            [Gap {
                first_sequence: 5,
                last_sequence: 6,
                reported_dropped: 0
            }]
        );
        assert_eq!((chain.first_sequence, chain.last_sequence), (3, 9));
        assert!(!chain.ends_with_stop);
        let text = report.to_string();
        assert!(
            text.contains("records 1 to 2 are not in the input"),
            "{text}"
        );
        assert!(
            text.contains("MISSING: 5 to 6 (2 records, 0 of them"),
            "{text}"
        );
        assert!(
            text.contains("no stop of the daemon after sequence 9"),
            "{text}"
        );
    }

    #[test]
    fn altered_records_are_found() {
        let dir = TempDir::new().unwrap();
        let text = run(&dir.path().join("a"), "pod-1", 4);
        let altered = |sequence: u64, change: &dyn Fn(&mut Value)| -> Vec<u64> {
            let text: String = text
                .lines()
                .map(|line| {
                    let mut line: Value = serde_json::from_str(line).unwrap();
                    if line["sequence"] == sequence {
                        change(&mut line);
                    }
                    format!("{line}\n")
                })
                .collect();
            let report = verify(&text);
            assert_eq!(report.integrity_ok, report.chains[0].altered.is_empty());
            report.chains[0].altered.clone()
        };
        let payload = |line: &mut Value| {
            let text = line["payload"]
                .as_str()
                .unwrap()
                .replace("\"pid\":7", "\"pid\":8");
            assert!(text.contains("\"pid\":8"));
            line["payload"] = text.into();
        };
        assert_eq!(altered(3, &|_| {}), [0u64; 0]);
        assert_eq!(altered(3, &payload), [3]);
        assert_eq!(altered(3, &|line| line["wall_time_ms"] = 1.into()), [3]);
        assert_eq!(
            altered(3, &|line| line["monotonic_ms"] = 999_999.into()),
            [3]
        );
        // With a hash that fits the new content, the next record no longer follows.
        let rehashed = |line: &mut Value| {
            payload(line);
            let mut previous = [0u8; 32];
            hex::decode_to_slice(line["previous_hash"].as_str().unwrap(), &mut previous).unwrap();
            line["hash"] = hex::encode(compute_record_hash(
                &previous,
                line["sequence"].as_u64().unwrap(),
                line["wall_time_ms"].as_u64().unwrap(),
                line["monotonic_ms"].as_u64().unwrap(),
                line["payload"].as_str().unwrap().as_bytes(),
            ))
            .into();
        };
        assert_eq!(altered(3, &rehashed), [4]);
        // The first record's hash is the chain's name.
        assert_eq!(altered(1, &rehashed), [1, 2]);
    }

    #[test]
    fn a_line_that_cannot_be_read_is_damaged() {
        let dir = TempDir::new().unwrap();
        let text = run(&dir.path().join("a"), "pod-1", 2);
        let report = verify(&format!("{text}{}", &text[..200]));
        assert_eq!(report.damaged_lines, 1);
        assert!(!report.integrity_ok);
    }

    /// Records longer than a pipe keeps in one piece are split, and none of the text is lost.
    #[test]
    fn long_records_are_split_into_lines_that_a_pipe_keeps_whole() {
        let output = Output::default();
        let stdout =
            AuditStdout::with_output("daemon", "p".repeat(253), output.clone(), MAX_QUEUED_BYTES)
                .unwrap();
        let mut previous_hash = [0u8; 32];
        let mut chain = String::new();
        let mut sequence = 0;
        for size in [
            0, 1, 1000, 1500, 1600, 3000, 3200, 3300, 3400, 4096, 20_000, 60_000,
        ] {
            for text in ["x", "\"\\é", "😀\u{1}"] {
                let text: String = text.chars().cycle().take(size).collect();
                let payload = serde_json::to_vec(&serde_json::json!({ "text": text })).unwrap();
                sequence += 1;
                let current_hash = compute_record_hash(&previous_hash, sequence, 5, 6, &payload);
                if sequence == 1 {
                    chain = chain_id(&current_hash);
                }
                let record = DecodedFrame {
                    sequence,
                    wall_time_ms: 5,
                    monotonic_ms: 6,
                    payload,
                    previous_hash,
                    current_hash,
                };
                let lines = to_lines(&stdout, &chain, &record).unwrap();
                assert!(
                    lines
                        .split_inclusive('\n')
                        .all(|line| line.len() <= MAX_LINE)
                );
                stdout.push(lines, None);
                previous_hash = current_hash;
            }
        }
        assert!(stdout.flush(Duration::from_secs(10)));
        let text = output.text();
        assert!(text.lines().count() > 100);
        let report = verify(&text);
        assert!(report.integrity_ok && report.complete, "{report}");
        assert_eq!(report.chains[0].records, sequence);

        // The last record without its last part is missing, not altered.
        let last = text.lines().count();
        let report = verify(&without(&text, &[last]));
        assert!(report.integrity_ok && !report.complete);
        assert_eq!(report.chains[0].gaps[0].first_sequence, sequence);
    }

    struct Blocked(Receiver<()>, Output);

    impl Write for Blocked {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            // Until the sender is gone.
            let _ = self.0.recv();
            self.1.write(data)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A blocked output delays no record, and once it goes on, the gap in the lines is explained.
    #[test]
    fn a_blocked_output_delays_no_record_and_the_gap_is_explained() {
        let dir = TempDir::new().unwrap();
        let (release, blocked): (Sender<()>, _) = channel();
        let output = Output::default();
        let gate = gate(
            &dir.path().join("audit"),
            "pod-1",
            Blocked(blocked, output.clone()),
        );
        let started = Instant::now();
        while gate.stdout_dropped() < Some(3) {
            gate.record(event()).unwrap();
            assert!(started.elapsed() < Duration::from_secs(60));
        }
        let dropped = gate.stdout_dropped().unwrap();
        let records = gate.current_sequence();
        assert_eq!(
            gate.verify_all().unwrap(),
            records,
            "the file has every record"
        );

        drop(release);
        while !output.text().contains("\"dropped\"") {
            std::thread::sleep(Duration::from_millis(5));
            assert!(started.elapsed() < Duration::from_secs(60));
        }
        let tail = verify(&output.text());
        gate.record(stop()).unwrap();
        gate.flush_stdout();
        let whole = verify(&output.text());
        for report in [tail, whole] {
            assert!(report.integrity_ok && !report.complete);
            assert_eq!(
                report.chains[0].gaps,
                [Gap {
                    first_sequence: records - dropped + 1,
                    last_sequence: records,
                    reported_dropped: dropped,
                }]
            );
        }
    }

    #[test]
    fn a_record_that_the_file_refused_is_not_on_the_output() {
        use crate::agent::audit::{FailAt, FaultPoint};

        let dir = TempDir::new().unwrap();
        let output = Output::default();
        let stdout =
            AuditStdout::with_output("daemon", "pod-1".to_string(), output.clone(), 20_000)
                .unwrap();
        let fault = Box::new(FailAt(FaultPoint::FsyncRecord));
        let gate = AuditGate::open_with_stdout_and_faults(dir.path().join("audit"), stdout, fault)
            .unwrap();
        assert!(gate.record(event()).is_err());
        gate.flush_stdout();
        assert_eq!(output.text(), "");
    }
}
