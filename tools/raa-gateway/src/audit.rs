//! Audit log: one JSON object per line. Records who (token ID), which session, what (method and
//! tool) and the outcome. Never the token, tool arguments or results. On request each line goes to
//! standard output too, for a log collector ([`AuditStdout`]).

use crate::audit_share::{self, AuditShare, Kind};
use crate::logfile::{self, LogFile};
use crate::metrics::Metrics;
use crate::refusals::{Key, Refusals, Suppressed, WINDOW};

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use passless_core::audit_stdout::{AuditStdout, FLUSH_TIMEOUT, MAX_LINE, escaped_prefix};
use serde::{Deserialize, Serialize};

/// Longest text of a client in a line on standard output that would be too long otherwise.
const MAX_STDOUT_TEXT: usize = 400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    SessionStart,
    SessionEnd,
    Request,
    Refusal,
    AuthFailure,
    /// A user's own passless asked for something at `/sync/v1`.
    Sync,
    /// A client was told to wait (HTTP 429) after repeated authentication failures.
    AuthBackoff,
    /// The oldest file of this log is deleted, because newer lines need the space.
    AuditDeleted,
}

#[derive(Debug, Clone, Serialize)]
pub struct Record<'a> {
    pub time: String,
    pub event: Event,
    pub token_id: Option<&'a str>,
    pub session_id: Option<&'a str>,
    pub method: Option<&'a str>,
    pub tool: Option<&'a str>,
    pub outcome: &'a str,
    #[serde(flatten)]
    pub extra: Extra<'a>,
}

/// Fields only some events carry; absent ones are omitted.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Extra<'a> {
    /// The client address the back-off is keyed on (authentication events).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<&'a str>,
    /// The browser MCP server of the session (session start).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<&'a str>,
    /// Seconds the client must wait (back-off).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
    /// This many events like this one were not written (see [`crate::refusals`] and [`crate::audit_share`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppressed: Option<u64>,
    /// What the deleted file had.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted: Option<&'a Deleted>,
}

/// The lines of a file that is deleted: from when, and whose.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Deleted {
    /// `None`: it could not be read.
    lines: Option<u64>,
    first_time: String,
    last_time: String,
    /// The users or tokens with the most lines, at most [`Self::MAX_USERS`].
    users: Vec<UserLines>,
    /// Lines of others, or of nobody.
    other_lines: u64,
    /// Only in the file: standard output has had the records themselves.
    #[serde(skip_serializing_if = "Option::is_none")]
    in_all: Option<DeletedInAll>,
}

/// Everything that was deleted so far. Each record takes it over from the one before, which is itself
/// deleted later.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct DeletedInAll {
    /// When a file was deleted first.
    since: String,
    lines: u64,
    /// At most [`Self::MAX_USERS`]. Who is listed once stays, so that no later flood removes them.
    users: Vec<UserLines>,
    other_lines: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct UserLines {
    token_id: String,
    lines: u64,
}

impl Deleted {
    /// So few that the record fits in one line of standard output.
    const MAX_USERS: usize = 10;

    /// The lines of `file`, added to what was deleted `before`.
    fn read(file: impl BufRead, mut before: DeletedInAll) -> std::io::Result<Self> {
        #[derive(Deserialize)]
        struct Line {
            time: String,
            token_id: Option<String>,
        }

        let mut deleted = Self::default();
        let mut lines = 0;
        let mut users: BTreeMap<String, u64> = BTreeMap::new();
        for line in file.split(b'\n') {
            lines += 1;
            let Ok(line) = serde_json::from_slice::<Line>(&line?) else {
                continue;
            };
            if deleted.first_time.is_empty() {
                deleted.first_time.clone_from(&line.time);
            }
            deleted.last_time = line.time;
            if let Some(user) = line.token_id {
                *users.entry(user).or_default() += 1;
            }
        }
        let mut users: Vec<UserLines> = users
            .into_iter()
            .map(|(token_id, lines)| UserLines { token_id, lines })
            .collect();
        users.sort_by_key(|user| std::cmp::Reverse(user.lines));
        before.add(lines, &users);
        users.truncate(Self::MAX_USERS);
        deleted.other_lines = lines - users.iter().map(|user| user.lines).sum::<u64>();
        deleted.lines = Some(lines);
        deleted.users = users;
        deleted.in_all = Some(before);
        Ok(deleted)
    }
}

impl DeletedInAll {
    const MAX_USERS: usize = 100;
    /// A line about a deletion is among the last ones of the file that was rotated then or, if the disk
    /// was full, among the first ones of the next file. With this much of both it is there, although
    /// other processes may have written a little too.
    const PART: u64 = 256 * 1024;

    fn add(&mut self, lines: u64, users: &[UserLines]) {
        self.lines += lines;
        for user in users {
            let known = self.users.iter().position(|u| u.token_id == user.token_id);
            match known {
                Some(at) => self.users[at].lines += user.lines,
                None if self.users.len() < Self::MAX_USERS => self.users.push(user.clone()),
                None => {}
            }
        }
        self.users.sort_by_key(|user| std::cmp::Reverse(user.lines));
        self.other_lines = self.lines - self.users.iter().map(|user| user.lines).sum::<u64>();
    }

    /// What the newest line about a deletion says, or that this is the first one.
    fn before(log: impl Iterator<Item = PathBuf>) -> Self {
        #[derive(Deserialize)]
        struct Line {
            deleted: Before,
        }
        #[derive(Deserialize)]
        struct Before {
            in_all: DeletedInAll,
        }

        let newest = |path: PathBuf| {
            let mut file = File::open(path).ok()?;
            let size = file.metadata().ok()?.len();
            [size.saturating_sub(Self::PART), 0]
                .into_iter()
                .find_map(|start| {
                    file.seek(SeekFrom::Start(start)).ok()?;
                    let mut part = Vec::new();
                    Read::by_ref(&mut file)
                        .take(Self::PART)
                        .read_to_end(&mut part)
                        .ok()?;
                    part.rsplit(|byte| *byte == b'\n')
                        .find_map(|line| serde_json::from_slice::<Line>(line).ok())
                })
        };
        log.filter(|path| path.is_file())
            .find_map(newest)
            .map_or_else(
                || Self {
                    since: rfc3339(SystemTime::now()),
                    ..Self::default()
                },
                |line| line.deleted.in_all,
            )
    }
}

enum Sink {
    Stderr,
    File(LogFile),
}

pub struct Audit {
    sink: Mutex<Sink>,
    refusals: Mutex<Refusals>,
    /// Only of the file.
    share: Option<Mutex<AuditShare>>,
    stdout: Option<AuditStdout>,
    metrics: Metrics,
}

impl Audit {
    pub fn stderr() -> Self {
        Self {
            sink: Mutex::new(Sink::Stderr),
            refusals: Mutex::new(Refusals::new(WINDOW)),
            share: None,
            stdout: None,
            metrics: Metrics::default(),
        }
    }

    /// Append to `path`, created with mode 0600 if missing.
    pub fn file(path: &Path) -> std::io::Result<Self> {
        Ok(Self {
            sink: Mutex::new(Sink::File(LogFile::open(path, 0)?)),
            refusals: Mutex::new(Refusals::new(WINDOW)),
            share: None,
            stdout: None,
            metrics: Metrics::default(),
        })
    }

    /// Count refusals over `window` instead of [`WINDOW`].
    pub fn with_window(mut self, window: Duration) -> Self {
        self.refusals = Mutex::new(Refusals::new(window));
        self
    }

    /// Rotate the file before it gets larger than this; 0: never ([`LogFile`]).
    pub fn with_max_bytes(self, max_bytes: u64) -> Self {
        if let Sink::File(file) = &mut *self.sink.lock().unwrap_or_else(|e| e.into_inner()) {
            file.set_max_bytes(max_bytes);
        }
        self
    }

    /// Write only so many bytes a day into the file about the requests of each user, and count the others; 0: write all.
    pub fn with_share(self, bytes_a_day: u64) -> Self {
        self.with_share_and_window(bytes_a_day, audit_share::WINDOW)
    }

    fn with_share_and_window(mut self, bytes_a_day: u64, window: Duration) -> Self {
        let sink = self.sink.get_mut().unwrap_or_else(|e| e.into_inner());
        if matches!(sink, Sink::File(_)) {
            self.share = AuditShare::new(bytes_a_day, window).map(Mutex::new);
        }
        self
    }

    /// Write each record to `stdout` too.
    pub fn with_stdout(mut self, stdout: AuditStdout) -> Self {
        self.stdout = Some(stdout);
        self
    }

    /// Records that standard output did not get; `None` when they are not written there.
    pub fn stdout_dropped(&self) -> Option<u64> {
        self.stdout.as_ref().map(AuditStdout::dropped)
    }

    pub fn metrics(&self) -> &Metrics {
        &self.metrics
    }

    pub fn log(
        &self,
        event: Event,
        token_id: Option<&str>,
        session_id: Option<&str>,
        method: Option<&str>,
        tool: Option<&str>,
        outcome: &'static str,
    ) -> bool {
        self.log_with(
            event,
            token_id,
            session_id,
            method,
            tool,
            outcome,
            Extra::default(),
        )
    }

    /// Returns whether the event was written: refusals beyond a limit are only counted, and so are requests in the
    /// file, but not on standard output. The metrics have them all, and `outcome` as a label: hence `'static`.
    #[allow(clippy::too_many_arguments)]
    pub fn log_with(
        &self,
        event: Event,
        token_id: Option<&str>,
        session_id: Option<&str>,
        method: Option<&str>,
        tool: Option<&str>,
        outcome: &'static str,
        extra: Extra<'_>,
    ) -> bool {
        self.metrics.event(event, outcome);
        if matches!(
            event,
            Event::Refusal | Event::AuthFailure | Event::AuthBackoff
        ) {
            let now = Instant::now();
            let key = Key {
                event,
                outcome: outcome.to_string(),
                client: extra.client.map(str::to_string),
                token_id: token_id.map(str::to_string),
                session_id: session_id.map(str::to_string),
            };
            let (due, admitted) = {
                let mut refusals = self.lock_refusals();
                (refusals.take_due(now), refusals.admit(key, tool, now))
            };
            self.write_suppressed(due);
            if !admitted {
                return false;
            }
        }
        let record = Record {
            time: rfc3339(SystemTime::now()),
            event,
            token_id,
            session_id,
            method,
            tool,
            outcome,
            extra,
        };
        let line = file_line(&record);
        let kind = || Kind {
            event,
            outcome,
            session_id: session_id.map(str::to_string),
            method: method.map(str::to_string),
            tool: tool.map(str::to_string),
        };
        let admitted = match (event, token_id, &self.share) {
            (Event::Request | Event::Sync, Some(user), Some(share)) => {
                let mut share = share.lock().unwrap_or_else(|e| e.into_inner());
                share.admit(user, kind(), line.len(), Instant::now())
            }
            _ => true,
        };
        if admitted {
            self.append(&line);
        }
        self.write_stdout(&record);
        admitted
    }

    /// Write the counts of refusals and requests whose window ended.
    pub fn flush_due(&self) {
        let now = Instant::now();
        let due = self.lock_refusals().take_due(now);
        self.write_suppressed(due);
        self.write_counted(|share| share.take_due(now));
    }

    /// Write every pending count of refusals and requests.
    pub fn flush(&self) {
        let pending = self.lock_refusals().take();
        self.write_suppressed(pending);
        self.write_counted(AuditShare::take);
    }

    /// Only into the file: standard output has had the requests themselves.
    fn write_counted(&self, take: impl FnOnce(&mut AuditShare) -> Vec<audit_share::Counted>) {
        let Some(share) = &self.share else {
            return;
        };
        let counted = take(&mut share.lock().unwrap_or_else(|e| e.into_inner()));
        for audit_share::Counted {
            token_id,
            kind,
            count,
        } in counted
        {
            self.append(&file_line(&Record {
                time: rfc3339(SystemTime::now()),
                event: kind.event,
                token_id: Some(&token_id),
                session_id: kind.session_id.as_deref(),
                method: kind.method.as_deref(),
                tool: kind.tool.as_deref(),
                outcome: kind.outcome,
                extra: Extra {
                    suppressed: Some(count),
                    ..Extra::default()
                },
            }));
        }
    }

    /// The last call, before the process ends: [`Self::flush`], and give standard output a moment to
    /// take the last lines.
    pub fn finish(&self) {
        self.flush();
        if let Some(stdout) = &self.stdout {
            stdout.flush(FLUSH_TIMEOUT);
        }
    }

    fn lock_refusals(&self) -> std::sync::MutexGuard<'_, Refusals> {
        self.refusals.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn write_suppressed(&self, suppressed: Vec<Suppressed>) {
        for Suppressed { key, count } in suppressed {
            self.write(&Record {
                time: rfc3339(SystemTime::now()),
                event: key.event,
                token_id: key.token_id.as_deref(),
                session_id: key.session_id.as_deref(),
                method: None,
                tool: None,
                outcome: &key.outcome,
                extra: Extra {
                    client: key.client.as_deref(),
                    suppressed: Some(count),
                    ..Extra::default()
                },
            });
        }
    }

    fn write(&self, record: &Record<'_>) {
        self.append(&file_line(record));
        self.write_stdout(record);
    }

    fn append(&self, line: &[u8]) {
        let mut sink = self.sink.lock().unwrap_or_else(|e| e.into_inner());
        let result = match &mut *sink {
            Sink::Stderr => std::io::stderr().write_all(line),
            Sink::File(file) => {
                let path = file.path().to_path_buf();
                file.append(line, &mut |oldest| self.farewell(&path, oldest))
            }
        };
        if let Err(e) = result {
            log::error!("cannot write the audit log: {e}");
            self.metrics.audit_failed();
        }
    }

    fn write_stdout(&self, record: &Record<'_>) {
        if let Some(stdout) = &self.stdout {
            match stdout_line(stdout, record) {
                Ok(line) => stdout.push(line, None),
                Err(e) => log::error!("an audit record as a line: {e}"),
            }
        }
    }

    /// The line about the file that is deleted next, the oldest of the log at `path`. Reads the whole file:
    /// a fraction of a second for 50 MiB, while other lines wait.
    fn farewell(&self, path: &Path, oldest: &Path) -> Vec<u8> {
        let before = DeletedInAll::before(logfile::files(path));
        let deleted = File::open(oldest)
            .and_then(|file| Deleted::read(BufReader::new(file), before.clone()))
            .unwrap_or_else(|e| {
                log::error!("cannot read {}, which is deleted: {e}", oldest.display());
                Deleted {
                    in_all: Some(before),
                    ..Deleted::default()
                }
            });
        // A file that could not be read had one at least.
        self.metrics.audit_deleted(deleted.lines.unwrap_or(1));
        let line = |deleted| Record {
            time: rfc3339(SystemTime::now()),
            event: Event::AuditDeleted,
            token_id: None,
            session_id: None,
            method: None,
            tool: None,
            outcome: "size_limit",
            extra: Extra {
                deleted: Some(deleted),
                ..Extra::default()
            },
        };
        let short = Deleted {
            in_all: None,
            ..deleted.clone()
        };
        self.write_stdout(&line(&short));
        file_line(&line(&deleted))
    }
}

/// `record` as a line of the file.
fn file_line(record: &Record<'_>) -> Vec<u8> {
    let mut line = serde_json::to_vec(record).unwrap_or_default();
    line.push(b'\n');
    line
}

/// `record` as a line of at most [`MAX_LINE`] bytes. What makes one longer is a name that the client
/// chose, such as a tool's: it is cut and the line says so. The audit log has all of it.
fn stdout_line(stdout: &AuditStdout, record: &Record<'_>) -> serde_json::Result<String> {
    #[derive(Serialize)]
    struct Cut<'a> {
        #[serde(flatten)]
        record: Record<'a>,
        truncated: bool,
    }

    let line = stdout.line(record)?;
    if line.len() <= MAX_LINE {
        return Ok(line);
    }
    let cut = |text| escaped_prefix(text, MAX_STDOUT_TEXT);
    stdout.line(&Cut {
        record: Record {
            time: record.time.clone(),
            event: record.event,
            token_id: record.token_id.map(cut),
            session_id: record.session_id.map(cut),
            method: record.method.map(cut),
            tool: record.tool.map(cut),
            outcome: cut(record.outcome),
            extra: Extra {
                client: record.extra.client.map(cut),
                server: record.extra.server.map(cut),
                ..record.extra.clone()
            },
        },
        truncated: true,
    })
}

/// RFC 3339 UTC time with millisecond precision, e.g. `2026-12-09T10:11:12.345Z`.
pub fn rfc3339(time: SystemTime) -> String {
    let since = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = since.as_secs();
    let (year, month, day) = civil_from_days((secs / 86_400) as i64);
    let rem = secs % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        since.subsec_millis()
    )
}

/// RFC 3339 UTC time in whole seconds, for token creation times.
pub fn rfc3339_seconds(time: SystemTime) -> String {
    let full = rfc3339(time);
    format!("{}Z", &full[..19])
}

/// Days since 1970-01-01 to a proleptic Gregorian date (H. Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::fs::MetadataExt;

    #[test]
    fn formats_rfc3339() {
        let at = |secs: u64, millis: u64| {
            rfc3339(SystemTime::UNIX_EPOCH + Duration::from_millis(secs * 1000 + millis))
        };
        assert_eq!(at(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(at(951_782_400, 5), "2000-02-29T00:00:00.005Z");
        assert_eq!(at(1_796_799_599, 999), "2026-12-09T06:59:59.999Z");
        assert_eq!(
            rfc3339_seconds(SystemTime::UNIX_EPOCH + Duration::from_secs(4_102_444_800)),
            "2100-01-01T00:00:00Z"
        );
    }

    #[test]
    fn writes_json_lines_to_a_private_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = Audit::file(&path).unwrap();
        audit.log(
            Event::Refusal,
            Some("agent"),
            Some("sid"),
            Some("tools/call"),
            Some("browser_evaluate"),
            "refused",
        );
        audit.log(Event::AuthFailure, None, None, None, None, "unauthorized");
        audit.log_with(
            Event::AuthBackoff,
            None,
            None,
            None,
            None,
            "too_many_failures",
            Extra {
                client: Some("192.0.2.7"),
                retry_after_secs: Some(4),
                ..Extra::default()
            },
        );
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].get("client").is_none());
        assert!(lines[0].get("retry_after_secs").is_none());
        assert_eq!(lines[2]["event"], "auth_backoff");
        assert_eq!(lines[2]["client"], "192.0.2.7");
        assert_eq!(lines[2]["retry_after_secs"], 4);
        assert_eq!(lines[0]["event"], "refusal");
        assert_eq!(lines[0]["token_id"], "agent");
        assert_eq!(lines[0]["tool"], "browser_evaluate");
        assert_eq!(lines[0]["outcome"], "refused");
        assert_eq!(lines[1]["event"], "auth_failure");
        assert!(lines[1]["token_id"].is_null());
        assert!(lines[1]["time"].as_str().unwrap().ends_with('Z'));
    }

    #[test]
    fn requests_over_the_share_are_only_counted_and_nothing_else_is() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let output = Output::default();
        let stdout =
            AuditStdout::with_output("gateway", "pod".to_string(), output.clone(), 1 << 20)
                .unwrap();
        let audit = Audit::file(&path)
            .unwrap()
            .with_share_and_window(1000, Duration::ZERO)
            .with_stdout(stdout);
        let log = |event, user, tool, outcome| {
            audit.log(
                event,
                Some(user),
                Some("s1"),
                Some("tools/call"),
                tool,
                outcome,
            )
        };
        let click = |user| log(Event::Request, user, Some("browser_click"), "ok");
        let written = (0..50).filter(|_| click("alice")).count();
        assert!((4..=7).contains(&written), "{written}");
        assert!(click("bob"), "a share each");
        assert!(!log(
            Event::Request,
            "alice",
            Some("browser_type"),
            "tool_error"
        ));
        assert!(!log(Event::Sync, "alice", None, "stored"));
        // Whoever has used up their share is still seen.
        for (event, outcome) in [
            (Event::SessionEnd, "access_changed"),
            (Event::SessionStart, "ok"),
            (Event::Refusal, "refused"),
            (Event::AuthFailure, "access_denied"),
        ] {
            assert!(log(event, "alice", None, outcome), "{outcome}");
        }
        audit.flush_due();
        audit.finish();

        let lines = |text: &str| -> Vec<serde_json::Value> {
            let lines = text.lines().map(serde_json::from_str);
            lines.collect::<Result<_, _>>().unwrap()
        };
        let file = lines(&std::fs::read_to_string(&path).unwrap());
        let mut counted: Vec<_> = file
            .iter()
            .filter(|line| line["suppressed"].is_u64())
            .collect();
        counted.sort_by_key(|line| line["suppressed"].as_u64());
        assert_eq!(counted.len(), 3, "{counted:?}");
        assert_eq!(counted[2]["suppressed"], 50 - written as u64);
        for (field, value) in [
            ("event", "request"),
            ("token_id", "alice"),
            ("session_id", "s1"),
            ("method", "tools/call"),
            ("tool", "browser_click"),
            ("outcome", "ok"),
        ] {
            assert_eq!(counted[2][field], value);
        }
        assert_eq!(file.len(), written + 1 + 4 + 3);
        // Every one of them, and no counts.
        let output = output.0.lock().unwrap().clone();
        let output = lines(std::str::from_utf8(&output).unwrap());
        assert_eq!(output.len(), 50 + 1 + 2 + 4);
        assert!(output.iter().all(|line| line.get("suppressed").is_none()));
    }

    #[derive(Clone, Default)]
    struct Output(std::sync::Arc<Mutex<Vec<u8>>>);

    impl Write for Output {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(data)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn standard_output_gets_every_record_when_the_file_is_rotated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let output = Output::default();
        let stdout =
            AuditStdout::with_output("gateway", "pod".to_string(), output.clone(), 1 << 20)
                .unwrap();
        let audit = Audit::file(&path)
            .unwrap()
            .with_max_bytes(1000)
            .with_stdout(stdout);
        for i in 0..100 {
            let tool = i.to_string();
            audit.log(Event::Request, None, None, None, Some(&tool), "ok");
        }
        audit.finish();
        let text = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let (deleted, others): (Vec<serde_json::Value>, Vec<serde_json::Value>) = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .partition(|line: &serde_json::Value| line["event"] == "audit_deleted");
        let tools: Vec<_> = others.iter().map(|line| line["tool"].clone()).collect();
        assert_eq!(
            tools,
            (0..100).map(|i| i.to_string()).collect::<Vec<String>>()
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 4);
        let file = std::fs::read_to_string(&path).unwrap();
        assert!(file.len() <= 1000 && file.contains("\"99\""), "{file}");

        // Whatever is not in the files any more, a line says so, on standard output and in the files.
        let kept: String = (0..=3)
            .map(|number| match number {
                0 => path.clone(),
                _ => dir.path().join(format!("audit.jsonl.{number}")),
            })
            .map(|path| std::fs::read_to_string(path).unwrap())
            .collect();
        let gone: u64 = deleted
            .iter()
            .map(|line| line["deleted"]["lines"].as_u64().unwrap())
            .sum();
        assert_eq!(
            gone,
            (others.len() + deleted.len() - kept.lines().count()) as u64
        );
        assert!(deleted.len() > 5);
        assert_eq!(kept.matches("audit_deleted").count(), 3);
        assert_eq!(deleted[0]["outcome"], "size_limit");
        assert!(deleted[0]["deleted"].get("in_all").is_none());
    }

    #[test]
    fn who_was_deleted_once_stays_in_the_newest_line_about_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = |user: &str| {
            // Each time as after a restart.
            let audit = Audit::file(&path).unwrap().with_max_bytes(1000);
            audit.log(Event::Request, Some(user), None, None, None, "ok");
        };
        log("victim");
        log("victim");
        for at in 0..400 {
            log(&format!("user{at}"));
        }
        let read = |path| std::fs::read_to_string(path).unwrap();
        let kept: Vec<String> = logfile::files(&path).map(read).collect();
        assert!(
            !kept[1..]
                .concat()
                .contains("\"token_id\":\"victim\",\"session_id")
        );
        let newest = kept[1].lines().last().unwrap();
        let newest: serde_json::Value = serde_json::from_str(newest).unwrap();
        assert_eq!(newest["event"], "audit_deleted");
        let all: DeletedInAll =
            serde_json::from_value(newest["deleted"]["in_all"].clone()).unwrap();
        assert_eq!(all.users[0].token_id, "victim");
        assert_eq!(all.users[0].lines, 2);
        assert_eq!(all.users.len(), DeletedInAll::MAX_USERS);
        let listed: u64 = all.users.iter().map(|user| user.lines).sum();
        assert_eq!(all.lines, listed + all.other_lines);
        let written = kept.concat();
        // All lines about users are there or counted, and so are those about deletions.
        let here = |of: &str| written.lines().filter(|line| line.contains(of)).count() as u64;
        assert!(all.lines >= 402 - here("\"request\""), "{all:?}");
        assert!(all.since.as_str() < newest["time"].as_str().unwrap());
    }

    /// After a full disk the line about a deletion is the first one of the next file.
    #[test]
    fn the_newest_totals_count_wherever_they_are() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let about = |lines: u64| {
            let all = DeletedInAll {
                lines,
                ..DeletedInAll::default()
            };
            serde_json::json!({ "deleted": { "in_all": all } }).to_string() + "\n"
        };
        let others = "{\"event\":\"request\"}\n".repeat(DeletedInAll::PART as usize / 10);
        let write = |number: &str, text: String| {
            std::fs::write(dir.path().join(format!("audit.jsonl{number}")), text).unwrap();
        };
        let lines = || DeletedInAll::before(logfile::files(&path)).lines;
        write(".2", others.clone() + &about(1));
        write(".1", others.clone());
        write("", others.clone());
        assert_eq!(lines(), 1);
        write(".1", about(2) + &others);
        assert_eq!(lines(), 2);
        write("", about(3) + &others);
        assert_eq!(lines(), 3);
        write("", about(3) + &others + &about(4));
        assert_eq!(lines(), 4);
    }

    #[test]
    fn a_file_that_cannot_be_read_is_not_said_to_be_empty() {
        let dir = tempfile::tempdir().unwrap();
        let audit = Audit::stderr();
        let missing = dir.path().join("audit.jsonl.3");
        let line = audit.farewell(&dir.path().join("audit.jsonl"), &missing);
        let line: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(line["deleted"]["lines"], serde_json::Value::Null);
        assert_eq!(line["deleted"]["in_all"]["lines"], 0);
    }

    #[test]
    fn a_deletion_names_who_wrote_the_most() {
        let line =
            |time: u32, user: &str| format!("{{\"time\":\"t{time}\",\"token_id\":{user}}}\n");
        let mut text = line(1, "null") + "torn\n";
        for user in 0..12 {
            text += &line(2, &format!("\"user{user:02}\""));
        }
        text += &line(3, "\"user11\"").repeat(3);
        text += &line(4, "\"user10\"");
        let deleted = Deleted::read(text.as_bytes(), DeletedInAll::default()).unwrap();
        assert_eq!(deleted.lines, Some(18));
        assert_eq!(
            (deleted.first_time.as_str(), deleted.last_time.as_str()),
            ("t1", "t4")
        );
        let users: Vec<_> = deleted
            .users
            .iter()
            .map(|user| (user.token_id.as_str(), user.lines))
            .collect();
        assert_eq!(users.len(), Deleted::MAX_USERS);
        assert_eq!(users[..3], [("user11", 4), ("user10", 2), ("user00", 1)]);
        assert_eq!(deleted.other_lines, 4);
    }

    #[test]
    fn standard_output_gets_the_same_records_in_lines_that_a_pipe_keeps_whole() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let output = Output::default();
        let stdout =
            AuditStdout::with_output("gateway", "p".repeat(253), output.clone(), MAX_LINE * 8)
                .unwrap();
        let audit = Audit::file(&path).unwrap().with_stdout(stdout);
        let long: &'static str = "\u{1}".repeat(9000).leak();
        let mut extra = Extra {
            client: Some(long),
            ..Extra::default()
        };
        audit.log(
            Event::Request,
            Some("laptop"),
            Some("sid"),
            Some("tools/call"),
            Some("t"),
            "ok",
        );
        extra.server = Some(long);
        let text = Some(long);
        audit.log_with(Event::Request, text, text, text, text, long, extra);
        audit.finish();
        assert_eq!(audit.stdout_dropped(), Some(0));

        let text = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert!(
            text.split_inclusive('\n')
                .all(|line| line.len() <= MAX_LINE)
        );
        let parse = |text: &str| -> Vec<serde_json::Value> {
            text.lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        };
        let lines = parse(&text);
        let mut first = lines[0].clone();
        let fields = first.as_object_mut().unwrap();
        assert_eq!(fields.remove("audit").unwrap(), "gateway");
        assert_eq!(fields.remove("pod").unwrap(), "p".repeat(253));
        let file = parse(&std::fs::read_to_string(&path).unwrap());
        assert_eq!(first, file[0]);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1]["truncated"], true);
        assert!(long.starts_with(lines[1]["tool"].as_str().unwrap()));
        assert_eq!(file[1]["tool"], long);
    }
}
