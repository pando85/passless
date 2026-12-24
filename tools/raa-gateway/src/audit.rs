//! Audit log: one JSON object per line. Records who (token ID), which session, what (method and
//! tool) and the outcome. Never the token, tool arguments or results. On request each line goes to
//! standard output too, for a log collector ([`AuditStdout`]).

use crate::logfile::LogFile;
use crate::metrics::Metrics;
use crate::refusals::{Key, Refusals, Suppressed, WINDOW};

use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use passless_core::audit_stdout::{AuditStdout, FLUSH_TIMEOUT, MAX_LINE, escaped_prefix};
use serde::Serialize;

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
    /// This many events like this one were not written (see [`crate::refusals`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppressed: Option<u64>,
}

enum Sink {
    Stderr,
    File(LogFile),
}

pub struct Audit {
    sink: Mutex<Sink>,
    refusals: Mutex<Refusals>,
    stdout: Option<AuditStdout>,
    metrics: Metrics,
}

impl Audit {
    pub fn stderr() -> Self {
        Self {
            sink: Mutex::new(Sink::Stderr),
            refusals: Mutex::new(Refusals::new(WINDOW)),
            stdout: None,
            metrics: Metrics::default(),
        }
    }

    /// Append to `path`, created with mode 0600 if missing.
    pub fn file(path: &Path) -> std::io::Result<Self> {
        Ok(Self {
            sink: Mutex::new(Sink::File(LogFile::open(path, 0)?)),
            refusals: Mutex::new(Refusals::new(WINDOW)),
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

    /// Returns whether the event was written: refusals beyond a limit are only counted. The metrics
    /// have them all, and `outcome` as a label: hence `'static`.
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
        self.write(&Record {
            time: rfc3339(SystemTime::now()),
            event,
            token_id,
            session_id,
            method,
            tool,
            outcome,
            extra,
        });
        true
    }

    /// Write the counts of refusals whose window ended.
    pub fn flush_due(&self) {
        let due = self.lock_refusals().take_due(Instant::now());
        self.write_suppressed(due);
    }

    /// Write every pending count of refusals.
    pub fn flush(&self) {
        let pending = self.lock_refusals().take();
        self.write_suppressed(pending);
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
        let Ok(mut line) = serde_json::to_vec(record) else {
            return;
        };
        line.push(b'\n');
        let mut sink = self.sink.lock().unwrap_or_else(|e| e.into_inner());
        let result = match &mut *sink {
            Sink::Stderr => std::io::stderr().write_all(&line),
            Sink::File(file) => file.append(&line),
        };
        if let Err(e) = result {
            log::error!("cannot write the audit log: {e}");
        }
        drop(sink);
        if let Some(stdout) = &self.stdout {
            match stdout_line(stdout, record) {
                Ok(line) => stdout.push(line, None),
                Err(e) => log::error!("an audit record as a line: {e}"),
            }
        }
    }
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
        let tools: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap()["tool"].clone())
            .collect();
        assert_eq!(
            tools,
            (0..100).map(|i| i.to_string()).collect::<Vec<String>>()
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 4);
        let file = std::fs::read_to_string(&path).unwrap();
        assert!(file.len() <= 1000 && file.contains("\"99\""), "{file}");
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
