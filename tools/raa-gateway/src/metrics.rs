//! Prometheus metrics, served on a port of their own ([`serve`]).
//!
//! They name no user, site, token or session: that is what the audit is for, and it keeps the number of
//! series bounded. The types see to it: a label value is a `&'static str`, a status code or, in the
//! numbers of the daemon, a variant of an enum. Nothing that a client or the configuration chose can
//! become one.

use crate::audit::{Audit, Event};
use crate::daemon::Daemon;
use crate::peer::forward::Forwards;
use crate::temp_files;

use passless_core::metrics::{
    AuditDeleteReason, Calls, CeremonyAction, DaemonMetrics, OperationResult, Quota,
    VaultOperation, VaultResult,
};

use std::collections::BTreeMap;
use std::fmt::{self, Display, Write};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use axum::Router;
use axum::http::{StatusCode, header};
use axum::routing::get;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";
/// Upper bounds in seconds: from a tool that only reads the page to one that waits for it. The last one
/// is beyond what most clients wait.
const BUCKETS: [f64; 10] = [0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0];

/// How the start of a session can fail.
const START_FAILURES: [&str; 6] = [
    "unlock_failed",
    "spawn_failed",
    "error",
    "timeout",
    "wrapper_exited",
    "response_too_large",
];

/// Counters with one label. Each [`Event`] of the audit has one.
struct Family {
    name: &'static str,
    label: &'static str,
    help: &'static str,
}

const SESSION_STARTS: Family = Family {
    name: "raa_gateway_session_starts_total",
    label: "outcome",
    help: "Sessions that clients asked for, by how their start ended.",
};
const SESSION_ENDS: Family = Family {
    name: "raa_gateway_session_ends_total",
    label: "reason",
    help: "Sessions that ended.",
};
const REQUESTS: Family = Family {
    name: "raa_gateway_requests_total",
    label: "outcome",
    help: "Requests that sessions answered, without those that start one.",
};
const SYNCS: Family = Family {
    name: "raa_gateway_sync_requests_total",
    label: "outcome",
    help: "Requests for the sync of passkeys, by the daemon's answer.",
};
const REFUSALS: Family = Family {
    name: "raa_gateway_refusals_total",
    label: "reason",
    help: "Requests of authenticated clients that the gateway refused.",
};
const AUTH_FAILURES: Family = Family {
    name: "raa_gateway_auth_failures_total",
    label: "reason",
    help: "Requests without a valid token.",
};
const AUTH_BACKOFFS: Family = Family {
    name: "raa_gateway_auth_backoffs_total",
    label: "outcome",
    help: "Waits after wrong tokens (blocked), and those in which the client came back (throttled).",
};
const FAMILIES: [Family; 7] = [
    SESSION_STARTS,
    SESSION_ENDS,
    REQUESTS,
    SYNCS,
    REFUSALS,
    AUTH_FAILURES,
    AUTH_BACKOFFS,
];

#[derive(Default)]
struct Histogram {
    /// How many took this long, per bucket and beyond the last one.
    counts: [u64; BUCKETS.len() + 1],
    sum: f64,
}

/// What the gateway counts since it started.
#[derive(Default)]
pub struct Metrics {
    sessions: AtomicUsize,
    draining_since: OnceLock<Instant>,
    /// Whether the config file is in force, and how many users and rules a refused one takes the access from. `None`:
    /// it is not followed.
    config: Mutex<Option<(bool, usize)>>,
    /// By family and label value.
    events: Mutex<BTreeMap<(&'static str, &'static str), u64>>,
    responses: Mutex<BTreeMap<u16, u64>>,
    durations: Mutex<BTreeMap<&'static str, Histogram>>,
    audit_deleted: AtomicU64,
    audit_failures: AtomicU64,
}

impl Metrics {
    pub fn session_opened(&self) {
        self.sessions.fetch_add(1, Ordering::Relaxed);
    }

    pub fn session_closed(&self) {
        self.sessions.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn drain_started(&self) {
        let _ = self.draining_since.set(Instant::now());
    }

    pub fn event(&self, event: Event, outcome: &'static str) {
        let family = match event {
            Event::SessionStart => SESSION_STARTS,
            Event::SessionEnd => SESSION_ENDS,
            Event::Request => REQUESTS,
            Event::Sync => SYNCS,
            Event::Refusal => REFUSALS,
            Event::AuthFailure => AUTH_FAILURES,
            Event::AuthBackoff => AUTH_BACKOFFS,
            // Not an event of a client.
            Event::AuditDeleted => return,
        };
        *lock(&self.events)
            .entry((family.name, outcome))
            .or_default() += 1;
    }

    pub fn audit_deleted(&self, records: u64) {
        self.audit_deleted.fetch_add(records, Ordering::Relaxed);
    }

    /// The config file is in force, or was refused, and `waiting` users and rules keep an access that it takes away.
    /// `None`: the file does not say who, so their number is as before.
    pub fn config(&self, applied: bool, waiting: Option<usize>) {
        let mut config = lock(&self.config);
        let before = config.map_or(0, |(_, waiting)| waiting);
        *config = Some((applied, waiting.unwrap_or(before)));
    }

    pub fn audit_failed(&self) {
        self.audit_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn response(&self, status: StatusCode) {
        *lock(&self.responses).entry(status.as_u16()).or_default() += 1;
    }

    /// A session's answer to `method`, from when the request had to wait for its turn.
    pub fn request_took(&self, method: &'static str, time: Duration) {
        let secs = time.as_secs_f64();
        let bucket = BUCKETS.partition_point(|bound| *bound < secs);
        let mut durations = lock(&self.durations);
        let histogram = durations.entry(method).or_default();
        histogram.counts[bucket] += 1;
        histogram.sum += secs;
    }

    fn render(&self, max_sessions: usize, audit_dropped: Option<u64>) -> String {
        let mut text = String::new();
        // Writing to a string does not fail.
        let _ = self.write(&mut text, max_sessions, audit_dropped);
        text
    }

    fn write(
        &self,
        out: &mut String,
        max_sessions: usize,
        audit_dropped: Option<u64>,
    ) -> fmt::Result {
        let name = "raa_gateway_sessions";
        describe(out, name, "gauge", "Live sessions.")?;
        sample(out, name, &[], self.sessions.load(Ordering::Relaxed))?;
        let name = "raa_gateway_sessions_limit";
        describe(out, name, "gauge", "Most live sessions, max_sessions.")?;
        sample(out, name, &[], max_sessions)?;

        if let Some(volume) = temp_files::volume() {
            let name = "raa_gateway_temp_volume_used_bytes";
            let help = "What is used of the volume with the temporary files of sessions.";
            describe(out, name, "gauge", help)?;
            sample(out, name, &[], volume.used)?;
            let name = "raa_gateway_temp_volume_size_bytes";
            let help = "The size of the volume with the temporary files of sessions.";
            describe(out, name, "gauge", help)?;
            sample(out, name, &[], volume.size)?;
        }

        let name = "raa_gateway_draining_seconds";
        let help = "How long the gateway has been draining; 0 if it is not.";
        describe(out, name, "gauge", help)?;
        let since = self.draining_since.get().map(Instant::elapsed);
        sample(out, name, &[], since.unwrap_or_default().as_secs_f64())?;

        if let Some((applied, waiting)) = *lock(&self.config) {
            let name = "raa_gateway_config_applied";
            let help = "Whether the changed config file is in force. 0: it was refused.";
            describe(out, name, "gauge", help)?;
            sample(out, name, &[], u8::from(applied))?;
            let name = "raa_gateway_removed_users_with_access";
            let help = "Users and rules that a refused config file blocks or no longer has.";
            describe(out, name, "gauge", help)?;
            sample(out, name, &[], waiting)?;
        }

        let mut events = lock(&self.events).clone();
        // From the start: Prometheus does not see the first step of a series that begins with it, and an
        // alert waits for these.
        events.entry((AUTH_BACKOFFS.name, "blocked")).or_default();
        for outcome in START_FAILURES {
            events.entry((SESSION_STARTS.name, outcome)).or_default();
        }
        for family in &FAMILIES {
            describe(out, family.name, "counter", family.help)?;
            for ((name, value), count) in events.iter() {
                if *name == family.name {
                    sample(out, name, &[(family.label, value)], count)?;
                }
            }
        }

        let name = "raa_gateway_http_responses_total";
        describe(out, name, "counter", "Responses at /mcp.")?;
        for (code, count) in lock(&self.responses).iter() {
            sample(out, name, &[("code", code)], count)?;
        }

        let name = "raa_gateway_request_duration_seconds";
        let help = "Time until a session answered, its start included as initialize.";
        describe(out, name, "histogram", help)?;
        for (method, histogram) in lock(&self.durations).iter() {
            let method = ("method", method as &dyn Display);
            let bucket = format!("{name}_bucket");
            let mut count = 0;
            for (bound, more) in BUCKETS.iter().zip(&histogram.counts) {
                count += more;
                sample(out, &bucket, &[method, ("le", bound)], count)?;
            }
            count += histogram.counts[BUCKETS.len()];
            sample(out, &bucket, &[method, ("le", &"+Inf")], count)?;
            sample(out, &format!("{name}_sum"), &[method], histogram.sum)?;
            sample(out, &format!("{name}_count"), &[method], count)?;
        }

        let name = "raa_gateway_audit_deleted_total";
        let help = "Audit records that were deleted with the oldest file.";
        describe(out, name, "counter", help)?;
        sample(out, name, &[], self.audit_deleted.load(Ordering::Relaxed))?;
        let name = "raa_gateway_audit_failures_total";
        let help = "Audit records that could not be written to the log.";
        describe(out, name, "counter", help)?;
        sample(out, name, &[], self.audit_failures.load(Ordering::Relaxed))?;
        if let Some(dropped) = audit_dropped {
            let name = "raa_gateway_audit_dropped_total";
            let help = "Audit records that standard output did not get; the file has them.";
            describe(out, name, "counter", help)?;
            sample(out, name, &[], dropped)?;
        }
        Ok(())
    }
}

fn write_forwards(out: &mut String, forwards: &Forwards) -> fmt::Result {
    let name = "raa_gateway_forwards_total";
    let help = "Requests sent on to other gateways, by how that ended.";
    describe(out, name, "counter", help)?;
    for (outcome, count) in forwards.counts() {
        sample(out, name, &[("outcome", &outcome)], count)?;
    }
    Ok(())
}

const VAULT_OPERATIONS: [VaultOperation; 6] = [
    VaultOperation::Login,
    VaultOperation::Revoke,
    VaultOperation::List,
    VaultOperation::Read,
    VaultOperation::Write,
    VaultOperation::Delete,
];

/// `daemon`: its numbers, if it gave any.
fn write_daemon(out: &mut String, mut daemon: Option<DaemonMetrics>) -> fmt::Result {
    if let Some(daemon) = &mut daemon {
        // Alerts wait for these too.
        for action in [CeremonyAction::Register, CeremonyAction::Authenticate] {
            let results = daemon.ceremonies.entry(action).or_default();
            results.entry(OperationResult::Error).or_default();
        }
        // Not without Vault.
        if !daemon.vault.is_empty() {
            for operation in VAULT_OPERATIONS {
                let results = &mut daemon.vault.entry(operation).or_default().results;
                results.entry(VaultResult::Refused).or_default();
                results.entry(VaultResult::Unavailable).or_default();
            }
        }
    }

    let name = "passless_up";
    describe(out, name, "gauge", "Whether the daemon told its numbers.")?;
    sample(out, name, &[], u8::from(daemon.is_some()))?;
    let Some(daemon) = daemon else {
        return Ok(());
    };

    let name = "passless_ceremonies_total";
    let help = "Sign-ins and registrations that sites asked agents for, by result.";
    describe(out, name, "counter", help)?;
    for (action, results) in &daemon.ceremonies {
        for (result, count) in results {
            sample(out, name, &[("action", action), ("result", result)], count)?;
        }
    }
    let help = "What ceremonies did in the credential storage";
    write_calls(out, "passless_storage_operations", help, &daemon.storage)?;
    let help = "Requests to Vault";
    write_calls(out, "passless_vault_requests", help, &daemon.vault)?;

    for (name, help, count) in [
        (
            "passless_sign_count_conflicts_total",
            "Signature counters that another daemon took first.",
            Some(daemon.counter_conflicts),
        ),
        (
            "passless_browser_starts_total",
            "Browsers started for agents.",
            Some(daemon.browser_starts),
        ),
        (
            "passless_browser_start_failures_total",
            "Browsers that did not run, or were not ready in time.",
            Some(daemon.browser_start_failures),
        ),
        (
            "passless_browser_crashes_total",
            "Browsers that exited by themselves.",
            Some(daemon.browser_crashes),
        ),
        (
            "passless_browsers_over_limit_total",
            "Browsers that were ended because their profile took too much space.",
            Some(daemon.browsers_over_limit),
        ),
        (
            "passless_audit_dropped_total",
            "Audit records that standard output did not get; the file has them.",
            daemon.audit_stdout_dropped,
        ),
    ] {
        if let Some(count) = count {
            describe(out, name, "counter", help)?;
            sample(out, name, &[], count)?;
        }
    }

    if daemon.audit.is_some() {
        let name = "passless_audit_deleted_total";
        let help = "Audit records that were deleted with the oldest file.";
        describe(out, name, "counter", help)?;
        // From the start too, for an alert.
        for reason in [AuditDeleteReason::Limit, AuditDeleteReason::DiskFull] {
            let count = daemon.audit_deleted.get(&reason).unwrap_or(&0);
            sample(out, name, &[("reason", &reason)], count)?;
        }
        let name = "passless_quota_refusals_total";
        let help = "What users could not begin (audit), or refusals that were only counted (audit_refusals), \
                    because of their quota.";
        describe(out, name, "counter", help)?;
        for quota in [Quota::Audit, Quota::AuditRefusals] {
            let count = daemon.quota_refusals.get(&quota).unwrap_or(&0);
            sample(out, name, &[("quota", &quota)], count)?;
        }
    }
    for (name, help, value) in [
        (
            "passless_browsers",
            "Browsers that run.",
            daemon.browsers.map(|browsers| browsers.running),
        ),
        (
            "passless_browser_memory_bytes",
            "Memory of all browsers, without what their processes share.",
            daemon.browsers.map(|browsers| browsers.memory),
        ),
        (
            "passless_profile_volume_used_bytes",
            "What is used of the volume with the browsers' profiles.",
            daemon.profile_volume.map(|volume| volume.used),
        ),
        (
            "passless_profile_volume_size_bytes",
            "The size of the volume with the browsers' profiles.",
            daemon.profile_volume.map(|volume| volume.size),
        ),
        (
            "passless_audit_size_bytes",
            "What the files of the audit take.",
            daemon.audit.map(|audit| audit.size),
        ),
        (
            "passless_audit_works",
            "0 when the daemon could not write its audit: it signs nothing until it is restarted.",
            daemon.audit.map(|audit| u64::from(audit.works)),
        ),
        (
            "passless_config_applied",
            "0 when the daemon refused its configuration file or cannot read it: the rules from before stay.",
            daemon.config_applied.map(u64::from),
        ),
        (
            "passless_removed_profiles_with_access",
            "Profiles that the refused configuration file no longer has: they keep their access until a restart.",
            daemon.removed_with_access,
        ),
    ] {
        if let Some(value) = value {
            describe(out, name, "gauge", help)?;
            sample(out, name, &[], value)?;
        }
    }
    Ok(())
}

fn write_calls<O: Display, R: Display>(
    out: &mut String,
    name: &str,
    help: &str,
    calls: &BTreeMap<O, Calls<R>>,
) -> fmt::Result {
    let total = format!("{name}_total");
    describe(out, &total, "counter", &format!("{help}, by result."))?;
    for (operation, calls) in calls {
        for (result, count) in &calls.results {
            let labels: [(&str, &dyn Display); 2] = [("operation", operation), ("result", result)];
            sample(out, &total, &labels, count)?;
        }
    }
    let seconds = format!("{name}_seconds_total");
    describe(
        out,
        &seconds,
        "counter",
        &format!("{help}: the time they took."),
    )?;
    for (operation, calls) in calls {
        sample(out, &seconds, &[("operation", operation)], calls.seconds)?;
    }
    Ok(())
}

fn describe(out: &mut String, name: &str, kind: &str, help: &str) -> fmt::Result {
    writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}")
}

/// No label value needs escaping: see the module.
fn sample(
    out: &mut String,
    name: &str,
    labels: &[(&str, &dyn Display)],
    value: impl Display,
) -> fmt::Result {
    out.push_str(name);
    for (index, (label, text)) in labels.iter().enumerate() {
        let start = if index == 0 { '{' } else { ',' };
        write!(out, "{start}{label}=\"{text}\"")?;
    }
    let end = if labels.is_empty() { "" } else { "}" };
    writeln!(out, "{end} {value}")
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Connections at the same time, and how long each may take. Whoever reaches the port may connect, and
/// must not use up the file descriptors that the agents' connections need.
const MAX_CONNECTIONS: usize = 8;
const CONNECTION_LIMIT: Duration = Duration::from_secs(5);

/// Serve what `audit` and `daemon` count at `/metrics`, and `forwards` if there are other gateways, to whoever
/// reaches `listener`. Each connection gets one answer.
pub async fn serve(
    listener: TcpListener,
    audit: Arc<Audit>,
    forwards: Option<Arc<Forwards>>,
    daemon: Arc<Daemon>,
    max_sessions: usize,
) {
    let metrics = move || async move {
        let mut text = audit.metrics().render(max_sessions, audit.stdout_dropped());
        // Writing to a string does not fail.
        if let Some(forwards) = forwards {
            let _ = write_forwards(&mut text, &forwards);
        }
        let _ = write_daemon(&mut text, daemon.metrics().await);
        ([(header::CONTENT_TYPE, CONTENT_TYPE)], text)
    };
    let service = TowerToHyperService::new(Router::new().route("/metrics", get(metrics)));
    let places = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    // The semaphore is never closed. Those without a place wait in the listener's queue.
    while let Ok(place) = places.clone().acquire_owned().await {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                log::warn!("metrics: cannot accept a connection: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let connection = http1::Builder::new()
            .keep_alive(false)
            .serve_connection(TokioIo::new(stream), service.clone());
        tokio::spawn(async move {
            let _ = tokio::time::timeout(CONNECTION_LIMIT, connection).await;
            drop(place);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use passless_core::metrics::{Browsers, Volume};

    #[test]
    fn renders_the_text_format() {
        let metrics = Metrics::default();
        metrics.session_opened();
        metrics.session_opened();
        metrics.session_closed();
        metrics.event(Event::SessionEnd, "deleted");
        metrics.event(Event::SessionEnd, "deleted");
        metrics.event(Event::Refusal, "refused");
        metrics.response(StatusCode::OK);
        metrics.audit_deleted(9);
        metrics.audit_deleted(1);
        metrics.audit_failed();
        for millis in [50, 51, 200_000] {
            metrics.request_took("tools/call", Duration::from_millis(millis));
        }
        let text = metrics.render(8, Some(3));
        for expected in [
            "# TYPE raa_gateway_sessions gauge\nraa_gateway_sessions 1\n",
            "raa_gateway_sessions_limit 8\n",
            "# TYPE raa_gateway_draining_seconds gauge\nraa_gateway_draining_seconds 0\n",
            "# TYPE raa_gateway_session_ends_total counter\n\
             raa_gateway_session_ends_total{reason=\"deleted\"} 2\n",
            "raa_gateway_refusals_total{reason=\"refused\"} 1\n",
            "raa_gateway_auth_backoffs_total{outcome=\"blocked\"} 0\n",
            "raa_gateway_session_starts_total{outcome=\"spawn_failed\"} 0\n",
            "raa_gateway_http_responses_total{code=\"200\"} 1\n",
            "_bucket{method=\"tools/call\",le=\"0.05\"} 1\n",
            "_bucket{method=\"tools/call\",le=\"0.1\"} 2\n",
            "_bucket{method=\"tools/call\",le=\"60\"} 2\n",
            "_bucket{method=\"tools/call\",le=\"+Inf\"} 3\n",
            "_sum{method=\"tools/call\"} 200.101\n",
            "_count{method=\"tools/call\"} 3\n",
            "raa_gateway_audit_dropped_total 3\n",
            "\nraa_gateway_audit_deleted_total 10\n",
            "\nraa_gateway_audit_failures_total 1\n",
        ] {
            assert!(text.contains(expected), "{expected}\nin\n{text}");
        }
        // Without lines on standard output none can be lost.
        assert!(!metrics.render(8, None).contains("audit_dropped"));
    }

    #[test]
    fn renders_what_the_daemon_has_now() {
        let mut daemon = DaemonMetrics {
            browsers_over_limit: 2,
            browsers: Some(Browsers {
                running: 3,
                memory: 1 << 30,
            }),
            profile_volume: Some(Volume { used: 10, size: 40 }),
            audit: Some(passless_core::metrics::Audit {
                works: false,
                size: 77,
            }),
            config_applied: Some(false),
            removed_with_access: Some(2),
            ..DaemonMetrics::default()
        };
        daemon.audit_deleted.insert(AuditDeleteReason::DiskFull, 5);
        daemon.quota_refusals.insert(Quota::Audit, 3);
        let mut text = String::new();
        write_daemon(&mut text, Some(daemon)).unwrap();
        for expected in [
            "\npassless_browsers_over_limit_total 2\n",
            "# TYPE passless_browsers gauge\npassless_browsers 3\n",
            "\npassless_browser_memory_bytes 1073741824\n",
            "\npassless_profile_volume_used_bytes 10\n",
            "\npassless_profile_volume_size_bytes 40\n",
            "\npassless_audit_size_bytes 77\n",
            "\npassless_audit_works 0\n",
            "\npassless_config_applied 0\n",
            "\npassless_removed_profiles_with_access 2\n",
            "passless_audit_deleted_total{reason=\"limit\"} 0\n\
             passless_audit_deleted_total{reason=\"disk_full\"} 5\n",
            "passless_quota_refusals_total{quota=\"audit\"} 3\n\
             passless_quota_refusals_total{quota=\"audit_refusals\"} 0\n",
        ] {
            assert!(text.contains(expected), "{expected}\nin\n{text}");
        }
    }

    #[test]
    fn renders_the_numbers_of_the_daemon() {
        let mut daemon = DaemonMetrics {
            counter_conflicts: 4,
            ..DaemonMetrics::default()
        };
        let sign_ins = daemon
            .ceremonies
            .entry(CeremonyAction::Authenticate)
            .or_default();
        sign_ins.insert(OperationResult::ReplayServed, 2);
        let reads = daemon.vault.entry(VaultOperation::Read).or_default();
        reads.results.insert(VaultResult::Unavailable, 3);
        reads.seconds = 1.5;
        let render = |daemon| {
            let mut text = String::new();
            write_daemon(&mut text, daemon).unwrap();
            text
        };
        let text = render(Some(daemon));
        for expected in [
            "passless_up 1\n",
            "passless_ceremonies_total{action=\"authenticate\",result=\"replay_served\"} 2\n",
            "passless_ceremonies_total{action=\"register\",result=\"error\"} 0\n",
            "# TYPE passless_vault_requests_total counter\n",
            "passless_vault_requests_total{operation=\"read\",result=\"unavailable\"} 3\n",
            "passless_vault_requests_total{operation=\"login\",result=\"refused\"} 0\n",
            "passless_vault_requests_seconds_total{operation=\"read\"} 1.5\n",
            "\npassless_sign_count_conflicts_total 4\n",
            "\npassless_browser_starts_total 0\n",
        ] {
            assert!(text.contains(expected), "{expected}\nin\n{text}");
        }
        assert!(!text.contains("audit_dropped"));
        assert!(!render(Some(DaemonMetrics::default())).contains("vault_requests_total{"));
        for name in [
            "passless_browsers ",
            "passless_audit_",
            "passless_profile_volume",
        ] {
            assert!(
                !text.contains(name),
                "{name} of a daemon that does not tell it"
            );
        }
        assert!(render(None).ends_with("passless_up 0\n"));
    }
}
