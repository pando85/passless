//! Prometheus metrics, served on a port of their own ([`serve`]).
//!
//! They name no user, site, token or session: that is what the audit is for, and it keeps the number of
//! series bounded. The types see to it: a label value is a `&'static str` or a status code, so nothing
//! that a client or the configuration chose can become one.

use crate::audit::{Audit, Event};

use std::collections::BTreeMap;
use std::fmt::{self, Display, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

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
const FAMILIES: [Family; 6] = [
    SESSION_STARTS,
    SESSION_ENDS,
    REQUESTS,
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
    /// By family and label value.
    events: Mutex<BTreeMap<(&'static str, &'static str), u64>>,
    responses: Mutex<BTreeMap<u16, u64>>,
    durations: Mutex<BTreeMap<&'static str, Histogram>>,
}

impl Metrics {
    pub fn session_opened(&self) {
        self.sessions.fetch_add(1, Ordering::Relaxed);
    }

    pub fn session_closed(&self) {
        self.sessions.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn event(&self, event: Event, outcome: &'static str) {
        let family = match event {
            Event::SessionStart => SESSION_STARTS,
            Event::SessionEnd => SESSION_ENDS,
            Event::Request => REQUESTS,
            Event::Refusal => REFUSALS,
            Event::AuthFailure => AUTH_FAILURES,
            Event::AuthBackoff => AUTH_BACKOFFS,
        };
        *lock(&self.events)
            .entry((family.name, outcome))
            .or_default() += 1;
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

        let events = lock(&self.events);
        for family in &FAMILIES {
            describe(out, family.name, "counter", family.help)?;
            for ((name, value), count) in events.iter() {
                if *name == family.name {
                    sample(out, name, &[(family.label, value)], count)?;
                }
            }
        }
        drop(events);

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

        if let Some(dropped) = audit_dropped {
            let name = "raa_gateway_audit_dropped_total";
            let help = "Audit records that standard output did not get; the file has them.";
            describe(out, name, "counter", help)?;
            sample(out, name, &[], dropped)?;
        }
        Ok(())
    }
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

/// Serve what `audit` counts at `/metrics`, to whoever reaches `listener`. Each connection gets one
/// answer.
pub async fn serve(listener: TcpListener, audit: Arc<Audit>, max_sessions: usize) {
    let metrics = move || async move {
        let text = audit.metrics().render(max_sessions, audit.stdout_dropped());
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
        for millis in [50, 51, 200_000] {
            metrics.request_took("tools/call", Duration::from_millis(millis));
        }
        let text = metrics.render(8, Some(3));
        for expected in [
            "# TYPE raa_gateway_sessions gauge\nraa_gateway_sessions 1\n",
            "raa_gateway_sessions_limit 8\n",
            "# TYPE raa_gateway_session_ends_total counter\n\
             raa_gateway_session_ends_total{reason=\"deleted\"} 2\n",
            "raa_gateway_refusals_total{reason=\"refused\"} 1\n",
            "raa_gateway_http_responses_total{code=\"200\"} 1\n",
            "_bucket{method=\"tools/call\",le=\"0.05\"} 1\n",
            "_bucket{method=\"tools/call\",le=\"0.1\"} 2\n",
            "_bucket{method=\"tools/call\",le=\"60\"} 2\n",
            "_bucket{method=\"tools/call\",le=\"+Inf\"} 3\n",
            "_sum{method=\"tools/call\"} 200.101\n",
            "_count{method=\"tools/call\"} 3\n",
            "raa_gateway_audit_dropped_total 3\n",
        ] {
            assert!(text.contains(expected), "{expected}\nin\n{text}");
        }
        // Without lines on standard output none can be lost.
        assert!(!metrics.render(8, None).contains("audit_dropped"));
    }
}
