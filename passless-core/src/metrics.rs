//! What the daemon counts, and how `raa-gateway` asks for it at the administrative socket.
//!
//! Every key is a variant of an enum, so nothing here can name a user, site, token or session.
//!
//! Outside of `agent`, which the gateway is built without.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// `AdminRequest::Metrics` as a frame. Its answer is for [`parse_answer`].
pub const QUESTION: &[u8] =
    br#"{"role":"admin","v":{"major":1,"minor":0},"seq":1,"action":"metrics"}"#;

/// The numbers in the frame that answers [`QUESTION`].
pub fn parse_answer(frame: &[u8]) -> serde_json::Result<DaemonMetrics> {
    #[derive(Deserialize)]
    struct Answer {
        action: Action,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Action {
        Metrics(DaemonMetrics),
    }
    let Answer {
        action: Action::Metrics(metrics),
    } = serde_json::from_slice(frame)?;
    Ok(metrics)
}

/// Everything since the daemon started. What has not happened yet is absent from the maps.
///
/// The daemon and the gateway may be of different versions: a number that only one of them knows is
/// left out, or 0.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DaemonMetrics {
    pub ceremonies: BTreeMap<CeremonyAction, BTreeMap<OperationResult, u64>>,
    /// What ceremonies did in the credential storage.
    pub storage: BTreeMap<StorageOperation, Calls<StorageResult>>,
    /// Requests to Vault, a part of the above.
    pub vault: BTreeMap<VaultOperation, Calls<VaultResult>>,
    /// Signature counters that another daemon took first, so that the next one was tried.
    pub counter_conflicts: u64,
    pub browser_starts: u64,
    /// Whether the browser did not run at all or was not ready in time.
    pub browser_start_failures: u64,
    /// Browsers that exited by themselves.
    pub browser_crashes: u64,
    /// Browsers that were ended because their profile took more than `agents.browser_profile_mib`.
    pub browsers_over_limit: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browsers: Option<Browsers>,
    /// The volume with the browsers' profiles, or the fullest one of several.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_volume: Option<Volume>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit: Option<Audit>,
    /// Audit records that were deleted.
    pub audit_deleted: BTreeMap<AuditDeleteReason, u64>,
    /// Audit records that standard output did not get; absent when they are not written there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_stdout_dropped: Option<u64>,
    /// Whether the configuration file is in force, or was refused or cannot be read; absent without
    /// `agents.reload_on_change`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_applied: Option<bool>,
    /// Profiles that a refused file no longer has, and whose agents still have access; absent as above.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removed_with_access: Option<u64>,
    /// What users could not begin, or what was not written, because of `[agents.quota]`.
    pub quota_refusals: BTreeMap<Quota, u64>,
}

/// A quota that a user can use up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Quota {
    /// `agents.quota.audit_mib_per_day`: nothing new begins.
    Audit,
    /// The part of it that refusals may take: more are only counted.
    AuditRefusals,
}

/// The browsers that run now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Browsers {
    pub running: u64,
    /// The memory that their processes do not share, in bytes.
    pub memory: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Volume {
    pub used: u64,
    pub size: u64,
}

impl Volume {
    /// Between 0 and 1.
    pub fn part_used(&self) -> f64 {
        self.used as f64 / self.size as f64
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Audit {
    /// Records can be written. If not, the daemon signs nothing until it is started again.
    pub works: bool,
    /// What its files take, in bytes.
    pub size: u64,
}

/// Why old audit records were deleted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDeleteReason {
    /// The log had reached `agents.audit_max_mib`.
    Limit,
    /// There was no space left for a new record.
    DiskFull,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(bound(deserialize = "R: Ord + Deserialize<'de>"))]
pub struct Calls<R> {
    pub results: BTreeMap<R, u64>,
    /// How long all of them took together.
    pub seconds: f64,
}

impl<R> Default for Calls<R> {
    fn default() -> Self {
        Self {
            results: BTreeMap::new(),
            seconds: 0.0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CeremonyAction {
    Register,
    Authenticate,
}

/// How an operation ended (ADR 0014 section 12, "terminal result").
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationResult {
    /// The key was used and the outcome returned.
    Success,
    /// A duplicate was served the original outcome; no new key use.
    ReplayServed,
    /// Refused by policy, validation or a human decision.
    Denied,
    /// The browser cancelled the request.
    Aborted,
    /// Authority was revoked, expired or changed before the operation finished.
    Revoked,
    /// An escalation expired without a decision.
    Timeout,
    /// Refused because a capacity limit was reached.
    Busy,
    /// An internal failure: audit, storage, key provider or lease activation.
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageOperation {
    /// Look for the passkeys that a sign-in may use.
    Find,
    /// Read the passkey to sign with.
    Read,
    /// Store the next signature counter.
    Count,
    /// Store a new passkey.
    Create,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageResult {
    Ok,
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultOperation {
    Login,
    Revoke,
    List,
    Read,
    Write,
    Delete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultResult {
    Ok,
    /// Also the list of a user without passkeys.
    NotFound,
    /// Vault did not accept the token, or its policy does not allow the request.
    Refused,
    /// Someone else wrote the secret first.
    Conflict,
    Unavailable,
    /// The request could not be made.
    Invalid,
}

/// The name on the wire.
macro_rules! display_as_serialized {
    ($($name:ty),+) => {$(
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.serialize(f)
            }
        }
    )+};
}

display_as_serialized!(
    CeremonyAction,
    Quota,
    OperationResult,
    StorageOperation,
    StorageResult,
    VaultOperation,
    VaultResult,
    AuditDeleteReason
);

/// Counts. The lock is a leaf (`agent/LOCKING.md`): it is held to add a number or to copy them.
#[derive(Default)]
pub struct Metrics(Mutex<DaemonMetrics>);

impl Metrics {
    fn update(&self, change: impl FnOnce(&mut DaemonMetrics)) {
        change(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner));
    }

    pub fn snapshot(&self) -> DaemonMetrics {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn ceremony(&self, action: CeremonyAction, result: OperationResult) {
        self.update(|metrics| {
            let results = metrics.ceremonies.entry(action).or_default();
            *results.entry(result).or_default() += 1;
        });
    }

    /// Run `call`, which uses the credential storage, and count it.
    pub fn storage<T, E>(
        &self,
        operation: StorageOperation,
        call: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        let started = Instant::now();
        let result = call();
        self.storage_took(operation, &result, started.elapsed());
        result
    }

    /// [`Self::storage`] for what is not one call.
    pub fn storage_took<T, E>(
        &self,
        operation: StorageOperation,
        result: &Result<T, E>,
        took: Duration,
    ) {
        let counted = match result {
            Ok(_) => StorageResult::Ok,
            Err(_) => StorageResult::Error,
        };
        self.update(|metrics| add(&mut metrics.storage, operation, counted, took));
    }

    pub fn vault(&self, operation: VaultOperation, result: VaultResult, took: Duration) {
        self.update(|metrics| add(&mut metrics.vault, operation, result, took));
    }

    pub fn counter_conflict(&self) {
        self.update(|metrics| metrics.counter_conflicts += 1);
    }

    pub fn browser_start(&self) {
        self.update(|metrics| metrics.browser_starts += 1);
    }

    pub fn browser_start_failure(&self) {
        self.update(|metrics| metrics.browser_start_failures += 1);
    }

    pub fn browser_crash(&self) {
        self.update(|metrics| metrics.browser_crashes += 1);
    }

    pub fn browser_over_limit(&self) {
        self.update(|metrics| metrics.browsers_over_limit += 1);
    }

    pub fn quota_refusal(&self, quota: Quota) {
        self.update(|metrics| *metrics.quota_refusals.entry(quota).or_default() += 1);
    }

    pub fn audit_deleted(&self, reason: AuditDeleteReason, records: u64) {
        self.update(|metrics| *metrics.audit_deleted.entry(reason).or_default() += records);
    }
}

fn add<O: Ord, R: Ord>(calls: &mut BTreeMap<O, Calls<R>>, operation: O, result: R, took: Duration) {
    let calls = calls.entry(operation).or_default();
    *calls.results.entry(result).or_default() += 1;
    calls.seconds += took.as_secs_f64();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_that_is_no_variant_is_refused() {
        let named = |action: &str| {
            let mut metrics = serde_json::to_value(DaemonMetrics::default()).unwrap();
            metrics["ceremonies"] = serde_json::json!({ action: { "success": 1 } });
            serde_json::from_value::<DaemonMetrics>(metrics)
        };
        assert!(named("authenticate").is_ok());
        assert!(named("site.example").is_err());
    }

    #[test]
    fn a_daemon_of_another_version_is_understood() {
        let frame = br#"{"action":{"metrics":{"browser_starts":3,"new":{"ok":1}}}}"#;
        let expected = DaemonMetrics {
            browser_starts: 3,
            ..DaemonMetrics::default()
        };
        assert_eq!(parse_answer(frame).unwrap(), expected);
    }

    #[test]
    fn a_name_is_shown_as_it_is_sent() {
        assert_eq!(OperationResult::ReplayServed.to_string(), "replay_served");
        assert_eq!(CeremonyAction::Register.to_string(), "register");
    }

    #[cfg(feature = "agent")]
    #[test]
    fn the_daemon_understands_the_question_and_its_answer_is_understood() {
        use crate::agent::protocol::{
            AdminRequest, AdminResponse, AdminResponseFrame, ErrorCode, ProtocolError,
            ProtocolVersion, RecommendedAction, RequestFrame, ResponseFrame,
        };

        let RequestFrame::Admin(question) = serde_json::from_slice(QUESTION).unwrap() else {
            panic!("not an administrative request");
        };
        assert_eq!(question.action, AdminRequest::Metrics);
        assert!(ProtocolVersion::negotiate(question.v).is_ok());

        let frame = |frame| serde_json::to_vec(&ResponseFrame::Admin(frame)).unwrap();
        let metrics = Metrics::default();
        metrics.ceremony(CeremonyAction::Authenticate, OperationResult::Success);
        let sent = metrics.snapshot();
        let answer = AdminResponseFrame::ok(1, AdminResponse::Metrics(Box::new(sent.clone())));
        assert_eq!(parse_answer(&frame(answer)).unwrap(), sent);
        let refused = ProtocolError::new(
            ErrorCode::MalformedMessage,
            "unknown variant",
            RecommendedAction::FixRequest,
        );
        for other in [
            AdminResponseFrame::ok(1, AdminResponse::Pong),
            AdminResponseFrame::error(1, refused),
        ] {
            assert!(parse_answer(&frame(other)).is_err());
        }
    }
}
