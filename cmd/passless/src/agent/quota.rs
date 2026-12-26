//! What each user may write into the audit (`[agents.quota]`), so that nobody can push out the records of the others.
//!
//! An account belongs to the external principal of a record (the user whom a gateway names), or to the profile if
//! there is none. It fills with the bytes of the records, and drains evenly: a day's quota in a day. While it is full,
//! nothing new begins for this user ([`AuditGate::begin`](super::audit::AuditGate::begin)): no session, browser,
//! signature or sync. What is under way goes on and is recorded, so an account can get a little fuller than full.
//!
//! Refusals can come from a web page, without the user's agent doing anything. They may take a quarter, so that a page
//! cannot stop its visitor. Beyond that they are only counted.
//!
//! A `quota.reached` record tells of the first one that was refused or not written, and then of their number, at most
//! once an hour.

use super::audit_events::{AuditEvent, AuditEventClass, QuotaReachedBuilder};

use passless_core::agent::{
    ErrorCode, ExternalPrincipal, ProfileId, ProtocolError, QuotaUse, RecommendedAction,
};
use passless_core::metrics::Quota;

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// Between two `quota.reached` records of an account.
const TELL_EVERY_MS: u64 = 60 * 60 * 1000;
/// Of a day's quota, what refusals may take.
const REFUSALS: u64 = 4;

/// Whose record it is.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Owner {
    Principal(ExternalPrincipal),
    Profile(ProfileId),
}

impl Owner {
    pub fn new(profile: &ProfileId, principal: Option<&ExternalPrincipal>) -> Self {
        match principal {
            Some(principal) => Self::Principal(principal.clone()),
            None => Self::Profile(profile.clone()),
        }
    }
}

impl std::fmt::Display for Owner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Principal(principal) => write!(f, "{principal}"),
            Self::Profile(profile) => write!(f, "profile:{profile}"),
        }
    }
}

/// Bytes that drain with time.
#[derive(Clone, Copy, Debug, Default)]
struct Level {
    /// In parts of which a byte has [`DAY_MS`], so that nothing is rounded: each millisecond drains as many as
    /// the quota has bytes a day.
    parts: u128,
    at: u64,
}

impl Level {
    const BYTE: u128 = DAY_MS as u128;

    fn bytes(&self) -> u64 {
        u64::try_from(self.parts / Self::BYTE).unwrap_or(u64::MAX)
    }

    fn drain(&mut self, a_day: u64, now: u64) {
        // A clock that was set back starts here again.
        let passed = now.saturating_sub(self.at);
        let drained = u128::from(a_day) * u128::from(passed);
        self.parts = self.parts.saturating_sub(drained);
        self.at = now;
        // Whatever was under way, or if the quota was larger before: nobody waits longer than a day.
        self.parts = self.parts.min(u128::from(a_day) * 2 * Self::BYTE);
    }

    fn add(&mut self, bytes: u64, a_day: u64, now: u64) {
        self.drain(a_day, now);
        self.parts += u128::from(bytes) * Self::BYTE;
    }
}

/// What was refused, or not written, because of one quota.
#[derive(Clone, Copy, Debug, Default)]
struct Untold {
    count: u64,
    /// When a record told of it last.
    told: Option<u64>,
}

impl Untold {
    /// The number for a record that is due.
    fn take(&mut self, now: u64) -> Option<u64> {
        let waits = self
            .told
            .is_some_and(|at| (at..at + TELL_EVERY_MS).contains(&now));
        if self.count == 0 || waits {
            return None;
        }
        self.told = Some(now);
        Some(std::mem::take(&mut self.count))
    }

    fn is_over(&self, now: u64) -> bool {
        self.count == 0
            && self
                .told
                .is_none_or(|at| !(at..at + TELL_EVERY_MS).contains(&now))
    }
}

#[derive(Debug, Default)]
struct Account {
    /// Of its last record that names one.
    profile: Option<ProfileId>,
    all: Level,
    refusals: Level,
    begins: Untold,
    unwritten: Untold,
}

impl Account {
    fn drain(&mut self, a_day: u64, now: u64) {
        self.all.drain(a_day, now);
        self.refusals.drain(a_day / REFUSALS, now);
    }

    /// The `quota.reached` records that are due.
    fn tell(&mut self, owner: &Owner, a_day: u64, now: u64) -> Vec<AuditEvent> {
        let begins = self.begins.take(now).map(|count| (Quota::Audit, count));
        let unwritten = self.unwritten.take(now);
        let unwritten = unwritten.map(|count| (Quota::AuditRefusals, count));
        let due = begins.into_iter().chain(unwritten);
        due.map(|(quota, refused)| {
            let level = match quota {
                Quota::Audit => self.all.bytes(),
                Quota::AuditRefusals => self.refusals.bytes(),
            };
            let a_day = quota_of(quota, a_day);
            let principal = match owner {
                Owner::Principal(principal) => Some(principal),
                Owner::Profile(_) => None,
            };
            let free_in = free_in(level, a_day).as_secs();
            QuotaReachedBuilder::new(self.profile.clone(), quota, refused, free_in)
                .build()
                .attributed_to(principal)
        })
        .collect()
    }
}

fn quota_of(quota: Quota, a_day: u64) -> u64 {
    match quota {
        Quota::Audit => a_day,
        Quota::AuditRefusals => a_day / REFUSALS,
    }
}

/// Until a level is below its quota again.
fn free_in(level: u64, a_day: u64) -> Duration {
    let over = u128::from((level + 1).saturating_sub(a_day));
    let ms = (over * u128::from(DAY_MS)).div_ceil(u128::from(a_day.max(1)));
    Duration::from_millis(u64::try_from(ms).unwrap_or(u64::MAX))
}

/// The user's quota is used up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reached {
    /// When something can begin again.
    pub free_in: Duration,
}

impl From<Reached> for ProtocolError {
    fn from(reached: Reached) -> Self {
        let minutes = reached.free_in.as_secs() / 60 + 1;
        ProtocolError::new(
            ErrorCode::Busy,
            format!(
                "you have used up what one user may write into the audit in a day: try again in {minutes} minute(s)"
            ),
            RecommendedAction::RetryWithBackoff,
        )
    }
}

#[derive(Debug, Default)]
struct Accounts {
    /// Bytes a day; 0: no quota, and no accounts.
    a_day: u64,
    of: HashMap<Owner, Account>,
}

#[derive(Debug, Default)]
pub struct AuditQuota {
    accounts: Mutex<Accounts>,
}

impl AuditQuota {
    pub fn new(mib_a_day: u32) -> Self {
        let quota = Self::default();
        quota.set(mib_a_day);
        quota
    }

    fn accounts(&self) -> MutexGuard<'_, Accounts> {
        self.accounts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Another quota counts at once, for what was written before too.
    pub fn set(&self, mib_a_day: u32) {
        let mut accounts = self.accounts();
        accounts.a_day = u64::from(mib_a_day) << 20;
        if mib_a_day == 0 {
            accounts.of.clear();
        }
    }

    pub fn is_on(&self) -> bool {
        self.accounts().a_day > 0
    }

    /// Something new shall begin. If it may not, the records that are due are returned too.
    pub fn begin(
        &self,
        owner: &Owner,
        profile: &ProfileId,
        now: u64,
    ) -> Result<(), (Reached, Vec<AuditEvent>)> {
        let mut accounts = self.accounts();
        let a_day = accounts.a_day;
        let Some(account) = accounts.of.get_mut(owner) else {
            return Ok(());
        };
        account.drain(a_day, now);
        if account.all.bytes() < a_day {
            return Ok(());
        }
        account.profile = Some(profile.clone());
        account.begins.count += 1;
        let free_in = free_in(account.all.bytes(), a_day);
        Err((Reached { free_in }, account.tell(owner, a_day, now)))
    }

    /// Whether a record about `refusals` may be written. If not, the records that are due are returned.
    pub fn may_write_refusal(
        &self,
        owner: &Owner,
        refusals: u64,
        now: u64,
    ) -> Result<(), Vec<AuditEvent>> {
        let mut accounts = self.accounts();
        let a_day = accounts.a_day;
        let Some(account) = accounts.of.get_mut(owner) else {
            return Ok(());
        };
        account.drain(a_day, now);
        if account.refusals.bytes() < quota_of(Quota::AuditRefusals, a_day) {
            return Ok(());
        }
        account.unwritten.count += refusals;
        Err(account.tell(owner, a_day, now))
    }

    /// A record of this size is written.
    pub fn charge(
        &self,
        owner: Owner,
        profile: Option<ProfileId>,
        class: AuditEventClass,
        bytes: u64,
        now: u64,
    ) {
        let mut accounts = self.accounts();
        let a_day = accounts.a_day;
        if a_day == 0 || class == AuditEventClass::Daemon {
            return;
        }
        let account = accounts.of.entry(owner).or_default();
        account.profile = profile.or(account.profile.take());
        account.all.add(bytes, a_day, now);
        if class == AuditEventClass::Refusal {
            account.refusals.add(bytes, a_day / REFUSALS, now);
        }
    }

    /// The records that are due, at the `end` of the daemon also those that would wait for the end of an hour.
    /// Accounts that are empty go.
    pub fn due(&self, now: u64, end: bool) -> Vec<AuditEvent> {
        let mut accounts = self.accounts();
        let a_day = accounts.a_day;
        let mut due = Vec::new();
        accounts.of.retain(|owner, account| {
            account.drain(a_day, now);
            if end {
                account.begins.told = None;
                account.unwritten.told = None;
            }
            due.extend(account.tell(owner, a_day, now));
            account.all.bytes() > 0
                || !account.begins.is_over(now)
                || !account.unwritten.is_over(now)
        });
        due
    }

    /// Who used how much, those with the most first.
    pub fn uses(&self, now: u64) -> Vec<QuotaUse> {
        let mut accounts = self.accounts();
        let a_day = accounts.a_day;
        let mut uses: Vec<_> = accounts
            .of
            .iter_mut()
            .map(|(owner, account)| {
                account.drain(a_day, now);
                let full = account.all.bytes() >= a_day;
                QuotaUse {
                    user: owner.to_string(),
                    profile_id: account.profile.clone(),
                    audit_bytes: account.all.bytes(),
                    refusal_bytes: account.refusals.bytes(),
                    free_in: full.then(|| free_in(account.all.bytes(), a_day).as_secs().max(1)),
                }
            })
            .collect();
        uses.sort_by(|a, b| {
            b.audit_bytes
                .cmp(&a.audit_bytes)
                .then_with(|| a.user.cmp(&b.user))
        });
        uses
    }

    pub fn a_day(&self) -> u64 {
        self.accounts().a_day
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;
    const START: u64 = 1_700_000_000_000;
    const HOUR: u64 = 60 * 60 * 1000;

    fn profile() -> ProfileId {
        ProfileId::new("one").unwrap()
    }

    fn user(name: &str) -> Owner {
        Owner::Principal(ExternalPrincipal::new(format!("oidc:idp:{name}")).unwrap())
    }

    fn charge(quota: &AuditQuota, owner: &Owner, class: AuditEventClass, bytes: u64, now: u64) {
        quota.charge(owner.clone(), Some(profile()), class, bytes, now);
    }

    fn numbers(events: &[AuditEvent]) -> Vec<(String, u64)> {
        let json = events.iter().map(|e| serde_json::to_value(e).unwrap());
        json.map(|e| {
            (
                e["quota"].as_str().unwrap().into(),
                e["refused"].as_u64().unwrap(),
            )
        })
        .collect()
    }

    #[test]
    fn a_full_account_begins_nothing_until_it_drained() {
        let quota = AuditQuota::new(8);
        let (alice, bob) = (user("alice"), user("bob"));
        let begin = |owner, now| {
            quota
                .begin(owner, &profile(), now)
                .map_err(|(reached, _)| reached)
        };
        assert_eq!(begin(&alice, START), Ok(()));
        charge(&quota, &alice, AuditEventClass::User, 8 * MIB - 1, START);
        assert_eq!(begin(&alice, START), Ok(()));
        // What is under way is recorded, and has to drain too.
        charge(&quota, &alice, AuditEventClass::User, 1 + MIB, START);
        let reached = begin(&alice, START).unwrap_err();
        let three_hours = Duration::from_millis(3 * HOUR);
        let free_in = reached.free_in;
        assert!(
            free_in > three_hours && free_in < three_hours + Duration::from_secs(1),
            "{free_in:?}"
        );
        assert_eq!(begin(&bob, START), Ok(()), "only she");
        assert!(begin(&alice, START + 3 * HOUR - 1000).is_err());
        assert_eq!(begin(&alice, START + 3 * HOUR + 1000), Ok(()));

        // Nobody waits longer than a day, and a clock that is set back changes nothing.
        charge(&quota, &alice, AuditEventClass::User, u64::MAX, START);
        let reached = begin(&alice, START - HOUR).unwrap_err();
        assert!(reached.free_in <= Duration::from_secs(24 * 60 * 60 + 1));
        assert_eq!(begin(&alice, START + 24 * HOUR), Ok(()));
    }

    #[test]
    fn a_steady_small_use_drains_too() {
        // Less than a byte a millisecond must not be rounded away.
        let quota = AuditQuota::new(1);
        let alice = user("alice");
        for ms in 0..1000 {
            charge(&quota, &alice, AuditEventClass::User, 10, START + ms);
        }
        let used = quota.uses(START + 1000)[0].audit_bytes;
        assert!((9985..=9990).contains(&used), "{used}");

        // Nor a part of one: 97 bytes drain in each second.
        let quota = AuditQuota::new(8);
        for record in 0..50_000 {
            charge(
                &quota,
                &alice,
                AuditEventClass::User,
                200,
                START + record * 20,
            );
        }
        let used = quota.uses(START + 1_000_000)[0].audit_bytes;
        let drained = 10_000_000 - used;
        assert!((97_050..=97_100).contains(&drained), "{drained}");
    }

    #[test]
    fn refusals_take_a_quarter_and_leave_the_rest_to_the_user() {
        let quota = AuditQuota::new(8);
        let alice = user("alice");
        let mut written = 0;
        let mut told = Vec::new();
        for second in 0..2 * 3600 {
            let now = START + second * 1000;
            for _ in 0..4 {
                match quota.may_write_refusal(&alice, 1, now) {
                    Ok(()) => {
                        charge(&quota, &alice, AuditEventClass::Refusal, 1000, now);
                        written += 1000;
                    }
                    Err(events) => told.extend(numbers(&events)),
                }
            }
        }
        // A quarter, and what drained in two hours.
        assert!(
            (2 * MIB..=2 * MIB + MIB / 5).contains(&written),
            "{written}"
        );
        assert!(quota.begin(&alice, &profile(), START + 2 * HOUR).is_ok());
        assert_eq!(told.len(), 2, "the first, and one an hour: {told:?}");
        assert_eq!(told[0], ("audit_refusals".into(), 1));
        // The number that no record has yet.
        let rest = quota.due(START + 2 * HOUR, true);
        let all = told
            .iter()
            .chain(&numbers(&rest))
            .map(|(_, count)| count)
            .sum::<u64>();
        assert_eq!(all, 2 * 3600 * 4 - written / 1000);
    }

    #[test]
    fn who_is_refused_is_told_of_at_once_and_then_once_an_hour() {
        let quota = AuditQuota::new(1);
        let alice = user("alice");
        charge(&quota, &alice, AuditEventClass::User, 2 * MIB, START);
        let begin = |now| numbers(&quota.begin(&alice, &profile(), now).unwrap_err().1);
        assert_eq!(begin(START), [("audit".to_string(), 1)]);
        assert_eq!(begin(START + 1), []);
        assert_eq!(begin(START + 2), []);
        assert!(quota.due(START + 3, false).is_empty());
        assert_eq!(
            numbers(&quota.due(START + HOUR, false)),
            [("audit".to_string(), 2)]
        );
        assert!(
            quota.due(START + 2 * HOUR, true).is_empty(),
            "nothing to tell"
        );
    }

    #[test]
    fn empty_accounts_go_and_a_reload_counts_at_once() {
        let quota = AuditQuota::new(8);
        let alice = user("alice");
        charge(&quota, &alice, AuditEventClass::User, 2 * MIB, START);
        charge(&quota, &alice, AuditEventClass::Daemon, 100 * MIB, START);
        assert_eq!(
            quota.uses(START)[0].audit_bytes,
            2 * MIB,
            "the daemon's records are nobody's"
        );
        assert_eq!(quota.uses(START)[0].free_in, None);
        quota.set(1);
        assert!(quota.begin(&alice, &profile(), START).is_err());
        assert!(quota.uses(START)[0].free_in.unwrap() > 24 * 60 * 60 - 5);
        quota.set(8);
        assert!(quota.begin(&alice, &profile(), START).is_ok());
        quota.due(START + 7 * HOUR, false);
        assert!(
            quota.uses(START + 7 * HOUR).is_empty(),
            "{:?}",
            quota.uses(START)
        );
        charge(&quota, &alice, AuditEventClass::User, 9 * MIB, START);
        quota.set(0);
        assert!(!quota.is_on());
        assert!(quota.begin(&alice, &profile(), START).is_ok());
        charge(&quota, &alice, AuditEventClass::User, 9 * MIB, START);
        assert!(quota.uses(START).is_empty());
    }
}
