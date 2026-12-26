//! How many sessions each user may start.
//!
//! Every start costs a login to the user's store, a browser and records in the audits, also one that fails and one
//! that replaces another. So each user may start [`AT_ONCE`] in a row, and then as many an hour as the operator says.
//!
//! The number in a row is what well-behaved clients need after an outage of the store. Claude Code tries five times
//! within half a minute to connect again, so a user with four agents starts 20 sessions. They get one more after a
//! minute with 60 an hour, so that nobody stays out for long after the outage.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Starts in a row, for whoever did not start any for a while.
pub const AT_ONCE: u32 = 20;
const HOUR: Duration = Duration::from_secs(3600);

/// A clone counts together with the original.
#[derive(Clone, Debug, Default)]
pub struct Starts {
    /// Between two starts of a user, in the long run. `None`: no limit.
    every: Option<Duration>,
    users: Arc<Mutex<HashMap<String, User>>>,
}

#[derive(Debug)]
struct User {
    /// When all of their starts are free again.
    paid: Instant,
    /// The last one failed.
    failed: bool,
}

/// A user started too many.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooMany {
    /// Seconds until the next one is free.
    pub after: u64,
    /// Their last one failed, so this may be the end of an outage and not a client that starts too many.
    pub failed: bool,
}

impl Starts {
    /// 0: no limit.
    pub fn new(per_hour: u32) -> Self {
        Self {
            every: (per_hour > 0).then(|| HOUR / per_hour),
            users: Arc::default(),
        }
    }

    /// The most seconds until whoever has none left gets the next one.
    pub fn longest_wait(&self) -> Option<u64> {
        let every = self.every?;
        Some(every.as_millis().div_ceil(1000) as u64)
    }

    /// Count a start of `user`, unless they have none left.
    pub fn take(&self, user: &str, now: Instant) -> Result<(), TooMany> {
        let Some(every) = self.every else {
            return Ok(());
        };
        let mut users = self.users.lock().unwrap_or_else(PoisonError::into_inner);
        users.retain(|_, user| user.paid > now);
        let known = users.get(user);
        let paid = known.map_or(now, |user| user.paid);
        let wait = paid
            .duration_since(now)
            .saturating_sub(every * (AT_ONCE - 1));
        if !wait.is_zero() {
            return Err(TooMany {
                after: wait.as_millis().div_ceil(1000) as u64,
                failed: known.is_some_and(|user| user.failed),
            });
        }
        let failed = known.is_some_and(|user| user.failed);
        let paid = paid + every;
        users.insert(user.to_string(), User { paid, failed });
        Ok(())
    }

    /// How the last start of `user` went.
    pub fn went(&self, user: &str, ok: bool) {
        let mut users = self.users.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(user) = users.get_mut(user) {
            user.failed = !ok;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How many starts `user` gets at once.
    fn at_once(starts: &Starts, user: &str, now: Instant) -> u32 {
        (0..).find(|_| starts.take(user, now).is_err()).unwrap()
    }

    #[test]
    fn a_user_gets_so_many_in_a_row_and_then_one_after_the_other() {
        let starts = Starts::new(60);
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        assert_eq!(at_once(&starts, "alice", start), 20);
        let too_many = |after| {
            Err(TooMany {
                after,
                failed: false,
            })
        };
        assert_eq!(starts.take("alice", at(0)), too_many(60));
        assert_eq!(starts.take("alice", at(59)), too_many(1));
        assert_eq!(starts.take("alice", at(60)), Ok(()));
        assert_eq!(starts.take("alice", at(60)), too_many(60));
        assert_eq!(starts.longest_wait(), Some(60));
        assert_eq!(at_once(&starts, "bob", start), 20, "not another user's");
        // What was refused did not count.
        assert_eq!(at_once(&starts, "alice", at(60 + 5 * 60)), 5);
        assert_eq!(at_once(&starts, "alice", at(7200)), 20);
        assert_eq!(starts.users.lock().unwrap().len(), 1, "bob is forgotten");
    }

    /// Four agents of a user lose their sessions with an outage of 30 minutes. Each tries five times within 31
    /// seconds, as Claude Code does (code.claude.com/docs/en/mcp, December 2026), and then once a minute.
    #[test]
    fn an_outage_of_the_store_locks_nobody_out_for_long() {
        let starts = Starts::new(60);
        let start = Instant::now();
        let tries = [0, 1, 3, 7, 15].into_iter().chain((1..=30).map(|m| m * 60));
        for secs in tries {
            let now = start + Duration::from_secs(secs);
            for _ in 0..4 {
                match starts.take("alice", now) {
                    Ok(()) => starts.went("alice", false),
                    Err(refused) => assert!(refused.failed && refused.after <= 60),
                }
            }
        }
        // All four are back after four more minutes, the first after one.
        let end = start + Duration::from_secs(30 * 60);
        for minute in 1..=4 {
            let now = end + Duration::from_secs(minute * 60);
            assert_eq!(starts.take("alice", now), Ok(()), "{minute}");
            starts.went("alice", true);
        }
    }

    #[test]
    fn without_a_limit_nothing_is_kept() {
        let starts = Starts::new(0);
        let now = Instant::now();
        assert!((0..1000).all(|_| starts.take("alice", now).is_ok()));
        starts.went("alice", false);
        assert!(starts.users.lock().unwrap().is_empty());
    }
}
