//! What each user's requests may write into the audit file, so that they do not push out the lines of others.
//!
//! Only lines about requests that were served count, and only they are left out: starts and ends of sessions, refusals
//! and failed sign-ins are not asked here. A user's share comes back evenly over the day. Whoever has used it up
//! is served as before, and their requests are counted: every [`WINDOW`], each session, method, tool and outcome gets
//! one line with the number. The log of the gateway says who it is.

use crate::audit::Event;

use std::collections::HashMap;
use std::time::{Duration, Instant};

pub const WINDOW: Duration = Duration::from_secs(600);
const DAY: Duration = Duration::from_secs(86_400);
/// Counts of a user in one window that name the session, the method and the tool.
const MAX_NAMED: usize = 40;
/// Counts after those, which name the session, so that nobody can hide it behind many names. Others say only the outcome.
const MAX_SESSIONS: usize = 20;
/// Between two messages about a user.
const TELL_EVERY: Duration = Duration::from_secs(3600);

/// Requests that are counted together.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Kind {
    pub event: Event,
    pub outcome: &'static str,
    pub session_id: Option<String>,
    pub method: Option<String>,
    pub tool: Option<String>,
}

/// Requests of a user that have no line of their own.
#[derive(Debug, PartialEq, Eq)]
pub struct Counted {
    pub token_id: String,
    pub kind: Kind,
    pub count: u64,
}

#[derive(Debug)]
struct User {
    /// When all of their share is free again.
    free: Instant,
    counted: HashMap<Kind, u64>,
    /// When the log said that they are only counted.
    told: Option<Instant>,
}

impl User {
    /// What a request of this `kind` is counted as.
    fn counted_as(&self, kind: Kind) -> Kind {
        let of_session = Kind {
            method: None,
            tool: None,
            ..kind.clone()
        };
        let of_nothing = Kind {
            session_id: None,
            ..of_session.clone()
        };
        let most = [MAX_NAMED, MAX_NAMED + MAX_SESSIONS];
        [kind, of_session]
            .into_iter()
            .zip(most)
            .find(|(kind, most)| self.counted.len() < *most || self.counted.contains_key(kind))
            .map_or(of_nothing, |(kind, _)| kind)
    }
}

#[derive(Debug)]
pub struct AuditShare {
    /// Bytes that each user may write in a day, never 0.
    a_day: u64,
    window: Duration,
    /// Since when requests are counted.
    since: Option<Instant>,
    users: HashMap<String, User>,
}

impl AuditShare {
    /// `None` for 0: any amount.
    pub fn new(bytes_a_day: u64, window: Duration) -> Option<Self> {
        (bytes_a_day > 0).then(|| Self {
            a_day: bytes_a_day,
            window,
            since: None,
            users: HashMap::new(),
        })
    }

    /// Whether to write this line of `bytes`; otherwise it is counted.
    pub fn admit(&mut self, token_id: &str, kind: Kind, bytes: usize, now: Instant) -> bool {
        if !self.users.contains_key(token_id) {
            let user = User {
                free: now,
                counted: HashMap::new(),
                told: None,
            };
            self.users.insert(token_id.to_string(), user);
        }
        let Some(user) = self.users.get_mut(token_id) else {
            return true;
        };
        let cost = DAY.as_nanos() * bytes as u128 / u128::from(self.a_day);
        let cost = Duration::from_nanos(u64::try_from(cost).unwrap_or(u64::MAX));
        let used = user.free.saturating_duration_since(now) + cost;
        if used <= DAY {
            user.free = now + used;
            return true;
        }
        self.since.get_or_insert(now);
        let kind = user.counted_as(kind);
        *user.counted.entry(kind).or_default() += 1;
        if user
            .told
            .is_none_or(|told| now.saturating_duration_since(told) >= TELL_EVERY)
        {
            user.told = Some(now);
            log::warn!(
                "the audit file only counts the requests of {token_id} for now: they have used up audit_mib_per_day"
            );
        }
        false
    }

    /// The counts of the window, if it has ended.
    pub fn take_due(&mut self, now: Instant) -> Vec<Counted> {
        self.users
            .retain(|_, user| user.free > now || !user.counted.is_empty());
        match self.since {
            Some(since) if now.saturating_duration_since(since) >= self.window => self.take(),
            _ => Vec::new(),
        }
    }

    /// End the window now.
    pub fn take(&mut self) -> Vec<Counted> {
        self.since = None;
        let counted = self.users.iter_mut().flat_map(|(token_id, user)| {
            let counted = std::mem::take(&mut user.counted);
            counted.into_iter().map(|(kind, count)| Counted {
                token_id: token_id.clone(),
                kind,
                count,
            })
        });
        counted.collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(session: &str, tool: &str) -> Kind {
        Kind {
            event: Event::Request,
            outcome: "ok",
            session_id: Some(session.into()),
            method: Some("tools/call".into()),
            tool: Some(tool.into()),
        }
    }

    fn admitted(share: &mut AuditShare, user: &str, times: usize, now: Instant) -> usize {
        (0..times)
            .filter(|_| share.admit(user, kind("s1", "browser_click"), 100, now))
            .count()
    }

    #[test]
    fn a_share_is_used_up_and_comes_back_over_the_day() {
        let mut share = AuditShare::new(10_000, WINDOW).unwrap();
        let start = Instant::now();
        assert_eq!(admitted(&mut share, "alice", 150, start), 100);
        assert_eq!(admitted(&mut share, "bob", 5, start), 5, "a share each");
        // A quarter of a day later, a quarter of it.
        assert_eq!(admitted(&mut share, "alice", 150, start + DAY / 4), 25);
        assert_eq!(admitted(&mut share, "alice", 150, start + DAY * 3), 100);
        assert!(AuditShare::new(0, WINDOW).is_none());
    }

    #[test]
    fn what_is_not_written_is_counted_once_a_window() {
        let mut share = AuditShare::new(10_000, WINDOW).unwrap();
        let start = Instant::now();
        admitted(&mut share, "alice", 130, start);
        assert_eq!(share.take_due(start + WINDOW / 2), []);
        let counted = Counted {
            token_id: "alice".into(),
            kind: kind("s1", "browser_click"),
            count: 30,
        };
        assert_eq!(share.take_due(start + WINDOW), [counted]);
        assert_eq!(share.take_due(start + WINDOW * 2), [], "only once");
        assert_eq!(share.users.len(), 1);
        share.take_due(start + DAY * 2);
        assert!(share.users.is_empty(), "nobody is remembered for ever");
    }

    #[test]
    fn counts_of_a_user_with_many_names_stay_few() {
        let mut share = AuditShare::new(1, WINDOW).unwrap();
        let now = Instant::now();
        for call in 0..1000 {
            assert!(!share.admit("alice", kind("s1", &format!("tool{call}")), 100, now));
        }
        // A session that comes after all names are used up is still named, unless there are very many.
        for session in 2..100 {
            assert!(!share.admit(
                "alice",
                kind(&format!("s{session}"), "browser_click"),
                100,
                now
            ));
        }
        let counted = share.take();
        assert_eq!(counted.iter().map(|c| c.count).sum::<u64>(), 1098);
        let of = |session: Option<&str>| {
            let without_tool = counted.iter().filter(|c| c.kind.tool.is_none());
            let of_session = without_tool.filter(|c| c.kind.session_id.as_deref() == session);
            of_session.map(|c| c.count).collect::<Vec<_>>()
        };
        assert_eq!(of(Some("s1")), [960]);
        assert_eq!(of(Some("s2")), [1]);
        assert_eq!(of(Some("s20")), [1]);
        assert!(of(Some("s21")).is_empty());
        assert_eq!(of(None), [79]);
        assert_eq!(counted.len(), MAX_NAMED + MAX_SESSIONS + 1);
        // The next window names them again.
        share.admit("alice", kind("s99", "browser_click"), 100, now);
        assert_eq!(share.take()[0].kind, kind("s99", "browser_click"));
    }

    #[test]
    fn the_log_tells_of_a_user_once_an_hour() {
        let mut share = AuditShare::new(1, WINDOW).unwrap();
        let start = Instant::now();
        let mut told_after = |minutes: u64| {
            let now = start + Duration::from_secs(minutes * 60);
            share.admit("alice", kind("s1", "browser_click"), 100, now);
            share.users["alice"].told == Some(now)
        };
        assert_eq!(
            [0, 1, 59, 60, 61].map(&mut told_after),
            [true, false, false, true, false]
        );
    }
}
