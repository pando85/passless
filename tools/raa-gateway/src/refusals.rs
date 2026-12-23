//! Bounds what refused requests write to the audit log.
//!
//! Anyone who reaches the gateway can have requests refused, and the daemon's audit is on the same
//! volume: a full one stops every sign-in. In each window of [`WINDOW`]:
//!
//! - the first few refusals with the same event, outcome, client, user and session are
//!   written, within the budget of their [`Class`];
//! - the others are counted. When the window ends, each count is one line, with `suppressed` set.
//!
//! A user that a token proved keeps their name in the counts. An unknown client keeps its address
//! only if a refusal of it was written: addresses are cheap to change, and the table must stay
//! small. The others share one count per event and outcome.

use crate::audit::Event;

use std::collections::HashMap;
use std::time::{Duration, Instant};

pub const WINDOW: Duration = Duration::from_secs(60);
/// Users with a count of their own in one window.
const MAX_NAMED: usize = 1000;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    pub event: Event,
    pub outcome: String,
    pub client: Option<String>,
    pub token_id: Option<String>,
    pub session_id: Option<String>,
}

/// Refusals that share a budget, so that a flood of one class does not hide the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Class {
    /// Nobody proved who they are.
    Unknown,
    /// Failed authentication of a user that the token proved.
    User,
    Backoff,
    /// Calls refused within a session.
    Session,
}

impl Class {
    /// Lines per window.
    fn budget(self) -> u32 {
        match self {
            Self::Unknown | Self::Backoff => 30,
            Self::User => 60,
            Self::Session => 120,
        }
    }

    /// Lines per window with the same key.
    fn per_key(self) -> u32 {
        match self {
            Self::Unknown | Self::Backoff | Self::User => 10,
            Self::Session => 30,
        }
    }
}

impl Key {
    fn class(&self) -> Class {
        match (self.event, &self.token_id) {
            (Event::AuthBackoff, _) => Class::Backoff,
            (Event::Refusal, _) => Class::Session,
            (_, Some(_)) => Class::User,
            (_, None) => Class::Unknown,
        }
    }
}

/// Refusals that were counted instead of written.
#[derive(Debug, PartialEq, Eq)]
pub struct Suppressed {
    pub key: Key,
    pub count: u64,
}

#[derive(Debug, Default)]
pub struct Refusals {
    start: Option<Instant>,
    /// Lines written, per key: no more keys than the budgets allow lines.
    written: HashMap<Key, u32>,
    used: HashMap<Class, u32>,
    suppressed: HashMap<Key, u64>,
}

impl Refusals {
    /// Whether to write this refusal; otherwise it is counted. Call [`Self::take_due`] first.
    pub fn admit(&mut self, key: Key, now: Instant) -> bool {
        self.start.get_or_insert(now);
        let known = self.written.get(&key).copied();
        let class = key.class();
        let used = self.used.entry(class).or_default();
        if known.unwrap_or(0) < class.per_key() && *used < class.budget() {
            *used += 1;
            *self.written.entry(key).or_default() += 1;
            return true;
        }
        let key = if known.is_some() {
            key
        } else {
            let named = self.suppressed.len() < MAX_NAMED;
            Key {
                client: None,
                session_id: None,
                token_id: key.token_id.filter(|_| named),
                ..key
            }
        };
        *self.suppressed.entry(key).or_default() += 1;
        false
    }

    /// The counts of the window, if it has ended.
    pub fn take_due(&mut self, now: Instant) -> Vec<Suppressed> {
        match self.start {
            Some(start) if now.saturating_duration_since(start) >= WINDOW => self.take(),
            _ => Vec::new(),
        }
    }

    /// End the window now.
    pub fn take(&mut self) -> Vec<Suppressed> {
        std::mem::take(self)
            .suppressed
            .into_iter()
            .map(|(key, count)| Suppressed { key, count })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failure(client: &str, token_id: Option<&str>) -> Key {
        Key {
            event: Event::AuthFailure,
            outcome: "refused".to_string(),
            client: Some(client.to_string()),
            token_id: token_id.map(str::to_string),
            session_id: None,
        }
    }

    fn total(suppressed: &[Suppressed]) -> u64 {
        suppressed.iter().map(|s| s.count).sum()
    }

    #[test]
    fn writes_the_first_refusals_and_counts_the_rest() {
        let (mut refusals, now) = (Refusals::default(), Instant::now());
        let written = (0..1000)
            .filter(|_| refusals.admit(failure("a", None), now))
            .count();
        assert_eq!(written, 10);
        assert!(refusals.take_due(now + WINDOW / 2).is_empty());
        assert_eq!(
            refusals.take_due(now + WINDOW),
            [Suppressed {
                key: failure("a", None),
                count: 990
            }]
        );
        assert!(refusals.admit(failure("a", None), now + WINDOW), "again");
    }

    #[test]
    fn changing_addresses_does_not_get_around_it() {
        let (mut refusals, now) = (Refusals::default(), Instant::now());
        let written = (0..100_000)
            .filter(|i| refusals.admit(failure(&i.to_string(), None), now))
            .count();
        assert_eq!(written, Class::Unknown.budget() as usize);
        assert!(refusals.written.len() <= written);
        let counts = refusals.take();
        assert_eq!(counts.len(), 1);
        assert_eq!(counts[0].key.client, None);
        assert_eq!(total(&counts), 100_000 - written as u64);
    }

    #[test]
    fn a_flood_does_not_hide_a_user() {
        let (mut refusals, now) = (Refusals::default(), Instant::now());
        for _ in 0..1000 {
            refusals.admit(failure("proxy", None), now);
        }
        assert!(refusals.admit(failure("proxy", Some("oidc:idp:eve")), now));

        // Past the budget of their class, users are still counted by name.
        for i in 0..100 {
            refusals.admit(failure("proxy", Some(&format!("user {i}"))), now);
        }
        assert!(!refusals.admit(failure("proxy", Some("last")), now));
        let counts = refusals.take();
        assert!(
            counts
                .iter()
                .any(|s| s.key.token_id.as_deref() == Some("last") && s.count == 1)
        );
    }

    #[test]
    fn the_table_of_users_is_bounded() {
        let (mut refusals, now) = (Refusals::default(), Instant::now());
        let written = (0..5000)
            .filter(|i| refusals.admit(failure("proxy", Some(&i.to_string())), now))
            .count();
        let counts = refusals.take();
        assert_eq!(counts.len(), MAX_NAMED + 1);
        assert_eq!(total(&counts), 5000 - written as u64);
    }
}
