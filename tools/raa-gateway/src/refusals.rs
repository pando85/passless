//! Bounds what refused requests write to the audit log.
//!
//! Anyone who reaches the gateway can have requests refused, and the daemon's audit is on the same
//! volume: a full one stops every sign-in. In each window of [`WINDOW`]:
//!
//! - the first few refusals with the same event, outcome, client, user and session are written,
//!   within the budget of their [`Pool`]: each user that a token proved has their own;
//! - so is the first refusal of each tool name of a user, up to [`MAX_TOOLS`], whatever is left of
//!   the budget;
//! - the others are counted. When the window ends, each count is one line, with `suppressed` set.
//!
//! A count has no method and no tool. It keeps the user, and the client and the session only if a
//! refusal like it was written: addresses are cheap to change, and the table must stay small. Past
//! [`MAX_NAMED`] counts, new users share one per event and outcome, without a name.

use crate::audit::Event;

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const WINDOW: Duration = Duration::from_secs(60);
/// The outcome of requests without a token.
pub const NO_CREDENTIALS: &str = "no_credentials";
/// Users with lines of their own in one window; others are only counted.
const MAX_USERS: usize = 50;
/// Tool names of one user that get a line, whatever is left of the budget.
const MAX_TOOLS: usize = 10;
/// Counts in one window before new users get none of their own.
const MAX_NAMED: usize = 1000;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    pub event: Event,
    pub outcome: String,
    pub client: Option<String>,
    pub token_id: Option<String>,
    pub session_id: Option<String>,
}

/// Refusals that share a budget, so that a flood of one kind does not hide the others.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Pool {
    /// Requests without a token.
    NoCredentials,
    /// Wrong tokens.
    Unknown,
    Backoff,
    /// A user that a token proved.
    User(String),
}

impl Pool {
    /// Lines per window.
    fn budget(&self) -> u32 {
        match self {
            Self::NoCredentials | Self::Unknown | Self::Backoff => 30,
            Self::User(_) => 60,
        }
    }
}

impl Key {
    fn pool(&self) -> Pool {
        match (self.event, &self.token_id) {
            (Event::AuthBackoff, _) => Pool::Backoff,
            (_, Some(user)) => Pool::User(user.clone()),
            (_, None) if self.outcome == NO_CREDENTIALS => Pool::NoCredentials,
            (_, None) => Pool::Unknown,
        }
    }

    /// Lines per window with this key.
    fn limit(&self) -> u32 {
        match self.event {
            Event::Refusal => 30,
            _ => 10,
        }
    }
}

/// What a [`Pool`] has used of its limits.
#[derive(Debug, Default)]
struct Used {
    lines: u32,
    tools: HashSet<String>,
}

/// Refusals that were counted instead of written.
#[derive(Debug, PartialEq, Eq)]
pub struct Suppressed {
    pub key: Key,
    pub count: u64,
}

#[derive(Debug)]
pub struct Refusals {
    window: Duration,
    start: Option<Instant>,
    /// Lines written, per key: no more keys than the limits allow lines.
    written: HashMap<Key, u32>,
    used: HashMap<Pool, Used>,
    suppressed: HashMap<Key, u64>,
}

impl Refusals {
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            start: None,
            written: HashMap::new(),
            used: HashMap::new(),
            suppressed: HashMap::new(),
        }
    }

    /// Whether to write this refusal; otherwise it is counted. Call [`Self::take_due`] first.
    pub fn admit(&mut self, key: Key, tool: Option<&str>, now: Instant) -> bool {
        self.start.get_or_insert(now);
        let written = self.written.get(&key).copied();
        if self.has_room(&key, tool, written.unwrap_or(0)) {
            *self.written.entry(key).or_default() += 1;
            return true;
        }
        let key = if written.is_some() {
            key
        } else {
            let mut key = Key {
                client: None,
                session_id: None,
                ..key
            };
            if self.suppressed.len() >= MAX_NAMED && !self.suppressed.contains_key(&key) {
                key.token_id = None;
            }
            key
        };
        *self.suppressed.entry(key).or_default() += 1;
        false
    }

    /// Take a line from the pool of `key`, which has `written` lines, if one is left.
    fn has_room(&mut self, key: &Key, tool: Option<&str>, written: u32) -> bool {
        let pool = key.pool();
        if matches!(pool, Pool::User(_)) && !self.used.contains_key(&pool) {
            let users = self.used.keys().filter(|p| matches!(p, Pool::User(_)));
            if users.count() >= MAX_USERS {
                return false;
            }
        }
        let budget = pool.budget();
        let used = self.used.entry(pool).or_default();
        if let Some(tool) = tool
            && used.tools.len() < MAX_TOOLS
            && used.tools.insert(tool.to_string())
        {
            return true;
        }
        let room = written < key.limit() && used.lines < budget;
        used.lines += u32::from(room);
        room
    }

    /// The counts of the window, if it has ended.
    pub fn take_due(&mut self, now: Instant) -> Vec<Suppressed> {
        match self.start {
            Some(start) if now.saturating_duration_since(start) >= self.window => self.take(),
            _ => Vec::new(),
        }
    }

    /// End the window now.
    pub fn take(&mut self) -> Vec<Suppressed> {
        std::mem::replace(self, Self::new(self.window))
            .suppressed
            .into_iter()
            .map(|(key, count)| Suppressed { key, count })
            .collect()
    }
}

/// Lets a message through once a minute: anyone who reaches the port can cause it.
#[derive(Debug, Default)]
pub(crate) struct Rarely(Mutex<Option<Instant>>);

impl Rarely {
    pub(crate) fn now(&self) -> bool {
        let mut last = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let due = last.is_none_or(|at| at.elapsed() >= WINDOW);
        if due {
            *last = Some(Instant::now());
        }
        due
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

    fn refused_call(user: &str, outcome: &str) -> Key {
        Key {
            event: Event::Refusal,
            outcome: outcome.to_string(),
            client: None,
            token_id: Some(user.to_string()),
            session_id: Some(format!("session of {user}")),
        }
    }

    fn total(suppressed: &[Suppressed]) -> u64 {
        suppressed.iter().map(|s| s.count).sum()
    }

    #[test]
    fn writes_the_first_refusals_and_counts_the_rest() {
        let (mut refusals, now) = (Refusals::new(WINDOW), Instant::now());
        let written = (0..1000)
            .filter(|_| refusals.admit(failure("a", None), None, now))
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
        assert!(
            refusals.admit(failure("a", None), None, now + WINDOW),
            "again"
        );
    }

    #[test]
    fn changing_addresses_does_not_get_around_it() {
        let (mut refusals, now) = (Refusals::new(WINDOW), Instant::now());
        let written = (0..100_000)
            .filter(|i| refusals.admit(failure(&i.to_string(), None), None, now))
            .count();
        assert_eq!(written, Pool::Unknown.budget() as usize);
        assert!(refusals.written.len() <= written);
        let counts = refusals.take();
        assert_eq!(counts.len(), 1);
        assert_eq!(counts[0].key.client, None);
        assert_eq!(total(&counts), 100_000 - written as u64);
    }

    #[test]
    fn a_flood_does_not_hide_a_user() {
        let (mut refusals, now) = (Refusals::new(WINDOW), Instant::now());
        for _ in 0..1000 {
            refusals.admit(failure("proxy", None), None, now);
        }
        assert!(refusals.admit(failure("proxy", Some("oidc:idp:eve")), None, now));

        // Users without lines of their own are still counted by name.
        for i in 0..100 {
            refusals.admit(failure("proxy", Some(&format!("user {i}"))), None, now);
        }
        assert!(!refusals.admit(failure("proxy", Some("last")), None, now));
        let counts = refusals.take();
        assert!(
            counts
                .iter()
                .any(|s| s.key.token_id.as_deref() == Some("last") && s.count == 1)
        );
    }

    #[test]
    fn requests_without_a_token_do_not_hide_a_wrong_one() {
        let (mut refusals, now) = (Refusals::new(WINDOW), Instant::now());
        for i in 0..1000 {
            let key = Key {
                outcome: NO_CREDENTIALS.to_string(),
                ..failure(&i.to_string(), None)
            };
            refusals.admit(key, None, now);
        }
        assert!(refusals.admit(failure("guesser", None), None, now));
    }

    #[test]
    fn a_user_cannot_use_up_the_lines_of_another() {
        let (mut refusals, now) = (Refusals::new(WINDOW), Instant::now());
        let written = (0..1000)
            .filter(|i| refusals.admit(refused_call("eve", &(i % 10).to_string()), None, now))
            .count();
        assert_eq!(written, 60);
        assert!(refusals.admit(refused_call("bob", "refused"), None, now));
    }

    #[test]
    fn a_new_tool_name_gets_a_line() {
        let (mut refusals, now) = (Refusals::new(WINDOW), Instant::now());
        let call = || refused_call("eve", "refused");
        let written = (0..1000)
            .filter(|_| refusals.admit(call(), Some("junk"), now))
            .count();
        assert_eq!(written, 30);
        assert!(refusals.admit(call(), Some("browser_evaluate"), now));
        assert!(!refusals.admit(call(), Some("browser_evaluate"), now));

        // Not without end.
        let written = (0..1000)
            .filter(|i| refusals.admit(call(), Some(&i.to_string()), now))
            .count();
        assert_eq!(written, MAX_TOOLS - 2);
    }

    #[test]
    fn many_users_write_a_bounded_number_of_lines() {
        let (mut refusals, now) = (Refusals::new(WINDOW), Instant::now());
        let mut written = 0;
        for user in 0..200 {
            for i in 0..200 {
                let key = refused_call(&user.to_string(), &(i % 5).to_string());
                written += usize::from(refusals.admit(key, Some(&i.to_string()), now));
            }
        }
        assert_eq!(written, MAX_USERS * (60 + MAX_TOOLS));
        let counts = refusals.take();
        assert!(counts.iter().all(|s| s.key.token_id.is_some()));
        assert_eq!(total(&counts), 200 * 200 - written as u64);
    }

    #[test]
    fn the_table_of_users_is_bounded() {
        let (mut refusals, now) = (Refusals::new(WINDOW), Instant::now());
        let user = |i: usize| failure("proxy", Some(&i.to_string()));
        let written = (0..5000)
            .filter(|i| refusals.admit(user(*i), None, now))
            .count();
        // A user who has a count keeps it when the table is full.
        assert!(!refusals.admit(user(MAX_USERS), None, now));
        let counts = refusals.take();
        assert_eq!(counts.len(), MAX_NAMED + 1);
        assert_eq!(total(&counts), 5001 - written as u64);
        let count = |name: Option<&str>| {
            let mut counts = counts.iter();
            counts
                .find(|s| s.key.token_id.as_deref() == name)
                .map(|s| s.count)
        };
        assert_eq!(count(Some(&MAX_USERS.to_string())), Some(2));
    }
}
