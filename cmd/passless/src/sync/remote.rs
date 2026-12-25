//! What the sync asks of the server, and what the user is told when it does not work.

use super::files::Pins;
use super::state::Destination;

use passless_core::sync::SyncError;
use passless_core::sync::record::SyncRecordV1;

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Clocks that differ more, in seconds, are worth a warning.
pub const CLOCK_WARNING: u64 = 30;

/// The server. Only the sync thread waits for an answer.
pub trait Remote: Send {
    /// The page of the list after that ID. The first one checks first that it is still the server that
    /// the user agreed to.
    fn list(&mut self, after: Option<&str>) -> Result<Page, Failure>;
    fn put(&mut self, id: &str, record: SyncRecordV1) -> Result<(), Failure>;
    /// Also succeeds if there was no copy.
    fn delete(&mut self, id: &str, rp_id: &str) -> Result<(), Failure>;
    /// What the user agreed to at the login. Without it nothing is sent or remembered.
    fn pinned(&self) -> Option<&Pins>;
    /// Whether there is another login than before.
    fn reload(&mut self) -> bool;
    /// Forget the login. Returns why the provider did not end it too, if so.
    fn log_out(&mut self) -> Result<Option<String>, String>;
}

/// Some of the copies at the server.
#[derive(Debug, Default)]
pub struct Page {
    /// By ID in base64url: whether it came through the sync. The server deletes only those.
    pub copies: BTreeMap<String, bool>,
    /// What to ask for next. Without it this is the last page.
    pub next: Option<String>,
    /// How far our clock is ahead of the server's, in seconds. Only the first page tells it.
    pub ahead: Option<i64>,
}

/// Why a request did not work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The server refuses this passkey as it is.
    Refused(SyncError),
    /// The same request can work later, after that time if one is given.
    Later(Option<Duration>),
    Stopped(Stop),
}

/// Why nothing can be sent until somebody does something.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum Stop {
    NotLoggedIn,
    /// Passkeys would go to another server or key, or those of more sites. The user is asked before.
    WaitsForYes {
        to: Destination,
    },
    /// The provider ended the login.
    LoginLost,
    /// The login is for another server or provider than the configuration.
    OtherServer,
    /// The server has another store for the user than at the login.
    OtherStore,
    KeyChanged,
    /// The provider does not take this client.
    Provider {
        why: String,
    },
    /// The server or its Vault does not accept a token that the provider gave just now.
    Unauthorized,
    /// The server does not take this account.
    Refused {
        why: String,
    },
    Off,
    Version,
    CounterMode,
    /// The list of the server has no end that can be waited for.
    List,
    /// So many seconds is our clock ahead of the server's.
    Clock {
        ahead: i64,
    },
}

impl std::fmt::Display for Stop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let login = "run `passless sync login`";
        match self {
            Self::NotLoggedIn => write!(f, "not logged in: {login}"),
            Self::WaitsForYes { .. } => write!(
                f,
                "waiting for your yes: answer the question on the desktop. `passless sync now` shows it again"
            ),
            Self::LoginLost => write!(f, "the login has ended: {login}"),
            Self::OtherServer => write!(
                f,
                "[sync] names another server or login provider than the login is for: run \
                 `passless sync logout`, then `passless sync login`"
            ),
            Self::OtherStore => write!(
                f,
                "the server has another store for you than before: run `passless sync logout`, then \
                 `passless sync login`"
            ),
            Self::KeyChanged => write!(
                f,
                "the server's key changed: ask its operator whether that is right, then {login}"
            ),
            Self::Provider { why } => write!(
                f,
                "the login provider refuses `client_id` or its settings: {why}"
            ),
            Self::Unauthorized => write!(
                f,
                "the server does not accept the login for this: its operator must check the issuer, the \
                 audience and the scope of its [sync], its clock, and with Vault whether the policy lets \
                 you `create`, `read` and `patch` the data and `list` and `delete` the metadata"
            ),
            Self::Refused { why } => write!(f, "the server refuses this account: {why}"),
            Self::Off => write!(f, "the server is too old, or its sync is off"),
            Self::Version => write!(
                f,
                "the server speaks another version of the sync: update passless on both sides"
            ),
            Self::CounterMode => write!(
                f,
                "the server does not have signature_counter = \"clock\", so sites may refuse the copies"
            ),
            Self::List => write!(
                f,
                "the server's list of passkeys is damaged or too long: ask its operator"
            ),
            Self::Clock { ahead } => write!(
                f,
                "the clock of this computer is {} the server's: set the wrong one right",
                clock_difference(*ahead)
            ),
        }
    }
}

/// `12 minutes behind`
pub fn clock_difference(ahead: i64) -> String {
    let side = if ahead < 0 { "behind" } else { "ahead of" };
    match ahead.unsigned_abs() {
        seconds @ ..120 => format!("{seconds} seconds {side}"),
        seconds @ ..7200 => format!("{} minutes {side}", seconds / 60),
        seconds => format!("{} hours {side}", seconds / 3600),
    }
}

/// What the user is told once, until it is solved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// The sync does not run.
    NotStarted(String),
    StoreUnreadable,
    /// So many deletions wait for the user.
    Held(usize),
    /// So many copies are missing at the server: the sync stopped.
    Lost(usize),
    Stopped {
        why: Stop,
        /// So many deletions wait for the server.
        deletions: usize,
    },
    LongOutage,
    /// So many copies stay at the server that the user wanted to be deleted.
    NotDeleted(usize),
    /// Whether passkeys may go to another server or key than `before`, or those of more sites.
    Question {
        to: Destination,
        before: Option<Destination>,
        /// So many deletions wait for the yes.
        deletions: usize,
    },
}

impl std::fmt::Display for Notice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotStarted(why) => write!(
                f,
                "Passkeys are not synced, and deletions do not reach the server: {why}."
            ),
            Self::StoreUnreadable => {
                write!(
                    f,
                    "The passkey store cannot be read, so nothing is compared."
                )
            }
            Self::Held(count) => write!(
                f,
                "Deletions at the server need your confirmation ({count}): run `passless sync now --confirm`."
            ),
            Self::Lost(count) => write!(
                f,
                "Stopped: more than half of the passkeys are missing at the server ({count}). Run `passless sync \
                 resend --all` to send them again, or `passless sync now --confirm` if they were deleted \
                 on purpose."
            ),
            Self::Stopped { why, deletions } => {
                write!(f, "Passkeys are not sent: {why}.")?;
                if *deletions > 0 {
                    write!(
                        f,
                        " Deletions are waiting ({deletions}): agents can still use these passkeys."
                    )?;
                }
                Ok(())
            }
            Self::LongOutage => write!(
                f,
                "The server or the login provider has not answered for a day."
            ),
            Self::NotDeleted(count) => write!(
                f,
                "Passkeys are still at the server ({count}), and agents can use them: it deletes only what \
                 came through the sync. Remove them at their sites, or ask its operator to delete them \
                 (in Vault: `vault kv metadata delete`)."
            ),
            Self::Question { to, .. } => {
                write!(
                    f,
                    "Nothing is sent before you say yes to this: passkeys of {to}."
                )
            }
        }
    }
}
