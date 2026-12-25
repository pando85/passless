//! Stopping without cutting sessions, for gateways that others can stand in for.
//!
//! A gateway that drains opens no session, and tells its peers so. It serves those that it has, and sends
//! on what belongs to others, until its sessions have ended or the time is up.

use std::time::Duration;

pub const DEFAULT_LIMIT: u64 = 600;
pub const DEFAULT_IDLE: u64 = 300;
/// A day.
pub const MAX_LIMIT: u64 = 86_400;
/// Until every proxy knows that the gateway takes no new clients, some still come.
pub const SETTLE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy)]
pub struct Drain {
    /// How long sessions may go on.
    pub limit: Duration,
    /// A session without a request for this long counts as finished.
    pub idle: Duration,
    /// How long it takes at least, also without sessions.
    pub settle: Duration,
}
