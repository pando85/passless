//! Authentication back-off per client address.
//!
//! Every wrong bearer token counts as a failure of the client address it came from. After
//! `after` failures the client must wait before its next attempt: `initial`, then twice as long
//! after each further failure, up to `max`. While it waits, requests get HTTP 429 with
//! `Retry-After` and the token is not checked. A client's failures are forgotten `window` after
//! its last one (a success does not reset them, so a valid token does not buy free guesses).
//! [`Backoff::attempt`] checks the wait, verifies the token and counts the failure under one lock,
//! so concurrent requests cannot all pass the check before any failure is counted.
//!
//! The client address is the TCP peer, unless the peer is a configured trusted proxy: then the
//! nearest `X-Forwarded-For` hop that is not a trusted proxy. IPv6 addresses are keyed by their
//! /64, the smallest block a single host usually controls. The table holds at most `capacity`
//! clients; the stalest are dropped first.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Back-off parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackoffConfig {
    /// Failures before the first wait; 0 disables the back-off.
    pub after: u32,
    pub initial: Duration,
    pub max: Duration,
    /// How long after its last failure a client is forgotten.
    pub window: Duration,
    /// Most clients tracked at once.
    pub capacity: usize,
}

impl Default for BackoffConfig {
    fn default() -> Self {
        Self {
            after: 5,
            initial: Duration::from_secs(1),
            max: Duration::from_secs(300),
            window: Duration::from_secs(900),
            capacity: 4096,
        }
    }
}

impl BackoffConfig {
    /// The wait after the `failures`-th failure, if any.
    pub fn delay(&self, failures: u32) -> Option<Duration> {
        if self.after == 0 || failures < self.after {
            return None;
        }
        let doublings = (failures - self.after).min(32);
        let delay = self
            .initial
            .checked_mul(1u32 << doublings.min(31))
            .unwrap_or(self.max);
        Some(delay.min(self.max))
    }
}

/// An IP network: an address and a prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, canonical(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                mask_v4(ip, self.prefix) == mask_v4(net, self.prefix)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                mask_v6(ip, self.prefix) == mask_v6(net, self.prefix)
            }
            _ => false,
        }
    }
}

impl FromStr for IpNet {
    type Err = String;

    /// `ADDRESS` or `ADDRESS/PREFIX`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || format!("invalid address or network '{text}'");
        let (addr, prefix) = match text.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (text, None),
        };
        let addr = canonical(addr.parse::<IpAddr>().map_err(|_| invalid())?);
        let bits = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(prefix) => prefix
                .parse::<u8>()
                .ok()
                .filter(|prefix| *prefix <= bits)
                .ok_or_else(invalid)?,
            None => bits,
        };
        Ok(Self { addr, prefix })
    }
}

impl TryFrom<String> for IpNet {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<IpNet> for String {
    fn from(net: IpNet) -> Self {
        net.to_string()
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bits = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.prefix == bits {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

fn mask_v4(ip: Ipv4Addr, prefix: u8) -> u32 {
    let bits = u32::from(ip);
    if prefix == 0 {
        0
    } else {
        bits & (u32::MAX << (32 - u32::from(prefix)))
    }
}

fn mask_v6(ip: Ipv6Addr, prefix: u8) -> u128 {
    let bits = u128::from(ip);
    if prefix == 0 {
        0
    } else {
        bits & (u128::MAX << (128 - u32::from(prefix)))
    }
}

/// IPv4-mapped IPv6 addresses as IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Which hops may say who the client is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxies {
    nets: Vec<IpNet>,
}

impl TrustedProxies {
    pub fn new(nets: Vec<IpNet>) -> Self {
        Self { nets }
    }

    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }

    fn trusts(&self, ip: IpAddr) -> bool {
        self.nets.iter().any(|net| net.contains(ip))
    }

    /// The client address of a request from `peer` with these `X-Forwarded-For` header values,
    /// in order. Forwarded addresses are believed only as far as the chain of trusted proxies
    /// reaches: walking from the peer leftwards, the first hop that is not trusted is the client.
    /// An unparsable hop stops the walk at the last address known.
    pub fn client<'a>(&self, peer: IpAddr, forwarded: impl IntoIterator<Item = &'a str>) -> IpAddr {
        let mut client = canonical(peer);
        if !self.trusts(client) {
            return client;
        }
        let hops: Vec<&str> = forwarded
            .into_iter()
            .flat_map(|value| value.split(','))
            .map(str::trim)
            .collect();
        for hop in hops.into_iter().rev() {
            let Some(ip) = parse_hop(hop) else {
                break;
            };
            client = ip;
            if !self.trusts(ip) {
                break;
            }
        }
        client
    }
}

/// `1.2.3.4`, `1.2.3.4:5678`, `2001:db8::1` or `[2001:db8::1]:5678`.
fn parse_hop(hop: &str) -> Option<IpAddr> {
    if let Ok(ip) = hop.parse::<IpAddr>() {
        return Some(canonical(ip));
    }
    hop.parse::<SocketAddr>()
        .ok()
        .map(|addr| canonical(addr.ip()))
}

/// The key a client's failures are counted under: its address, or its /64 for IPv6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientKey(IpAddr);

impl ClientKey {
    pub fn new(ip: IpAddr) -> Self {
        match canonical(ip) {
            IpAddr::V6(v6) => Self(IpAddr::V6(Ipv6Addr::from(mask_v6(v6, 64)))),
            v4 => Self(v4),
        }
    }
}

impl fmt::Display for ClientKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            IpAddr::V6(v6) => write!(f, "{v6}/64"),
            v4 => write!(f, "{v4}"),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    failures: u32,
    last_failure: Instant,
    blocked_until: Option<Instant>,
    /// Whether a refused request has been audited during the current wait.
    throttle_reported: bool,
}

/// A refused request: how long the client must still wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Throttled {
    pub retry_after: Duration,
    /// The first refusal of this wait (the only one worth auditing).
    pub first: bool,
}

/// The outcome of [`Backoff::attempt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attempt<T> {
    /// The credentials were verified.
    Accepted(T),
    /// The client must wait; the credentials were not checked.
    Throttled(Throttled),
    /// The credentials were refused; `delay` is the wait the failure started, if any.
    Refused { delay: Option<Duration> },
}

/// The failure table.
pub struct Backoff {
    config: BackoffConfig,
    table: Mutex<HashMap<ClientKey, Entry>>,
}

impl Backoff {
    pub fn new(config: BackoffConfig) -> Self {
        Self {
            config,
            table: Mutex::new(HashMap::new()),
        }
    }

    pub fn config(&self) -> &BackoffConfig {
        &self.config
    }

    fn forget_after(&self) -> Duration {
        self.config.window.max(self.config.max)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<ClientKey, Entry>> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether `client` must wait before trying again. Advisory (a cheap early refusal):
    /// [`Backoff::attempt`] checks again.
    pub fn check(&self, client: ClientKey, now: Instant) -> Option<Throttled> {
        Self::check_locked(&mut self.lock(), client, now)
    }

    /// One authentication attempt, atomically: refused without calling `verify` while `client`
    /// must wait; otherwise `verify` runs and, when it fails and `counts`, the failure is counted
    /// before any other attempt of any client is checked. `verify` runs under the table's lock:
    /// keep it short and free of I/O.
    pub fn attempt<T>(
        &self,
        client: ClientKey,
        now: Instant,
        counts: bool,
        verify: impl FnOnce() -> Option<T>,
    ) -> Attempt<T> {
        let mut table = self.lock();
        if let Some(throttled) = Self::check_locked(&mut table, client, now) {
            return Attempt::Throttled(throttled);
        }
        if let Some(verified) = verify() {
            return Attempt::Accepted(verified);
        }
        let delay = if counts {
            self.fail_locked(&mut table, client, now)
        } else {
            None
        };
        Attempt::Refused { delay }
    }

    fn check_locked(
        table: &mut HashMap<ClientKey, Entry>,
        client: ClientKey,
        now: Instant,
    ) -> Option<Throttled> {
        let entry = table.get_mut(&client)?;
        let until = entry.blocked_until.filter(|until| *until > now)?;
        let first = !entry.throttle_reported;
        entry.throttle_reported = true;
        Some(Throttled {
            retry_after: until - now,
            first,
        })
    }

    /// Count a failure; returns the wait it starts, if any.
    pub fn fail(&self, client: ClientKey, now: Instant) -> Option<Duration> {
        self.fail_locked(&mut self.lock(), client, now)
    }

    fn fail_locked(
        &self,
        table: &mut HashMap<ClientKey, Entry>,
        client: ClientKey,
        now: Instant,
    ) -> Option<Duration> {
        if self.config.after == 0 || self.config.capacity == 0 {
            return None;
        }
        let forget = self.forget_after();
        if !table.contains_key(&client) && table.len() >= self.config.capacity {
            table.retain(|_, entry| live(entry, now, forget));
            if table.len() >= self.config.capacity {
                let stalest = table
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_failure)
                    .map(|(key, _)| *key);
                if let Some(stalest) = stalest {
                    table.remove(&stalest);
                }
            }
        }
        let entry = table.entry(client).or_insert(Entry {
            failures: 0,
            last_failure: now,
            blocked_until: None,
            throttle_reported: false,
        });
        if !live(entry, now, forget) {
            entry.failures = 0;
            entry.blocked_until = None;
        }
        entry.failures = entry.failures.saturating_add(1);
        entry.last_failure = now;
        let delay = self.config.delay(entry.failures)?;
        entry.blocked_until = Some(now + delay);
        entry.throttle_reported = false;
        Some(delay)
    }

    /// Drop forgotten clients.
    pub fn prune(&self, now: Instant) {
        let forget = self.forget_after();
        self.lock().retain(|_, entry| live(entry, now, forget));
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn live(entry: &Entry, now: Instant, forget: Duration) -> bool {
    entry.blocked_until.is_some_and(|until| until > now)
        || now.saturating_duration_since(entry.last_failure) < forget
}

/// Whole seconds for `Retry-After`, rounded up and at least 1.
pub fn retry_after_secs(wait: Duration) -> u64 {
    let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    secs.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn key(text: &str) -> ClientKey {
        ClientKey::new(ip(text))
    }

    #[test]
    fn parses_networks() {
        let net: IpNet = "10.0.0.0/8".parse().unwrap();
        assert!(net.contains(ip("10.1.2.3")));
        assert!(net.contains(ip("::ffff:10.9.9.9")));
        assert!(!net.contains(ip("11.0.0.1")));
        assert!(!net.contains(ip("::1")));
        let host: IpNet = "127.0.0.1".parse().unwrap();
        assert!(host.contains(ip("127.0.0.1")));
        assert!(!host.contains(ip("127.0.0.2")));
        assert_eq!(host.to_string(), "127.0.0.1");
        let v6: IpNet = "fd00::/8".parse().unwrap();
        assert!(v6.contains(ip("fdab::1")));
        assert!(!v6.contains(ip("fe80::1")));
        assert_eq!(v6.to_string(), "fd00::/8");
        let all: IpNet = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains(ip("203.0.113.1")));
        for bad in ["", "10.0.0.0/33", "::/129", "10.0.0/8", "host", "1.2.3.4/x"] {
            assert!(bad.parse::<IpNet>().is_err(), "{bad}");
        }
        let parsed: Vec<IpNet> = serde_json::from_str(r#"["::1", "10.0.0.0/8"]"#).unwrap();
        assert_eq!(parsed.len(), 2);
        assert!(serde_json::from_str::<IpNet>(r#""nope""#).is_err());
    }

    #[test]
    fn forwarded_for_is_believed_only_from_trusted_proxies() {
        let none = TrustedProxies::default();
        assert_eq!(
            none.client(ip("192.0.2.1"), ["203.0.113.9"]),
            ip("192.0.2.1")
        );

        let trusted = TrustedProxies::new(vec![
            "127.0.0.1".parse().unwrap(),
            "10.0.0.0/8".parse().unwrap(),
        ]);
        // An untrusted peer's header is ignored.
        assert_eq!(
            trusted.client(ip("192.0.2.1"), ["203.0.113.9"]),
            ip("192.0.2.1")
        );
        // The trusted peer names the client.
        assert_eq!(
            trusted.client(ip("127.0.0.1"), ["203.0.113.9"]),
            ip("203.0.113.9")
        );
        // A spoofed leftmost entry does not help: the nearest untrusted hop wins.
        assert_eq!(
            trusted.client(ip("127.0.0.1"), ["1.1.1.1, 203.0.113.9, 10.0.0.5"]),
            ip("203.0.113.9")
        );
        // Several header lines are one list.
        assert_eq!(
            trusted.client(ip("127.0.0.1"), ["1.1.1.1", "203.0.113.9:4444", "10.0.0.5"]),
            ip("203.0.113.9")
        );
        // Garbage stops the walk at the last known address.
        assert_eq!(
            trusted.client(ip("127.0.0.1"), ["203.0.113.9, junk, 10.0.0.5"]),
            ip("10.0.0.5")
        );
        // No header: the proxy itself.
        assert_eq!(
            trusted.client(ip("127.0.0.1"), std::iter::empty()),
            ip("127.0.0.1")
        );
        // All trusted: the leftmost.
        assert_eq!(
            trusted.client(ip("127.0.0.1"), ["10.0.0.7, 10.0.0.5"]),
            ip("10.0.0.7")
        );
        assert_eq!(
            trusted.client(ip("::ffff:127.0.0.1"), ["[2001:db8::1]:80"]),
            ip("2001:db8::1")
        );
    }

    #[test]
    fn ipv6_clients_are_keyed_by_their_64() {
        assert_eq!(key("2001:db8:1:2:aaaa::1"), key("2001:db8:1:2:bbbb::2"));
        assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
        assert_eq!(key("::ffff:192.0.2.1"), key("192.0.2.1"));
        assert_eq!(key("2001:db8:1:2::9").to_string(), "2001:db8:1:2::/64");
        assert_eq!(key("192.0.2.1").to_string(), "192.0.2.1");
    }

    #[test]
    fn delays_double_up_to_the_cap() {
        let config = BackoffConfig::default();
        let delays: Vec<_> = (1..=15).map(|n| config.delay(n)).collect();
        assert_eq!(delays[..4], [None, None, None, None]);
        assert_eq!(delays[4], Some(Duration::from_secs(1)));
        assert_eq!(delays[5], Some(Duration::from_secs(2)));
        assert_eq!(delays[12], Some(Duration::from_secs(256)));
        assert_eq!(delays[13], Some(Duration::from_secs(300)));
        assert_eq!(config.delay(u32::MAX), Some(Duration::from_secs(300)));
        let off = BackoffConfig { after: 0, ..config };
        assert_eq!(off.delay(100), None);
    }

    #[test]
    fn blocks_after_repeated_failures_and_forgets() {
        let backoff = Backoff::new(BackoffConfig {
            after: 3,
            initial: Duration::from_millis(100),
            max: Duration::from_secs(1),
            window: Duration::from_secs(10),
            capacity: 16,
        });
        let client = key("192.0.2.1");
        let other = key("192.0.2.2");
        let start = Instant::now();
        assert_eq!(backoff.fail(client, start), None);
        assert_eq!(backoff.fail(client, start), None);
        assert_eq!(backoff.check(client, start), None);
        assert_eq!(
            backoff.fail(client, start),
            Some(Duration::from_millis(100))
        );
        let throttled = backoff.check(client, start).unwrap();
        assert_eq!(throttled.retry_after, Duration::from_millis(100));
        assert!(throttled.first);
        assert!(!backoff.check(client, start).unwrap().first);
        assert_eq!(backoff.check(other, start), None);

        let later = start + Duration::from_millis(150);
        assert_eq!(backoff.check(client, later), None);
        assert_eq!(
            backoff.fail(client, later),
            Some(Duration::from_millis(200))
        );
        assert!(backoff.check(client, later).unwrap().first);

        // Forgotten after the window: counting starts again.
        let much_later = later + Duration::from_secs(11);
        assert_eq!(backoff.check(client, much_later), None);
        assert_eq!(backoff.fail(client, much_later), None);
        backoff.prune(much_later + Duration::from_secs(11));
        assert!(backoff.is_empty());
    }

    #[test]
    fn table_is_bounded() {
        let backoff = Backoff::new(BackoffConfig {
            after: 2,
            capacity: 8,
            ..BackoffConfig::default()
        });
        let now = Instant::now();
        let victim = key("192.0.2.200");
        backoff.fail(victim, now);
        assert!(backoff.fail(victim, now).is_some());
        for i in 0..1000u32 {
            let at = now + Duration::from_millis(u64::from(i) + 1);
            backoff.fail(ClientKey::new(IpAddr::V4(Ipv4Addr::from(i))), at);
            assert!(backoff.len() <= 8);
        }
        // Under a flood of new addresses the stalest entries go first; the table never grows.
        assert_eq!(backoff.len(), 8);
        assert_eq!(backoff.check(victim, now + Duration::from_millis(1)), None);
    }

    #[test]
    fn disabled_backoff_tracks_nothing() {
        let backoff = Backoff::new(BackoffConfig {
            after: 0,
            ..BackoffConfig::default()
        });
        let now = Instant::now();
        for _ in 0..100 {
            assert_eq!(backoff.fail(key("192.0.2.1"), now), None);
        }
        assert!(backoff.is_empty());
        assert_eq!(backoff.check(key("192.0.2.1"), now), None);
    }

    #[test]
    fn concurrent_attempts_cannot_pass_the_check_together() {
        let backoff = Backoff::new(BackoffConfig {
            after: 3,
            initial: Duration::from_secs(60),
            ..BackoffConfig::default()
        });
        let client = key("192.0.2.1");
        let now = Instant::now();
        let verified = std::sync::atomic::AtomicUsize::new(0);
        let barrier = std::sync::Barrier::new(64);
        let outcomes: Vec<Attempt<()>> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..64)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        backoff.attempt(client, now, true, || {
                            verified.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            // A slow verification widens any window between check and count.
                            std::thread::sleep(Duration::from_millis(2));
                            None
                        })
                    })
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        // Exactly `after` guesses were checked; the third started the wait.
        assert_eq!(verified.into_inner(), 3);
        let refused: Vec<_> = outcomes
            .iter()
            .filter_map(|outcome| match outcome {
                Attempt::Refused { delay } => Some(*delay),
                _ => None,
            })
            .collect();
        assert_eq!(refused.len(), 3);
        assert_eq!(
            refused.iter().filter(|delay| delay.is_some()).count(),
            1,
            "{refused:?}"
        );
        let throttled = outcomes
            .iter()
            .filter(|outcome| matches!(outcome, Attempt::Throttled(_)))
            .count();
        assert_eq!(throttled, 61);
    }

    #[test]
    fn attempts_without_credentials_do_not_count() {
        let backoff = Backoff::new(BackoffConfig {
            after: 1,
            ..BackoffConfig::default()
        });
        let client = key("192.0.2.1");
        let now = Instant::now();
        for _ in 0..10 {
            assert_eq!(
                backoff.attempt(client, now, false, || None::<()>),
                Attempt::Refused { delay: None }
            );
        }
        assert_eq!(
            backoff.attempt(client, now, true, || Some(7)),
            Attempt::Accepted(7)
        );
        assert_eq!(
            backoff.attempt(client, now, true, || None::<()>),
            Attempt::Refused {
                delay: Some(Duration::from_secs(1))
            }
        );
        let mut called = false;
        let throttled = backoff.attempt(client, now, true, || {
            called = true;
            Some(())
        });
        assert!(matches!(
            throttled,
            Attempt::Throttled(Throttled { first: true, .. })
        ));
        assert!(!called, "a waiting client's credentials are not checked");
    }

    #[test]
    fn retry_after_rounds_up() {
        assert_eq!(retry_after_secs(Duration::from_millis(1)), 1);
        assert_eq!(retry_after_secs(Duration::from_millis(1000)), 1);
        assert_eq!(retry_after_secs(Duration::from_millis(1001)), 2);
        assert_eq!(retry_after_secs(Duration::ZERO), 1);
    }
}
