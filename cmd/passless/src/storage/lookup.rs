//! Looks up the address of Vault.
//!
//! Every request looks the name up, and the system's resolver waits 5 seconds, all that a request has, before
//! it repeats a question that was lost. So another lookup starts beside the first one after [`BESIDE`], and
//! so on until the time is up. The first answer counts.
//!
//! A lookup cannot be stopped, and has a thread until the resolver gives up. The requests that wait for the
//! same name share the lookups, so there are never more than [`MAX_RUNNING`] of them, also when no DNS server
//! answers.

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use log::debug;
use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::NextTimeout;

/// How long to wait for an answer before the name is looked up once more, at the same time. An error that
/// took as long is the resolver giving up, which it does after 1 second at the earliest (`timeout` in
/// resolv.conf): another lookup may still get an answer.
const BESIDE: Duration = Duration::from_secs(1);
/// How many lookups of one name there can be at once.
const MAX_RUNNING: usize = 8;
/// The room of ureq for them, which panics if there are more.
const MAX_ADDRESSES: usize = 16;
type LookUp = dyn Fn(&str) -> io::Result<Vec<SocketAddr>> + Send + Sync;

/// The addresses, or why there are none.
#[derive(Debug, Clone)]
enum Answer {
    Found(Vec<SocketAddr>),
    /// There is no such name, for example.
    Error(io::ErrorKind, String),
    GaveUp,
}

/// The lookups of one name.
#[derive(Default)]
struct Name {
    running: usize,
    started: Option<Instant>,
    /// Who gets the next answer.
    waiting: Vec<Weak<Sender<Answer>>>,
}

/// The lookups of all requests.
#[derive(Clone)]
pub struct Lookups {
    names: Arc<Mutex<HashMap<String, Name>>>,
    look_up: Arc<LookUp>,
    /// [`BESIDE`]
    beside: Duration,
}

impl std::fmt::Debug for Lookups {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Lookups")
    }
}

impl Lookups {
    /// The ones of this process.
    pub fn shared() -> Self {
        static SHARED: LazyLock<Lookups> =
            LazyLock::new(|| Lookups::with(|name| Ok(name.to_socket_addrs()?.collect())));
        SHARED.clone()
    }

    pub fn with(
        look_up: impl Fn(&str) -> io::Result<Vec<SocketAddr>> + Send + Sync + 'static,
    ) -> Self {
        Self {
            names: Arc::default(),
            look_up: Arc::new(look_up),
            beside: BESIDE,
        }
    }

    /// The addresses of `name`, which is `host:port`, if there is an answer within `limit`.
    fn addresses(&self, name: &str, limit: Duration) -> io::Result<Vec<SocketAddr>> {
        // An address needs no lookup.
        if let Ok(address) = name.parse() {
            return Ok(vec![address]);
        }
        let started = Instant::now();
        let (sender, answer) = channel();
        let sender = Arc::new(sender);
        loop {
            let left = limit.saturating_sub(started.elapsed());
            if left.is_zero() {
                break;
            }
            let next = self.ask(name, &sender)?;
            match answer.recv_timeout(next.min(left)) {
                Ok(Answer::Found(addresses)) => return Ok(addresses),
                Ok(Answer::Error(kind, reason)) => return Err(io::Error::new(kind, reason)),
                // It is time for another one.
                Ok(Answer::GaveUp) | Err(_) => {}
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "no answer of DNS about its address",
        ))
    }

    /// Start a lookup if it is time for one. `sender` gets the next answer. Returns how long to wait for it
    /// before asking again.
    fn ask(&self, name: &str, sender: &Arc<Sender<Answer>>) -> io::Result<Duration> {
        let mut names = lock(&self.names);
        let entry = names.entry(name.to_string()).or_default();
        let sender = Arc::downgrade(sender);
        entry
            .waiting
            .retain(|waiting| waiting.strong_count() > 0 && !waiting.ptr_eq(&sender));
        entry.waiting.push(sender);
        let since = entry
            .started
            .map_or(self.beside, |started| started.elapsed());
        let next = self.beside.saturating_sub(since);
        if entry.running >= MAX_RUNNING || (entry.running > 0 && !next.is_zero()) {
            // Without room for another one, only an answer helps.
            return Ok(if next.is_zero() { self.beside } else { next });
        }
        if entry.running > 0 {
            debug!("no answer yet about the address of Vault: another lookup starts beside it");
        }
        entry.running += 1;
        entry.started = Some(Instant::now());
        drop(names);

        // It goes with the thread, or at once if there is no thread.
        let mut running = Running {
            lookups: self.clone(),
            name: name.to_string(),
            answer: Answer::GaveUp,
        };
        let thread = std::thread::Builder::new().name("vault-lookup".to_string());
        thread.spawn(move || running.wait())?;
        Ok(self.beside)
    }
}

/// A lookup. When it is dropped, everybody who waits for its name gets its answer.
struct Running {
    lookups: Lookups,
    name: String,
    answer: Answer,
}

impl Running {
    fn wait(&mut self) {
        let started = Instant::now();
        self.answer = match (self.lookups.look_up)(&self.name) {
            Ok(addresses) => Answer::Found(addresses),
            Err(_) if started.elapsed() >= self.lookups.beside => Answer::GaveUp,
            Err(e) => Answer::Error(e.kind(), e.to_string()),
        };
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let mut names = lock(&self.lookups.names);
        let Some(entry) = names.get_mut(&self.name) else {
            return;
        };
        entry.running -= 1;
        for waiting in entry
            .waiting
            .drain(..)
            .filter_map(|waiting| waiting.upgrade())
        {
            // Who does not wait any more has another answer, or no time left.
            let _ = waiting.send(self.answer.clone());
        }
        if entry.running == 0 {
            names.remove(&self.name);
        }
    }
}

fn lock(names: &Mutex<HashMap<String, Name>>) -> MutexGuard<'_, HashMap<String, Name>> {
    // Nothing under it panics half-way.
    names
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Resolver for Lookups {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let name = uri
            .scheme()
            .zip(uri.authority())
            .and_then(|(scheme, authority)| DefaultResolver::host_and_port(scheme, authority))
            .ok_or(ureq::Error::HostNotFound)?;
        let found = self.addresses(&name, *timeout.after)?;
        let mut addresses = self.empty();
        let family = config.ip_family();
        for address in family.keep_wanted(found.into_iter()).take(MAX_ADDRESSES) {
            addresses.push(address);
        }
        if addresses.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(addresses)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Condvar;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    const NAME: &str = "vault.example.com:8200";

    /// A system resolver whose first lookups get no answer: they last until it is opened.
    #[derive(Clone, Default)]
    struct Dns {
        lost: Arc<AtomicUsize>,
        asked: Arc<AtomicUsize>,
        open: Arc<(Mutex<bool>, Condvar)>,
    }

    impl Dns {
        fn losing(lost: usize) -> (Self, Lookups) {
            let dns = Self::default();
            dns.lost.store(lost, SeqCst);
            let state = dns.clone();
            let lookups = Lookups::with(move |_| {
                if state.asked.fetch_add(1, SeqCst) >= state.lost.load(SeqCst) {
                    return Ok(vec![address()]);
                }
                let mut open = state.open.0.lock().unwrap();
                while !*open {
                    open = state.open.1.wait(open).unwrap();
                }
                Err(io::Error::other("the resolver gave up"))
            });
            (dns, quick(lookups))
        }
    }

    impl Drop for Dns {
        fn drop(&mut self) {
            *self.open.0.lock().unwrap() = true;
            self.open.1.notify_all();
        }
    }

    fn quick(lookups: Lookups) -> Lookups {
        let beside = Duration::from_millis(200);
        Lookups { beside, ..lookups }
    }

    fn address() -> SocketAddr {
        "192.0.2.1:8200".parse().unwrap()
    }

    #[test]
    fn a_lookup_starts_beside_one_without_an_answer() {
        let (dns, lookups) = Dns::losing(1);
        let start = Instant::now();
        let found = lookups.addresses(NAME, Duration::from_secs(5)).unwrap();
        assert_eq!(found, [address()]);
        assert_eq!(dns.asked.load(SeqCst), 2);
        assert!(start.elapsed() >= lookups.beside);
        assert!(start.elapsed() < Duration::from_secs(4));
    }

    /// The first one is slow and not lost, and its answer comes while others are on their way.
    #[test]
    fn the_first_answer_counts_whoever_gets_it() {
        let asked = AtomicUsize::new(0);
        let lookups = Lookups::with(move |_| {
            let first = asked.fetch_add(1, SeqCst) == 0;
            std::thread::sleep(Duration::from_millis(if first { 500 } else { 60_000 }));
            Ok(vec![address()])
        });
        let lookups = quick(lookups);
        let start = Instant::now();
        let found = lookups.addresses(NAME, Duration::from_secs(5)).unwrap();
        assert_eq!(found, [address()]);
        assert!(start.elapsed() < Duration::from_secs(4));
    }

    #[test]
    fn many_requests_without_dns_share_few_lookups_and_end_in_time() {
        let (dns, lookups) = Dns::losing(usize::MAX);
        let limit = Duration::from_millis(500);
        let start = Instant::now();
        for _ in 0..5 {
            let start = Instant::now();
            std::thread::scope(|scope| {
                for _ in 0..20 {
                    scope.spawn(|| {
                        let error = lookups.addresses(NAME, limit).unwrap_err();
                        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                    });
                }
            });
            assert!(start.elapsed() < limit * 4, "{:?}", start.elapsed());
        }
        // There was time for more.
        assert!(start.elapsed() > lookups.beside * MAX_RUNNING as u32);
        assert_eq!(dns.asked.load(SeqCst), MAX_RUNNING);
        assert_eq!(lock(&lookups.names)[NAME].running, MAX_RUNNING);

        // DNS works again: there is an answer as soon as the resolver gives up on one of the old lookups.
        dns.lost.store(0, SeqCst);
        drop(dns);
        assert_eq!(
            lookups.addresses(NAME, Duration::from_secs(5)).unwrap(),
            [address()]
        );
    }

    #[test]
    fn an_error_is_an_answer_unless_the_resolver_gave_up() {
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        let lookups = Lookups::with(move |_| {
            count.fetch_add(1, SeqCst);
            Err(io::Error::new(io::ErrorKind::NotFound, "no such name"))
        });
        let error = lookups.addresses(NAME, Duration::from_secs(5)).unwrap_err();
        assert_eq!(error.to_string(), "no such name");
        assert_eq!(asked.load(SeqCst), 1);
        assert!(lock(&lookups.names).is_empty());

        let asked = AtomicUsize::new(0);
        let lookups = Lookups::with(move |_| {
            if asked.fetch_add(1, SeqCst) == 0 {
                std::thread::sleep(Duration::from_millis(300));
                return Err(io::Error::other("the resolver gave up"));
            }
            std::thread::sleep(Duration::from_millis(500));
            Ok(vec![address()])
        });
        let lookups = quick(lookups);
        let found = lookups.addresses(NAME, Duration::from_secs(5)).unwrap();
        assert_eq!(found, [address()]);
    }

    #[test]
    fn an_address_is_not_looked_up() {
        let lookups = Lookups::with(|_| panic!("looked up"));
        for address in ["192.0.2.1:8200", "[2001:db8::1]:8200"] {
            let found = lookups.addresses(address, Duration::from_secs(1)).unwrap();
            assert_eq!(found, [address.parse().unwrap()]);
        }
    }
}
