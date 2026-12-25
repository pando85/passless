//! Looking up names. The system's resolver waits 5 seconds before it repeats a question that was lost, which is
//! longer than most callers can wait. So it is asked again before that, and the first answer counts.

use crate::share::Full;

use std::ffi::{CStr, CString};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::ptr;
use std::time::{Duration, Instant};

use tokio::task::JoinSet;

/// How long to wait for an answer before the resolver is asked again. Each question keeps a thread until the
/// resolver gives up, so there are few of them.
pub const RETRY: Duration = Duration::from_secs(2);
/// An error that took this long may mean that the resolver gave up, which it does after 1 second at the earliest
/// (`timeout` in resolv.conf).
const GIVES_UP: Duration = Duration::from_secs(1);

/// The two kinds of addresses, which are two questions to a DNS server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

/// Why a name has no addresses.
#[derive(Debug)]
pub enum LookupError {
    /// This is the answer, for example that there is no such name.
    Answer(io::Error),
    /// There was no answer in time.
    Late,
    /// There are addresses, but no answer whether there are some of this kind too.
    Without(Family),
    /// Too many lookups are on their way.
    Full,
}

impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Answer(e) => e.fmt(f),
            Self::Late => f.write_str("no answer in time"),
            Self::Without(Family::V4) => f.write_str("no answer about IPv4 addresses"),
            Self::Without(Family::V6) => f.write_str("no answer about IPv6 addresses"),
            Self::Full => f.write_str("too many lookups at once"),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Times {
    retry: Duration,
    gives_up: Duration,
    limit: Duration,
}

impl Times {
    fn new(limit: Duration) -> Self {
        Self {
            retry: RETRY,
            gives_up: GIVES_UP,
            limit,
        }
    }
}

/// The addresses of `name`, if they are known within `limit`. Each question takes a `place`, and has it until its
/// thread is free again, also when nobody waits for the answer any more.
///
/// If the resolver gets an answer about one kind of addresses only, these are all: see [`all_addresses`].
pub async fn addresses<P: Send + 'static>(
    name: &str,
    limit: Duration,
    place: impl Fn() -> Result<P, Full>,
) -> Result<Vec<IpAddr>, LookupError> {
    let name = name.to_string();
    let resolve = move || {
        let found = (name.as_str(), 0).to_socket_addrs()?;
        Ok(found.map(|address| address.ip()).collect())
    };
    first_answer(resolve, place, Times::new(limit)).await
}

/// Like [`addresses`], but with a question for each kind of addresses. If the name has addresses of one kind, there must
/// be an answer about the other kind too, also if it is that there are none.
///
/// The resolver may try several names, one for each `search` domain of resolv.conf, and its answer does not say which
/// of them had an error or no address. So the name that it found is asked about the other kind once more, and only
/// this answer counts.
pub async fn all_addresses<P: Send + 'static>(
    name: &str,
    limit: Duration,
    place: impl Fn() -> Result<P, Full>,
) -> Result<Vec<IpAddr>, LookupError> {
    let hosts = tokio::fs::read("/etc/hosts").await.unwrap_or_default();
    if is_listed(&String::from_utf8_lossy(&hosts), name) {
        // The resolver takes what is there, of one kind or both, and asks no DNS server: there may be none that knows
        // the name.
        return addresses(name, limit, place).await;
    }
    let started = Instant::now();
    let ask = |name: String, family| {
        let left = limit.saturating_sub(started.elapsed());
        first_answer(move || resolve(&name, family), &place, Times::new(left))
    };
    let (v4, v6) = found(
        ask(name.to_string(), Family::V4),
        ask(name.to_string(), Family::V6),
        limit / 2,
    )
    .await;
    let (v4, v6) = match (v4, v6) {
        (Err(LookupError::Full), _) | (_, Err(LookupError::Full)) => return Err(LookupError::Full),
        (Err(v4), Err(LookupError::Answer(_))) => return Err(v4),
        (Err(_), Err(v6)) => return Err(v6),
        (v4, v6) => (v4.ok(), v6.ok()),
    };
    // What is missing about the name that was found with addresses of the other kind.
    let missing = async |has: &Option<Found>, other: &Option<Found>, family| match has {
        // Every resolver says it, so this is only to be sure.
        Some(has) if has.name.is_empty() => Err(LookupError::Without(family)),
        Some(has) if !other.as_ref().is_some_and(|other| other.name == has.name) => {
            // With the final dot, no search domain is tried.
            match ask(format!("{}.", has.name.trim_end_matches('.')), family).await {
                Ok(found) => Ok(found.addresses),
                Err(LookupError::Answer(e)) if e.kind() == io::ErrorKind::NotFound => Ok(vec![]),
                Err(LookupError::Full) => Err(LookupError::Full),
                Err(_) => Err(LookupError::Without(family)),
            }
        }
        _ => Ok(vec![]),
    };
    let (more_v6, more_v4) =
        tokio::join!(missing(&v4, &v6, Family::V6), missing(&v6, &v4, Family::V4));
    let found = [v4, v6].into_iter().flatten();
    let mut all: Vec<_> = found.flat_map(|found| found.addresses).collect();
    all.extend(more_v6?);
    all.extend(more_v4?);
    Ok(all)
}

/// The answers about both kinds. As soon as there are addresses of one kind, the other one has to come within `rest`
/// of the start, so that there is time left to ask about the name that was found.
async fn found(
    v4: impl Future<Output = Result<Found, LookupError>>,
    v6: impl Future<Output = Result<Found, LookupError>>,
    rest: Duration,
) -> (Result<Found, LookupError>, Result<Found, LookupError>) {
    let until = tokio::time::Instant::now() + rest;
    tokio::pin!(v4, v6);
    let late = |_| Err(LookupError::Late);
    tokio::select! {
        v4 = &mut v4 => {
            let v6 = match v4 {
                Ok(_) => tokio::time::timeout_at(until, v6).await.unwrap_or_else(late),
                Err(_) => v6.await,
            };
            (v4, v6)
        }
        v6 = &mut v6 => {
            let v4 = match v6 {
                Ok(_) => tokio::time::timeout_at(until, v4).await.unwrap_or_else(late),
                Err(_) => v4.await,
            };
            (v4, v6)
        }
    }
}

/// Whether the text of a hosts file has `name`.
fn is_listed(hosts: &str, name: &str) -> bool {
    hosts.lines().any(|line| {
        let entry = line.split('#').next().unwrap_or_default();
        let mut names = entry.split_whitespace().skip(1);
        names.any(|listed| listed.eq_ignore_ascii_case(name))
    })
}

/// What the resolver found.
#[derive(Debug)]
struct Found {
    /// The name that has the addresses: with its `search` domain, and after all aliases.
    name: String,
    addresses: Vec<IpAddr>,
}

/// Ask the system's resolver for the addresses of one kind. The error is of the kind [`io::ErrorKind::NotFound`] only
/// if this is the answer: there is no such name, or it has no address of this kind.
fn resolve(name: &str, family: Family) -> io::Result<Found> {
    let name = CString::new(name)?;
    // SAFETY: all zeros is a valid addrinfo, without pointers.
    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    hints.ai_family = match family {
        Family::V4 => libc::AF_INET,
        Family::V6 => libc::AF_INET6,
    };
    // Otherwise each address comes once for each type.
    hints.ai_socktype = libc::SOCK_STREAM;
    hints.ai_flags = libc::AI_CANONNAME;
    let mut list = ptr::null_mut();
    // SAFETY: the name ends with a zero, and the other pointers are valid during the call.
    match unsafe { libc::getaddrinfo(name.as_ptr(), ptr::null(), &hints, &mut list) } {
        0 => {}
        libc::EAI_SYSTEM => return Err(io::Error::last_os_error()),
        libc::EAI_MEMORY => return Err(io::Error::from_raw_os_error(libc::ENOMEM)),
        code => {
            let kind = match code {
                libc::EAI_NONAME | libc::EAI_NODATA => io::ErrorKind::NotFound,
                _ => io::ErrorKind::Other,
            };
            // SAFETY: it returns a static text for each code.
            let text = unsafe { CStr::from_ptr(libc::gai_strerror(code)) };
            return Err(io::Error::new(kind, text.to_string_lossy()));
        }
    }
    let mut found = Found {
        name: String::new(),
        addresses: Vec::new(),
    };
    let mut next = list;
    // SAFETY: the list is valid until it is freed below, and `ai_family` says what an address is.
    while let Some(entry) = unsafe { next.as_ref() } {
        // Only the first entry has it.
        if !entry.ai_canonname.is_null() {
            // SAFETY: it is a text of the list.
            let name = unsafe { CStr::from_ptr(entry.ai_canonname) };
            found.name = name.to_string_lossy().to_ascii_lowercase();
        }
        match entry.ai_family {
            libc::AF_INET => {
                let address =
                    unsafe { ptr::read_unaligned(entry.ai_addr.cast::<libc::sockaddr_in>()) };
                found
                    .addresses
                    .push(Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)).into());
            }
            libc::AF_INET6 => {
                let address =
                    unsafe { ptr::read_unaligned(entry.ai_addr.cast::<libc::sockaddr_in6>()) };
                found
                    .addresses
                    .push(Ipv6Addr::from(address.sin6_addr.s6_addr).into());
            }
            _ => {}
        }
        next = entry.ai_next;
    }
    // SAFETY: it came from getaddrinfo, and nothing refers to it any more.
    unsafe { libc::freeaddrinfo(list) };
    Ok(found)
}

/// The first answer of `resolve`, which is asked again after each `retry`. Not an answer is an error that took
/// `gives_up` or longer, or one of this system, which could not ask: the next question may be answered.
async fn first_answer<T: Send + 'static, P: Send + 'static>(
    resolve: impl Fn() -> io::Result<T> + Clone + Send + 'static,
    place: impl Fn() -> Result<P, Full>,
    times: Times,
) -> Result<T, LookupError> {
    let answered = async {
        let mut asked = JoinSet::new();
        loop {
            match place() {
                Ok(place) => {
                    let resolve = resolve.clone();
                    asked.spawn_blocking(move || {
                        let _place = place;
                        let started = Instant::now();
                        let answer = resolve();
                        (answer, started.elapsed())
                    });
                }
                Err(_) if asked.is_empty() => return Err(LookupError::Full),
                // The questions before may still be answered.
                Err(_) => {}
            }
            let next = tokio::time::sleep(times.retry);
            tokio::pin!(next);
            loop {
                tokio::select! {
                    Some(answer) = asked.join_next() => match answer {
                        Ok((Ok(answer), _)) => return Ok(answer),
                        Ok((Err(e), took))
                            if took < times.gives_up && e.raw_os_error().is_none() =>
                        {
                            return Err(LookupError::Answer(e));
                        }
                        _ => {}
                    },
                    () = &mut next => break,
                }
            }
        }
    };
    tokio::time::timeout(times.limit, answered)
        .await
        .unwrap_or(Err(LookupError::Late))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::share::{Limits, Shares};

    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const SHORT: Duration = Duration::from_millis(100);
    const TIMES: Times = Times {
        retry: Duration::from_millis(200),
        gives_up: SHORT,
        limit: Duration::from_millis(1000),
    };
    /// Longer than the limit.
    const LOST: u64 = 1500;

    fn no_such_name() -> io::Error {
        io::Error::other("no such name")
    }

    /// Ask a resolver whose answer to question number `n`, from 0 on, is `answer(n)`: after how many milliseconds,
    /// and what.
    async fn ask(
        answer: fn(usize) -> (u64, io::Result<u8>),
    ) -> (Result<u8, LookupError>, Duration, usize) {
        let asked = Arc::new(AtomicUsize::new(0));
        let started = Instant::now();
        let count = asked.clone();
        let resolve = move || {
            let (after, answer) = answer(count.fetch_add(1, Ordering::SeqCst));
            std::thread::sleep(Duration::from_millis(after));
            answer
        };
        let answer = first_answer(resolve, || Ok(()), TIMES).await;
        (answer, started.elapsed(), asked.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn one_kind_does_not_wait_for_the_other_until_the_end() {
        let after = |millis: u64, found: bool| async move {
            tokio::time::sleep(Duration::from_millis(millis)).await;
            let (name, addresses) = (String::new(), Vec::new());
            let found = found.then_some(Found { name, addresses });
            found.ok_or_else(|| LookupError::Answer(no_such_name()))
        };
        for (first, second, is_late) in [
            ((0, true), (200, true), false),
            ((50, true), (1500, true), true),
        ] {
            let (one, other) = (|| after(first.0, first.1), || after(second.0, second.1));
            let (_, v6) = found(one(), other(), 5 * SHORT).await;
            assert_eq!(matches!(v6, Err(LookupError::Late)), is_late);
            let (v4, _) = found(other(), one(), 5 * SHORT).await;
            assert_eq!(matches!(v4, Err(LookupError::Late)), is_late);
        }
        // Without an address of the one kind there is no other question.
        let (_, v6) = found(after(0, false), after(700, true), 5 * SHORT).await;
        assert!(v6.is_ok());
        let (v4, _) = found(after(700, true), after(0, false), 5 * SHORT).await;
        assert!(v4.is_ok());
    }

    #[test]
    fn finds_names_in_a_hosts_file() {
        let hosts = "127.0.0.1 localhost\n10.0.0.1\tWiki.example  wiki # old.example\n#1.1.1.1 off.example\n";
        for (name, listed) in [
            ("localhost", true),
            ("wiki.example", true),
            ("wiki", true),
            ("old.example", false),
            ("off.example", false),
            ("10.0.0.1", false),
            ("example", false),
        ] {
            assert_eq!(is_listed(hosts, name), listed, "{name}");
        }
    }

    #[tokio::test]
    async fn a_lost_question_is_repeated() {
        let (answer, took, asked) = ask(|n| (if n < 2 { LOST } else { 0 }, Ok(1))).await;
        assert_eq!((answer.unwrap(), asked), (1, 3));
        assert!(took >= 2 * TIMES.retry && took < TIMES.limit, "{took:?}");
        // A slow answer is not thrown away.
        let (answer, ..) = ask(|n| (if n == 0 { 500 } else { LOST }, Ok(n as u8))).await;
        assert_eq!(answer.unwrap(), 0);
    }

    #[tokio::test]
    async fn without_an_answer_it_ends_in_time() {
        let (answer, took, _) = ask(|_| (LOST, Ok(1))).await;
        assert!(matches!(answer, Err(LookupError::Late)), "{answer:?}");
        assert!(took >= TIMES.limit && took < 3 * TIMES.limit, "{took:?}");
    }

    #[tokio::test]
    async fn an_error_counts_only_if_it_is_an_answer() {
        let (answer, _, asked) = ask(|_| (0, Err(no_such_name()))).await;
        assert!(matches!(answer, Err(LookupError::Answer(_))), "{answer:?}");
        assert_eq!(asked, 1);
        // The resolver gives up on each question.
        let (answer, ..) = ask(|_| (150, Err(no_such_name()))).await;
        assert!(matches!(answer, Err(LookupError::Late)), "{answer:?}");
        // The system could not ask, then it can.
        let (answer, ..) = ask(|_| (0, Err(io::Error::from_raw_os_error(16)))).await;
        assert!(matches!(answer, Err(LookupError::Late)), "{answer:?}");
        let (answer, ..) = ask(|n| match n {
            0 => (0, Err(io::Error::from_raw_os_error(16))),
            _ => (0, Ok(1)),
        })
        .await;
        assert_eq!(answer.unwrap(), 1);
    }

    #[tokio::test]
    async fn a_question_has_its_place_until_its_thread_ends() {
        let places = Shares::new(Limits {
            all: 3,
            per_user: 2,
        });
        let (asked, answers) = (
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicBool::new(false)),
        );
        let resolve = {
            let (asked, answers) = (asked.clone(), answers.clone());
            move || {
                asked.fetch_add(1, Ordering::SeqCst);
                let started = Instant::now();
                // The runtime of a test that failed waits for its threads.
                while !answers.load(Ordering::SeqCst) && started.elapsed().as_secs() < 20 {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Ok(1)
            }
        };
        let ask =
            |user: &'static str| first_answer(resolve.clone(), || places.take(user, 1), TIMES);
        // It goes on with the places that it has.
        let late = ask("alice").await;
        assert!(matches!(late, Err(LookupError::Late)), "{late:?}");
        assert_eq!(asked.load(Ordering::SeqCst), 2);
        // Nobody waits for these questions now, but their threads are still taken.
        let full = ask("alice").await;
        assert!(matches!(full, Err(LookupError::Full)), "{full:?}");
        // One that is given up before its end.
        assert!(tokio::time::timeout(SHORT, ask("bob")).await.is_err());
        let full = ask("eve").await;
        assert!(matches!(full, Err(LookupError::Full)), "{full:?}");
        assert_eq!(asked.load(Ordering::SeqCst), 3);
        answers.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(10);
        while places.take("alice", 2).is_err() {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(ask("alice").await.unwrap(), 1);
    }
}
