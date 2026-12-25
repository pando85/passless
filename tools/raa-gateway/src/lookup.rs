//! Looking up names. The system's resolver waits 5 seconds before it repeats a question that was lost, which is
//! longer than most callers can wait. So it is asked again before that, and the first answer counts.

use crate::share::Full;

use std::fmt;
use std::io;
use std::net::{IpAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

use tokio::task::JoinSet;

/// How long to wait for an answer before the resolver is asked again. Each question keeps a thread until the
/// resolver gives up, so there are few of them.
pub const RETRY: Duration = Duration::from_secs(2);
/// An error that took this long may mean that the resolver gave up, which it does after 1 second at the earliest
/// (`timeout` in resolv.conf).
const GIVES_UP: Duration = Duration::from_secs(1);

/// Why a name has no addresses.
#[derive(Debug)]
pub enum LookupError {
    /// This is the answer, for example that there is no such name.
    Answer(io::Error),
    /// There was no answer in time.
    Late,
    /// Too many lookups are on their way.
    Full,
}

impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Answer(e) => e.fmt(f),
            Self::Late => f.write_str("no answer in time"),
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

/// The addresses of `name`, if they are known within `limit`. Each question takes a `place`, and has it until its
/// thread is free again, also when nobody waits for the answer any more.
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
    let times = Times {
        retry: RETRY,
        gives_up: GIVES_UP,
        limit,
    };
    first_answer(resolve, place, times).await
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
