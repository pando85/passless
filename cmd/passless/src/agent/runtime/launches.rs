//! The browser launches of a profile that are not finished.
//!
//! A launch can take a minute (the browser never attaches), and it holds no lock meanwhile, so
//! that ending a session or disabling a profile never waits for one. It holds a [`LaunchTurn`]
//! instead: it makes launches single-flight, and whoever ends the session cancels the launch
//! through it.
//!
//! [`Launches::try_begin`], [`Launches::cancel`] and the commit of a finished launch run under the
//! profile's lifecycle lock (LOCKING.md, "Browser launch"), so a launch is either cancelled, or its
//! browser is already in the profile's bookkeeping when the session's browsers are closed.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use passless_core::agent::{BrowserLeaseId, PrincipalSessionId};

#[derive(Default)]
pub struct Launches {
    unfinished: Mutex<Vec<Launch>>,
    finished: Condvar,
}

struct Launch {
    /// `None`: an administrator's launch.
    session: Option<PrincipalSessionId>,
    bearer: Option<String>,
    lease: Option<BrowserLeaseId>,
    /// Also tells the entries apart.
    cancelled: Arc<AtomicBool>,
}

/// What a new launch must wait for.
#[derive(Clone, Copy)]
pub(super) enum WaitsFor {
    /// Another launch of the same session.
    SameSession,
    /// Any launch of the profile.
    Any,
}

/// What cancelled launches had already created.
#[derive(Default)]
pub(super) struct Cancelled {
    pub(super) bearers: Vec<String>,
    pub(super) leases: Vec<BrowserLeaseId>,
}

/// The right to launch a browser, until it is dropped.
pub(super) struct LaunchTurn<'a> {
    launches: &'a Launches,
    cancelled: Arc<AtomicBool>,
}

impl Launches {
    fn lock(&self) -> MutexGuard<'_, Vec<Launch>> {
        self.unfinished
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn try_begin(
        &self,
        session: Option<&PrincipalSessionId>,
        waits_for: WaitsFor,
    ) -> Option<LaunchTurn<'_>> {
        let mut unfinished = self.lock();
        let must_wait = match waits_for {
            WaitsFor::SameSession => unfinished.iter().any(|l| l.session.as_ref() == session),
            WaitsFor::Any => !unfinished.is_empty(),
        };
        if must_wait {
            return None;
        }
        let cancelled = Arc::new(AtomicBool::new(false));
        unfinished.push(Launch {
            session: session.cloned(),
            bearer: None,
            lease: None,
            cancelled: cancelled.clone(),
        });
        Some(LaunchTurn {
            launches: self,
            cancelled,
        })
    }

    /// Wait until a launch finished, or `timeout` passed. Called with no lock held.
    pub(super) fn wait(&self, timeout: Duration) {
        let _ = self.finished.wait_timeout(self.lock(), timeout);
    }

    /// For whoever has the only reference: it takes no lock.
    pub(super) fn is_empty(&mut self) -> bool {
        self.unfinished
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }

    /// Cancel the launches of `session`, or all of the profile's.
    pub(super) fn cancel(&self, session: Option<&PrincipalSessionId>) -> Cancelled {
        let mut created = Cancelled::default();
        for launch in self.lock().iter_mut() {
            if session.is_none() || launch.session.as_ref() == session {
                launch.cancelled.store(true, Ordering::Release);
                created.bearers.extend(launch.bearer.take());
                created.leases.extend(launch.lease.take());
            }
        }
        created
    }
}

impl LaunchTurn<'_> {
    pub(super) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    fn update(&self, change: impl FnOnce(&mut Launch)) {
        let mut unfinished = self.launches.lock();
        if let Some(launch) = unfinished
            .iter_mut()
            .find(|launch| Arc::ptr_eq(&launch.cancelled, &self.cancelled))
        {
            change(launch);
        }
    }

    pub(super) fn set_bearer(&self, bearer: &str) {
        self.update(|launch| launch.bearer = Some(bearer.to_string()));
    }

    pub(super) fn set_lease(&self, lease: &BrowserLeaseId) {
        self.update(|launch| launch.lease = Some(lease.clone()));
    }
}

impl Drop for LaunchTurn<'_> {
    fn drop(&mut self) {
        self.launches
            .lock()
            .retain(|launch| !Arc::ptr_eq(&launch.cancelled, &self.cancelled));
        self.launches.finished.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_has_one_launch_at_a_time_and_others_do_not_wait_for_it() {
        let launches = Launches::default();
        let (a, b) = (PrincipalSessionId::new(), PrincipalSessionId::new());
        let turn = launches.try_begin(Some(&a), WaitsFor::SameSession).unwrap();
        assert!(
            launches
                .try_begin(Some(&a), WaitsFor::SameSession)
                .is_none()
        );
        assert!(
            launches
                .try_begin(Some(&b), WaitsFor::SameSession)
                .is_some()
        );
        assert!(launches.try_begin(None, WaitsFor::Any).is_none());
        drop(turn);
        assert!(launches.try_begin(None, WaitsFor::Any).is_some());
    }

    #[test]
    fn cancelling_names_what_the_launches_of_the_session_created() {
        let launches = Launches::default();
        let (a, b) = (PrincipalSessionId::new(), PrincipalSessionId::new());
        let first = launches.try_begin(Some(&a), WaitsFor::SameSession).unwrap();
        let second = launches.try_begin(Some(&b), WaitsFor::SameSession).unwrap();
        let lease = BrowserLeaseId::new();
        first.set_bearer("bearer");
        first.set_lease(&lease);

        let created = launches.cancel(Some(&a));
        assert_eq!(created.bearers, ["bearer"]);
        assert_eq!(created.leases, [lease]);
        assert!(first.is_cancelled());
        assert!(!second.is_cancelled());

        launches.cancel(None);
        assert!(second.is_cancelled());
    }
}
