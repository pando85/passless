//! What became of the sign-ins that agents wait for (`PrincipalRequest::AwaitSignIn` and
//! `SignInResult`).
//!
//! An agent says for which site it waits, then opens a page there and asks for the result. Only the
//! daemon's own ceremonies count, so nothing that a page shows can pass for one:
//!
//! - of the same principal session, whose browser it is;
//! - for exactly that RP ID, from an origin that may use it, and not from a frame inside a page of another
//!   origin. The sign path begins a [`Ceremony`] here only after it checked that;
//! - that began after the agent said so.
//!
//! A page of another site cannot replace the result, nor push it out, since only the sites that the agent
//! named are kept. The newest ceremony decides, and each is reported once. A duplicate that gets the outcome
//! of an earlier request does not count.
//!
//! Only when there is no result does a ceremony for another RP ID matter: the agent may have named
//! `www.example.org` where the page asks for `example.org`. It learns that there was one, but not what became of
//! it ([`SignIns::other_site`]).
//!
//! It is held in memory, and forgotten when the principal session ends.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use passless_core::agent::PrincipalSessionId;
use passless_core::agent::protocol::SignInState;

use super::audit_events::PolicyDenyReason;

/// Sites that one principal session may wait for at once. A new one takes the place of the oldest.
const MAX_SITES: usize = 16;

/// Where a ceremony is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    Running,
    /// It waits for a person.
    Asking,
    PasskeyUsed,
    Refused(PolicyDenyReason),
}

impl Progress {
    /// What the agent is told, with the audited reason of a refusal.
    pub fn state(self) -> (SignInState, Option<PolicyDenyReason>) {
        match self {
            Self::Running => (SignInState::InProgress, None),
            Self::Asking => (SignInState::WaitingForApproval, None),
            Self::PasskeyUsed => (SignInState::PasskeyUsed, None),
            Self::Refused(reason) if is_policy(reason) => (SignInState::PolicyDenied, Some(reason)),
            Self::Refused(reason) => (SignInState::Failed, Some(reason)),
        }
    }

    fn is_final(self) -> bool {
        matches!(self, Self::PasskeyUsed | Self::Refused(_))
    }
}

/// Whether the rules, their limits or a person refused it, rather than the site's request or an error.
fn is_policy(reason: PolicyDenyReason) -> bool {
    use PolicyDenyReason as R;
    matches!(
        reason,
        R::DefaultDeny
            | R::ActionNotAllowed
            | R::Headless
            | R::EscalationUnavailable
            | R::EscalationCooldown
            | R::EscalationDenied
            | R::GrantCapReached
            | R::GrantsUnavailable
            | R::GrantExpired
            | R::GrantRevoked
            | R::PolicyRevoked
            | R::BudgetExhausted
            | R::QuotaReached
            | R::PasskeyLimit
    )
}

struct Awaited {
    /// Ceremonies count from this number on.
    since: u64,
    /// The newest one and its number, until it was reported.
    newest: Option<(u64, Progress)>,
    /// Whether one for another RP ID began, and that RP ID if it is a domain above this one.
    other: Option<Option<String>>,
}

/// Whether `rp_id` is a domain above `site`. Only such a name is passed on: it is part of the one that the agent
/// gave, while the owner of a page anywhere else, also below the site, chooses its name.
fn is_above(rp_id: &str, site: &str) -> bool {
    let rest = site.strip_suffix(rp_id);
    rest.is_some_and(|rest| rest.ends_with('.'))
}

#[derive(Default)]
struct Entries {
    /// By session and normalized RP ID.
    sites: HashMap<PrincipalSessionId, HashMap<String, Awaited>>,
    /// The number of the next ceremony or call.
    next: u64,
}

impl Entries {
    fn number(&mut self) -> u64 {
        self.next += 1;
        self.next
    }

    fn awaited(&mut self, session: &PrincipalSessionId, rp_id: &str) -> Option<&mut Awaited> {
        self.sites.get_mut(session)?.get_mut(rp_id)
    }
}

/// A plain bookkeeping mutex: nothing else is locked under it.
#[derive(Default)]
pub struct SignIns {
    entries: Mutex<Entries>,
}

impl SignIns {
    fn lock(&self) -> MutexGuard<'_, Entries> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// From now on, keep the result of the ceremonies of `session` for `rp_id`. Those that began before do
    /// not count.
    pub fn await_from_now(&self, session: &PrincipalSessionId, rp_id: &str) {
        let mut entries = self.lock();
        let since = entries.number();
        let sites = entries.sites.entry(session.clone()).or_default();
        if !sites.contains_key(rp_id) && sites.len() >= MAX_SITES {
            let oldest = sites.iter().min_by_key(|(_, site)| site.since);
            if let Some(oldest) = oldest.map(|(rp_id, _)| rp_id.clone()) {
                sites.remove(&oldest);
            }
        }
        let awaited = Awaited {
            since,
            newest: None,
            other: None,
        };
        sites.insert(rp_id.to_string(), awaited);
    }

    /// The newest ceremony that was not reported yet: `Some(None)` when there is none, `None` when `session`
    /// does not wait for this site.
    pub fn take(&self, session: &PrincipalSessionId, rp_id: &str) -> Option<Option<Progress>> {
        let mut entries = self.lock();
        let awaited = entries.awaited(session, rp_id)?;
        let Some((number, progress)) = awaited.newest else {
            return Some(None);
        };
        if progress.is_final() {
            awaited.newest = None;
            awaited.since = number;
            awaited.other = None;
        }
        Some(Some(progress))
    }

    /// Whether `session` had a ceremony for another RP ID while it waited for this site, since the last result
    /// for it: `Some` with that RP ID if it is a domain above this one, else with `None`.
    pub fn other_site(&self, session: &PrincipalSessionId, rp_id: &str) -> Option<Option<String>> {
        self.lock().awaited(session, rp_id)?.other.clone()
    }

    /// A ceremony of `session` for `rp_id` begins. `None` when nobody waits for it.
    pub fn begin(self: &Arc<Self>, session: &PrincipalSessionId, rp_id: &str) -> Option<Ceremony> {
        let mut entries = self.lock();
        let number = entries.number();
        let sites = entries.sites.get_mut(session)?;
        for (site, awaited) in sites.iter_mut().filter(|(site, _)| *site != rp_id) {
            if is_above(rp_id, site) {
                awaited.other = Some(Some(rp_id.to_string()));
            } else if awaited.other.is_none() {
                awaited.other = Some(None);
            }
        }
        sites.contains_key(rp_id).then(|| Ceremony {
            sign_ins: self.clone(),
            session: session.clone(),
            rp_id: rp_id.to_string(),
            number,
        })
    }

    pub fn session_ended(&self, session: &PrincipalSessionId) {
        self.lock().sites.remove(session);
    }
}

/// A ceremony that an agent waits for.
pub struct Ceremony {
    sign_ins: Arc<SignIns>,
    session: PrincipalSessionId,
    rp_id: String,
    number: u64,
}

impl Ceremony {
    pub fn set(&self, progress: Progress) {
        let mut entries = self.sign_ins.lock();
        let Some(awaited) = entries.awaited(&self.session, &self.rp_id) else {
            return;
        };
        let newest = awaited.newest.map_or(awaited.since, |(number, _)| number);
        if self.number >= newest {
            awaited.newest = Some((self.number, progress));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: &str = "rp.test";

    fn sign_ins() -> (Arc<SignIns>, PrincipalSessionId) {
        (Arc::default(), PrincipalSessionId::new())
    }

    #[test]
    fn only_a_ceremony_that_began_after_the_call_counts() {
        let (sign_ins, session) = sign_ins();
        assert!(sign_ins.begin(&session, SITE).is_none(), "nobody waits");
        assert_eq!(sign_ins.take(&session, SITE), None);

        sign_ins.await_from_now(&session, SITE);
        let earlier = sign_ins.begin(&session, SITE).unwrap();
        earlier.set(Progress::Running);
        sign_ins.await_from_now(&session, SITE);
        assert_eq!(sign_ins.take(&session, SITE), Some(None));
        earlier.set(Progress::PasskeyUsed);
        assert_eq!(sign_ins.take(&session, SITE), Some(None));

        let later = sign_ins.begin(&session, SITE).unwrap();
        later.set(Progress::PasskeyUsed);
        let used = Some(Some(Progress::PasskeyUsed));
        assert_eq!(sign_ins.take(&session, SITE), used);
    }

    #[test]
    fn it_belongs_to_the_site_and_the_session() {
        let (sign_ins, session) = sign_ins();
        sign_ins.await_from_now(&session, SITE);
        let other = PrincipalSessionId::new();
        assert!(sign_ins.begin(&other, SITE).is_none());
        for site in ["other.test", "www.rp.test", "test"] {
            assert!(sign_ins.begin(&session, site).is_none(), "{site}");
        }
        assert_eq!(sign_ins.take(&session, SITE), Some(None));
        assert_eq!(sign_ins.take(&other, SITE), None);
        sign_ins.session_ended(&session);
        assert_eq!(sign_ins.take(&session, SITE), None);
        assert!(sign_ins.lock().sites.is_empty());
    }

    #[test]
    fn a_ceremony_for_another_rp_id_is_noted_and_named_only_if_above() {
        let (sign_ins, session) = sign_ins();
        let other = || sign_ins.other_site(&session, "www.rp.test");
        // Whoever has a page below a site chooses its name.
        let not_named = [
            "evil.test",
            "xwww.rp.test",
            "p.test",
            "login.rp.test",
            "a.www.rp.test",
        ];
        let begin = |rp_id: &str| assert!(sign_ins.begin(&session, rp_id).is_none(), "{rp_id}");
        begin(SITE);
        assert_eq!(other(), None, "nobody waits");
        sign_ins.await_from_now(&session, "www.rp.test");
        assert_eq!(other(), None, "it was earlier");
        assert!(sign_ins.begin(&PrincipalSessionId::new(), SITE).is_none());
        assert_eq!(other(), None, "it is of another session");
        for rp_id in not_named {
            begin(rp_id);
            assert_eq!(other(), Some(None), "{rp_id}");
        }
        begin(SITE);
        for rp_id in not_named {
            assert_eq!(other(), Some(Some(SITE.to_string())), "{rp_id}");
            begin(rp_id);
        }

        // It is no result, and hides none.
        assert_eq!(sign_ins.take(&session, "www.rp.test"), Some(None));
        let own = sign_ins.begin(&session, "www.rp.test").unwrap();
        own.set(Progress::PasskeyUsed);
        begin(SITE);
        let used = Some(Some(Progress::PasskeyUsed));
        assert_eq!(sign_ins.take(&session, "www.rp.test"), used);
        assert_eq!(other(), None);
    }

    #[test]
    fn the_newest_ceremony_decides_and_is_reported_once() {
        let (sign_ins, session) = sign_ins();
        sign_ins.await_from_now(&session, SITE);
        let first = sign_ins.begin(&session, SITE).unwrap();
        let second = sign_ins.begin(&session, SITE).unwrap();
        first.set(Progress::Running);
        second.set(Progress::Asking);
        first.set(Progress::PasskeyUsed);
        let asking = Some(Some(Progress::Asking));
        assert_eq!(sign_ins.take(&session, SITE), asking);
        assert_eq!(sign_ins.take(&session, SITE), asking, "it goes on");

        let denied = Progress::Refused(PolicyDenyReason::EscalationDenied);
        second.set(denied);
        assert_eq!(sign_ins.take(&session, SITE), Some(Some(denied)));
        assert_eq!(sign_ins.take(&session, SITE), Some(None));
        // Nor does an older one come back.
        first.set(Progress::PasskeyUsed);
        assert_eq!(sign_ins.take(&session, SITE), Some(None));
    }

    #[test]
    fn a_session_waits_for_a_limited_number_of_sites() {
        let (sign_ins, session) = sign_ins();
        for i in 0..=MAX_SITES {
            sign_ins.await_from_now(&session, &format!("{i}.test"));
        }
        assert_eq!(sign_ins.take(&session, "0.test"), None);
        assert_eq!(sign_ins.take(&session, "1.test"), Some(None));
        assert_eq!(sign_ins.lock().sites[&session].len(), MAX_SITES);
    }

    #[test]
    fn a_refusal_by_the_rules_is_told_apart_from_a_failure() {
        let state = |reason| Progress::Refused(reason).state();
        for reason in [
            PolicyDenyReason::ActionNotAllowed,
            PolicyDenyReason::EscalationDenied,
            PolicyDenyReason::BudgetExhausted,
            PolicyDenyReason::QuotaReached,
            PolicyDenyReason::PasskeyLimit,
        ] {
            assert_eq!(state(reason), (SignInState::PolicyDenied, Some(reason)));
        }
        for reason in [
            PolicyDenyReason::CredentialNotMatch,
            PolicyDenyReason::Aborted,
            PolicyDenyReason::InternalFailure,
        ] {
            assert_eq!(state(reason), (SignInState::Failed, Some(reason)));
        }
    }
}
