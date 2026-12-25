//! Session account selection: which of several passkeys at a site an agent's sign-ins use.
//!
//! A profile whose rule for a site resolves to `credential_selection = "single"` cannot sign in
//! there while the store holds two or more of its passkeys (the page sees a uniform
//! `NotAllowedError`). `RequestAccess { account }` lets the agent name the account it means; the
//! daemon resolves the name among the credentials that sign-in could use and records the choice
//! here once the policy allows the sign-in (already, or through a prompt that names the account).
//! The sign path then narrows its candidates to that credential, after every pin and
//! `allowCredentials` narrowing: a selection never widens the set.
//!
//! The choice is held in memory only, never in the granted-rules store, and is keyed by where the
//! signing browser lives:
//!
//! - `browser_scope = "session"`: the principal session (each session has its own browser);
//! - `browser_scope = "profile"`: the profile, since its sessions share one browser. The last
//!   selection for a site wins, whichever session made it.
//!
//! A selection lapses with the session that made it (its `max_session_ttl` deadline, or its end,
//! even under the profile scope) and with any revocation epoch change (a policy reload or a
//! granted-rule revocation). The store is bounded; a full store refuses a new selection rather
//! than evict one.
//!
//! A choice that needs the human's approval travels with its pre-request as a
//! [`PendingSelection`] and is recorded when the human approves, whether or not the agent is
//! still waiting for the answer: an approval that comes after the agent stopped waiting is not
//! lost.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use passless_core::agent::{CredentialRef, PrincipalSessionId, ProfileId};

use super::policy_engine::epoch_holds;

/// Most selections held at once, daemon-wide.
pub const MAX_SELECTIONS: usize = 4096;

/// Where the signing browser lives.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SelectionScope {
    /// `browser_scope = "session"`: the principal session's own browser.
    Session(PrincipalSessionId),
    /// `browser_scope = "profile"`: the profile's shared browser (last selection wins).
    Profile,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Key {
    profile: ProfileId,
    scope: SelectionScope,
    /// The normalized RP ID.
    rp_id: String,
}

/// One recorded choice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountSelection {
    pub credential_ref: CredentialRef,
    /// The human approved a prompt that named this account. Required for a sign-in that resolves
    /// through the `*` rule (which is otherwise always `single`).
    pub approved_by_prompt: bool,
    /// The principal session that made the choice; it lapses when that session ends.
    pub selected_by: PrincipalSessionId,
    /// The selecting session's deadline (`max_session_ttl`).
    pub expires_at: Instant,
    /// The revocation epoch the choice was made under.
    pub revocation_epoch: u64,
    /// When the agent made the choice: the time of its request, also for a choice recorded later
    /// when the human approves. A late approval never replaces a choice made after it.
    pub chosen_at: Instant,
}

/// What [`AccountSelections::record_unless_superseded`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recorded {
    Recorded,
    /// A live selection chosen later is held for the key; it was kept.
    Superseded,
}

/// Why a selection was not recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// [`MAX_SELECTIONS`] live selections are held.
    Full,
}

/// A selection to record once the human approves the prompt that names it. The escalation
/// service records it when the pre-request that carries it settles as approved.
#[derive(Clone)]
pub struct PendingSelection {
    store: Arc<AccountSelections>,
    profile: ProfileId,
    scope: SelectionScope,
    rp_id: String,
    selection: AccountSelection,
}

impl fmt::Debug for PendingSelection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingSelection")
            .field("profile", &self.profile)
            .field("scope", &self.scope)
            .field("rp_id", &self.rp_id)
            .field("selection", &self.selection)
            .finish_non_exhaustive()
    }
}

impl PendingSelection {
    pub fn new(
        store: Arc<AccountSelections>,
        profile: ProfileId,
        scope: SelectionScope,
        rp_id: &str,
        selection: AccountSelection,
    ) -> Self {
        Self {
            store,
            profile,
            scope,
            rp_id: rp_id.to_string(),
            selection,
        }
    }

    pub fn profile(&self) -> &ProfileId {
        &self.profile
    }

    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    pub fn credential_ref(&self) -> &CredentialRef {
        &self.selection.credential_ref
    }

    /// Record the selection unless a live one chosen after it is held for the same site and
    /// browser (see [`AccountSelections::record_unless_superseded`]).
    pub fn record(&self, now: Instant) -> Result<Recorded, RecordError> {
        self.store.record_unless_superseded(
            &self.profile,
            self.scope.clone(),
            &self.rp_id,
            self.selection.clone(),
            now,
        )
    }
}

/// The daemon's account selections. A plain bookkeeping mutex: nothing else is locked under it.
#[derive(Default)]
pub struct AccountSelections {
    entries: Mutex<HashMap<Key, AccountSelection>>,
}

impl AccountSelections {
    fn lock(&self) -> MutexGuard<'_, HashMap<Key, AccountSelection>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Record `selection` for `rp_id` under `scope`, replacing any earlier one (last wins).
    pub fn record(
        &self,
        profile: &ProfileId,
        scope: SelectionScope,
        rp_id: &str,
        selection: AccountSelection,
        now: Instant,
    ) -> Result<(), RecordError> {
        self.insert(profile, scope, rp_id, selection, now, false)
            .map(|_| ())
    }

    /// Record `selection` like [`Self::record`], unless the live selection held for the same key
    /// was chosen after it (`chosen_at`): an approval that arrives late never replaces a choice
    /// the agent made since.
    pub fn record_unless_superseded(
        &self,
        profile: &ProfileId,
        scope: SelectionScope,
        rp_id: &str,
        selection: AccountSelection,
        now: Instant,
    ) -> Result<Recorded, RecordError> {
        self.insert(profile, scope, rp_id, selection, now, true)
    }

    fn insert(
        &self,
        profile: &ProfileId,
        scope: SelectionScope,
        rp_id: &str,
        selection: AccountSelection,
        now: Instant,
        unless_superseded: bool,
    ) -> Result<Recorded, RecordError> {
        let key = Key {
            profile: profile.clone(),
            scope,
            rp_id: rp_id.to_string(),
        };
        let mut entries = self.lock();
        if unless_superseded
            && entries.get(&key).is_some_and(|held| {
                now < held.expires_at
                    && held.revocation_epoch == selection.revocation_epoch
                    && held.chosen_at > selection.chosen_at
            })
        {
            return Ok(Recorded::Superseded);
        }
        if !entries.contains_key(&key) && entries.len() >= MAX_SELECTIONS {
            entries.retain(|_, entry| now < entry.expires_at);
            if entries.len() >= MAX_SELECTIONS {
                return Err(RecordError::Full);
            }
        }
        entries.insert(key, selection);
        Ok(Recorded::Recorded)
    }

    /// The live selection that applies to a sign-in at `rp_id` by a browser of `profile`:
    /// the signing principal session's own under the session scope, the profile's under the
    /// profile scope. A selection past its deadline or made under another revocation epoch is
    /// dropped.
    pub fn lookup(
        &self,
        profile: &ProfileId,
        owner: Option<&PrincipalSessionId>,
        rp_id: &str,
        now: Instant,
        revocation_epoch: u64,
    ) -> Option<AccountSelection> {
        let mut entries = self.lock();
        let scopes = owner
            .map(|owner| SelectionScope::Session(owner.clone()))
            .into_iter()
            .chain(std::iter::once(SelectionScope::Profile));
        for scope in scopes {
            let key = Key {
                profile: profile.clone(),
                scope,
                rp_id: rp_id.to_string(),
            };
            let Some(entry) = entries.get(&key) else {
                continue;
            };
            if now >= entry.expires_at || !epoch_holds(entry.revocation_epoch, revocation_epoch) {
                entries.remove(&key);
                continue;
            }
            return Some(entry.clone());
        }
        None
    }

    /// Forget every selection `session` made or that is scoped to it.
    pub fn session_ended(&self, session: &PrincipalSessionId) {
        self.lock().retain(|key, entry| {
            entry.selected_by != *session && key.scope != SelectionScope::Session(session.clone())
        });
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::Duration;

    const RP: &str = "example.org";

    fn profile() -> ProfileId {
        ProfileId::new("agent").unwrap()
    }

    fn cref(tag: &[u8]) -> CredentialRef {
        CredentialRef::with_default_domain(tag)
    }

    fn selection(tag: &[u8], by: &PrincipalSessionId, expires_at: Instant) -> AccountSelection {
        AccountSelection {
            credential_ref: cref(tag),
            approved_by_prompt: false,
            selected_by: by.clone(),
            expires_at,
            revocation_epoch: 1,
            chosen_at: expires_at - std::time::Duration::from_secs(3600),
        }
    }

    #[test]
    fn a_session_selection_applies_to_its_own_browser_only() {
        let store = AccountSelections::default();
        let now = Instant::now();
        let me = PrincipalSessionId::new();
        let other = PrincipalSessionId::new();
        let later = now + Duration::from_secs(60);
        store
            .record(
                &profile(),
                SelectionScope::Session(me.clone()),
                RP,
                selection(b"bob", &me, later),
                now,
            )
            .unwrap();
        let found = store.lookup(&profile(), Some(&me), RP, now, 1).unwrap();
        assert_eq!(found.credential_ref, cref(b"bob"));
        assert!(store.lookup(&profile(), Some(&other), RP, now, 1).is_none());
        assert!(store.lookup(&profile(), None, RP, now, 1).is_none());
        assert!(
            store
                .lookup(&profile(), Some(&me), "other.org", now, 1)
                .is_none()
        );
        let elsewhere = ProfileId::new("elsewhere").unwrap();
        assert!(store.lookup(&elsewhere, Some(&me), RP, now, 1).is_none());
    }

    #[test]
    fn the_last_selection_per_site_wins_in_a_shared_browser() {
        let store = AccountSelections::default();
        let now = Instant::now();
        let first = PrincipalSessionId::new();
        let second = PrincipalSessionId::new();
        let later = now + Duration::from_secs(60);
        store
            .record(
                &profile(),
                SelectionScope::Profile,
                RP,
                selection(b"alice", &first, later),
                now,
            )
            .unwrap();
        store
            .record(
                &profile(),
                SelectionScope::Profile,
                RP,
                selection(b"bob", &second, later),
                now,
            )
            .unwrap();
        // Any session of the profile signs in the shared browser with the last choice.
        for owner in [Some(&first), Some(&second), None] {
            assert_eq!(
                store
                    .lookup(&profile(), owner, RP, now, 1)
                    .unwrap()
                    .credential_ref,
                cref(b"bob")
            );
        }
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn a_selection_expires_with_its_session() {
        let store = AccountSelections::default();
        let now = Instant::now();
        let me = PrincipalSessionId::new();
        let deadline = now + Duration::from_secs(5);
        store
            .record(
                &profile(),
                SelectionScope::Session(me.clone()),
                RP,
                selection(b"bob", &me, deadline),
                now,
            )
            .unwrap();
        assert!(store.lookup(&profile(), Some(&me), RP, now, 1).is_some());
        assert!(
            store
                .lookup(&profile(), Some(&me), RP, deadline, 1)
                .is_none(),
            "past the session's deadline"
        );
        assert_eq!(store.len(), 0, "an expired selection is dropped");

        // Ending the session drops its selections, the profile-scoped ones it made included.
        let other = PrincipalSessionId::new();
        let later = now + Duration::from_secs(60);
        store
            .record(
                &profile(),
                SelectionScope::Session(me.clone()),
                RP,
                selection(b"bob", &me, later),
                now,
            )
            .unwrap();
        store
            .record(
                &profile(),
                SelectionScope::Profile,
                "shared.org",
                selection(b"bob", &me, later),
                now,
            )
            .unwrap();
        store
            .record(
                &profile(),
                SelectionScope::Session(other.clone()),
                RP,
                selection(b"alice", &other, later),
                now,
            )
            .unwrap();
        store.session_ended(&me);
        assert!(store.lookup(&profile(), Some(&me), RP, now, 1).is_none());
        assert!(
            store
                .lookup(&profile(), Some(&other), "shared.org", now, 1)
                .is_none()
        );
        assert!(store.lookup(&profile(), Some(&other), RP, now, 1).is_some());
    }

    #[test]
    fn a_revocation_epoch_change_drops_the_selection() {
        let store = AccountSelections::default();
        let now = Instant::now();
        let me = PrincipalSessionId::new();
        store
            .record(
                &profile(),
                SelectionScope::Session(me.clone()),
                RP,
                selection(b"bob", &me, now + Duration::from_secs(60)),
                now,
            )
            .unwrap();
        assert!(store.lookup(&profile(), Some(&me), RP, now, 2).is_none());
        assert!(store.lookup(&profile(), Some(&me), RP, now, 1).is_none());
    }

    #[test]
    fn a_late_approval_never_replaces_a_newer_choice() {
        let store = AccountSelections::default();
        let now = Instant::now();
        let me = PrincipalSessionId::new();
        let later = now + Duration::from_secs(3600);
        let chosen = |tag: &[u8], at: Instant| AccountSelection {
            chosen_at: at,
            ..selection(tag, &me, later)
        };
        // Asked as bob first, then as alice; alice is approved and recorded.
        let bob = chosen(b"bob", now);
        let alice = chosen(b"alice", now + Duration::from_secs(10));
        store
            .record(&profile(), SelectionScope::Profile, RP, alice, now)
            .unwrap();
        // Bob's prompt is approved afterwards: alice is kept.
        assert_eq!(
            store.record_unless_superseded(
                &profile(),
                SelectionScope::Profile,
                RP,
                bob.clone(),
                now + Duration::from_secs(20),
            ),
            Ok(Recorded::Superseded)
        );
        let held = store.lookup(&profile(), None, RP, now, 1).unwrap();
        assert_eq!(held.credential_ref, cref(b"alice"));
        // A newer request does replace it.
        let carol = chosen(b"carol", now + Duration::from_secs(30));
        assert_eq!(
            store.record_unless_superseded(
                &profile(),
                SelectionScope::Profile,
                RP,
                carol,
                now + Duration::from_secs(40),
            ),
            Ok(Recorded::Recorded)
        );
        // A newer selection from another revocation epoch does not block an older one.
        let stale_epoch = AccountSelection {
            revocation_epoch: 0,
            ..chosen(b"dave", now + Duration::from_secs(50))
        };
        store
            .record(&profile(), SelectionScope::Profile, RP, stale_epoch, now)
            .unwrap();
        assert_eq!(
            store.record_unless_superseded(&profile(), SelectionScope::Profile, RP, bob, now),
            Ok(Recorded::Recorded)
        );
    }

    #[test]
    fn a_full_store_refuses_rather_than_evicts() {
        let store = AccountSelections::default();
        let now = Instant::now();
        let me = PrincipalSessionId::new();
        let later = now + Duration::from_secs(60);
        for i in 0..MAX_SELECTIONS {
            store
                .record(
                    &profile(),
                    SelectionScope::Session(me.clone()),
                    &format!("rp{i}.org"),
                    selection(b"bob", &me, later),
                    now,
                )
                .unwrap();
        }
        assert_eq!(
            store.record(
                &profile(),
                SelectionScope::Session(me.clone()),
                "one-more.org",
                selection(b"bob", &me, later),
                now,
            ),
            Err(RecordError::Full)
        );
        // Replacing an existing selection still works.
        assert!(
            store
                .record(
                    &profile(),
                    SelectionScope::Session(me.clone()),
                    "rp0.org",
                    selection(b"alice", &me, later),
                    now,
                )
                .is_ok()
        );
        // Expired ones make room.
        assert!(
            store
                .record(
                    &profile(),
                    SelectionScope::Session(me.clone()),
                    "one-more.org",
                    selection(b"bob", &me, later + Duration::from_secs(60)),
                    later,
                )
                .is_ok()
        );
    }
}
