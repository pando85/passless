//! The profiles of a running daemon.

use super::ProfileRuntime;

use crate::agent::lock_order::{LockLevel, read, write};

use passless_core::agent::ProfileId;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

/// The profiles by name. Whoever works with one has a reference to it, not the lock, so a request that
/// takes long keeps nobody out. A profile with such a reference stays in the set ([`Self::remove_unused`]).
/// So keep the reference as long as you use a part of the profile, such as its storage.
#[derive(Debug)]
pub(crate) struct ProfileSet {
    profiles: RwLock<BTreeMap<ProfileId, Arc<ProfileRuntime>>>,
}

impl ProfileSet {
    pub fn new(profiles: impl IntoIterator<Item = ProfileRuntime>) -> Self {
        let by_name = |profile: ProfileRuntime| (profile.profile_id.clone(), Arc::new(profile));
        Self {
            profiles: RwLock::new(profiles.into_iter().map(by_name).collect()),
        }
    }

    pub fn get(&self, id: &ProfileId) -> Option<Arc<ProfileRuntime>> {
        read(&self.profiles, LockLevel::ProfileSet).get(id).cloned()
    }

    pub fn contains(&self, id: &ProfileId) -> bool {
        read(&self.profiles, LockLevel::ProfileSet).contains_key(id)
    }

    /// The profiles of this moment, sorted by name.
    pub fn all(&self) -> Vec<Arc<ProfileRuntime>> {
        let profiles = read(&self.profiles, LockLevel::ProfileSet);
        profiles.values().cloned().collect()
    }

    pub fn len(&self) -> usize {
        read(&self.profiles, LockLevel::ProfileSet).len()
    }

    /// Add a profile, unless there is one with its name: then that one is returned.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "for profiles made from templates")
    )]
    pub fn add(&self, profile: ProfileRuntime) -> Result<Arc<ProfileRuntime>, Arc<ProfileRuntime>> {
        let mut profiles = write(&self.profiles, LockLevel::ProfileSet);
        if let Some(existing) = profiles.get(&profile.profile_id) {
            return Err(Arc::clone(existing));
        }
        let profile = Arc::new(profile);
        profiles.insert(profile.profile_id.clone(), Arc::clone(&profile));
        Ok(profile)
    }

    /// Take the profiles out that nobody has a reference to and that have no session and no browser,
    /// if `may_go` agrees. New references come only from this set, whose lock is held here: so nobody
    /// can start something with a profile that is on its way out. `may_go` can look into the profile
    /// without a lock, and must take none.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "for profiles made from templates")
    )]
    pub fn remove_unused(
        &self,
        mut may_go: impl FnMut(&mut ProfileRuntime) -> bool,
    ) -> Vec<ProfileRuntime> {
        let mut profiles = write(&self.profiles, LockLevel::ProfileSet);
        let unused = |(id, profile): (&ProfileId, &mut Arc<ProfileRuntime>)| {
            let profile = Arc::get_mut(profile)?;
            (profile.is_idle() && may_go(profile)).then(|| id.clone())
        };
        let unused: Vec<ProfileId> = profiles.iter_mut().filter_map(unused).collect();
        let removed = unused.iter().filter_map(|id| profiles.remove(id));
        removed.filter_map(Arc::into_inner).collect()
    }
}

impl ProfileRuntime {
    /// It has no session, no browser and no launch of one. A browser that an administrator launched is
    /// only known to the `BrowserProcessManager`.
    fn is_idle(&mut self) -> bool {
        fn get<T>(value: &mut Mutex<T>) -> &mut T {
            value.get_mut().unwrap_or_else(PoisonError::into_inner)
        }
        get(&mut self.sessions).is_empty()
            && get(&mut self.active_browser).is_empty()
            && get(&mut self.shared_browsers).is_empty()
            && self.launches.is_empty()
    }
}
