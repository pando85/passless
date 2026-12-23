//! Limits on what is in use at once, for all together and for each user: one user who needs much does not
//! keep the others out.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub all: usize,
    pub per_user: usize,
}

/// Which limit is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Full {
    User,
    All,
}

/// Counts what is in use.
#[derive(Debug, Clone)]
pub struct Shares {
    limits: Limits,
    used: Arc<Mutex<Used>>,
}

#[derive(Debug, Default)]
struct Used {
    all: usize,
    users: HashMap<String, usize>,
}

/// What a user has taken, until dropped.
#[derive(Debug)]
pub struct Share {
    shares: Shares,
    user: String,
    amount: usize,
}

impl Shares {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            used: Arc::default(),
        }
    }

    pub fn take(&self, user: &str, amount: usize) -> Result<Share, Full> {
        let mut share = Share {
            shares: self.clone(),
            user: user.to_string(),
            amount: 0,
        };
        share.grow_to(amount)?;
        Ok(share)
    }

    fn add(&self, user: &str, amount: usize) -> Result<(), Full> {
        let mut used = self.lock();
        let own = used.users.get(user).copied().unwrap_or_default();
        if own.saturating_add(amount) > self.limits.per_user {
            return Err(Full::User);
        }
        if used.all.saturating_add(amount) > self.limits.all {
            return Err(Full::All);
        }
        used.all += amount;
        used.users.insert(user.to_string(), own + amount);
        Ok(())
    }

    fn lock(&self) -> MutexGuard<'_, Used> {
        self.used.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Share {
    /// Have at least `amount`.
    pub fn grow_to(&mut self, amount: usize) -> Result<(), Full> {
        let more = amount.saturating_sub(self.amount);
        self.shares.add(&self.user, more)?;
        self.amount += more;
        Ok(())
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut used = self.shares.lock();
        used.all -= self.amount;
        let own = used.users.get(&self.user).copied().unwrap_or_default();
        if own > self.amount {
            used.users.insert(self.user.clone(), own - self.amount);
        } else {
            used.users.remove(&self.user);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_user_has_a_share() {
        let shares = Shares::new(Limits {
            all: 10,
            per_user: 6,
        });
        let mut first = shares.take("alice", 0).unwrap();
        first.grow_to(4).unwrap();
        first.grow_to(3).unwrap();
        assert_eq!(first.grow_to(7), Err(Full::User));
        let second = shares.take("alice", 2).unwrap();
        assert_eq!(shares.take("alice", 1).unwrap_err(), Full::User);
        let bob = shares.take("bob", 4).unwrap();
        assert_eq!(shares.take("bob", 1).unwrap_err(), Full::All);
        assert_eq!(shares.take("eve", usize::MAX).unwrap_err(), Full::User);
        drop(second);
        assert!(shares.take("alice", 2).is_ok());
        drop((first, bob));
        let used = shares.lock();
        assert_eq!((used.all, used.users.len()), (0, 0));
    }
}
