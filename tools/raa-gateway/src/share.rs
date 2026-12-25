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

    fn lock(&self) -> MutexGuard<'_, Used> {
        self.used.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Share {
    /// Have at least `amount`. If there is no room for it, nothing is kept either, from the same moment on: of
    /// several that grow together, those that are left have room then, and do not all fail.
    pub fn grow_to(&mut self, amount: usize) -> Result<(), Full> {
        let shares = self.shares.clone();
        let mut used = shares.lock();
        let more = amount.saturating_sub(self.amount);
        let own = used.users.get(&self.user).copied().unwrap_or_default();
        let full = if own.saturating_add(more) > shares.limits.per_user {
            Full::User
        } else if used.all.saturating_add(more) > shares.limits.all {
            Full::All
        } else {
            used.all += more;
            used.users.insert(self.user.clone(), own + more);
            self.amount += more;
            return Ok(());
        };
        used.release(&self.user, std::mem::take(&mut self.amount));
        Err(full)
    }

    /// A part of it as a share of its own, to be given back at another time.
    pub fn split_off(&mut self, amount: usize) -> Share {
        let amount = amount.min(self.amount);
        self.amount -= amount;
        Share {
            shares: self.shares.clone(),
            user: self.user.clone(),
            amount,
        }
    }
}

impl Used {
    fn release(&mut self, user: &str, amount: usize) {
        self.all -= amount;
        if let Some(own) = self.users.get_mut(user) {
            *own -= amount;
            if *own == 0 {
                self.users.remove(user);
            }
        }
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.shares.lock().release(&self.user, self.amount);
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
        let second = shares.take("alice", 2).unwrap();
        assert_eq!(shares.take("alice", 1).unwrap_err(), Full::User);
        let bob = shares.take("bob", 4).unwrap();
        assert_eq!(shares.take("bob", 1).unwrap_err(), Full::All);
        assert_eq!(shares.take("eve", usize::MAX).unwrap_err(), Full::User);
        drop(second);
        assert!(shares.take("alice", 2).is_ok());
        // What does not fit gives back what it has.
        assert_eq!(first.grow_to(7), Err(Full::User));
        let mut second = shares.take("alice", 6).unwrap();
        assert_eq!(second.grow_to(7), Err(Full::User));
        let mut eve = shares.take("eve", 5).unwrap();
        assert_eq!(eve.grow_to(6).and(eve.grow_to(7)), Err(Full::User));
        let mut eve = shares.take("eve", 5).unwrap();
        let mallory = shares.take("mallory", 1).unwrap();
        assert_eq!(eve.grow_to(6), Err(Full::All));
        assert!(shares.take("alice", 5).is_ok());
        drop((first, second, eve, mallory, bob));
        // A part can be given back alone.
        let mut whole = shares.take("alice", 5).unwrap();
        let mut part = whole.split_off(3);
        assert!(shares.take("alice", 2).is_err());
        drop(whole);
        assert!(shares.take("alice", 3).is_ok());
        assert!(shares.take("alice", 4).is_err());
        assert_eq!(part.split_off(9).amount, 3);
        drop(part);
        let used = shares.lock();
        assert_eq!((used.all, used.users.len()), (0, 0));
    }
}
