//! What to send and delete after others may have changed the store or the server: `git pull`, another
//! machine, an edit by hand, a crash between a change and its mark.
//!
//! A passkey that is missing here is never a reason to delete its copy. Only a [`Mark::Deleted`] is,
//! and a comparison sets one only for a site that the user took off the list.

use super::Sites;
use super::state::{Item, Mark, State, Status};

use crate::storage::Stamp;

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// A passkey must be missing for so long before the user is asked: Git may be replacing the files.
pub const LOOK_AGAIN: Duration = Duration::from_secs(10);

pub struct LocalFile {
    pub rp: String,
    pub stamp: Stamp,
}

/// By credential ID in base64url.
pub type LocalFiles = BTreeMap<String, LocalFile>;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Passkeys are missing here for less than [`LOOK_AGAIN`].
    pub look_again: bool,
    /// Copies whose deletion the user has to confirm since now.
    pub held: usize,
    /// Copies that are gone from the server, too many to believe it.
    pub lost: usize,
}

/// Bring the records up to date with a complete list of the files and of the server's copies, which tells
/// whether each came through the sync. `missing` is since when a passkey is missing here.
pub fn compare(
    state: &mut State,
    local: &LocalFiles,
    server: &BTreeMap<String, bool>,
    sites: &Sites,
    missing: &mut BTreeMap<String, Instant>,
    now: Instant,
) -> Outcome {
    let mut outcome = Outcome::default();
    let is_more_than_half = |part: usize, all: usize| part * 2 > all;

    let sent = state.items.iter().filter(|(id, item)| {
        item.digest.is_some()
            && item.mark != Some(Mark::Deleted)
            && !matches!(item.status, Status::Gone | Status::Withdrawn)
            && local.contains_key(*id)
    });
    let (there, lost): (Vec<_>, Vec<_>) = sent.partition(|(id, _)| server.contains_key(*id));
    if is_more_than_half(lost.len(), there.len() + lost.len()) {
        let lost: BTreeSet<String> = lost.into_iter().map(|(id, _)| id.clone()).collect();
        if state.lost.is_empty() {
            outcome.lost = lost.len();
        }
        state.lost = lost;
        return outcome;
    }
    state.lost.clear();

    let copies = state.items.iter().filter(|(id, item)| {
        item.copy
            && item.mark != Some(Mark::Deleted)
            && !matches!(item.status, Status::Gone | Status::Withdrawn)
            && server.get(*id) == Some(&true)
    });
    let (listed, unlisted): (Vec<_>, Vec<_>) =
        copies.partition(|(_, item)| sites.contains(&item.rp));
    let most_are_unlisted = is_more_than_half(unlisted.len(), listed.len() + unlisted.len());

    state.items.retain(|id, item| {
        let file = local.get(id);
        let at_server = server.get(id).copied();
        if sites.contains(&item.rp) {
            let missing_since = file
                .is_none()
                .then(|| *missing.entry(id.clone()).or_insert(now));
            compare_listed(item, file, at_server, missing_since, now, &mut outcome)
        } else {
            compare_unlisted(item, file, at_server, most_are_unlisted, &mut outcome)
        }
    });
    missing.retain(|id, _| state.items.contains_key(id) && !local.contains_key(id));

    for (id, file) in local {
        if sites.contains(&file.rp) && !state.items.contains_key(id) {
            state.items.insert(id.clone(), Item::new(file.rp.clone()));
        }
    }

    state.deleted.retain(|id, _| !local.contains_key(id));
    for (id, deletion) in &state.deleted {
        // Back at the server: with its old data, or from another machine that still has the passkey.
        if server.get(id) == Some(&true) && !state.items.contains_key(id) {
            let item = Item {
                status: Status::Held,
                copy: true,
                ..Item::new(deletion.rp.clone())
            };
            state.items.insert(id.clone(), item);
            outcome.held += 1;
        }
    }
    outcome
}

/// Returns whether to keep the record.
fn compare_listed(
    item: &mut Item,
    file: Option<&LocalFile>,
    at_server: Option<bool>,
    missing_since: Option<Instant>,
    now: Instant,
    outcome: &mut Outcome,
) -> bool {
    if item.status == Status::Withdrawn {
        // The site is on the list again.
        item.forget_copy();
        item.copy = at_server.is_some();
        item.status = Status::Waiting;
    }
    let Some(file) = file else {
        // A list can be incomplete, so only the server's answer to the DELETE ends a deletion. And the
        // files may come back, for example with their disk: then `Gone` must not look like new.
        if item.mark == Some(Mark::Deleted) || item.status == Status::Gone {
            return true;
        }
        if at_server.is_none() {
            item.status = Status::Gone;
            item.mark = None;
            return item.digest.is_some();
        }
        if !item.copy {
            // Another machine's.
            return false;
        }
        if at_server == Some(false) {
            keep_unmarked(item);
            return true;
        }
        if item.status == Status::Held {
            return true;
        }
        if missing_since.is_some_and(|since| now.duration_since(since) >= LOOK_AGAIN) {
            item.status = Status::Held;
            outcome.held += 1;
        } else {
            outcome.look_again = true;
        }
        return true;
    };

    if item.mark == Some(Mark::Deleted) {
        // Put back since, for example from a backup.
        item.mark = Some(Mark::Resend);
    }
    if item.mark.is_some() {
        item.status = Status::Waiting;
        return true;
    }
    let same_file = item.stamp.as_ref() == Some(&file.stamp);
    if item.digest.is_some() {
        match at_server {
            None => {
                item.status = Status::Gone;
                return true;
            }
            // An older version at the server dropped the mark. Sending it sets the mark again.
            Some(false) if !(same_file && matches!(item.status, Status::Refused(_))) => {
                item.mark = Some(Mark::Resend);
                item.status = Status::Waiting;
                return true;
            }
            Some(_) => {}
        }
    }
    item.status = match item.status {
        Status::Refused(why) if same_file => Status::Refused(why),
        Status::Sent | Status::Gone | Status::Held if same_file && item.digest.is_some() => {
            Status::Sent
        }
        _ => Status::Waiting,
    };
    true
}

/// The server does not delete a copy without the mark of the sync, so the user is not asked. The record
/// stays: without it, the passkey would look like new after somebody else deleted the copy. But it waits
/// for nothing: when the file or the site is back, the comparison finds what to send.
fn keep_unmarked(item: &mut Item) {
    item.mark = None;
    if !matches!(item.status, Status::Refused(_)) {
        item.status = Status::Sent;
    }
}

/// Returns whether to keep the record.
fn compare_unlisted(
    item: &mut Item,
    file: Option<&LocalFile>,
    at_server: Option<bool>,
    most_are_unlisted: bool,
    outcome: &mut Outcome,
) -> bool {
    if item.mark == Some(Mark::Deleted) {
        if item.status == Status::Withdrawn || file.is_none() {
            return true;
        }
        // Put back since.
        item.mark = Some(Mark::Resend);
    }
    match item.status {
        Status::Gone => return true,
        // A copy that is there now is from another machine with another list.
        Status::Withdrawn => return file.is_some(),
        _ => {}
    }
    if at_server.is_none() {
        // Remember it, in case the site comes back to the list.
        item.status = Status::Gone;
        item.mark = None;
        return item.digest.is_some();
    }
    if !item.copy {
        return false;
    }
    if at_server == Some(false) {
        keep_unmarked(item);
        return true;
    }
    if item.status != Status::Held && most_are_unlisted {
        item.status = Status::Held;
        outcome.held += 1;
    } else if item.status != Status::Held {
        item.status = Status::Withdrawn;
        item.mark = Some(Mark::Deleted);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::super::tests::{LATER, LISTED, settings};
    use super::*;

    use passless_core::sync::SyncError;

    fn stamp(content: &str) -> Stamp {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), content).unwrap();
        Stamp::of(file.path()).unwrap()
    }

    fn sent(rp: &str, stamp: &Stamp) -> Item {
        Item {
            status: Status::Sent,
            copy: true,
            digest: Some("confirmed".to_string()),
            stamp: Some(stamp.clone()),
            ..Item::new(rp.to_string())
        }
    }

    #[derive(Clone, Copy, PartialEq)]
    enum File {
        Same,
        New,
        Missing,
    }
    use File::*;

    /// The table of the design, one passkey at a time among others that are fine.
    #[test]
    fn a_comparison_decides_by_the_file_the_server_and_the_record() {
        use Mark::{Changed, Deleted, Resend};
        use Status::{Gone, Held, Refused, Sent, Waiting, Withdrawn};
        let refused = Refused(SyncError::DeletedInVault);

        // Status and mark before; the file; whether the server has it; status and mark after, or
        // `None` if there is no record any more.
        type After = Option<(Status, Option<Mark>)>;
        let listed: [(Status, Option<Mark>, File, bool, After); 24] = [
            (Sent, None, Same, true, Some((Sent, None))),
            (Sent, None, New, true, Some((Waiting, None))),
            (Sent, None, Same, false, Some((Gone, None))),
            (Sent, None, New, false, Some((Gone, None))),
            (Sent, None, Missing, true, Some((Held, None))),
            (Sent, None, Missing, false, Some((Gone, None))),
            (Gone, None, New, false, Some((Gone, None))),
            (Gone, None, Missing, false, Some((Gone, None))),
            (Gone, None, Missing, true, Some((Gone, None))),
            (Gone, None, Same, true, Some((Sent, None))),
            (
                Waiting,
                Some(Changed),
                New,
                false,
                Some((Waiting, Some(Changed))),
            ),
            (
                Waiting,
                Some(Changed),
                Missing,
                true,
                Some((Held, Some(Changed))),
            ),
            (
                Waiting,
                Some(Deleted),
                Missing,
                true,
                Some((Waiting, Some(Deleted))),
            ),
            (
                Waiting,
                Some(Deleted),
                Missing,
                false,
                Some((Waiting, Some(Deleted))),
            ),
            (
                Waiting,
                Some(Deleted),
                Same,
                true,
                Some((Waiting, Some(Resend))),
            ),
            (Held, None, Same, true, Some((Sent, None))),
            (Held, None, New, true, Some((Waiting, None))),
            // What was not confirmed before it was missing is not taken for sent.
            (
                Held,
                Some(Changed),
                Same,
                true,
                Some((Waiting, Some(Changed))),
            ),
            (Held, None, Missing, false, Some((Gone, None))),
            (refused, None, Same, true, Some((refused, None))),
            (refused, None, New, true, Some((Waiting, None))),
            (refused, None, Missing, true, Some((Held, None))),
            (Withdrawn, None, Same, false, Some((Waiting, None))),
            (Withdrawn, Some(Deleted), Same, true, Some((Waiting, None))),
        ];
        let unlisted: [(Status, Option<Mark>, File, bool, After); 11] = [
            (Sent, None, Same, true, Some((Withdrawn, Some(Deleted)))),
            (Sent, None, Same, false, Some((Gone, None))),
            (Gone, None, Same, true, Some((Gone, None))),
            (Gone, None, Missing, false, Some((Gone, None))),
            (refused, None, Same, true, Some((Withdrawn, Some(Deleted)))),
            (
                Withdrawn,
                Some(Deleted),
                Same,
                true,
                Some((Withdrawn, Some(Deleted))),
            ),
            (
                Withdrawn,
                Some(Deleted),
                Same,
                false,
                Some((Withdrawn, Some(Deleted))),
            ),
            (Withdrawn, None, Same, true, Some((Withdrawn, None))),
            (Withdrawn, None, Missing, false, None),
            (Held, None, Same, true, Some((Held, None))),
            (
                Waiting,
                Some(Deleted),
                Missing,
                false,
                Some((Waiting, Some(Deleted))),
            ),
        ];
        let rows = listed.into_iter().map(|row| (LISTED, row));
        let rows = rows.chain(unlisted.into_iter().map(|row| (LATER, row)));
        for (rp, (status, mark, file, at_server, after)) in rows {
            let item = Item {
                status,
                mark,
                ..sent(rp, &stamp("old"))
            };
            let case = format!("{rp} {status:?} {mark:?} server: {at_server}");
            let found = one(Some(item), rp, file, at_server.then_some(true));
            assert_eq!(found.map(|item| (item.status, item.mark)), after, "{case}");
        }
    }

    #[test]
    fn a_copy_that_is_not_from_here_is_left_alone() {
        for (rp, file) in [(LISTED, Missing), (LATER, Missing), (LATER, Same)] {
            assert_eq!(one(None, rp, file, Some(true)), None);
            assert_eq!(
                one(Some(Item::new(rp.to_string())), rp, file, Some(true)),
                None
            );
        }
        // Never sent, but listed and here.
        for at_server in [true, false] {
            let new = Item::new(LISTED.to_string());
            assert_eq!(
                one(None, LISTED, Same, at_server.then_some(true)),
                Some(new)
            );
        }
    }

    #[test]
    fn a_copy_without_the_mark_of_the_sync_is_never_deleted() {
        for status in [Status::Sent, Status::Held] {
            let item = |rp| {
                Some(Item {
                    status,
                    ..sent(rp, &stamp("old"))
                })
            };
            for (rp, file) in [(LISTED, Missing), (LATER, Missing), (LATER, Same)] {
                let after = one(item(rp), rp, file, Some(false)).unwrap();
                assert_eq!((after.status, after.mark), (Status::Sent, None));
            }
        }
        // Nor does it wait for a file that is missing, with a change that was not sent.
        let item = Item {
            status: Status::Waiting,
            mark: Some(Mark::Resend),
            digest: None,
            ..sent(LISTED, &stamp("old"))
        };
        let after = one(Some(item), LISTED, Missing, Some(false)).unwrap();
        assert_eq!((after.status, after.mark), (Status::Sent, None));
        let back = one(Some(after), LISTED, Same, Some(false)).unwrap();
        assert_eq!(back.status, Status::Waiting, "it is sent then");
        // Sending it sets the mark again, but what was refused is not tried for ever.
        let item = sent(LISTED, &stamp("old"));
        let after = one(Some(item.clone()), LISTED, Same, Some(false)).unwrap();
        assert_eq!(after.mark, Some(Mark::Resend));
        let refused = Status::Refused(SyncError::DeletedInVault);
        let item = Item {
            status: refused,
            ..item
        };
        let after = one(Some(item), LISTED, Same, Some(false)).unwrap();
        assert_eq!((after.status, after.mark), (refused, None));
    }

    /// Compare one passkey that is missing for long, if it is, among five that are fine.
    fn one(item: Option<Item>, rp: &str, file: File, at_server: Option<bool>) -> Option<Item> {
        let old = item.as_ref().and_then(|item| item.stamp.clone());
        let old = old.unwrap_or_else(|| stamp("old"));
        let mut state = State::default();
        let mut local = LocalFiles::new();
        let mut server = BTreeMap::new();
        let mut put = |id: &str, rp: &str, stamp: Stamp| {
            let rp = rp.to_string();
            local.insert(id.to_string(), LocalFile { rp, stamp });
        };
        for other in ["a", "b", "c", "d", "e"] {
            state.items.insert(other.to_string(), sent(LISTED, &old));
            put(other, LISTED, old.clone());
            server.insert(other.to_string(), true);
        }
        match file {
            Same => put("x", rp, old),
            New => put("x", rp, stamp("newer")),
            Missing => {}
        }
        if let Some(item) = item {
            state.items.insert("x".to_string(), item);
        }
        if let Some(synced) = at_server {
            server.insert("x".to_string(), synced);
        }
        let start = Instant::now();
        let mut missing = BTreeMap::from([("x".to_string(), start)]);
        let sites = Sites::new(&settings(&[LISTED]));
        let now = start + LOOK_AGAIN;
        let outcome = compare(&mut state, &local, &server, &sites, &mut missing, now);
        assert_eq!(outcome.lost, 0);
        assert_eq!(
            state.items.len() - 5,
            usize::from(state.items.contains_key("x"))
        );
        state.items.remove("x")
    }

    #[test]
    fn more_than_half_is_too_much() {
        for (all, gone, lost) in [(1, 1, 1), (2, 1, 0), (5, 2, 0), (5, 3, 3)] {
            let old = stamp("old");
            let mut state = State::default();
            let mut local = LocalFiles::new();
            let mut server = BTreeMap::new();
            for id in 0..all {
                let (rp, stamp) = (LISTED.to_string(), old.clone());
                local.insert(id.to_string(), LocalFile { rp, stamp });
                state.items.insert(id.to_string(), sent(LISTED, &old));
                if id >= gone {
                    server.insert(id.to_string(), true);
                }
            }
            let (now, mut missing) = (Instant::now(), BTreeMap::new());
            let before = state.items.clone();
            let mut run = |sites: &[&str], server: &BTreeMap<String, bool>| {
                let mut state = state.clone();
                let sites = Sites::new(&settings(sites));
                let outcome = compare(&mut state, &local, server, &sites, &mut missing, now);
                (state, outcome)
            };
            let (after, outcome) = run(&[LISTED], &server);
            assert_eq!(
                (outcome.lost, after.lost.len()),
                (lost, lost),
                "{gone} of {all}"
            );
            assert_eq!(after.items == before, lost > 0);

            // Taken off the list, all of them.
            let (after, outcome) = run(
                &[LATER],
                &before.keys().map(|id| (id.clone(), true)).collect(),
            );
            assert_eq!(outcome.held, all);
            assert!(after.items.values().all(|item| item.status == Status::Held));
        }
    }
}
