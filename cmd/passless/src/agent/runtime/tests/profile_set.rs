//! A profile leaves a running daemon only when nothing is left of what was started with it.

use super::super::profile_set::ProfileSet;
use super::session_end::{in_own_process, own_process, sleeping_session, start_runtime};
use super::*;

fn removed(set: &ProfileSet) -> Vec<ProfileRuntime> {
    set.remove_unused(|_| true)
}

/// Take the profile `name` out of `runtime`, whose loops have references to it for moments.
fn take(runtime: &AgentRuntime, name: &str) -> ProfileRuntime {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let named = |profile: &mut ProfileRuntime| profile.profile_name == name;
        if let Some(profile) = runtime.profiles.remove_unused(named).pop() {
            return profile;
        }
        assert!(Instant::now() < deadline, "the profile is still in use");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn not_found<T: std::fmt::Debug>(answer: Result<T, ProtocolError>) {
    assert_eq!(answer.unwrap_err().code, ErrorCode::NotFound);
}

#[test]
fn a_profile_stays_as_long_as_something_uses_it() {
    const NAME: &str =
        "agent::runtime::tests::profile_set::a_profile_stays_as_long_as_something_uses_it";
    let Some((_, dir)) = own_process() else {
        return in_own_process(NAME, "set").unwrap();
    };
    let path = dir.join("config.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    let start = config.find("[agents.profiles.one]").unwrap();
    let two = config[start..].replace("profiles.one", "profiles.two");
    std::fs::write(&path, config + &two).unwrap();
    let (runtime, _) = start_runtime(&dir);
    let id = ProfileId::new("one").unwrap();
    // A set of its own, which no loop of the daemon looks at.
    let set = ProfileSet::new([take(&runtime, "one")]);

    // Someone has a reference, for example a request in progress.
    let used = set.get(&id).unwrap();
    assert!(removed(&set).is_empty());
    let listed = set.all();
    drop(used);
    assert!(removed(&set).is_empty());

    drop(listed);
    assert!(set.remove_unused(|_| false).is_empty());
    let profile = removed(&set).pop().unwrap();
    assert!(!set.contains(&id));
    drop(set.add(profile).unwrap());
    // Whoever adds it a second time gets the one that is there.
    let mut second = take(&runtime, "two");
    second.profile_id = id.clone();
    let there = set.add(second).unwrap_err();
    assert!(Arc::ptr_eq(&there, &set.get(&id).unwrap()));
    drop(there);

    let profile = set.get(&id).unwrap();
    profile.sessions.lock().unwrap().push(sleeping_session(&id));
    drop(profile);
    assert!(removed(&set).is_empty(), "it has a session");

    let profile = set.get(&id).unwrap();
    let managed = profile.sessions.lock().unwrap().pop().unwrap();
    let session = managed.session_id.clone();
    let lease_id = BrowserLeaseId::new();
    let active = ActiveBrowserLease {
        lease_id: lease_id.clone(),
        session_id: session.clone(),
        ended: None,
    };
    let browsers = &profile.active_browser;
    browsers.lock().unwrap().insert(session.clone(), active);
    drop(profile);
    assert!(removed(&set).is_empty(), "it has a browser");

    let profile = set.get(&id).unwrap();
    profile.active_browser.lock().unwrap().clear();
    let turn = profile
        .launches
        .try_begin(Some(&session), launches::WaitsFor::SameSession);
    // As if its thread had lost the reference.
    std::mem::forget(turn);
    drop(profile);
    assert!(removed(&set).is_empty(), "a browser is being launched");

    runtime.shutdown();
}

#[test]
fn requests_for_a_profile_that_left_are_refused_until_it_is_back() {
    const NAME: &str = "agent::runtime::tests::profile_set::requests_for_a_profile_that_left_are_refused_until_it_is_back";
    let Some((_, dir)) = own_process() else {
        return in_own_process(NAME, "requests").unwrap();
    };
    let (runtime, _) = start_runtime(&dir);
    let id = ProfileId::new("one").unwrap();
    let profile = take(&runtime, "one");

    assert_eq!(runtime.active_session_count(&id), 0);
    not_found(runtime.handle_showprofile(&id));
    not_found(runtime.handle_terminate_principal(&id));
    not_found(runtime.handle_disableprofile(&id));
    not_found(runtime.handle_enableprofile(&id));
    not_found(runtime.handle_lock_profile(&id));
    not_found(runtime.handle_launch_browser(&id, None));
    let list = runtime.handle_listprofiles().unwrap();
    assert!(matches!(list, AdminResponse::ProfileList(list) if list.total == 0));

    let added = runtime.profiles.add(profile).unwrap();
    assert!(added.enabled.load(Ordering::Acquire));
    assert!(Arc::ptr_eq(&added, &runtime.profiles.get(&id).unwrap()));
    runtime.handle_showprofile(&id).unwrap();
    runtime.handle_disableprofile(&id).unwrap();
    assert!(!added.enabled.load(Ordering::Acquire));
    runtime.shutdown();
}

/// Sessions are launched while the daemon looks for profiles that it can drop: each is either in the
/// slot of a profile that stays, or was not launched.
#[test]
fn no_session_is_lost_with_a_profile() {
    const NAME: &str = "agent::runtime::tests::profile_set::no_session_is_lost_with_a_profile";
    let Some((_, dir)) = own_process() else {
        return in_own_process(NAME, "race").unwrap();
    };
    let (runtime, _) = start_runtime(&dir);
    let id = ProfileId::new("one").unwrap();
    let set = ProfileSet::new([take(&runtime, "one")]);
    let mut left = 0;
    for _ in 0..200 {
        let managed = sleeping_session(&id);
        let start = std::sync::Barrier::new(2);
        let (gone, launched) = std::thread::scope(|scope| {
            let remover = scope.spawn(|| {
                start.wait();
                removed(&set).pop()
            });
            start.wait();
            let launched = set.get(&id).map(|profile| {
                profile.sessions.lock().unwrap().push(managed);
            });
            (remover.join().unwrap(), launched.is_some())
        });
        assert_ne!(gone.is_some(), launched, "a session of a profile that left");
        left += u32::from(gone.is_some());
        if let Some(profile) = gone {
            set.add(profile).unwrap();
        }
        let profile = set.get(&id).unwrap();
        assert_eq!(
            profile.sessions.lock().unwrap().drain(..).count(),
            launched as usize
        );
    }
    println!("the profile left {left} times of 200");
    runtime.shutdown();
}
