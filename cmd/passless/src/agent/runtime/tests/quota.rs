//! A user who has used up `[agents.quota]`: nothing new begins, and what is under way ends as always.

use super::super::super::audit::now_ms;
use super::super::super::audit::test_support::read_audit_events;
use super::super::super::audit_events::AuditEventClass;
use super::super::super::ipc::AdminRequestContext;
use super::super::super::quota::Owner;
use super::session_end::{in_own_process, own_process, sleeping_session, start_runtime};
use super::*;

#[test]
fn a_user_without_quota_begins_nothing_and_ends_as_always() {
    const NAME: &str =
        "agent::runtime::tests::quota::a_user_without_quota_begins_nothing_and_ends_as_always";
    let Some((_, dir)) = own_process() else {
        in_own_process(NAME, "quota").unwrap();
        return;
    };
    let (runtime, _) = start_runtime(&dir);
    let id = ProfileId::new("one").unwrap();
    let profile = &runtime.profiles.get(&id).unwrap();
    let alice = ExternalPrincipal::new("oidc:idp:alice").unwrap();
    let bob = ExternalPrincipal::new("oidc:idp:bob").unwrap();
    let mut managed = sleeping_session(&id);
    managed.external_principal = Some(alice.clone());
    let session = managed.session_id.clone();
    profile.sessions.lock().unwrap().push(managed);

    let quota = runtime.audit_gate.quota();
    quota.set(1);
    let owner = Owner::Principal(alice.clone());
    quota.charge(
        owner,
        Some(id.clone()),
        AuditEventClass::User,
        2 << 20,
        now_ms(),
    );

    let cred = PeerCred {
        pid: std::process::id() as i32,
        uid: profile.uid,
        gid: profile.gid,
    };
    let launch = |user: &ExternalPrincipal| {
        let command = ["/usr/bin/true".to_string()];
        let ctx = AdminRequestContext { stdio_fds: None };
        runtime.handle_launch_principal(&id, &command, Some(user), &cred, &ctx)
    };
    let refused = launch(&alice).unwrap_err();
    assert_eq!(refused.code, ErrorCode::Busy);
    assert_eq!(
        refused.recommended_action,
        RecommendedAction::RetryWithBackoff
    );
    assert!(
        refused.message.contains("try again in 14"),
        "{}",
        refused.message
    );
    if let Err(other) = launch(&bob) {
        assert!(!other.message.contains("audit"), "{}", other.message);
    }
    let digest = super::super::super::identity::ProcessIdentityDigest::compute(0, 0, 0, &[]);
    let browser = |user| {
        runtime.handle_ensure_browser(
            &id,
            &session,
            &digest,
            Some(user),
            None,
            false,
            false,
            &[],
            profile,
        )
    };
    // The minutes can be others than a moment ago.
    let without_minutes = |message: &str| message.replace(|c: char| c.is_ascii_digit(), "");
    assert_eq!(
        without_minutes(&browser(&alice).unwrap_err().message),
        without_minutes(&refused.message)
    );

    let kinds = || {
        let records = read_audit_events(&dir.join("audit"));
        records.into_iter().filter(|record| {
            let user = record["external_principal"].as_str();
            user == Some("oidc:idp:alice")
        })
    };
    let reached: Vec<_> = kinds().filter(|r| r["kind"] == "quota.reached").collect();
    let [reached] = &reached[..] else {
        panic!("{reached:?}");
    };
    assert_eq!(
        (&reached["quota"], &reached["refused"]),
        (&"audit".into(), &1.into())
    );
    runtime.handle_terminate_principal(&id).unwrap();
    let ends = || kinds().any(|record| record["kind"] == "principal.exit");
    let started = Instant::now();
    while !ends() {
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "no end is recorded"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    runtime.shutdown();
    let last = kinds().next_back().unwrap();
    assert_eq!(
        (&last["kind"], &last["refused"]),
        (&"quota.reached".into(), &1.into())
    );
}
