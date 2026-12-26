//! What `PrincipalRequest::Sites` says about the rules in force.

use super::super::super::audit::test_support::read_audit_events;
use super::super::super::granted_rules::{GrantKind, GrantedRule, PermittingRule};
use super::super::super::refusal_ledger::FULL_RECORDS_PER_WINDOW;
use super::super::pre_request::Requester;
use super::session_end::{in_own_process, own_process, sleeping_session, start_runtime_with};
use super::*;

use passless_core::agent::protocol::{SignInState, Site, SiteAccess, SiteList};

const NAME: &str = "agent::runtime::tests::sites::it_says_what_a_sign_in_would_meet";

/// The rules after `rp.test = allow`, by case; `true` is an agents-only daemon.
const CASES: &[(&str, bool, &str)] = &[
    ("agents only", true, "ask.test=request no.test=deny"),
    ("a person", false, "ask.test=request no.test=deny"),
    ("all ask", false, "no.test=deny *=request"),
    ("all ask, agents only", true, "no.test=deny *=request"),
    ("all allowed", true, "no.test=deny *=allow"),
];

fn sites(runtime: &AgentRuntime, profile: &ProfileId) -> SiteList {
    runtime.sites_of(profile, &runtime.profiles.get(profile).unwrap())
}

fn list(sites: &[(&str, SiteAccess)], not_allowed: &[&str], other_sites: SiteAccess) -> SiteList {
    let site = |(site, sign_in): &(&str, SiteAccess)| Site {
        site: site.to_string(),
        sign_in: *sign_in,
    };
    SiteList {
        sites: sites.iter().map(site).collect(),
        not_allowed: not_allowed.iter().map(ToString::to_string).collect(),
        other_sites,
        more_exist: false,
    }
}

fn grant(runtime: &AgentRuntime, profile: &ProfileId, rp_id: &str, rule: PermittingRule) {
    let kind = GrantKind::Escalation;
    let granted = GrantedRule::new(rp_id, kind, "test", "https://rp.test", rule, None);
    let store = &runtime.granted_rules;
    store
        .add(&runtime.policy_runtime, profile, granted, 10)
        .unwrap();
}

fn check(case: &str, dir: &std::path::Path) {
    use SiteAccess::{Allowed, AsksAPerson, NotAllowed};

    let (_, agents_only, rules) = CASES.iter().find(|(name, ..)| *name == case).unwrap();
    let path = dir.join("config.toml");
    let mut config = std::fs::read_to_string(&path).unwrap();
    // Another profile's rules are not in the answer.
    let user = config
        .lines()
        .find(|line| line.starts_with("principal_user"));
    let other = format!(
        "\n[agents.profiles.two]\nmode = \"same-user\"\n{}\n\
         [[agents.profiles.two.rules]]\nrp_id = \"two.test\"\nauthenticate = \"allow\"\n",
        user.unwrap()
    );
    for rule in rules.split(' ') {
        let (rp_id, action) = rule.split_once('=').unwrap();
        config += &format!(
            "\n[[agents.profiles.one.rules]]\nrp_id = \"{rp_id}\"\nauthenticate = \"{action}\"\n"
        );
    }
    if rules.contains('*') {
        let agents = "[agents]\nacknowledge_global_same_user = [\"one\"]\n";
        config = config.replacen("[agents]\n", agents, 1);
    }
    std::fs::write(&path, config + &other).unwrap();
    let (runtime, _) = start_runtime_with(dir, *agents_only);
    let one = ProfileId::new("one").unwrap();
    let sites = || sites(&runtime, &one);
    let rp = ("rp.test", Allowed);
    match case {
        "agents only" => {
            let expected = list(&[rp], &["ask.test", "no.test"], NotAllowed);
            assert_eq!(sites(), expected);
            // A site that a person approved needs nobody any more.
            grant(&runtime, &one, "ask.test", PermittingRule::Exact);
            let expected = list(&[("ask.test", Allowed), rp], &["no.test"], NotAllowed);
            assert_eq!(sites(), expected);
        }
        "a person" => {
            let expected = list(&[("ask.test", AsksAPerson), rp], &["no.test"], NotAllowed);
            assert_eq!(sites(), expected);
            // No rule permits this one any more.
            grant(&runtime, &one, "old.test", PermittingRule::Wildcard);
            assert_eq!(sites(), expected);
        }
        "all ask" => {
            let expected = list(&[rp], &["localhost", "no.test"], AsksAPerson);
            assert_eq!(sites(), expected);
            grant(&runtime, &one, "new.test", PermittingRule::Wildcard);
            let expected = list(
                &[("new.test", Allowed), rp],
                &["localhost", "no.test"],
                AsksAPerson,
            );
            assert_eq!(sites(), expected);
        }
        "all ask, agents only" => {
            assert_eq!(sites(), list(&[rp], &["no.test"], NotAllowed));
        }
        _ => {
            let expected = list(&[rp], &["localhost", "no.test"], Allowed);
            assert_eq!(sites(), expected);
        }
    }
    runtime.shutdown();
}

#[test]
fn it_says_what_a_sign_in_would_meet() {
    if let Some((case, dir)) = own_process() {
        return check(&case, &dir);
    }
    let failed: String = CASES
        .iter()
        .filter_map(|(case, ..)| in_own_process(NAME, case).err())
        .collect();
    assert!(failed.is_empty(), "{failed}");
}

/// What the daemon says when an agent wants to sign in at `rp_id`.
fn await_sign_in(
    runtime: &AgentRuntime,
    profile: &ProfileId,
    session: &PrincipalSessionId,
    rp_id: &str,
) -> (SignInState, Option<String>) {
    let requester = Requester {
        session_id: session.clone(),
        deadline: Instant::now() + Duration::from_secs(60),
        external_principal: None,
    };
    let answer = runtime.await_sign_in(
        profile,
        &runtime.profiles.get(profile).unwrap(),
        &requester,
        rp_id,
    );
    let Ok(PrincipalResponse::SignIn(status)) = answer else {
        panic!("{answer:?}");
    };
    assert_eq!(status.rp_id, rp_id);
    (status.state, status.reason)
}

#[test]
fn a_refused_sign_in_is_recorded_with_the_limit_of_a_ceremony() {
    const NAME: &str =
        "agent::runtime::tests::sites::a_refused_sign_in_is_recorded_with_the_limit_of_a_ceremony";
    let Some((_, dir)) = own_process() else {
        return in_own_process(NAME, "one").unwrap();
    };
    let path = dir.join("config.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    let ask = "\n[[agents.profiles.one.rules]]\nrp_id = \"ask.test\"\nauthenticate = \"request\"\n";
    std::fs::write(&path, config + ask).unwrap();
    let (runtime, _) = start_runtime_with(&dir, true);
    let one = ProfileId::new("one").unwrap();
    let managed = sleeping_session(&one);
    let session = managed.session_id.clone();
    let profile = runtime.profiles.get(&one).unwrap();
    let slot = &profile.sessions;
    slot.lock().unwrap().push(managed);
    let ask = |rp_id: &str| await_sign_in(&runtime, &one, &session, rp_id);

    for _ in 0..FULL_RECORDS_PER_WINDOW + 20 {
        let refused = Some("action_not_allowed".to_string());
        assert_eq!(ask("no.test"), (SignInState::PolicyDenied, refused));
    }
    let headless = Some("headless".to_string());
    assert_eq!(ask("ask.test"), (SignInState::PolicyDenied, headless));
    assert_eq!(runtime.sign_ins.take(&session, "no.test"), None);
    assert_eq!(ask("rp.test"), (SignInState::NoRequest, None));
    assert_eq!(runtime.sign_ins.take(&session, "rp.test"), Some(None));

    // The page asks for another RP ID: the agent learns that, and the name only if it is above.
    for (asked, named) in [("www.rp.test", None), ("test", Some("test"))] {
        assert!(runtime.sign_ins.begin(&session, asked).is_none());
        let Ok(PrincipalResponse::SignIn(status)) = runtime.sign_in_result(&session, "rp.test")
        else {
            panic!("no status");
        };
        assert_eq!(status.state, SignInState::OtherSite);
        assert_eq!(status.asked_site.as_deref(), named);
        assert_eq!(status.reason, None);
    }

    let records = read_audit_events(&dir.join("audit"));
    let of = |rp_id: &str| {
        let denied =
            |event: &&serde_json::Value| event["kind"] == "policy.deny" && event["rp_id"] == rp_id;
        records.iter().filter(denied).count()
    };
    assert_eq!(of("no.test"), FULL_RECORDS_PER_WINDOW as usize);
    assert_eq!((of("ask.test"), of("rp.test")), (1, 0));

    // It belongs to the session, and ends with it.
    runtime.cut_off_sessions(&[(&one, &session)]);
    assert_eq!(runtime.sign_ins.take(&session, "rp.test"), None);
    runtime.shutdown();
}
