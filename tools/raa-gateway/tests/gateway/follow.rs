//! A config file whose changes are applied while the gateway runs.

use super::*;

/// `[[oidc]]` of `idp` with these users and rules, and before it these other settings.
fn config(idp: &Idp, top: &str, people: &str) -> String {
    format!(
        "tokens = \"tokens.toml\"\nreload_on_change = true\n{top}\
         [[oidc]]\nname = \"idp\"\nissuer = \"{}\"\naudiences = [\"mcp-gateway\"]\n\
         required_scopes = [\"mcp_passless\"]\n{people}",
        idp.issuer
    )
}

fn user(subject: &str, profile: &str) -> String {
    format!("[[oidc.users]]\nsubject = \"{subject}\"\nprofile = \"{profile}\"\n")
}

fn blocked(subject: &str) -> String {
    format!("[[oidc.users]]\nsubject = \"{subject}\"\nblocked = true\n")
}

fn rule(group: &str) -> String {
    format!(
        "[[oidc.rules]]\nclaims = {{ groups = \"{group}\" }}\nprofile = \"{group}\"\nshared = true\n"
    )
}

impl Gateway {
    /// Change the config file as Kubernetes does it: the new one is there at once.
    fn change(&self, text: &str) {
        let next = self.dir.path().join("next.toml");
        std::fs::write(&next, text).unwrap();
        std::fs::rename(next, self.dir.path().join("gateway.toml")).unwrap();
    }

    /// Wait until the metrics have this line.
    async fn shows(&self, line: &str) {
        for _ in 0..200 {
            if self.metrics().await.lines().any(|l| l == line) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no {line} in {}", self.metrics().await);
    }

    async fn status(&self, token: &str, session: &str) -> u16 {
        self.post(Some(token), Some(session), &tools_list(2))
            .await
            .status
    }

    async fn ends(&self, pid: u32) {
        for _ in 0..200 {
            if process_gone(pid) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("process {pid} still runs");
    }

    fn has_profiles(&self, names: &str) {
        std::fs::write(self.dir.path().join("fake-passless.profiles"), names).unwrap();
    }

    /// How the sessions of `user` ended, in order.
    fn ended(&self, user: &str) -> Vec<Value> {
        let lines = self.audit_lines().into_iter();
        let ends = lines.filter(|l| l["event"] == "session_end" && l["token_id"] == user);
        ends.map(|line| line["outcome"].clone()).collect()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn changed_users_and_rules_end_only_the_sessions_of_those_whom_they_concern() {
    let idp = Idp::start().await;
    let people = |users: &[String], rules: &[&str]| {
        let rules = rules.iter().map(|group| rule(group));
        config(&idp, "", &(users.concat() + &rules.collect::<String>()))
    };
    let listed = [user("alice-id", "alice"), user("bob-id", "bob")];
    let gateway = Gateway::start(Options {
        config: Some(people(&listed, &["staff", "guests"])),
        ..Options::default()
    })
    .await;
    let token = |sub: &str, groups: &str| idp.token(sub, json!({ "groups": groups }));
    let (alice, bob) = (token("alice-id", "staff"), token("bob-id", "staff"));
    let (dave, erin) = (token("dave-id", "staff"), token("erin-id", "guests"));
    let mut sessions = Vec::new();
    for token in [&alice, &bob, &dave, &erin, &gateway.alice] {
        let (session, pid, _) = gateway.initialize(token).await;
        sessions.push((token.clone(), session, pid));
    }
    gateway.shows("raa_gateway_config_applied 1").await;

    // alice is no longer listed, bob is blocked, and the rule for guests is gone.
    let changed = people(&[blocked("bob-id")], &["staff"]);
    gateway.change(&changed);
    for (_, _, pid) in [&sessions[0], &sessions[1], &sessions[3]] {
        gateway.ends(*pid).await;
    }
    for (number, status) in [(0, 404), (1, 403), (2, 200), (3, 403), (4, 200)] {
        let (token, session, pid) = &sessions[number];
        assert_eq!(gateway.status(token, session).await, status, "{number}");
        assert_eq!(process_gone(*pid), status != 200, "{number}");
    }
    for user in ["alice-id", "bob-id", "erin-id"] {
        assert_eq!(
            gateway.ended(&format!("oidc:idp:{user}")),
            ["access_changed"],
            "{user}"
        );
    }
    let refused = async |token: &str, outcome: &str| {
        let reply = gateway.post(Some(token), None, &initialize(1)).await;
        assert_eq!(reply.status, 403, "{outcome}");
        assert_eq!(gateway.audit_lines().last().unwrap()["outcome"], outcome);
    };
    refused(&bob, "blocked_subject").await;
    refused(&erin, "unassigned_subject").await;
    // Only taken off the list: her group still lets her in.
    let (_, _, info) = gateway.initialize(&alice).await;
    assert_eq!(
        info["argv"],
        "agent mcp playwright --profile staff --with-site-tools"
    );

    // And back, with profiles that the daemon has.
    gateway.has_profiles("alice\nbob\nguests\nstaff\n");
    gateway.change(&people(&listed, &["staff", "guests"]));
    for _ in 0..200 {
        if gateway.post(Some(&bob), None, &initialize(1)).await.status == 200 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    gateway.initialize(&erin).await;
    let (token, session, _) = &sessions[2];
    assert_eq!(gateway.status(token, session).await, 200, "never cut");
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_file_changes_nothing_and_says_who_still_has_access() {
    let idp = Idp::start().await;
    let (alice, bob) = (user("alice-id", "alice"), user("bob-id", "bob"));
    let start = config(&idp, "", &(alice.clone() + &bob));
    let gateway = Gateway::start(Options {
        config: Some(start.clone()),
        ..Options::default()
    })
    .await;
    let token = idp.token("bob-id", json!({}));
    let (session, _, _) = gateway.initialize(&token).await;

    // One more setting changed, which needs a restart: bob is not blocked either.
    let without_bob = alice.clone() + &blocked("bob-id");
    gateway.change(&config(&idp, "restart_id = \"2\"\n", &without_bob));
    gateway.shows("raa_gateway_config_applied 0").await;
    gateway
        .shows("raa_gateway_removed_users_with_access 1")
        .await;
    assert_eq!(gateway.status(&token, &session).await, 200);

    // Half of a file does not say who is blocked.
    gateway.change(&start[..start.len() - 4]);
    tokio::time::sleep(Duration::from_secs(1)).await;
    gateway
        .shows("raa_gateway_removed_users_with_access 1")
        .await;
    gateway.shows("raa_gateway_config_applied 0").await;
    assert_eq!(gateway.status(&token, &session).await, 200);

    // The one of the start is in force already.
    gateway.change(&start);
    gateway.shows("raa_gateway_config_applied 1").await;
    assert_eq!(gateway.status(&token, &session).await, 200);

    // A user with a profile that the daemon does not have: another gateway may have it already.
    let with_carol = without_bob + &user("carol-id", "carol");
    gateway.has_profiles("alice\nbob\n");
    gateway.change(&config(&idp, "", &with_carol));
    gateway.shows("raa_gateway_config_applied 0").await;
    gateway
        .shows("raa_gateway_removed_users_with_access 1")
        .await;
    assert_eq!(gateway.status(&token, &session).await, 200);
    let carol = idp.token("carol-id", json!({}));
    let reply = gateway.post(Some(&carol), None, &initialize(1)).await;
    assert_eq!(reply.status, 403);
    // The file stays as it is, and the daemon gets the profile.
    gateway.has_profiles("alice\nbob\ncarol\n");
    gateway.shows("raa_gateway_config_applied 1").await;
    gateway.initialize(&carol).await;
    assert_eq!(gateway.status(&token, &session).await, 403);
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_is_being_opened_ends_when_its_user_is_blocked() {
    let idp = Idp::start().await;
    let gateway = Gateway::start(Options {
        config: Some(config(
            &idp,
            "",
            &format!("unlock_store = true\n{}", user("bob-id", "bob")),
        )),
        ..Options::default()
    })
    .await;
    let slow = gateway.dir.path().join("fake-passless.slow-start");
    std::fs::write(&slow, "").unwrap();
    let token = idp.token("bob-id", json!({}));
    let message = initialize(1);
    // The store takes a second to open.
    let (reply, ()) = tokio::join!(gateway.post(Some(&token), None, &message), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let people = format!("unlock_store = true\n{}", blocked("bob-id"));
        gateway.change(&config(&idp, "", &people));
    });
    assert_eq!(reply.status, 403, "{}", reply.text());
    assert!(
        reply.text().contains("access was changed"),
        "{}",
        reply.text()
    );
    assert_eq!(gateway.ended("oidc:idp:bob-id"), ["access_changed"]);
    gateway.shows("raa_gateway_sessions 0").await;
    std::fs::remove_file(slow).unwrap();
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn blocking_a_user_also_ends_their_sync() {
    let idp = Idp::start().await;
    let sync = "[sync]\nissuer = \"ISSUER\"\naudiences = [\"passless-sync\"]\n\
                required_scopes = [\"passless_sync\"]\nusers_of = \"idp\"\n";
    let sync = sync.replace("ISSUER", &idp.issuer);
    let people = |bob: String| config(&idp, "", &(user("alice-id", "alice") + &bob + &sync));
    let gateway = Gateway::start(Options {
        config: Some(people(user("bob-id", "bob"))),
        ..Options::default()
    })
    .await;
    gateway.daemon_says(&json!({ "result": "created" }));
    let [alice, bob] = ["alice-id", "bob-id"].map(|sub| sync_token(&idp, sub, json!({})));
    assert_eq!(gateway.put(&alice).await.status, 200);
    assert_eq!(gateway.put(&bob).await.status, 200);
    gateway.change(&people(blocked("bob-id")));
    for _ in 0..200 {
        if gateway.put(&bob).await.status == 403 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(gateway.put(&bob).await.status, 403);
    assert_eq!(gateway.put(&alice).await.status, 200);
    gateway.stop().await;
}

/// Of a profile with a store of its own: `home` belongs to alice, and then to bob while a session of hers takes
/// its time to end. `is_forgotten`: the daemon has locked her store by itself.
async fn assert_next_user_waits(is_forgotten: bool) {
    let idp = Idp::start().await;
    let home = |subject: &str| {
        let users = format!("unlock_store = true\n{}", user(subject, "home"));
        config(&idp, "", &users)
    };
    let gateway = Gateway::start(Options {
        config: Some(home("alice-id")),
        allowlists: with_fake_tools(),
        ..Options::default()
    })
    .await;
    let file = |extension: &str| {
        gateway
            .dir
            .path()
            .join(format!("fake-passless.{extension}"))
    };
    let [alice, bob] = ["alice-id", "bob-id"].map(|subject| idp.token(subject, json!({})));
    let (session, pid, _) = gateway.initialize(&alice).await;
    let hang = call(2, "fake_hang", json!({}));
    let change = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if is_forgotten {
            std::fs::remove_file(file("open-home")).unwrap();
        }
        gateway.change(&home("bob-id"));
        for _ in 0..200 {
            let reply = gateway.post(Some(&bob), None, &initialize(1)).await;
            if reply.status != 403 {
                return (reply, process_gone(pid));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the change is not in force");
    };
    let (_, (reply, is_gone)) =
        tokio::join!(gateway.post(Some(&alice), Some(&session), &hang), change);
    assert!(is_gone, "the sessions of two users overlap");
    assert_eq!(reply.status, 200, "at the first try: {}", reply.text());

    // Also after all that is left of alice's session.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(gateway.ended("oidc:idp:alice-id"), ["access_changed"]);
    let open = std::fs::read_to_string(file("open-home"));
    assert_eq!(open.expect("bob's store is open"), "bob-id");
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_who_gets_a_profile_waits_for_the_sessions_of_the_one_before() {
    assert_next_user_waits(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_who_gets_a_profile_whose_store_is_locked_waits_too() {
    assert_next_user_waits(true).await;
}

/// Neither the same user nor the others of a shared profile, which has no store of its own.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_ends_slowly_keeps_nobody_else_waiting() {
    let idp = Idp::start().await;
    for (top, people) in [
        ("unlock_store = true\n", user("alice-id", "alice")),
        ("", rule("staff")),
    ] {
        let gateway = Gateway::start(Options {
            config: Some(config(&idp, "", &format!("{top}{people}"))),
            allowlists: with_fake_tools(),
            max_sessions_per_token: 2,
            ..Options::default()
        })
        .await;
        let token = |subject: &str| idp.token(subject, json!({ "groups": "staff" }));
        let next = if top.is_empty() { "bob-id" } else { "alice-id" };
        let (first, next) = (token("alice-id"), token(next));
        let (session, pid, _) = gateway.initialize(&first).await;
        let hang = call(2, "fake_hang", json!({}));
        let end = async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            gateway
                .request("DELETE", Some(&first), Some(&session), None)
                .await
        };
        let start = async {
            tokio::time::sleep(Duration::from_millis(800)).await;
            gateway.initialize(&next).await;
            process_gone(pid)
        };
        let (_, _, is_gone) = tokio::join!(
            gateway.post(Some(&first), Some(&session), &hang),
            end,
            start
        );
        assert!(!is_gone, "{next} waited");
        gateway.stop().await;
    }
}
