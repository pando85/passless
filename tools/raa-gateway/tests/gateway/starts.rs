//! How many sessions a user may start.

use super::*;

const AT_ONCE: usize = 20;

/// A gateway where each user may start 60 sessions an hour.
async fn limited(oidc: Oidc, max_sessions_per_token: usize) -> Gateway {
    Gateway::start(Options {
        oidc,
        max_sessions_per_token,
        starts_per_hour: 60,
        ..Options::default()
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn too_many_new_sessions_are_refused_with_a_time() {
    let gateway = limited(Oidc::default(), 30).await;
    let mut last = String::new();
    for _ in 0..AT_ONCE {
        last = gateway.initialize(&gateway.alice).await.0;
    }
    let ask = async |token: &str, session: Option<&str>, message: &Value| {
        gateway.post(Some(token), session, message).await
    };
    let refused = ask(&gateway.alice, None, &initialize(1)).await;
    assert_eq!(refused.status, 429, "{}", refused.text());
    let after: u64 = refused.header("retry-after").unwrap().parse().unwrap();
    assert!((1..=60).contains(&after), "{after}");
    let audit = gateway.audit_lines();
    let refusal = audit.last().unwrap();
    assert_eq!(
        (&refusal["event"], &refusal["outcome"]),
        (&json!("refusal"), &json!("start_limit"))
    );
    let metrics = gateway.metrics().await;
    assert!(
        metrics.contains("raa_gateway_refusals_total{reason=\"start_limit\"} 1\n"),
        "{metrics}"
    );
    // An agent without sessions reads the same as the answer to its call.
    let told = gateway.open(&gateway.alice).await.unwrap_err();
    assert!(
        told.contains("too many browsers in a short time. Try again in "),
        "{told}"
    );

    // The sessions that they have go on, and so do others.
    assert_eq!(
        ask(&gateway.alice, Some(&last), &tools_list(2))
            .await
            .status,
        200
    );
    gateway.initialize(&gateway.bob).await;
    gateway.stop().await;
}

/// Clients try again after a 5xx, but not all of them after 429.
#[tokio::test(flavor = "multi_thread")]
async fn starts_that_failed_count_but_leave_the_client_trying() {
    let idp = Idp::start().await;
    let settings = format!(
        "name = \"idp\"\nissuer = \"{}\"\naudiences = [\"mcp-gateway\"]\nrequired_scopes = [\"mcp_passless\"]\n\
         unlock_store = true\n[[users]]\nsubject = \"mallory-id\"\nprofile = \"mallory\"\n",
        idp.issuer
    );
    let oidc = Oidc::new(vec![toml::from_str(&settings).unwrap()]).unwrap();
    let gateway = limited(oidc, 1).await;
    let token = idp.token("mallory-id", json!({}));
    for number in 0..AT_ONCE {
        let reply = gateway.post(Some(&token), None, &initialize(1)).await;
        assert_eq!(reply.status, 502, "{number}: {}", reply.text());
    }
    let refused = gateway.post(Some(&token), None, &initialize(1)).await;
    assert_eq!(refused.status, 503, "{}", refused.text());
    assert!(refused.header("retry-after").is_some());
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rule_can_allow_fewer_sessions() {
    let idp = Idp::start().await;
    let settings = format!(
        "name = \"idp\"\nissuer = \"{}\"\naudiences = [\"mcp-gateway\"]\nrequired_scopes = [\"mcp_passless\"]\n\
         [[rules]]\nclaims = {{ role = \"guest\" }}\nprofile = \"guests\"\nshared = true\nmax_sessions = 1\n\
         [[rules]]\nclaims = {{ role = \"staff\" }}\nprofile = \"team\"\nshared = true\n",
        idp.issuer
    );
    let oidc = Oidc::new(vec![toml::from_str(&settings).unwrap()]).unwrap();
    let gateway = limited(oidc, 2).await;
    for (role, first) in [("guest", 404), ("staff", 200)] {
        let token = idp.token(role, json!({ "role": role }));
        let sessions = [
            gateway.initialize(&token).await.0,
            gateway.initialize(&token).await.0,
        ];
        for (session, status) in sessions.iter().zip([first, 200]) {
            let reply = gateway
                .post(Some(&token), Some(session), &tools_list(2))
                .await;
            assert_eq!(reply.status, status, "{role}");
        }
    }
    gateway.stop().await;
}
