//! A browser that an MCP server uses through the relay, and that the daemon ends while the session goes
//! on: its profile goes over its limit, or its rules change.

use super::super::super::audit::test_support::read_audit_events;
use super::super::super::cdp_relay::RelayOptions;
use super::super::super::cdp_relay::tests::{TestClient, call, connect, fake_browser};
use super::super::super::profile_size::OVER_LIMIT;
use super::session_end::{in_own_process, own_process, sleeping_session, start_runtime};
use super::*;

use passless_core::agent::config::FirecrawlConfig;

use std::os::fd::OwnedFd;

use serde_json::json;

const LIMIT: u64 = 8 << 20;

/// A session of `profile` with a relayed browser.
struct Relayed {
    session: PrincipalSessionId,
    process: libc::pid_t,
    lease: BrowserLeaseId,
    browser: u32,
    endpoint: String,
    client: TestClient,
}

impl Relayed {
    fn start(runtime: &AgentRuntime, profile: &ProfileId, config: &BrowserConfig) -> Self {
        let managed = sleeping_session(profile);
        let session = managed.session_id.clone();
        let process = managed.session.child.id() as libc::pid_t;
        let (lease, browser, endpoint) = {
            let mut manager = runtime.manager();
            let lease = manager.launch(config, profile.clone()).unwrap();
            // The pipes are not those of the process, so its end does not end the relay.
            let (commands, answers) = manager.set_silent_cdp(&lease);
            let [commands, answers] = [OwnedFd::from(commands), OwnedFd::from(answers)];
            fake_browser(commands.into(), answers.into(), Arc::default());
            let options = || RelayOptions {
                label: "test".to_string(),
                user_check: Arc::new(|_, _| Ok(())),
                client_check: Arc::new(|_, _| Ok(())),
                on_refused: Box::new(|_| {}),
                descriptors_low: || false,
                limits: Default::default(),
            };
            let endpoint = manager.serve_cdp_relay(&lease, options).unwrap();
            let open = manager.open_profiles();
            let browser = open.iter().find(|open| open.lease_id == lease).unwrap().pid;
            (lease, browser, endpoint)
        };
        let active = ActiveBrowserLease {
            lease_id: lease.clone(),
            session_id: session.clone(),
            ended: None,
        };
        let profile_runtime = runtime.profiles.get(profile).unwrap();
        let browsers = &profile_runtime.active_browser;
        browsers.lock().unwrap().insert(session.clone(), active);
        let slot = &profile_runtime.sessions;
        slot.lock().unwrap().push(managed);
        let client = connect(&endpoint, None).unwrap();
        let mut relayed = Self {
            session,
            process,
            lease,
            browser,
            endpoint,
            client,
        };
        relayed.assert_serves();
        relayed
    }

    fn assert_serves(&mut self) {
        let answer = call(&mut self.client, 1, "Browser.getVersion", json!({}));
        assert_eq!(answer["result"]["did"], "Browser.getVersion", "{answer}");
    }

    /// The answer to the session's next request for a browser, which gets none.
    fn refused_browser(&self, runtime: &AgentRuntime, profile: &ProfileId) -> String {
        let answer = runtime.handle_ensure_browser(
            profile,
            &self.session,
            &super::super::super::identity::ProcessIdentityDigest::compute(0, 0, 0, &[]),
            None,
            None,
            false,
            true,
            &[],
            &runtime.profiles.get(profile).unwrap(),
        );
        answer.unwrap_err().message
    }

    /// What the daemon tells the session about its browser.
    fn status(&self, runtime: &AgentRuntime, profile: &ProfileId) -> String {
        let profile_runtime = &runtime.profiles.get(profile).unwrap();
        match runtime.handle_browser_status(profile, &self.session, profile_runtime) {
            Ok(PrincipalResponse::BrowserStatus(status)) => status.status,
            other => panic!("{other:?}"),
        }
    }
}

fn runs(pid: libc::pid_t) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| !stat.contains(") Z "))
}

#[test]
fn a_browser_that_an_mcp_server_gets_is_on_the_record_once() {
    const NAME: &str = "agent::runtime::tests::over_limit::a_browser_that_an_mcp_server_gets_is_on_the_record_once";
    let Some((_, dir)) = own_process() else {
        in_own_process(NAME, "record").unwrap_or_else(|output| panic!("{output}"));
        return;
    };
    let (runtime, _) = start_runtime(&dir);
    *runtime.manager() = BrowserProcessManager::with_spawner(
        Arc::new(SystemClock),
        Arc::new(super::super::super::browser::DirectExecSpawner),
    );
    let profile = ProfileId::new("one").unwrap();
    let session = PrincipalSessionId::new();
    let external = ExternalPrincipal::new("token:laptop").unwrap();
    let memory = tempfile::tempdir_in("/dev/shm").unwrap();
    let config = sleeping_browser(memory.path());
    let launch = || {
        let mut manager = runtime.manager();
        let lease = manager.launch(&config, profile.clone()).unwrap();
        let pipes = manager.set_silent_cdp(&lease);
        (lease, pipes)
    };
    let (lease, _pipes) = launch();
    let (ended, _other_pipes) = launch();
    let serve = |lease: &BrowserLeaseId| {
        runtime.serve_cdp_relay(lease, &profile, &session, Some(&external), &[])
    };
    let relays = || {
        let records = read_audit_events(&dir.join("audit"));
        let relay = |record: &serde_json::Value| record["kind"] == "browser_lease.relay";
        records.into_iter().filter(relay).collect::<Vec<_>>()
    };
    assert!(relays().is_empty());
    // While `browser-control` uses the pipes there is no relay, and trying adds no record.
    let request = r#"{"id":1,"method":"Browser.getVersion"}"#;
    let timeout = Duration::from_secs(10);
    let call = runtime.manager().cdp_begin(&lease, request, timeout, true);
    let _call = call.unwrap();
    for _ in 0..2 {
        assert_eq!(serve(&lease).unwrap_err().code, ErrorCode::Conflict);
    }
    assert!(relays().is_empty());
    runtime.manager().cdp_end(&lease);

    let endpoint = serve(&lease).unwrap();
    assert_eq!(serve(&lease).unwrap(), endpoint);
    let records = relays();
    let [record] = records.as_slice() else {
        panic!("{records:?}");
    };
    assert_eq!(record["lease_id"], lease.as_str());
    assert_eq!(record["profile_id"], "one");
    let session_hash = super::super::super::audit_events::principal_session_id_hash(&session);
    assert_eq!(record["principal_session_id_hash"], session_hash);
    assert_eq!(record["external_principal"], "token:laptop");
    assert!(!record.to_string().contains(&endpoint));

    // There is none for a browser that has ended.
    runtime.close_leases(std::slice::from_ref(&ended), RevokeReason::AdminRevoked);
    assert!(serve(&ended).is_err());
    assert_eq!(relays().len(), 1);
    runtime.shutdown();
}

#[test]
fn a_relayed_browser_over_its_limit_is_ended_alone_and_its_agent_is_told() {
    const NAME: &str = "agent::runtime::tests::over_limit::a_relayed_browser_over_its_limit_is_ended_alone_and_its_agent_is_told";
    let Some((_, dir)) = own_process() else {
        in_own_process(NAME, "relayed").unwrap_or_else(|output| panic!("{output}"));
        return;
    };
    let (runtime, _) = start_runtime(&dir);
    *runtime.manager() = BrowserProcessManager::with_spawner(
        Arc::new(SystemClock),
        Arc::new(super::super::super::browser::DirectExecSpawner),
    );
    let profile = ProfileId::new("one").unwrap();
    // In memory, where a file takes its space at once.
    let memory = tempfile::tempdir_in("/dev/shm").unwrap();
    let mut config = sleeping_browser(memory.path());
    config.profile_limit = LIMIT;
    let mut full = Relayed::start(&runtime, &profile, &config);
    let mut other = Relayed::start(&runtime, &profile, &config);

    let directories = std::fs::read_dir(&config.runtime_root).unwrap();
    let directory = directories
        .map(|entry| entry.unwrap().path())
        .find(|path| path.to_string_lossy().contains(full.lease.as_str()))
        .unwrap();
    std::fs::write(
        directory.join("profile/filled"),
        vec![1; 2 * LIMIT as usize],
    )
    .unwrap();

    // The relay ends though its pipes are open, and a new client finds nothing.
    let ended = full.client.read().unwrap_err();
    assert!(
        !matches!(&ended, tungstenite::Error::Io(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "the client is still connected"
    );
    let started = Instant::now();
    let closed = || {
        let events = read_audit_events(&dir.join("audit"));
        let lease = full.lease.as_str();
        let of_lease = events.into_iter().filter(|e| e["lease_id"] == lease);
        of_lease
            .map(|e| (e["kind"].clone(), e["reason"].clone()))
            .collect::<Vec<_>>()
    };
    while !closed()
        .iter()
        .any(|(kind, _)| kind == "browser_lease.cleanup")
    {
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "{:?}",
            closed()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        closed(),
        [
            (json!("browser_lease.revoke"), json!("profile_over_limit")),
            (json!("browser_lease.cleanup"), json!(null)),
        ]
    );
    assert!(!runs(full.browser as libc::pid_t));
    assert!(!directory.exists());
    let address = full.endpoint.trim_start_matches("ws://").split('/').next();
    assert!(std::net::TcpStream::connect(address.unwrap()).is_err());

    // The agent is told once; then it may have a new browser. Its session goes on.
    assert_eq!(full.status(&runtime, &profile), "profile_over_limit");
    let profile_runtime = &runtime.profiles.get(&profile).unwrap();
    runtime.agent_config.write().unwrap().firecrawl = Some(FirecrawlConfig {
        url: "http://127.0.0.1:3002".to_string(),
        sites: vec!["rp.test".to_string()],
        timeout: 60,
    });
    let read_cookies = || {
        let url = "https://rp.test/";
        let answer = runtime.handle_browser_cookies(&full.session, None, url, profile_runtime);
        answer.unwrap_err().message
    };
    let told = read_cookies();
    assert!(told.contains(OVER_LIMIT), "{told}");
    let told = full.refused_browser(&runtime, &profile);
    assert!(told.contains(OVER_LIMIT), "{told}");
    assert_eq!(full.status(&runtime, &profile), "no_browser");
    let told = read_cookies();
    assert!(told.contains("has no browser"), "{told}");
    assert!(runs(full.process));

    // The other session of the profile keeps its browser, its relay and its client.
    other.assert_serves();
    assert!(runs(other.browser as libc::pid_t) && runs(other.process));
    let active = profile_runtime.active_browser.lock().unwrap();
    assert!(
        active[&other.session].lease_id == other.lease && active[&other.session].ended.is_none()
    );
    drop(active);
    runtime.shutdown();
}

#[test]
fn an_agent_is_told_once_that_its_rules_changed_and_goes_on() {
    const NAME: &str = "agent::runtime::tests::over_limit::an_agent_is_told_once_that_its_rules_changed_and_goes_on";
    let Some((_, dir)) = own_process() else {
        in_own_process(NAME, "relayed").unwrap_or_else(|output| panic!("{output}"));
        return;
    };
    let (runtime, _) = start_runtime(&dir);
    *runtime.manager() = BrowserProcessManager::with_spawner(
        Arc::new(SystemClock),
        Arc::new(super::super::super::browser::DirectExecSpawner),
    );
    let profile = ProfileId::new("one").unwrap();
    let browsers = tempfile::tempdir().unwrap();
    let config = sleeping_browser(browsers.path());
    let agent = Relayed::start(&runtime, &profile, &config);
    let reload = |from: &str, to: &str| {
        let path = dir.join("config.toml");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(from));
        std::fs::write(&path, text.replace(from, to)).unwrap();
        runtime.handle_reload_policy(&profile).unwrap();
    };

    reload(
        "rp_id = \"rp.test\"",
        "# The same rules.\nrp_id = \"rp.test\"",
    );
    assert!(runs(agent.browser as libc::pid_t));

    reload("authenticate = \"allow\"", "authenticate = \"deny\"");
    assert!(!runs(agent.browser as libc::pid_t));
    // Before it has asked, the reason stays, whatever else changes.
    reload(
        "mode = \"same-user\"",
        "mode = \"same-user\"\nmax_operations = 5",
    );
    assert_eq!(agent.status(&runtime, &profile), "policy_changed");
    let told = agent.refused_browser(&runtime, &profile);
    assert!(told.contains(POLICY_CHANGED), "{told}");
    assert!(told.contains("sign-ins are gone"), "{told}");
    assert_eq!(agent.status(&runtime, &profile), "no_browser");
    let next = agent.refused_browser(&runtime, &profile);
    assert!(!next.contains(POLICY_CHANGED), "{next}");
    assert!(runs(agent.process), "its session goes on");
    runtime.shutdown();
}
