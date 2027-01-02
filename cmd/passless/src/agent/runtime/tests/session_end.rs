//! What the audit log says when a principal session or its browser ends, for each way it can end.

use super::super::super::escalation::test_support::give_pre_approval;
use super::super::super::refusal_ledger::FULL_RECORDS_PER_WINDOW;
use super::super::super::sign::tests::sign_handler_tests::TestFixture;
use super::*;

use passless_core::agent::{CredentialRef, GrantAction};

const CHILD: &str = "PASSLESS_TEST_SESSION_END";

/// The kind of each record and its `reason`.
type Records = [(&'static str, Option<&'static str>)];

struct Case {
    name: &'static str,
    end: fn(&AgentRuntime, &ManagedIds),
    records: &'static Records,
    /// A record whose place among the others says nothing.
    anywhere: Option<&'static str>,
}

struct ManagedIds {
    profile: ProfileId,
    session: PrincipalSessionId,
    lease: BrowserLeaseId,
    pid: libc::pid_t,
    config: PathBuf,
}

const CASES: &[Case] = &[
    Case {
        name: "terminate",
        end: |runtime, ids| {
            runtime.handle_terminate_principal(&ids.profile).unwrap();
        },
        records: &[
            ("pre_approval.expired", Some("session_end")),
            ("policy.deny", Some("pre_request_not_enabled")),
            ("browser_lease.revoke", Some("principal_exit")),
            ("browser_lease.cleanup", None),
            ("principal.exit", Some("terminated")),
        ],
        anywhere: None,
    },
    Case {
        name: "revoke",
        end: |runtime, ids| {
            runtime.handle_revoke_session(&ids.session).unwrap();
        },
        records: &[
            ("admin.session_revoke", None),
            ("pre_approval.expired", Some("session_end")),
            ("policy.deny", Some("pre_request_not_enabled")),
            ("browser_lease.revoke", Some("principal_exit")),
            ("browser_lease.cleanup", None),
            ("principal.exit", Some("revoked")),
        ],
        anywhere: None,
    },
    Case {
        name: "reaper",
        end: |_, ids| {
            unsafe { libc::kill(ids.pid, libc::SIGKILL) };
        },
        records: &[
            ("pre_approval.expired", Some("session_end")),
            ("policy.deny", Some("pre_request_not_enabled")),
            ("browser_lease.revoke", Some("principal_exit")),
            ("browser_lease.cleanup", None),
            ("principal.exit", Some("exited")),
        ],
        anywhere: None,
    },
    Case {
        name: "shutdown",
        end: |runtime, _| runtime.shutdown(),
        records: &[
            ("pre_approval.expired", Some("session_end")),
            ("policy.deny", Some("pre_request_not_enabled")),
            ("browser_lease.revoke", Some("principal_exit")),
            ("browser_lease.cleanup", None),
            ("principal.exit", Some("daemon_shutdown")),
        ],
        anywhere: None,
    },
    Case {
        name: "reload",
        end: |runtime, ids| {
            let config = std::fs::read_to_string(&ids.config).unwrap();
            let config = config.replace("\"allow\"", "\"deny\"");
            std::fs::write(&ids.config, config).unwrap();
            runtime.handle_reload_policy(&ids.profile).unwrap();
        },
        records: &[
            ("pre_approval.expired", Some("policy_reload")),
            ("browser_lease.revoke", Some("policy_reload")),
            ("browser_lease.cleanup", None),
            ("admin.policy_recompile", None),
        ],
        // The runtime loop drops outdated pre-approvals too, and may come first.
        anywhere: Some("pre_approval.expired"),
    },
    Case {
        name: "disable",
        end: |runtime, ids| {
            runtime.handle_disableprofile(&ids.profile).unwrap();
        },
        records: &[
            ("admin.profile_disable_request", Some("admin_requested")),
            ("pre_approval.expired", Some("lease_revoked")),
            ("browser_lease.revoke", Some("admin_revoked")),
            ("browser_lease.cleanup", None),
            ("principal.exit", Some("profile_disabled")),
            ("admin.profile_disable", None),
        ],
        anywhere: None,
    },
    Case {
        name: "credential",
        end: |runtime, _| {
            let credential = CredentialRef::with_default_domain(&[0; 32]);
            runtime.handle_admin_revoke_credential(&credential).unwrap();
        },
        records: &[
            ("pre_approval.expired", Some("lease_revoked")),
            ("browser_lease.revoke", Some("admin_revoked")),
            ("browser_lease.cleanup", None),
            ("admin.credential_revoke", None),
        ],
        anywhere: None,
    },
    Case {
        name: "browser",
        end: |runtime, ids| {
            runtime.close_leases(std::slice::from_ref(&ids.lease), RevokeReason::AdminRevoked);
        },
        records: &[
            ("pre_approval.expired", Some("lease_revoked")),
            ("browser_lease.revoke", Some("admin_revoked")),
            ("browser_lease.cleanup", None),
        ],
        anywhere: None,
    },
];

/// A runtime with the configuration that [`in_own_process`] wrote to `dir`.
pub(super) fn start_runtime(dir: &std::path::Path) -> (Arc<AgentRuntime>, AgentConfig) {
    start_runtime_with(dir, true)
}

pub(super) fn start_runtime_with(
    dir: &std::path::Path,
    agents_only: bool,
) -> (Arc<AgentRuntime>, AgentConfig) {
    let source = AgentConfigSource {
        path: dir.join("config.toml"),
        args: no_args,
    };
    let config = source.parse(&source.read().unwrap()).unwrap();
    let runtime = AgentRuntime::start(
        Arc::new(Mutex::new(Box::new(CountOnlyStorage(0)))),
        Arc::new(Mutex::new(Box::new(()))),
        Arc::new(Mutex::new(())),
        Arc::new(soft_fido2::SoftwareCredentialKeyProvider),
        BackendKind::Local,
        &config,
        SecurityConfig::default(),
        Arc::new(AtomicBool::new(false)),
        Some(source),
        false,
        agents_only,
        false,
    )
    .unwrap();
    (runtime, config)
}

/// A session of `profile` whose process sleeps. It has not the output of this process, which the parent
/// reads to its end.
pub(super) fn sleeping_session(profile: &ProfileId) -> ManagedPrincipalSession {
    let child = std::process::Command::new("sleep")
        .arg("60")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    managed_session(profile, child.unwrap())
}

/// A runtime with one session, which has a pre-approval and refusals that are not recorded yet, and
/// a browser whose bearer has a grant.
fn runtime_with_a_session(dir: &std::path::Path) -> (Arc<AgentRuntime>, ManagedIds) {
    let (runtime, config) = start_runtime(dir);
    let profile = ProfileId::new("one").unwrap();

    let managed = sleeping_session(&profile);
    let session = managed.session_id.clone();
    let pid = managed.session.child.id() as libc::pid_t;
    give_pre_approval(&runtime.escalation, &profile, "rp.test", &session);

    let (manager, lease) = launch_sleeping_lease(dir, &profile);
    *runtime.manager() = manager;
    let request = super::super::super::grant::GrantRequestParams {
        profile_id: profile.clone(),
        session_id: session.clone(),
        principal_digest: [0; 32],
        rp_ids: vec!["rp.test".to_string()],
        credentials: Vec::new(),
        requested_ttl_secs: 300,
        external_principal: None,
    };
    let policy = &runtime.policy_runtime;
    let request = policy.admin_request_session_grant(request, true).unwrap();
    let admin = super::super::super::identity::admin_authority();
    let fixture = TestFixture::new(true);
    let context = super::super::super::sign::SignContext {
        profile_id: profile.clone(),
        active_grant_id: policy.admin_approve_grant(&request, &admin).unwrap(),
        session: runtime.new_bearer_session(&profile, [0; 32], &config.profiles["one"]),
        lease_activation: None,
    };
    let bearer = super::super::super::sign::generate_bearer_token().unwrap();
    let registry = &runtime.sign_registry;
    registry
        .register_pending(bearer.clone(), context, Arc::new(fixture.make_handler()))
        .unwrap();
    registry.bind_lease(&bearer, lease.to_string()).unwrap();
    let active = ActiveBrowserLease {
        lease_id: lease.clone(),
        session_id: session.clone(),
        ended: None,
    };
    let profile_runtime = runtime.profiles.get(&profile).unwrap();
    let browsers = &profile_runtime.active_browser;
    browsers.lock().unwrap().insert(session.clone(), active);
    let slot = &profile_runtime.sessions;
    slot.lock().unwrap().push(managed);
    for _ in 0..=FULL_RECORDS_PER_WINDOW {
        let requester = pre_request::Requester {
            session_id: session.clone(),
            deadline: Instant::now() + Duration::from_secs(60),
            external_principal: None,
        };
        let request = pre_request::AccessRequest {
            rp_id: "rp.test",
            action: &GrantAction::Register,
            note: None,
            wait_ms: None,
            account: None,
        };
        runtime
            .handle_request_access(
                &profile,
                &runtime.profiles.get(&profile).unwrap(),
                requester,
                request,
            )
            .unwrap();
    }

    let ids = ManagedIds {
        profile,
        session,
        lease,
        pid,
        config: dir.join("config.toml"),
    };
    (runtime, ids)
}

fn end_and_compare(case: &Case, dir: &std::path::Path) {
    let (runtime, ids) = runtime_with_a_session(dir);
    let read = || super::super::super::audit::test_support::read_audit_events(&dir.join("audit"));
    let before = read().len();
    (case.end)(&runtime, &ids);
    let started = Instant::now();
    for (kind, _) in case.records {
        while !read()[before..].iter().any(|event| event["kind"] == *kind) {
            assert!(started.elapsed() < Duration::from_secs(20), "no {kind}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let mut records: Vec<_> = read()[before..]
        .iter()
        .map(|event| {
            let text = |name: &str| event[name].as_str().map(str::to_string);
            (text("kind").unwrap(), text("reason"))
        })
        .take(case.records.len())
        .collect();
    let mut expected: Vec<_> = case
        .records
        .iter()
        .map(|(kind, reason)| (kind.to_string(), reason.map(str::to_string)))
        .collect();
    for list in [&mut records, &mut expected] {
        list.sort_by_key(|(kind, _)| Some(kind.as_str()) == case.anywhere);
    }
    assert_eq!(records, expected, "{}", case.name);
    runtime.shutdown();
}

/// Run the test `name` again, with `case`, in a process of its own: a runtime has the runtime directory
/// of its process. [`own_process`] tells it both. The error is its output.
pub(super) fn in_own_process(name: &str, case: &str) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("run");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .unwrap();
    let user = std::process::Command::new("id").arg("-un").output();
    let user = String::from_utf8(user.unwrap().stdout).unwrap();
    let config = format!(
        r#"
[agents]
enabled = true
audit_path = "{root}/audit"
state_dir = "{root}/state"

[agents.profiles.one]
mode = "same-user"
principal_user = "{user}"

[[agents.profiles.one.rules]]
rp_id = "rp.test"
authenticate = "allow"
register = "deny"
"#,
        root = root.display(),
        user = user.trim(),
    );
    std::fs::write(root.join("config.toml"), config).unwrap();
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture"])
        .env(CHILD, case)
        .env("XDG_RUNTIME_DIR", &root)
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&child.stdout);
    if child.status.success() && out.contains("1 passed") {
        return Ok(());
    }
    let error = String::from_utf8_lossy(&child.stderr);
    Err(format!("== {case}\n{out}\n{error}\n"))
}

/// In a process of [`in_own_process`]: its case and directory.
pub(super) fn own_process() -> Option<(String, PathBuf)> {
    let case = std::env::var(CHILD).ok()?;
    let dir = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap());
    Some((case, dir))
}

#[test]
fn the_records_name_what_ended_a_session() {
    const NAME: &str = "agent::runtime::tests::session_end::the_records_name_what_ended_a_session";
    if let Some((name, dir)) = own_process() {
        let case = CASES.iter().find(|case| case.name == name).unwrap();
        return end_and_compare(case, &dir);
    }
    let failed: String = CASES
        .iter()
        .filter_map(|case| in_own_process(NAME, case.name).err())
        .collect();
    assert!(failed.is_empty(), "{failed}");
}

/// Not only what the daemon still finds in its lists: an operation under way has its session already.
#[test]
fn after_the_end_of_all_sessions_no_operation_under_way_can_sign() {
    use super::super::super::session::SessionInvalid;

    const NAME: &str = "agent::runtime::tests::session_end::after_the_end_of_all_sessions_no_operation_under_way_can_sign";
    let Some((_, dir)) = own_process() else {
        in_own_process(NAME, "all").unwrap();
        return;
    };
    let path = dir.join("config.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    let start = config.find("[agents.profiles.one]").unwrap();
    let two = config[start..].replace("profiles.one", "profiles.two");
    std::fs::write(&path, config + &two).unwrap();
    let (runtime, config) = start_runtime(&dir);
    let policy = &runtime.policy_runtime;
    let sessions = || {
        ["one", "two"].map(|name| {
            let id = ProfileId::new(name).unwrap();
            runtime.new_bearer_session(&id, [0; 32], &config.profiles[name])
        })
    };
    let before = sessions();
    assert_eq!(before.each_ref().map(|s| s.check(policy)), [Ok(()); 2]);
    runtime.handle_revoke_all_sessions().unwrap();
    let refused = [Err(SessionInvalid::EpochChanged); 2];
    assert_eq!(before.each_ref().map(|s| s.check(policy)), refused);
    assert_eq!(sessions().each_ref().map(|s| s.check(policy)), [Ok(()); 2]);
    runtime.shutdown();
}
