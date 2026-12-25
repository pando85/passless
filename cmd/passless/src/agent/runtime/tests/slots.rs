//! Sessions whose browsers run in slots, from the request of the agent to the end of the browser. The
//! tests play the launchers and the browsers; the last one has the real ones.

use super::super::super::audit::test_support::read_audit_events;
use super::super::super::cdp_relay::tests::{Log, TestClient, call, connect, fake_browser};
use super::super::super::identity::ProcessIdentityDigest;
use super::super::super::ipc::{AdminRequestContext, StdioFds};
use super::super::super::profile_size::OVER_LIMIT;
use super::super::super::slot_link::{self, ToDaemon, ToWrapper};
use super::super::super::slots::testing::PEER;
use super::super::super::slots::tests::{Launcher, connect as connect_slot, hello};
use super::super::super::slots::{NO_FREE_SLOT, NO_SLOT_CONNECTED};
use super::super::super::transport::tests::Client;
use super::session_end::{in_own_process_with, own_process, sleeping_session, start_runtime};
use super::*;

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Command, Stdio};

use passless_core::slot::{ALIVE_EVERY, FromSlot, PROTOCOL, Part, ToSlot};

use serde_json::{Value, json};

const WAIT: Duration = Duration::from_secs(20);
const ALICE: u32 = 70011;
const BOB: u32 = 70012;
const SETTINGS: &str = r#"
launcher_socket = "{root}/slots/launcher.sock"
browser_path = "{root}/chromium"
"#;

/// Run the test `name` again in a process of its own. There: its runtime and its directory.
fn runtime_of(name: &str) -> Option<(Arc<AgentRuntime>, PathBuf)> {
    let Some((_, dir)) = own_process() else {
        let name = format!("agent::runtime::tests::slots::{name}");
        in_own_process_with(&name, "slots", SETTINGS).unwrap_or_else(|output| panic!("{output}"));
        return None;
    };
    // Only its version is asked for: it does not run here.
    let chromium = dir.join("chromium");
    std::fs::write(&chromium, "#!/bin/sh\necho Chromium 142.0.7444.59\n").unwrap();
    std::fs::set_permissions(&chromium, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (runtime, _) = start_runtime(&dir);
    // Only that it is there matters.
    runtime.manager().set_sign_proxy("/bin/true".into());
    Some((runtime, dir))
}

/// What a fake slot does with a start.
#[derive(Clone, Copy, PartialEq)]
enum AtStart {
    Run,
    /// Its container is killed.
    Vanish,
}

/// A launcher with a browser that answers, and whose extension is attached.
struct FakeSlot {
    launcher: Arc<Launcher>,
    /// What it was told to start.
    started: Arc<Mutex<Vec<ToSlot>>>,
    /// The port that its MCP server reaches.
    port: Arc<Mutex<Option<std::net::SocketAddr>>>,
}

impl FakeSlot {
    fn connect(runtime: &AgentRuntime, dir: &Path, uid: u32, at_start: AtStart) -> Self {
        let pool = &runtime.slots.as_ref().unwrap().pool;
        let before = pool.numbers().free;
        PEER.store(uid, Ordering::SeqCst);
        let started = Instant::now();
        // For a moment after it lost the slot of a user, the daemon takes no other one of that user.
        let (launcher, nonce) = loop {
            let launcher = Launcher(connect_slot(&dir.join("slots/launcher.sock")).unwrap());
            match launcher.hear() {
                Some((ToSlot::Challenge { nonce, .. }, _)) => break (launcher, nonce),
                other => assert!(started.elapsed() < WAIT, "{other:?}"),
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let version = env!("CARGO_PKG_VERSION");
        launcher.say(hello(PROTOCOL, version, &nonce), &[]);
        until("the slot is free", || pool.numbers().free == before + 1);
        let slot = Self {
            launcher: Arc::new(launcher),
            started: Arc::default(),
            port: Arc::default(),
        };
        let (launcher, started) = (slot.launcher.clone(), slot.started.clone());
        let port = slot.port.clone();
        std::thread::spawn(move || serve(&launcher, uid, at_start, &started, &port));
        slot
    }

    /// What the MCP server gets for `path`.
    fn get(&self, path: &str) -> String {
        let mut connection =
            std::net::TcpStream::connect(self.port.lock().unwrap().unwrap()).unwrap();
        connection.set_read_timeout(Some(WAIT)).unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:9222\r\n\r\n");
        connection.write_all(request.as_bytes()).unwrap();
        let mut answer = String::new();
        connection.read_to_string(&mut answer).unwrap();
        answer
    }

    /// The address of the browser, as the MCP server asks for it.
    fn browser(&self) -> String {
        let answer = self.get("/json/version");
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{answer}");
        let version: Value = serde_json::from_str(body).unwrap();
        let address = version["webSocketDebuggerUrl"].as_str().unwrap();
        assert!(
            address.starts_with("ws://127.0.0.1:9222/passless/"),
            "{address}"
        );
        address.to_string()
    }

    /// The MCP server as a client of its browser.
    fn client(&self, address: &str) -> Result<TestClient, (u16, String)> {
        let port = self.port.lock().unwrap().unwrap();
        connect(&address.replace("127.0.0.1:9222", &port.to_string()), None)
    }
}

fn serve(
    launcher: &Launcher,
    uid: u32,
    at_start: AtStart,
    started: &Mutex<Vec<ToSlot>>,
    port: &Mutex<Option<std::net::SocketAddr>>,
) {
    let part = Part::Browser;
    let killed = FromSlot::Exited {
        part,
        code: None,
        signal: Some(9),
    };
    let mut extension = None;
    let mut runs = false;
    let mut server_pipes = Vec::new();
    loop {
        if !launcher.is_spoken_to(ALIVE_EVERY / 2) {
            launcher.say(FromSlot::Alive, &[]);
            continue;
        }
        match launcher.hear() {
            Some((
                message @ ToSlot::Start {
                    part: Part::Server, ..
                },
                pipes,
            )) => {
                started.lock().unwrap().push(message);
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                *port.lock().unwrap() = Some(listener.local_addr().unwrap());
                let part = Part::Server;
                launcher.say(FromSlot::Started { part }, &[&listener.into()]);
                server_pipes = pipes;
            }
            Some((ToSlot::ReadSnapshot { stamp }, mut fds)) => {
                let found = stamp == "1Z";
                if found {
                    let mut file = std::fs::File::from(fds.pop().unwrap());
                    file.write_all(b"- button").unwrap();
                }
                launcher.say(FromSlot::Snapshot { found }, &[]);
            }
            Some((message @ ToSlot::Start { .. }, pipes)) => {
                if at_start == AtStart::Vanish {
                    return launcher.hang_up();
                }
                let bearer = bearer_in(&message);
                started.lock().unwrap().push(message);
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("sign.sock");
                let listener = UnixListener::bind(&path).unwrap().into();
                launcher.say(FromSlot::Started { part }, &[&listener]);
                let mut pipes = pipes.into_iter().map(std::fs::File::from);
                let (commands, answers) = (pipes.next().unwrap(), pipes.next().unwrap());
                fake_browser(commands, answers, Log::default());
                PEER.store(uid, Ordering::SeqCst);
                let mut client = Client::connect(&path);
                client.hello(&bearer);
                extension = Some(client);
                runs = true;
            }
            Some((ToSlot::StopBrowser, _)) => {
                launcher.say(killed.clone(), &[]);
                runs = false;
            }
            Some((ToSlot::End, _)) => {
                extension = None;
                server_pipes.clear();
                if std::mem::take(&mut runs) {
                    launcher.say(killed.clone(), &[]);
                }
                // As a real one, it takes a moment.
                std::thread::sleep(Duration::from_millis(100));
                launcher.say(FromSlot::Clean, &[]);
            }
            Some((other, _)) => panic!("{other:?}"),
            None => return drop(extension),
        }
    }
}

/// The bearer that the extension of the browser gets: 32 bytes in base64url.
fn bearer_in(start: &ToSlot) -> String {
    let ToSlot::Start { files, .. } = start else {
        panic!("{start:?}");
    };
    let is_bearer = |text: &&str| {
        text.len() == 43
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    let worker = files.iter().find(|file| file.path.ends_with("worker.js"));
    let mut strings = worker.unwrap().content.split('"');
    strings.find(is_bearer).expect("a bearer").to_string()
}

fn until(what: &str, is_so: impl Fn() -> bool) {
    let started = Instant::now();
    while !is_so() {
        assert!(started.elapsed() < WAIT, "not in time: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A session of an agent.
struct Agent<'a> {
    runtime: &'a AgentRuntime,
    profile: ProfileId,
    session: PrincipalSessionId,
}

impl<'a> Agent<'a> {
    fn new(runtime: &'a AgentRuntime) -> Self {
        let profile = ProfileId::new("one").unwrap();
        let managed = sleeping_session(&profile);
        let session = managed.session_id.clone();
        let sessions = &runtime.managed_sessions[&profile];
        sessions.lock().unwrap().push(managed);
        Self {
            runtime,
            profile,
            session,
        }
    }

    /// Ask for a browser, as an MCP server does. The answer is its endpoint.
    fn ask(&self, headed: bool) -> Result<String, ProtocolError> {
        let answer = self.runtime.handle_ensure_browser(
            &self.profile,
            &self.session,
            &ProcessIdentityDigest::compute(0, 0, 0, &[]),
            None,
            None,
            headed,
            true,
            &[std::process::id()],
            &self.runtime.profiles[&self.profile],
        )?;
        match answer {
            PrincipalResponse::BrowserEnsured(status) => Ok(status.cdp_endpoint.unwrap()),
            other => panic!("{other:?}"),
        }
    }

    /// A client of its browser, which answers.
    fn browser(&self) -> TestClient {
        let mut client = connect(&self.ask(false).unwrap(), None).unwrap();
        assert_serves(&mut client);
        client
    }

    fn lease(&self) -> BrowserLeaseId {
        let active = &self.runtime.profiles[&self.profile].active_browser;
        active.lock().unwrap()[&self.session].lease_id.clone()
    }

    fn close(&self) {
        let leases = [self.lease()];
        self.runtime
            .close_leases(&leases, RevokeReason::AdminRevoked);
    }
}

fn assert_serves(client: &mut TestClient) {
    let answer = call(client, 1, "Browser.getVersion", json!({}));
    assert_eq!(answer["result"]["did"], "Browser.getVersion", "{answer}");
}

/// The daemon closed the connection.
fn assert_is_cut(client: &mut TestClient) {
    use std::io::ErrorKind::{TimedOut, WouldBlock};
    let waits = |error: &std::io::Error| matches!(error.kind(), TimedOut | WouldBlock);
    let ended = loop {
        if let Err(error) = client.read() {
            break error;
        }
    };
    let still_open = matches!(&ended, tungstenite::Error::Io(error) if waits(error));
    assert!(!still_open, "the client is still connected");
}

/// The slots that are free, used, being cleaned and lost.
fn numbers(runtime: &AgentRuntime) -> (u64, u64, u64, u64) {
    let numbers = runtime.slots.as_ref().unwrap().pool.numbers();
    (numbers.free, numbers.used, numbers.cleaning, numbers.lost)
}

/// The records of a lease: what happened to it, and the reason.
fn records(dir: &Path, lease: &BrowserLeaseId) -> Vec<(String, String)> {
    let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
    read_audit_events(&dir.join("audit"))
        .iter()
        .filter(|event| event["lease_id"] == lease.as_str())
        .map(|event| (text(&event["kind"]), text(&event["reason"])))
        .filter_map(|(kind, reason)| Some((kind.strip_prefix("browser_lease.")?.into(), reason)))
        .collect()
}

fn expected(records: &[(&str, &str)]) -> Vec<(String, String)> {
    let owned = |(kind, reason): &(&str, &str)| (kind.to_string(), reason.to_string());
    records.iter().map(owned).collect()
}

#[test]
fn an_agent_has_a_browser_in_a_slot() {
    let Some((runtime, dir)) = runtime_of("an_agent_has_a_browser_in_a_slot") else {
        return;
    };
    let agent = Agent::new(&runtime);
    let other = Agent::new(&runtime);
    let error = agent.ask(true).unwrap_err();
    assert!(error.message.contains("no display"), "{error:?}");
    let error = agent.ask(false).unwrap_err();
    assert_eq!(error.code, ErrorCode::Busy, "{error:?}");
    assert!(error.message.contains(NO_SLOT_CONNECTED), "{error:?}");

    let slot = FakeSlot::connect(&runtime, &dir, ALICE, AtStart::Run);
    let mut client = agent.browser();
    let start = slot.started.lock().unwrap().pop().unwrap();
    let ToSlot::Start {
        args,
        env,
        files,
        limit,
        ..
    } = start
    else {
        panic!("{start:?}");
    };
    // Of the daemon's environment it gets the path and the language, and none of its directories.
    let passed = ["HOME", "PATH", "LANG", "LC_ALL", "TZ"];
    assert!(env.iter().all(|(name, _)| passed.contains(&name.as_str())));
    let own_dir = dir.to_str().unwrap();
    let contents = files.iter().flat_map(|file| [&file.path, &file.content]);
    let ours: Vec<_> = args[1..]
        .iter()
        .chain(contents)
        .filter(|text| text.contains(own_dir))
        .collect();
    assert!(ours.is_empty(), "{ours:?}");
    // The volume of the slot has 1 MiB, and a part of it stays free.
    assert_eq!(limit, Some((1 << 20) - (1 << 16)));

    // Its second request gets the same browser.
    let lease = agent.lease();
    agent.ask(false).unwrap();
    assert_eq!(agent.lease(), lease);
    assert_eq!(numbers(&runtime), (0, 1, 0, 0));
    // Another session is told when to ask again, and that is no browser that failed.
    let busy = other.ask(false).unwrap_err();
    assert_eq!(busy.code, ErrorCode::Busy, "{busy:?}");
    assert_eq!(busy.recommended_action, RecommendedAction::RetryWithBackoff);
    assert!(busy.message.contains(NO_FREE_SLOT), "{busy:?}");
    assert!(busy.message.contains("Try again in "), "{busy:?}");
    let metrics = runtime.audit_gate.metrics().snapshot();
    assert_eq!(
        (metrics.browser_starts, metrics.browser_start_failures),
        (1, 0)
    );
    assert_serves(&mut client);

    agent.close();
    assert_is_cut(&mut client);
    let ended = expected(&[("launch", ""), ("revoke", "admin_revoked"), ("cleanup", "")]);
    assert_eq!(records(&dir, &lease), ended);
    let events = read_audit_events(&dir.join("audit"));
    let launch = events.iter().find(|e| e["kind"] == "browser_lease.launch");
    assert_eq!(launch.unwrap()["slot_user"], ALICE);
    assert_eq!(numbers(&runtime), (1, 0, 0, 0));

    // The end of the daemon is no crash, and nothing is left behind.
    assert_serves(&mut other.browser());
    let last = other.lease();
    runtime.shutdown();
    assert!(!dir.join("slots/launcher.sock").exists());
    let kinds: Vec<_> = records(&dir, &last)
        .into_iter()
        .map(|(kind, _)| kind)
        .collect();
    assert_eq!(kinds, ["launch", "revoke", "cleanup"]);
}

#[test]
fn a_browser_in_a_slot_is_ended_at_its_limit() {
    let Some((runtime, dir)) = runtime_of("a_browser_in_a_slot_is_ended_at_its_limit") else {
        return;
    };
    let alice = FakeSlot::connect(&runtime, &dir, ALICE, AtStart::Run);
    let full = Agent::new(&runtime);
    let mut full_client = full.browser();
    let _bob = FakeSlot::connect(&runtime, &dir, BOB, AtStart::Run);
    let other = Agent::new(&runtime);
    let mut other_client = other.browser();

    let lease = full.lease();
    alice.launcher.say(FromSlot::OverLimit, &[]);
    assert_is_cut(&mut full_client);
    let ended = expected(&[
        ("launch", ""),
        ("revoke", "profile_over_limit"),
        ("cleanup", ""),
    ]);
    until("the end is recorded", || records(&dir, &lease).len() >= 3);
    assert_eq!(records(&dir, &lease), ended);
    // The agent is told once; then it may have a new browser.
    let told = full.ask(false).unwrap_err();
    assert!(told.message.contains(OVER_LIMIT), "{told:?}");
    assert_serves(&mut full.browser());
    assert_serves(&mut other_client);
    assert_eq!(numbers(&runtime), (0, 2, 0, 0));
    runtime.shutdown();
}

#[test]
fn a_lost_slot_ends_its_session_alone() {
    let Some((runtime, dir)) = runtime_of("a_lost_slot_ends_its_session_alone") else {
        return;
    };
    let alice = FakeSlot::connect(&runtime, &dir, ALICE, AtStart::Run);
    let agent = Agent::new(&runtime);
    let mut client = agent.browser();
    let lease = agent.lease();
    let _bob = FakeSlot::connect(&runtime, &dir, BOB, AtStart::Run);
    let other = Agent::new(&runtime);
    let mut other_client = other.browser();

    alice.launcher.hang_up();
    assert_is_cut(&mut client);
    until("the loss is recorded", || records(&dir, &lease).len() >= 4);
    let kinds: Vec<_> = records(&dir, &lease)
        .into_iter()
        .map(|(kind, _)| kind)
        .collect();
    assert_eq!(kinds, ["launch", "crash", "cleanup", "quarantine"]);
    assert_eq!(records(&dir, &lease)[3].1, "slot_not_clean");
    assert_serves(&mut other_client);
    assert_eq!(numbers(&runtime), (0, 1, 0, 1));
    other.close();

    // One that vanishes when a browser starts: the session gets another one, and does not notice.
    let _alice = FakeSlot::connect(&runtime, &dir, ALICE, AtStart::Vanish);
    let pool = &runtime.slots.as_ref().unwrap().pool;
    // The one that is free the longest comes first, and that is to be the one that vanishes.
    let bob = pool.take().unwrap();
    assert_eq!(bob.0.uid(), BOB);
    drop(bob);
    until("both are free", || numbers(&runtime).0 == 2);
    assert_serves(&mut agent.browser());
    assert_eq!(numbers(&runtime), (0, 1, 0, 2));
    let metrics = runtime.audit_gate.metrics().snapshot();
    assert_eq!(
        (metrics.browser_starts, metrics.browser_start_failures),
        (3, 0)
    );
    runtime.shutdown();
}

/// The wrapper of an MCP server in a slot.
struct Wrapper {
    number: u64,
    /// Whose browser the server gets.
    asks: std::sync::mpsc::Sender<Result<String, String>>,
    snapshots: std::sync::mpsc::Receiver<Option<String>>,
    link: slot_link::Writer,
    output: std::io::PipeReader,
}

impl Wrapper {
    fn start(agent: &Agent) -> Result<Self, ProtocolError> {
        let (their_input, _input) = std::io::pipe().unwrap();
        let (output, their_output) = std::io::pipe().unwrap();
        let (_errors, their_errors) = std::io::pipe().unwrap();
        let (link, their_link) = std::os::unix::net::UnixStream::pair().unwrap();
        let context = AdminRequestContext {
            stdio_fds: Some(StdioFds {
                stdin: their_input.into(),
                stdout: their_output.into(),
                stderr: their_errors.into(),
            }),
            link: Some(their_link.into()),
        };
        let command = ["/bin/true".to_string()];
        let answer = agent
            .runtime
            .handle_start_server(&agent.session, &command, &[], &context)?;
        let AdminResponse::ServerStarted { server: number } = answer else {
            panic!("{answer:?}");
        };
        let (mut reader, link) = slot_link::split(link).unwrap();
        let (asks, answers) = std::sync::mpsc::channel::<Result<String, String>>();
        let (sender, snapshots) = std::sync::mpsc::channel();
        let (_, writer) = slot_link::split(link.try_clone().unwrap()).unwrap();
        std::thread::spawn(move || {
            while let Ok(Some(message)) = reader.receive() {
                match message {
                    ToWrapper::EnsureBrowser => {
                        let answer = match answers.recv().unwrap() {
                            Ok(endpoint) => ToDaemon::Browser { endpoint },
                            Err(class) => ToDaemon::NoBrowser { class },
                        };
                        writer.send(&answer).unwrap();
                    }
                    ToWrapper::Snapshot { content } => sender.send(content).unwrap(),
                }
            }
        });
        Ok(Self {
            number,
            asks,
            snapshots,
            link,
            output,
        })
    }

    /// The address of the browser of `agent`, which the MCP server in `slot` asks for.
    fn browser(&self, slot: &FakeSlot, agent: &Agent) -> String {
        self.asks.send(Ok(agent.ask(false).unwrap())).unwrap();
        slot.browser()
    }

    fn snapshot(&self, stamp: &str) -> Option<String> {
        let stamp = stamp.to_string();
        self.link.send(&ToDaemon::ReadSnapshot { stamp }).unwrap();
        self.snapshots.recv_timeout(WAIT).unwrap()
    }
}

#[test]
fn a_server_keeps_its_slot_from_browser_to_browser() {
    let Some((runtime, dir)) = runtime_of("a_server_keeps_its_slot_from_browser_to_browser") else {
        return;
    };
    let agent = Agent::new(&runtime);
    assert_eq!(Wrapper::start(&agent).err().unwrap().code, ErrorCode::Busy);
    let slot = FakeSlot::connect(&runtime, &dir, ALICE, AtStart::Run);
    let mut wrapper = Wrapper::start(&agent).unwrap();
    let again = Wrapper::start(&agent).err().unwrap();
    assert_eq!(again.code, ErrorCode::Conflict, "{again:?}");
    let full = Wrapper::start(&Agent::new(&runtime)).err().unwrap();
    assert_eq!(full.code, ErrorCode::Busy, "{full:?}");
    assert!(full.message.contains(NO_FREE_SLOT), "{full:?}");

    let first = wrapper.browser(&slot, &agent);
    let mut client = slot.client(&first).unwrap();
    assert_serves(&mut client);
    let lease = agent.lease();
    // Both are in one slot.
    assert_eq!(numbers(&runtime), (0, 1, 0, 0));
    assert_eq!(wrapper.snapshot("1Z").as_deref(), Some("- button"));
    assert_eq!(wrapper.snapshot("2Z"), None);
    // The relay has one client, wherever it comes from.
    assert!(slot.client(&first).is_err());

    // The end of the browser is not that of its slot, and the next one has another secret.
    agent.close();
    assert_is_cut(&mut client);
    let ended = expected(&[("launch", ""), ("revoke", "admin_revoked"), ("cleanup", "")]);
    assert_eq!(records(&dir, &lease), ended);
    assert_eq!(numbers(&runtime), (0, 1, 0, 0));
    let second = wrapper.browser(&slot, &agent);
    assert_ne!(first, second);
    assert!(slot.client(&first).is_err());
    assert_serves(&mut slot.client(&second).unwrap());

    // The daemon's session expired, and the wrapper has a new one.
    let next = Agent::new(&runtime);
    runtime
        .handle_bind_server(wrapper.number, &next.session)
        .unwrap();
    assert!(runtime.server_of(&agent.session).is_none());
    agent.close();
    let third = wrapper.browser(&slot, &next);
    assert_serves(&mut slot.client(&third).unwrap());
    assert_eq!(numbers(&runtime), (0, 1, 0, 0));
    // Why there is no browser reaches the server as a class, and nothing else does.
    wrapper.asks.send(Err("/home/secret".to_string())).unwrap();
    let refused = slot.get("/json/version");
    assert!(!refused.contains("secret"), "{refused}");

    // The wrapper is killed.
    let lease = next.lease();
    wrapper.link.close();
    until("the slot is free", || numbers(&runtime) == (1, 0, 0, 0));
    let ended = expected(&[
        ("launch", ""),
        ("revoke", "principal_exit"),
        ("cleanup", ""),
    ]);
    assert_eq!(records(&dir, &lease), ended);
    assert_eq!(wrapper.output.read(&mut [0]).unwrap(), 0);
    let gone = runtime.handle_bind_server(wrapper.number, &agent.session);
    assert_eq!(gone.unwrap_err().code, ErrorCode::NotFound);

    // The same session can have another server.
    let wrapper = Wrapper::start(&next).unwrap();
    let address = wrapper.browser(&slot, &next);
    let mut client = slot.client(&address).unwrap();
    assert_serves(&mut client);
    runtime.shutdown();
    assert_is_cut(&mut client);
}

#[test]
fn a_server_belongs_to_one_user() {
    let Some((runtime, dir)) = runtime_of("a_server_belongs_to_one_user") else {
        return;
    };
    let _slot = FakeSlot::connect(&runtime, &dir, ALICE, AtStart::Run);
    let agent = Agent::new(&runtime);
    let wrapper = Wrapper::start(&agent).unwrap();
    let other = Agent::new(&runtime);
    let sessions = &runtime.managed_sessions[&other.profile];
    let label = ExternalPrincipal::new("raa-token", "somebody").unwrap();
    for session in sessions.lock().unwrap().iter_mut() {
        if session.session_id == other.session {
            session.external_principal = Some(label.clone());
        }
    }
    let refused = runtime.handle_bind_server(wrapper.number, &other.session);
    assert_eq!(refused.unwrap_err().code, ErrorCode::Forbidden);
    let unknown = runtime.handle_bind_server(wrapper.number, &PrincipalSessionId::new());
    assert_eq!(unknown.unwrap_err().code, ErrorCode::NotFound);
    assert!(runtime.server_of(&agent.session).is_some());

    // What a slot gets is a pipe, never something that others have too.
    let null = || std::fs::File::open("/dev/null").unwrap().into();
    let (link, _ours) = std::os::unix::net::UnixStream::pair().unwrap();
    let context = AdminRequestContext {
        stdio_fds: Some(StdioFds {
            stdin: null(),
            stdout: null(),
            stderr: null(),
        }),
        link: Some(link.into()),
    };
    wrapper.link.close();
    until("the slot is free", || numbers(&runtime) == (1, 0, 0, 0));
    let command = ["/bin/true".to_string()];
    let refused = runtime.handle_start_server(&agent.session, &command, &[], &context);
    let refused = refused.unwrap_err();
    assert!(refused.message.contains("not a pipe"), "{refused:?}");
    until("the slot is free", || numbers(&runtime) == (1, 0, 0, 0));
    runtime.shutdown();
}

#[test]
fn a_lost_slot_ends_the_server_and_its_browser() {
    let Some((runtime, dir)) = runtime_of("a_lost_slot_ends_the_server_and_its_browser") else {
        return;
    };
    let slot = FakeSlot::connect(&runtime, &dir, ALICE, AtStart::Run);
    let agent = Agent::new(&runtime);
    let wrapper = Wrapper::start(&agent).unwrap();
    let mut client = slot.client(&wrapper.browser(&slot, &agent)).unwrap();
    let lease = agent.lease();
    slot.launcher.hang_up();
    assert_is_cut(&mut client);
    until("the loss is recorded", || records(&dir, &lease).len() >= 4);
    let kinds: Vec<_> = records(&dir, &lease)
        .into_iter()
        .map(|(kind, _)| kind)
        .collect();
    assert_eq!(kinds, ["launch", "crash", "cleanup", "quarantine"]);
    // The wrapper hears of it.
    until("the link is closed", || {
        wrapper
            .link
            .send(&ToDaemon::NoBrowser { class: "x".into() })
            .is_err()
    });
    until("the server is forgotten", || {
        runtime.server_of(&agent.session).is_none()
    });
    runtime.shutdown();
}

/// A program that cargo built.
fn built(name: &str) -> PathBuf {
    let test = std::env::current_exe().unwrap();
    let mut paths = test.ancestors().map(|dir| dir.join(name));
    paths
        .find(|path| path.is_file())
        .unwrap_or_else(|| panic!("cargo build: no {name}"))
}

/// `CHROMIUM` is its program. Its directory, its sandbox and the extension work as in the image, and so do the
/// launcher and the relay of the extension.
#[test]
#[ignore = "needs bubblewrap, Chromium, raa-browser and sign-proxy"]
fn a_real_browser_in_a_real_slot() {
    const NAME: &str = "agent::runtime::tests::slots::a_real_browser_in_a_real_slot";
    let chromium = PathBuf::from(std::env::var_os("CHROMIUM").expect("CHROMIUM is set"));
    let Some((_, dir)) = own_process() else {
        let settings = format!(
            "launcher_socket = \"{{root}}/slots/launcher.sock\"\nbrowser_path = {chromium:?}\n"
        );
        // It runs only with `--ignored`.
        let done = in_own_process_with(NAME, "slots", &settings);
        return done.unwrap_or_else(|output| panic!("{output}"));
    };
    let (runtime, _) = start_runtime(&dir);
    let sign_proxy = built("sign-proxy");
    runtime.manager().set_sign_proxy(sign_proxy.clone());
    // The slot has the user of this test.
    PEER.store(ALICE, Ordering::SeqCst);

    let groups = dir.join("cgroup");
    std::fs::create_dir(&groups).unwrap();
    std::fs::write(groups.join("memory.max"), "4294967296\n").unwrap();
    let log = dir.join("slot.log");
    let mut container = Command::new("bwrap");
    container
        .args(["--unshare-user", "--unshare-pid", "--unshare-ipc"])
        .arg("--unshare-cgroup")
        .args(["--as-pid-1", "--die-with-parent", "--clearenv"]);
    for path in ["/usr", "/etc"] {
        container.args(["--ro-bind", path, path]);
    }
    for path in ["/bin", "/lib", "/lib64"] {
        container.args(["--ro-bind-try", path, path]);
    }
    container.args(["--proc", "/proc", "--dev", "/dev"]);
    for path in ["/browser", "/tmp", "/dev/shm"] {
        container.args(["--size", "1073741824", "--tmpfs", path]);
    }
    let launcher = built("raa-browser");
    for (path, there) in [
        (launcher.as_path(), Path::new("/raa-browser")),
        (&dir.join("slots"), Path::new("/run/launch")),
        (&groups, Path::new("/sys/fs/cgroup")),
        // The daemon names them by its own paths, as the image is the same.
        (chromium.parent().unwrap(), chromium.parent().unwrap()),
        (&sign_proxy, &sign_proxy),
    ] {
        container.arg("--ro-bind").arg(path).arg(there);
    }
    let mut container = container
        .args(["--remount-ro", "/", "--remount-ro", "/dev"])
        .args(["/raa-browser", "/run/launch/launcher.sock"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&log).unwrap())
        .spawn()
        .expect("bubblewrap is installed");
    let slot_log = || std::fs::read_to_string(&log).unwrap();

    for _ in 0..2 {
        until("the slot is free", || numbers(&runtime).0 == 1);
        // It is there only if the extension attached, through sign-proxy and the sign socket.
        let agent = Agent::new(&runtime);
        let endpoint = agent
            .ask(false)
            .unwrap_or_else(|error| panic!("{error:?}\n{}", slot_log()));
        let mut client = connect(&endpoint, None).unwrap();
        let version = call(&mut client, 1, "Browser.getVersion", json!({}));
        let product = version["result"]["product"].as_str().unwrap_or_default();
        assert!(product.contains("Chrom"), "{version}");
        // The filter is in between.
        let refused = call(&mut client, 2, "Extensions.loadUnpacked", json!({}));
        assert!(refused["error"].is_object(), "{refused}");
        let lease = agent.lease();
        agent.close();
        assert_is_cut(&mut client);
        let kinds: Vec<_> = records(&dir, &lease)
            .into_iter()
            .map(|(kind, _)| kind)
            .collect();
        assert_eq!(kinds, ["launch", "revoke", "cleanup"], "{}", slot_log());
        assert_eq!(numbers(&runtime), (1, 0, 0, 0));
    }

    // A browser that crashes leaves a clean slot.
    let agent = Agent::new(&runtime);
    let mut client = connect(&agent.ask(false).unwrap(), None).unwrap();
    let lease = agent.lease();
    let crash = json!({"id": 1, "method": "Browser.crash"}).to_string();
    client.send(tungstenite::Message::text(crash)).unwrap();
    assert_is_cut(&mut client);
    until("the crash is recorded", || records(&dir, &lease).len() >= 3);
    let kinds: Vec<_> = records(&dir, &lease)
        .into_iter()
        .map(|(kind, _)| kind)
        .collect();
    assert_eq!(kinds, ["launch", "crash", "cleanup"], "{}", slot_log());
    until("the slot is free", || numbers(&runtime) == (1, 0, 0, 0));

    // Its container is killed, as when it is out of memory.
    let agent = Agent::new(&runtime);
    agent.ask(false).unwrap();
    let lease = agent.lease();
    container.kill().unwrap();
    container.wait().unwrap();
    until("the loss is recorded", || records(&dir, &lease).len() >= 4);
    assert_eq!(records(&dir, &lease)[3].1, "slot_not_clean");
    let error = agent.ask(false).unwrap_err();
    assert!(error.message.contains(NO_SLOT_CONNECTED), "{error:?}");
    runtime.shutdown();
}
