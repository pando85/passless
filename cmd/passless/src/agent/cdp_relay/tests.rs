use super::session::MAX_EVENT_MEMORY;
use super::*;

use std::io::BufRead;
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;

use tungstenite::client::IntoClientRequest;

const EXTENSION: &str = "lfbahamapdlbimlffmhiomfdemnjhjkc";
const WAIT: Duration = Duration::from_secs(10);

pub(crate) type Log = Arc<Mutex<Vec<Value>>>;

/// A browser behind two pipes that answers what the relay and its clients need. Commands are kept
/// in `seen`; `Test.big` answers with `params.size` bytes.
pub(crate) fn fake_browser(from_daemon: File, mut to_daemon: File, seen: Log) {
    std::thread::spawn(move || {
        let mut reader = io::BufReader::new(from_daemon);
        let mut sessions = 0;
        loop {
            let mut frame = Vec::new();
            if reader.read_until(0, &mut frame).unwrap_or(0) == 0 {
                return;
            }
            frame.pop();
            let command: Value = serde_json::from_slice(&frame).unwrap();
            seen.lock().unwrap().push(command.clone());
            let result = match command["method"].as_str().unwrap() {
                "Target.attachToBrowserTarget" => {
                    sessions += 1;
                    json!({"sessionId": format!("ROOT-{sessions}")})
                }
                "Test.big" => {
                    json!({"data": "x".repeat(command["params"]["size"].as_u64().unwrap() as usize)})
                }
                "Test.silent" => continue,
                // `params.text` is written `params.count` times, as what an event says or as JSON.
                kind @ ("Test.event" | "Test.eventString" | "Test.parts") => {
                    let text = command["params"]["text"].as_str().unwrap();
                    let count = command["params"]["count"].as_u64().unwrap() as usize;
                    let mut parts = format!("[{}0]", text.repeat(count));
                    if kind == "Test.eventString" {
                        parts = Value::String(parts).to_string();
                    }
                    let (id, session) = (&command["id"], &command["sessionId"]);
                    let frame = if kind == "Test.parts" {
                        let name = command["params"]["name"].as_str().unwrap();
                        let parts = format!("{{\"{name}\":{parts}}}");
                        format!("{{\"id\":{id},\"sessionId\":{session},\"result\":{parts}}}\0")
                    } else {
                        format!(
                            "{{\"method\":\"Runtime.consoleAPICalled\",\"sessionId\":{session},\
                             \"params\":{{\"args\":[{parts}]}}}}\0"
                        )
                    };
                    to_daemon.write_all(frame.as_bytes()).unwrap();
                    if kind == "Test.parts" {
                        continue;
                    }
                    json!({})
                }
                "Test.exit" => return,
                "Storage.getCookies" => json!({"cookies": [{"name": "sid", "value": "secret"}]}),
                method => json!({"did": method}),
            };
            let mut answer = json!({"id": command["id"], "result": result});
            if let Some(session) = command.get("sessionId") {
                answer["sessionId"] = session.clone();
            }
            let mut bytes = answer.to_string().into_bytes();
            bytes.push(0);
            if to_daemon.write_all(&bytes).is_err() {
                return;
            }
        }
    });
}

fn pipe() -> (File, File) {
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for the two descriptors, which the files then own.
    unsafe {
        assert_eq!(libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC), 0);
        (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1]))
    }
}

struct Setup {
    relay: CdpRelay,
    seen: Log,
    refused: Arc<Mutex<Vec<String>>>,
}

fn start_with(limits: Limits, client_check: ClientCheck, filter: ExtensionCdpFilter) -> Setup {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    start_on(listener, limits, client_check, filter, || false)
}

fn start_on(
    listener: TcpListener,
    limits: Limits,
    client_check: ClientCheck,
    filter: ExtensionCdpFilter,
    descriptors_low: fn() -> bool,
) -> Setup {
    let user_check: ClientCheck = Arc::new(|_, _| Ok(()));
    start_for(
        listener,
        limits,
        user_check,
        client_check,
        filter,
        descriptors_low,
    )
}

fn start_for(
    listener: TcpListener,
    limits: Limits,
    user_check: ClientCheck,
    client_check: ClientCheck,
    filter: ExtensionCdpFilter,
    descriptors_low: fn() -> bool,
) -> Setup {
    let (from_daemon, to_browser) = pipe();
    let (from_browser, to_daemon) = pipe();
    let seen = Log::default();
    fake_browser(from_daemon, to_daemon, Arc::clone(&seen));
    let refused: Arc<Mutex<Vec<String>>> = Arc::default();
    let on_refused = Arc::clone(&refused);
    let relay = CdpRelay::start(
        listener,
        BrowserPipes {
            to_browser,
            from_browser,
            unsent: Default::default(),
            unread: Vec::new(),
            skip_first: false,
            filter,
        },
        RelayOptions {
            label: "test".to_string(),
            user_check,
            client_check,
            on_refused: Box::new(move |method| on_refused.lock().unwrap().push(method.into())),
            descriptors_low,
            limits,
        },
    )
    .unwrap();
    Setup {
        relay,
        seen,
        refused,
    }
}

fn start() -> Setup {
    start_with(
        Limits::default(),
        Arc::new(|_, _| Ok(())),
        ExtensionCdpFilter::new(EXTENSION),
    )
}

pub(crate) type TestClient = WebSocket<TcpStream>;

fn address(endpoint: &str) -> String {
    let url = url::Url::parse(endpoint).unwrap();
    format!("127.0.0.1:{}", url.port().unwrap())
}

/// Connect to `endpoint`, or the status and the text of the refusal.
pub(crate) fn connect(endpoint: &str, origin: Option<&str>) -> Result<TestClient, (u16, String)> {
    let stream = TcpStream::connect(address(endpoint)).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    let mut request = endpoint.into_client_request().unwrap();
    if let Some(origin) = origin {
        request
            .headers_mut()
            .insert("Origin", origin.parse().unwrap());
    }
    let config = WebSocketConfig::default()
        .max_message_size(None)
        .max_frame_size(None);
    match tungstenite::client::client_with_config(request, stream, Some(config)) {
        Ok((socket, _)) => Ok(socket),
        Err(HandshakeError::Failure(tungstenite::Error::Http(answer))) => Err((
            answer.status().as_u16(),
            String::from_utf8_lossy(answer.body().as_deref().unwrap_or_default()).into_owned(),
        )),
        Err(e) => panic!("{e}"),
    }
}

pub(crate) fn call(client: &mut TestClient, id: u64, method: &str, params: Value) -> Value {
    let request = json!({"id": id, "method": method, "params": params});
    client.send(Message::text(request.to_string())).unwrap();
    read(client)
}

fn read(client: &mut TestClient) -> Value {
    loop {
        if let Message::Text(text) = client.read().unwrap() {
            return serde_json::from_str(&text).unwrap();
        }
    }
}

fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !done() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn seen_methods(setup: &Setup) -> Vec<String> {
    let seen = setup.seen.lock().unwrap();
    seen.iter()
        .map(|c| c["method"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn a_client_talks_to_the_browser_through_the_filter() {
    let setup = start();
    let mut client = connect(setup.relay.endpoint(), None).unwrap();
    let answer = call(&mut client, 1, "Browser.getVersion", json!({}));
    assert_eq!(
        answer,
        json!({"id": 1, "result": {"did": "Browser.getVersion"}})
    );
    let refused = call(
        &mut client,
        2,
        "Extensions.loadUnpacked",
        json!({"path": "/"}),
    );
    assert!(refused["error"].is_object(), "{refused}");
    until("the refusal is reported", || {
        *setup.refused.lock().unwrap() == ["Extensions.loadUnpacked"]
    });
    assert!(!seen_methods(&setup).contains(&"Extensions.loadUnpacked".to_string()));
}

#[test]
fn the_secret_path_is_needed_and_a_web_page_is_refused() {
    let setup = start();
    let endpoint = setup.relay.endpoint().to_string();
    assert!(is_relay_endpoint(&endpoint));
    assert!(!is_relay_endpoint("ws://127.0.0.1:1/devtools/browser/x"));
    let secret = url::Url::parse(&endpoint).unwrap().path().to_string();
    assert!(secret.len() >= PATH_PREFIX.len() + 43, "256 bits");
    let base = format!("ws://{}", address(&endpoint));
    for wrong in [
        format!("{base}/"),
        format!("{base}{PATH_PREFIX}"),
        format!("{base}{}", &secret[..secret.len() - 1]),
        format!("{endpoint}x"),
        format!("{endpoint}?x=1"),
        format!("{base}/json/version"),
        format!("{base}/devtools/browser/x"),
    ] {
        assert_eq!(connect(&wrong, None).unwrap_err().0, 404, "{wrong}");
    }
    for origin in ["https://evil.test", "null", ""] {
        assert_eq!(
            connect(&endpoint, Some(origin)).unwrap_err().0,
            403,
            "{origin}"
        );
    }
    // None of them took the client's place, and nothing prints the secret.
    let secret = secret.trim_start_matches(PATH_PREFIX);
    assert!(!format!("{:?}", setup.relay).contains(secret));
    connect(&endpoint, None).unwrap();
}

#[test]
fn a_process_that_is_not_the_sessions_is_refused() {
    let setup = start_with(
        Limits::default(),
        Arc::new(|client, relay| {
            assert!(client.ip().is_loopback() && relay.ip().is_loopback());
            Err("it is someone else".to_string())
        }),
        ExtensionCdpFilter::new(EXTENSION),
    );
    let (status, why) = connect(setup.relay.endpoint(), None).unwrap_err();
    assert_eq!(status, 403);
    assert!(why.contains("it is someone else"), "{why}");
}

#[test]
fn there_is_one_client_and_the_next_one_starts_afresh() {
    let setup = start();
    let endpoint = setup.relay.endpoint();
    let mut first = connect(endpoint, None).unwrap();
    call(&mut first, 1, "Browser.getVersion", json!({}));
    let (status, why) = connect(endpoint, None).unwrap_err();
    assert_eq!(status, 503, "{why}");
    // The first one is not disturbed.
    call(&mut first, 2, "Browser.getVersion", json!({}));
    first
        .send(Message::text(
            r#"{"id":3,"method":"Test.silent"}"#.to_string(),
        ))
        .unwrap();
    first.close(None).unwrap();
    while first.read().is_ok() {}
    drop(first);
    // The next one is served at once, on a session of its own and with its own IDs.
    let mut second = connect(endpoint, None).unwrap();
    let answer = call(&mut second, 3, "Browser.getVersion", json!({}));
    assert_eq!(answer["result"]["did"], "Browser.getVersion");
    let seen = setup.seen.lock().unwrap();
    let at = |method: &str, session: &str| {
        seen.iter().position(|c| {
            c["method"] == method
                && (c["sessionId"] == session || c["params"]["sessionId"] == session)
        })
    };
    let detached = at("Target.detachFromTarget", "ROOT-1").expect("the first one is detached");
    assert!(at("Browser.getVersion", "ROOT-2").unwrap() > detached);
}

#[test]
fn the_daemon_asks_next_to_the_client() {
    let setup = start();
    let channel = setup.relay.channel();
    // Without a client, and with one that sees nothing of it.
    let ask = || channel.call("Storage.getCookies", json!({}), WAIT).unwrap();
    assert_eq!(ask()["cookies"][0]["value"], "secret");
    let mut client = connect(setup.relay.endpoint(), None).unwrap();
    call(&mut client, 1, "Browser.getVersion", json!({}));
    assert_eq!(ask()["cookies"][0]["value"], "secret");
    let next = call(&mut client, 2, "Browser.getVersion", json!({}));
    assert_eq!(next["id"], 2);
    let seen = setup.seen.lock().unwrap();
    for command in seen.iter().filter(|c| c["method"] == "Storage.getCookies") {
        assert!(command["id"].as_u64().unwrap() >= DAEMON_ID_BASE);
        assert!(command.get("sessionId").is_none());
    }
    drop(seen);
    assert!(
        channel
            .call("Test.silent", json!({}), Duration::from_millis(50))
            .is_err()
    );
}

#[test]
fn large_messages_pass_and_messages_over_the_limit_do_not() {
    let limits = Limits {
        message: 3 * 1024 * 1024,
        request: 3 * 1024 * 1024,
        queue: 64 * 1024,
        ..Limits::default()
    };
    let start = || {
        start_with(
            limits,
            Arc::new(|_, _| Ok(())),
            ExtensionCdpFilter::new(EXTENSION),
        )
    };
    let setup = start();
    let mut client = connect(setup.relay.endpoint(), None).unwrap();
    let big = 2 * 1024 * 1024;
    // Both directions, more than the queue and the pipe hold, several at a time.
    for id in 1..=6 {
        let request = json!({"id": id, "method": "Test.big",
                             "params": {"size": big, "pad": "y".repeat(big / 4)}});
        client.send(Message::text(request.to_string())).unwrap();
    }
    for id in 1..=6 {
        let answer = read(&mut client);
        assert_eq!(answer["id"], id);
        assert_eq!(answer["result"]["data"].as_str().unwrap().len(), big);
    }
    // A client over the limit goes, the browser stays for the next one.
    let huge = json!({"id": 9, "method": "Test.big", "params": {"pad": "y".repeat(4 * big)}});
    let _ = client.send(Message::text(huge.to_string()));
    while client.read().is_ok() {}
    drop(client);
    let mut client = connect(setup.relay.endpoint(), None).unwrap();
    call(&mut client, 1, "Browser.getVersion", json!({}));
    assert!(setup.relay.is_running());
    // A browser over the limit ends the relay.
    let request = json!({"id": 2, "method": "Test.big", "params": {"size": 4 * 1024 * 1024}});
    client.send(Message::text(request.to_string())).unwrap();
    until("the relay ends", || !setup.relay.is_running());
    assert!(client.read().is_err());
}

#[test]
fn binary_messages_end_the_client() {
    let setup = start();
    let mut client = connect(setup.relay.endpoint(), None).unwrap();
    client.send(Message::binary(vec![1, 2, 3])).unwrap();
    while client.read().is_ok() {}
    drop(client);
    connect(setup.relay.endpoint(), None).unwrap();
}

#[test]
fn the_relay_ends_with_the_browser_and_with_the_lease() {
    let setup = start();
    let mut client = connect(setup.relay.endpoint(), None).unwrap();
    let request = json!({"id": 1, "method": "Test.exit"});
    client.send(Message::text(request.to_string())).unwrap();
    until("the relay ends", || !setup.relay.is_running());
    assert!(client.read().is_err());
    let error = setup
        .relay
        .channel()
        .call("Storage.getCookies", json!({}), WAIT)
        .unwrap_err();
    assert!(error.contains("Storage.getCookies"), "{error}");

    let setup = start();
    let endpoint = setup.relay.endpoint().to_string();
    let mut client = connect(&endpoint, None).unwrap();
    call(&mut client, 1, "Browser.getVersion", json!({}));
    drop(setup.relay);
    assert!(client.read().is_err());
    until("the port is closed", || {
        TcpStream::connect(address(&endpoint)).is_err()
    });
}

#[test]
fn a_suspended_relay_refuses_requests_until_it_is_resumed() {
    let setup = start();
    let mut client = connect(setup.relay.endpoint(), None).unwrap();
    setup.relay.set_suspended(true);
    let refused = call(&mut client, 1, "Browser.getVersion", json!({}));
    assert!(refused["error"].is_object(), "{refused}");
    setup.relay.set_suspended(false);
    let answer = call(&mut client, 2, "Browser.getVersion", json!({}));
    assert!(answer["result"].is_object(), "{answer}");
}

#[test]
fn a_suspended_relay_takes_no_command_of_the_daemon() {
    let setup = start();
    let channel = setup.relay.channel();
    setup.relay.set_suspended(true);
    let refused = channel.call("Storage.getCookies", json!({}), WAIT);
    assert_eq!(refused.unwrap_err(), session::SUSPENDED);
    assert!(!seen_methods(&setup).contains(&"Storage.getCookies".to_string()));
    setup.relay.set_suspended(false);
    channel.call("Storage.getCookies", json!({}), WAIT).unwrap();
}

#[test]
fn a_busy_relay_ends_before_the_next_message() {
    let setup = start();
    let mut client = connect(setup.relay.endpoint(), None).unwrap();
    call(&mut client, 1, "Browser.getVersion", json!({}));
    // The relay reads the first of these and waits for this lock.
    let refused = setup.refused.lock().unwrap();
    for id in 2..10 {
        let request = json!({"id": id, "method": "Extensions.loadUnpacked"}).to_string();
        client.send(Message::text(request)).unwrap();
    }
    std::thread::sleep(Duration::from_millis(300));
    let ending = setup.relay.end();
    drop(refused);
    assert!(ending.wait(Instant::now() + WAIT));
    let refused = setup.refused.lock().unwrap();
    assert!(refused.len() <= 1, "{refused:?}");
}

/// The check of a connection's process runs between the reading of requests and the writing of
/// commands: the relay is ended there.
#[test]
fn nothing_is_written_to_the_browser_once_the_relay_has_to_end() {
    let (checking, checks) = mpsc::channel();
    let (go_on, goes_on) = mpsc::channel::<()>();
    let goes_on = Mutex::new(goes_on);
    let setup = start_with(
        Limits::default(),
        Arc::new(move |_, _| {
            checking.send(()).unwrap();
            goes_on.lock().unwrap().recv().unwrap();
            Ok(())
        }),
        ExtensionCdpFilter::new(EXTENSION),
    );
    let endpoint = setup.relay.endpoint().to_string();
    go_on.send(()).unwrap();
    let mut client = connect(&endpoint, None).unwrap();
    checks.recv().unwrap();
    call(&mut client, 1, "Browser.getVersion", json!({}));
    let _second = TcpStream::connect(address(&endpoint)).unwrap();
    checks.recv().unwrap();
    // The relay waits. In its next turn it reads this request and checks the third connection.
    let request = json!({"id": 2, "method": "Test.late"}).to_string();
    client.send(Message::text(request)).unwrap();
    let _third = TcpStream::connect(address(&endpoint)).unwrap();
    go_on.send(()).unwrap();
    checks.recv().unwrap();
    let ending = setup.relay.end();
    go_on.send(()).unwrap();
    assert!(ending.wait(Instant::now() + WAIT));
    // What was written is read before the end of the pipe.
    std::thread::sleep(Duration::from_millis(200));
    let seen = setup.seen.lock().unwrap();
    assert!(seen.iter().all(|c| c["method"] != "Test.late"), "{seen:?}");
}

#[test]
fn the_relay_ends_at_its_deadline_by_itself() {
    let setup = start();
    let start = Instant::now();
    setup.relay.set_deadline(start + 2 * WAIT);
    let mut client = connect(setup.relay.endpoint(), None).unwrap();
    call(&mut client, 1, "Browser.getVersion", json!({}));
    // An earlier or a later one takes its place.
    let deadline = Instant::now() + Duration::from_millis(300);
    setup.relay.set_deadline(deadline);
    until("the relay ends", || !setup.relay.is_running());
    assert!(Instant::now() >= deadline);
    assert!(client.read().is_err());
}

#[test]
fn a_message_with_too_many_parts_is_answered_or_dropped() {
    let setup = start();
    let mut client = connect(setup.relay.endpoint(), None).unwrap();
    let count = MAX_EVENT_MEMORY / 600;
    let parts = |name: &str| json!({"text": r#"{"":0},"#, "count": count, "name": name});
    // The filter must see what is about targets and sessions.
    for name in [
        "targetInfos",
        "targetInfo",
        "sessionId",
        "target\\u0049nfos",
    ] {
        let answer = call(&mut client, 1, "Test.parts", parts(name));
        assert_eq!(answer["id"], 1);
        let error = answer["error"]["message"].as_str().unwrap();
        assert!(error.contains("too many parts"), "{error}");
    }
    // Any other answer is passed on as it is.
    let many = parts("nodes");
    let answer = call(&mut client, 4, "Test.parts", many.clone());
    assert_eq!((&answer["id"], answer.get("sessionId")), (&json!(4), None));
    let items = answer["result"]["nodes"].as_array().map(Vec::len);
    assert_eq!(items, Some(count + 1));
    // Of the event only the answer after it is left.
    let answer = call(&mut client, 2, "Test.event", many);
    assert_eq!(answer, json!({"id": 2, "result": {}}));
    let few = json!({"text": r#"{"":0},"#, "count": 1});
    let event = call(&mut client, 3, "Test.event", few);
    assert_eq!(event["params"]["args"][0], json!([{"": 0}, 0]));
}

#[test]
fn the_rest_of_an_unwanted_message_is_skipped() {
    let (from_daemon, to_browser) = pipe();
    let (from_browser, mut to_daemon) = pipe();
    std::thread::spawn(move || {
        // Byte by byte: the rest is for the fake browser.
        let mut commands = io::BufReader::with_capacity(1, &from_daemon).split(0);
        let id = loop {
            let frame = commands.next().unwrap().unwrap();
            let command: Value = serde_json::from_slice(&frame).unwrap();
            if command["method"] == "Target.attachToBrowserTarget" {
                break command["id"].clone();
            }
        };
        // The rest looks like an answer itself.
        for result in [json!({}), json!({"sessionId": "ROOT-1"})] {
            write!(to_daemon, "{}\0", json!({"id": id, "result": result})).unwrap();
        }
        fake_browser(from_daemon, to_daemon, Log::default());
    });
    let relay = CdpRelay::start(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        BrowserPipes {
            to_browser,
            from_browser,
            unsent: Default::default(),
            unread: Vec::new(),
            skip_first: true,
            filter: ExtensionCdpFilter::new(EXTENSION),
        },
        RelayOptions {
            label: "test".to_string(),
            user_check: Arc::new(|_, _| Ok(())),
            client_check: Arc::new(|_, _| Ok(())),
            on_refused: Box::new(|_| {}),
            descriptors_low: || false,
            limits: Limits::default(),
        },
    )
    .unwrap();
    let mut client = connect(relay.endpoint(), None).unwrap();
    let answer = call(&mut client, 1, "Browser.getVersion", json!({}));
    assert_eq!(answer["id"], 1);
}

#[test]
fn what_browser_control_left_behind_is_detached() {
    let mut filter = ExtensionCdpFilter::new(EXTENSION);
    filter.inbound(
        &json!({"method": "Target.attachedToTarget", "params": {"sessionId": "OLD",
            "targetInfo": {"targetId": "P", "type": "page", "url": "about:blank"}}})
        .to_string(),
    );
    let setup = start_with(Limits::default(), Arc::new(|_, _| Ok(())), filter);
    until("the root session is tidied", || {
        seen_methods(&setup).contains(&"Target.setDiscoverTargets".to_string())
    });
    let seen = setup.seen.lock().unwrap();
    assert!(
        seen.iter()
            .any(|c| c["method"] == "Target.detachFromTarget" && c["params"]["sessionId"] == "OLD")
    );
}

#[test]
fn connections_that_do_nothing_do_not_block_a_client() {
    let setup = start();
    let endpoint = setup.relay.endpoint();
    let idle: Vec<TcpStream> = (0..MAX_HANDSHAKES - 1)
        .map(|_| TcpStream::connect(address(endpoint)).unwrap())
        .collect();
    let mut client = connect(endpoint, None).unwrap();
    call(&mut client, 1, "Browser.getVersion", json!({}));
    drop(idle);
}

#[test]
fn processes_that_may_not_be_the_client_do_not_keep_it_out() {
    let (strangers, checked) = (Arc::new(AtomicBool::new(true)), Arc::new(Mutex::new(0)));
    let (refuse, count) = (Arc::clone(&strangers), Arc::clone(&checked));
    let setup = start_with(
        Limits::default(),
        Arc::new(move |_, _| {
            *count.lock().unwrap() += 1;
            if refuse.load(Ordering::Acquire) {
                Err("it is someone else".to_string())
            } else {
                Ok(())
            }
        }),
        ExtensionCdpFilter::new(EXTENSION),
    );
    let endpoint = setup.relay.endpoint();
    // They connect and say nothing.
    let idle: Vec<TcpStream> = (0..3 * MAX_HANDSHAKES)
        .map(|_| TcpStream::connect(address(endpoint)).unwrap())
        .collect();
    until("they are checked", || {
        *checked.lock().unwrap() == idle.len()
    });
    strangers.store(false, Ordering::Release);
    let start = Instant::now();
    let mut client = connect(endpoint, None).unwrap();
    call(&mut client, 1, "Browser.getVersion", json!({}));
    assert!(start.elapsed() < HANDSHAKE_TIMEOUT / 2);
    drop(idle);
}

#[test]
fn only_some_connections_a_second_have_their_process_checked() {
    let checked = Arc::new(AtomicUsize::new(0));
    let checks = Arc::clone(&checked);
    let setup = start_with(
        Limits::default(),
        Arc::new(move |_, _| {
            checks.fetch_add(1, Ordering::SeqCst);
            Err("it is someone else".to_string())
        }),
        ExtensionCdpFilter::new(EXTENSION),
    );
    let address = address(setup.relay.endpoint());
    let start = Instant::now();
    let _strangers: Vec<TcpStream> = (0..100)
        .map(|_| TcpStream::connect(&address).unwrap())
        .collect();
    until("the first ones are checked", || {
        checked.load(Ordering::SeqCst) >= CHECKS_PER_SECOND
    });
    std::thread::sleep(Duration::from_millis(1500));
    let (checked, seconds) = (
        checked.load(Ordering::SeqCst),
        start.elapsed().as_secs() as usize,
    );
    assert!(
        checked <= (seconds + 1) * CHECKS_PER_SECOND,
        "{checked} in {seconds} s"
    );
    assert!(checked > CHECKS_PER_SECOND, "the others are never checked");
}

/// The check of the process has a limit, so what fails the one of the user must not use it up.
#[test]
fn connections_of_other_users_do_not_delay_the_client() {
    const STRANGERS: usize = 100;
    let checked = Arc::new(AtomicUsize::new(0));
    let (refused, checks) = (AtomicUsize::new(0), Arc::clone(&checked));
    let setup = start_for(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        Limits::default(),
        Arc::new(move |_, _| {
            if refused.fetch_add(1, Ordering::SeqCst) < STRANGERS {
                Err("it belongs to another user".to_string())
            } else {
                Ok(())
            }
        }),
        Arc::new(move |_, _| {
            checks.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }),
        ExtensionCdpFilter::new(EXTENSION),
        || false,
    );
    let endpoint = setup.relay.endpoint();
    let start = Instant::now();
    let _strangers: Vec<TcpStream> = (0..STRANGERS)
        .map(|_| TcpStream::connect(address(endpoint)).unwrap())
        .collect();
    let mut client = connect(endpoint, None).unwrap();
    call(&mut client, 1, "Browser.getVersion", json!({}));
    let one_after_the_other = Duration::from_secs((STRANGERS / CHECKS_PER_SECOND) as u64);
    assert!(start.elapsed() < one_after_the_other / 2);
    assert_eq!(checked.load(Ordering::SeqCst), 1);
}

#[test]
fn a_connection_waits_while_the_daemon_is_short_of_descriptors() {
    static LOW: AtomicBool = AtomicBool::new(false);
    let checked = Arc::new(Mutex::new(0));
    let checks = Arc::clone(&checked);
    let setup = start_on(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        Limits::default(),
        Arc::new(move |_, _| {
            *checks.lock().unwrap() += 1;
            Ok(())
        }),
        ExtensionCdpFilter::new(EXTENSION),
        || LOW.load(Ordering::Acquire),
    );
    let endpoint = setup.relay.endpoint();
    let mut client = connect(endpoint, None).unwrap();
    LOW.store(true, Ordering::Release);
    let waiting = TcpStream::connect(address(endpoint)).unwrap();
    // The client that is there is served meanwhile.
    std::thread::sleep(2 * TICK);
    call(&mut client, 1, "Browser.getVersion", json!({}));
    assert_eq!(*checked.lock().unwrap(), 1);
    LOW.store(false, Ordering::Release);
    let start = Instant::now();
    while *checked.lock().unwrap() < 2 {
        assert!(start.elapsed() < WAIT, "it is never accepted");
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(waiting);
}

#[test]
fn a_failing_accept_is_not_repeated_at_once() {
    static TRIES: AtomicUsize = AtomicUsize::new(0);
    // Bound but not listening: `poll` always reports it and `accept` always fails.
    // SAFETY: plain system calls on a new descriptor, which the listener then owns.
    let listener = unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        assert!(fd >= 0);
        let listener = TcpListener::from_raw_fd(fd);
        let mut address: libc::sockaddr_in = std::mem::zeroed();
        address.sin_family = libc::AF_INET as libc::sa_family_t;
        address.sin_addr.s_addr = u32::from(std::net::Ipv4Addr::LOCALHOST).to_be();
        let size = std::mem::size_of_val(&address) as libc::socklen_t;
        assert_eq!(libc::bind(fd, (&raw const address).cast(), size), 0);
        listener
    };
    let _setup = start_on(
        listener,
        Limits::default(),
        Arc::new(|_, _| Ok(())),
        ExtensionCdpFilter::new(EXTENSION),
        || {
            TRIES.fetch_add(1, Ordering::Relaxed);
            false
        },
    );
    std::thread::sleep(3 * TICK);
    let tries = TRIES.load(Ordering::Relaxed);
    assert!((1..=4).contains(&tries), "{tries}");
}

/// Send `message` again and again without reading, until the relay reads no more of it or
/// `most` bytes are sent. The bytes the relay and the kernel took.
fn flood(client: &mut TestClient, message: &Message, most: usize) -> usize {
    let stream = client.get_ref();
    stream
        .set_write_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut sent = 0;
    while sent < most {
        if client.send(message.clone()).is_err() {
            break;
        }
        sent += message.len();
    }
    sent
}

#[test]
fn a_client_that_does_not_read_its_answers_is_not_read_either() {
    let refused = json!({"id": 1, "method": "Extensions.x"}).to_string();
    for message in [
        Message::text(refused),
        Message::text("[]".to_string()),
        Message::Ping(vec![0; 100].into()),
    ] {
        let setup = start_with(
            Limits {
                queue: 64 * 1024,
                ..Limits::default()
            },
            Arc::new(|_, _| Ok(())),
            ExtensionCdpFilter::new(EXTENSION),
        );
        let mut client = connect(setup.relay.endpoint(), None).unwrap();
        let most = 64 * 1024 * 1024;
        let sent = flood(&mut client, &message, most);
        assert!(sent < most, "the relay took everything");
        assert!(setup.relay.is_running());
    }
}

#[test]
fn a_client_that_reads_too_slowly_goes() {
    let stall = Duration::from_secs(1);
    let setup = start_with(
        Limits {
            stall,
            pace: 16 * 1024 * 1024,
            ..Limits::default()
        },
        Arc::new(|_, _| Ok(())),
        ExtensionCdpFilter::new(EXTENSION),
    );
    let endpoint = setup.relay.endpoint();
    let mut client = connect(endpoint, None).unwrap();
    let size = 32 * 1024 * 1024;
    let request = json!({"id": 1, "method": "Test.big", "params": {"size": size}});
    client.send(Message::text(request.to_string())).unwrap();
    // It takes a little all the time, and the relay makes progress with every read. To take all
    // of it would need more than 25 seconds.
    let start = Instant::now();
    let mut buffer = vec![0; 64 * 1024];
    let mut taken = 0;
    let mut next = None;
    while taken < size && start.elapsed() < 12 * WAIT && next.is_none() {
        taken += client.get_mut().read(&mut buffer).unwrap_or(0);
        std::thread::sleep(Duration::from_millis(50));
        next = connect(endpoint, None).ok();
    }
    assert!(next.is_some(), "it is still the client");
    assert!(start.elapsed() >= stall);
}

#[test]
fn a_large_message_gets_more_time() {
    let stall = Duration::from_millis(500);
    let setup = start_with(
        Limits {
            stall,
            pace: 1024 * 1024,
            ..Limits::default()
        },
        Arc::new(|_, _| Ok(())),
        ExtensionCdpFilter::new(EXTENSION),
    );
    let mut client = connect(setup.relay.endpoint(), None).unwrap();
    let size = 32 * 1024 * 1024;
    let request = json!({"id": 1, "method": "Test.big", "params": {"size": size}});
    client.send(Message::text(request.to_string())).unwrap();
    let start = Instant::now();
    let mut buffer = vec![0; 128 * 1024];
    let mut taken = 0;
    while taken < size {
        let read = client.get_mut().read(&mut buffer).unwrap();
        assert!(read > 0, "closed after {taken} bytes");
        taken += read;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(start.elapsed() > 3 * stall, "{:?}", start.elapsed());
}

/// Run the test `name` in a process of its own, because the other tests use memory too. `true`:
/// this is that process.
fn in_own_process(name: &str) -> bool {
    const CHILD: &str = "PASSLESS_TEST_RELAY_MEMORY";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            &format!("agent::cdp_relay::tests::{name}"),
            "--exact",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&child.stdout).into_owned();
    assert!(
        child.status.success() && text.contains("1 passed"),
        "{text}"
    );
    false
}

/// The most memory this process had, in kB. The kernel counts roughly: a later figure may be lower.
fn peak() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// The memory of a relay whose client only sends.
#[test]
fn a_client_that_only_sends_does_not_fill_the_daemons_memory() {
    const MOST_KB: u64 = 128 * 1024;
    if !in_own_process("a_client_that_only_sends_does_not_fill_the_daemons_memory") {
        return;
    }
    let long = "x".repeat(900 * 1024);
    let large = json!({"id": 1, "method": "Extensions.x", "sessionId": long}).to_string();
    let small = json!({"id": 1, "method": "Extensions.x"}).to_string();
    for (message, most) in [(large, 600 * 900 * 1024), (small, 64 * 1024 * 1024)] {
        let setup = start();
        let mut client = connect(setup.relay.endpoint(), None).unwrap();
        let before = peak();
        let sent = flood(&mut client, &Message::text(message), most);
        // What was sent and is in the kernel still has to be read.
        std::thread::sleep(Duration::from_millis(500));
        let after = peak();
        println!("sent {sent} bytes: {before} kB, then {after} kB");
        assert!(
            after.saturating_sub(before) < MOST_KB,
            "{before} kB, then {after} kB"
        );
    }
}

/// A message can take more memory than its text once it is parsed.
#[test]
fn messages_of_many_parts_do_not_fill_the_daemons_memory() {
    const SIZE: usize = 8 * 1024 * 1024;
    const MOST_KB: u64 = 192 * 1024;
    if !in_own_process("messages_of_many_parts_do_not_fill_the_daemons_memory") {
        return;
    }
    let item = r#"{"":0},"#;
    let count = SIZE / item.len();
    let parts = format!("[{}0]", item.repeat(count));
    let as_parts = format!(r#"{{"id":1,"method":"Test.x","params":{{"a":{parts}}}}}"#);
    let as_text = json!({"id": 1, "method": "Test.x", "params": {"a": parts}}).to_string();
    drop(parts);
    let console = |method: &str| {
        json!({"id": 1, "method": method, "params": {"text": item, "count": count, "name": "nodes"}})
            .to_string()
    };
    for (what, request) in [
        ("a request", as_parts),
        ("a string in a request", as_text),
        ("an event", console("Test.event")),
        ("a string in an event", console("Test.eventString")),
        ("an answer", console("Test.parts")),
    ] {
        let setup = start();
        let mut client = connect(setup.relay.endpoint(), None).unwrap();
        let before = peak();
        client.send(Message::text(request)).unwrap();
        while !matches!(client.read().unwrap(), Message::Text(text) if text.contains("\"id\":1")) {}
        let after = peak();
        println!("{what}: {before} kB, then {after} kB");
        assert!(
            after.saturating_sub(before) < MOST_KB,
            "{what}: {before} kB, then {after} kB"
        );
    }
}
