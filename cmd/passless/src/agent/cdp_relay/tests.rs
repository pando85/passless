use super::*;

use std::io::BufRead;
use std::sync::Mutex;

use tungstenite::client::IntoClientRequest;

const EXTENSION: &str = "lfbahamapdlbimlffmhiomfdemnjhjkc";
const WAIT: Duration = Duration::from_secs(10);

type Log = Arc<Mutex<Vec<Value>>>;

/// A browser behind two pipes that answers what the relay and its clients need. Commands are kept
/// in `seen`; `Test.big` answers with `params.size` bytes.
fn fake_browser(from_daemon: File, mut to_daemon: File, seen: Log) {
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
    let (from_daemon, to_browser) = pipe();
    let (from_browser, to_daemon) = pipe();
    let seen = Log::default();
    fake_browser(from_daemon, to_daemon, Arc::clone(&seen));
    let refused: Arc<Mutex<Vec<String>>> = Arc::default();
    let on_refused = Arc::clone(&refused);
    let relay = CdpRelay::start(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        BrowserPipes {
            to_browser,
            from_browser,
            unread: Vec::new(),
            filter,
        },
        RelayOptions {
            label: "test".to_string(),
            client_check,
            on_refused: Box::new(move |method| on_refused.lock().unwrap().push(method.into())),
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

type TestClient = WebSocket<TcpStream>;

fn address(endpoint: &str) -> String {
    let url = url::Url::parse(endpoint).unwrap();
    format!("127.0.0.1:{}", url.port().unwrap())
}

/// Connect to `endpoint`, or the status and the text of the refusal.
fn connect(endpoint: &str, origin: Option<&str>) -> Result<TestClient, (u16, String)> {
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

fn call(client: &mut TestClient, id: u64, method: &str, params: Value) -> Value {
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
        queue: 64 * 1024,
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
