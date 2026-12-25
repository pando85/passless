//! Clients without sessions: their calls name the browser, and with it the gateway that has it.

use super::requests::{OPEN, call, headers, request, told};
use super::*;

impl Gateway {
    async fn send(&self, token: &str, message: &Value) -> Reply {
        let mut headers = headers(message);
        headers.push(format!("Authorization: Bearer {token}"));
        let stream = TcpStream::connect(self.addr).await.unwrap();
        exchange(stream, "POST", "/mcp", &headers, Some(message))
            .await
            .unwrap()
    }

    /// The text of a call's result, and whether it is an error.
    async fn call(&self, token: &str, tool: &str, arguments: Value) -> (String, bool) {
        let reply = self.send(token, &call(tool, arguments)).await;
        assert_eq!(reply.status, 200, "{}", reply.body);
        told(&serde_json::from_str(&reply.body).unwrap())
    }

    async fn open_browser(&self, token: &str) -> String {
        let (handle, is_error) = self.call(token, OPEN, json!({})).await;
        assert!(!is_error, "{handle}");
        handle
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_browser_is_reached_through_any_gateway() {
    let group = Group::new(3).await;
    let mut gateways = group.start_all().await;
    let mut browsers = Vec::new();
    for gateway in &gateways {
        browsers.push(gateway.open_browser(&group.alice).await);
    }
    let owner = gateways.iter().position(|g| g.started() == 3).unwrap();
    for gateway in &gateways {
        let click = json!({ "browser": browsers[0], "ref": "e1" });
        let clicked = gateway.call(&group.alice, "browser_click", click.clone());
        assert_eq!(clicked.await, ("did browser_click".to_string(), false));
        // It is not bob's, and no gateway asks another one about it.
        let (text, is_error) = gateway.call(&group.bob, "browser_click", click).await;
        assert!(is_error && text.contains(OPEN), "{text}");
    }
    assert_eq!(gateways[owner].calls().len(), 3);

    gateways.remove(owner).stop().await;
    let [through, other] = &gateways[..] else {
        panic!("two are left");
    };
    let click = json!({ "browser": browsers[0], "ref": "e1" });
    let (text, is_error) = through.call(&group.alice, "browser_click", click).await;
    assert!(is_error && text.contains(OPEN), "{text}");
    let browser = through.open_browser(&group.alice).await;
    let click = json!({ "browser": browser, "ref": "e1" });
    let (_, is_error) = other.call(&group.alice, "browser_click", click).await;
    assert!(!is_error);
    for gateway in gateways {
        gateway.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_browser_is_found_where_there_was_room_for_it() {
    let group = Group::new(2).await;
    let start = async |n| {
        let options = Options {
            max_sessions: Some(1),
            ..Options::default()
        };
        group.start_with(n, options).await
    };
    let gateways = [start(0).await, start(1).await];
    let first = gateways[0].open_browser(&group.alice).await;
    let users = gateways.iter().position(|g| g.started() == 1).unwrap();
    // The second does not fit in the user's gateway, which says so to the one that asks it.
    let second = gateways[1 - users].open_browser(&group.alice).await;
    for browser in [first, second] {
        for gateway in &gateways {
            let click = json!({ "browser": browser, "ref": "e1" });
            let (text, is_error) = gateway.call(&group.alice, "browser_click", click).await;
            assert!(!is_error, "{text}");
        }
    }
    assert_eq!(gateways.each_ref().map(Gateway::started), [1, 1]);
    for gateway in gateways {
        gateway.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_tools_are_read_once() {
    let group = Group::new(2).await;
    let gateways = group.start_all().await;
    for method in ["server/discover", "tools/list", "tools/list"] {
        for gateway in &gateways {
            let message = request(method, json!({}));
            let reply = gateway.send(&group.alice, &message).await;
            assert_eq!(reply.status, 200, "{}", reply.body);
        }
    }
    // By the user's gateway, which the other one asks. Each says itself what it is.
    let mut counts: Vec<_> = gateways
        .iter()
        .map(|gateway| (gateway.started(), gateway.forwarded("answered")))
        .collect();
    counts.sort();
    assert_eq!(counts, [(0, 2), (1, 0)]);
    for gateway in gateways {
        gateway.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_that_dies_leaves_a_complete_result() {
    let group = Group::new(2).await;
    let mut gateways = group.start_all().await;
    let browser = gateways[0].open_browser(&group.alice).await;
    let owner = gateways.iter().position(|g| g.started() == 1).unwrap();
    let dying = gateways.remove(owner);
    let wait = json!({ "browser": browser, "ms": 60_000 });
    let ((text, is_error), ()) =
        tokio::join!(gateways[0].call(&group.alice, "fake_wait", wait), async {
            while dying.calls().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            dying.task.abort();
        });
    assert!(is_error && text.contains("result is unknown"), "{text}");
    gateways.remove(0).stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_user_gets_a_browser_where_they_are_known() {
    let (group, idp) = (Group::new(2).await, Idp::start().await);
    let start = async |n, users: &[&str]| {
        let options = Options {
            oidc: idp.oidc(users),
            max_sessions: Some(1),
            ..Options::default()
        };
        group.start_with(n, options).await
    };
    let (new, old) = (start(0, &USERS).await, start(1, &["alice"]).await);
    let zoe = idp.token(group.user_of(1, &USERS).await);
    for method in ["server/discover", "tools/list"] {
        let reply = old.send(&zoe, &request(method, json!({}))).await;
        assert_eq!(reply.status, 200, "{}", reply.body);
    }
    for arguments in [json!({}), json!({ "browser": "made-up" })] {
        let (text, is_error) = old.call(&zoe, "browser_click", arguments).await;
        assert!(is_error && text.contains(OPEN), "{text}");
    }
    let browser = old.open_browser(&zoe).await;
    let click = json!({ "browser": browser, "ref": "e1" });
    let (_, is_error) = old.call(&zoe, "browser_click", click).await;
    assert!(!is_error);
    assert_eq!(old.started(), 0);
    // The other gateway has no room, which it says in its own way. The agent reads a result all the same.
    let (text, is_error) = old.call(&zoe, OPEN, json!({})).await;
    assert!(is_error && text.contains("nothing was done"), "{text}");
    for gateway in [new, old] {
        gateway.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_call_is_dropped_by_the_owner() {
    let group = Group::new(2).await;
    let gateways = group.start_all().await;
    let browser = gateways[0].open_browser(&group.alice).await;
    let owner = gateways.iter().position(|g| g.started() == 1).unwrap();
    let (owner, through) = (&gateways[owner], &gateways[1 - owner]);
    let wait = json!({ "browser": browser, "ms": 1000 });
    let click = call("browser_click", json!({ "browser": browser }));
    let (waited, clicked) = tokio::join!(through.call(&group.alice, "fake_wait", wait), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let click = through.send(&group.alice, &click);
        tokio::time::timeout(Duration::from_millis(200), click).await
    });
    assert!(!waited.1 && clicked.is_err());
    let hover = json!({ "browser": browser });
    through.call(&group.alice, "browser_hover", hover).await;
    assert_eq!(owner.calls(), ["fake_wait", "browser_hover"]);

    // One that had begun is not carried out again, whichever gateway gets it.
    let wait = call("fake_wait", json!({ "browser": browser, "ms": 1000 }));
    let lost = through.send(&group.alice, &wait);
    let lost = tokio::time::timeout(Duration::from_millis(300), lost).await;
    assert!(lost.is_err());
    let again = json!({ "browser": browser, "ms": 1000 });
    let (text, is_error) = owner.call(&group.alice, "fake_wait", again).await;
    assert!(is_error && text.contains("answer was lost"), "{text}");
    assert_eq!(owner.calls().len(), 3);
    for gateway in gateways {
        gateway.stop().await;
    }
}

/// The browsers of clients without sessions go on while their gateway drains, and new ones open elsewhere.
#[tokio::test(flavor = "multi_thread")]
async fn a_browser_is_used_while_its_gateway_drains() {
    let group = Group::new(2).await;
    let start = async |n| {
        let options = Options {
            drain: Some(drain(60_000, 3000)),
            ..Options::default()
        };
        group.start_with(n, options).await
    };
    let mut gateways = vec![start(0).await, start(1).await];
    let browser = gateways[0].open_browser(&group.alice).await;
    let owner = gateways.iter().position(|g| g.started() == 1).unwrap();
    let mut stopping = gateways.remove(owner);
    let other = gateways.remove(0);
    stopping.begin_stop();
    tokio::time::sleep(Duration::from_millis(200)).await;
    for gateway in [&stopping, &other] {
        gateway.open_browser(&group.alice).await;
        // Nobody has read them yet, and the one that drains starts nothing for it.
        let list = request("tools/list", json!({}));
        let list = gateway.send(&group.alice, &list).await;
        assert_eq!(list.status, 200, "{}", list.body);
    }
    // Two browsers and the list.
    assert_eq!((stopping.started(), other.started()), (1, 3));
    // Longer than a browser may be idle, but it is used.
    let click = json!({ "browser": browser, "ref": "e1" });
    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_millis(4500) {
        tokio::time::sleep(Duration::from_millis(500)).await;
        for gateway in [&stopping, &other] {
            let clicked = gateway.call(&group.alice, "browser_click", click.clone());
            assert_eq!(clicked.await, ("did browser_click".to_string(), false));
        }
    }
    assert!(!stopping.task.is_finished());
    let stopped = tokio::time::timeout(Duration::from_secs(20), &mut stopping.task).await;
    stopped.expect("drained").unwrap().unwrap();
    assert_eq!(stopping.ends(), ["drained"]);
    let (text, is_error) = other.call(&group.alice, "browser_click", click).await;
    assert!(is_error && text.contains(OPEN), "{text}");
    other.stop().await;
}

/// The session that reads the list of tools counts in no limit, but a gateway that drains waits for it, and one that
/// must stop at once ends it.
#[tokio::test(flavor = "multi_thread")]
async fn a_drain_waits_for_the_list_of_tools() {
    for at_once in [false, true] {
        let group = Group::new(1).await;
        let options = Options {
            drain: Some(drain(600_000, 600_000)),
            ..Options::default()
        };
        let cut = options.cut.clone();
        let mut gateway = group.start_with(0, options).await;
        let slow = gateway.dir.path().join("fake-passless.slow-list");
        std::fs::write(&slow, "").unwrap();
        let shutdown = gateway.shutdown.take().unwrap();
        let list = request("tools/list", json!({}));
        let (reply, ()) = tokio::join!(gateway.send(&group.alice, &list), async {
            while gateway.started() == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let _ = shutdown.send(());
            // Longer than a drain takes without sessions.
            tokio::time::sleep(Duration::from_millis(1500)).await;
            assert!(!gateway.task.is_finished());
            assert!(gateway.ends().is_empty());
            if at_once {
                cut.notify_one();
            } else {
                std::fs::remove_file(&slow).unwrap();
            }
        });
        assert_eq!(reply.status, if at_once { 503 } else { 200 });
        let stopped = tokio::time::timeout(Duration::from_secs(5), &mut gateway.task).await;
        stopped.expect("stopped").unwrap().unwrap();
        let end = if at_once {
            "gateway_shutdown"
        } else {
            "tools_listed"
        };
        assert_eq!(gateway.ends(), [end]);
    }
}

/// A request that opens a session may have to go to the next gateway, so its body stays until the answer. It counts for
/// as long.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_that_the_next_gateway_may_need_counts_until_the_answer() {
    let group = Group::new(1).await;
    let gateway = group.start(0).await;
    let slow = gateway.dir.path().join("fake-passless.slow-list");
    std::fs::write(&slow, "").unwrap();
    const LARGE: usize = 3_900_000;
    // `message` with `length` bytes.
    let sized = |length: usize, mut message: Value| {
        message["params"]["text"] = "".into();
        let empty = message.to_string().len();
        message["params"]["text"] = "x".repeat(length - empty).into();
        message
    };
    let list = sized(LARGE, request("tools/list", json!({})));
    let lists = async {
        let (a, b) = tokio::join!(
            gateway.send(&group.alice, &list),
            gateway.send(&group.alice, &list)
        );
        [a.status, b.status]
    };
    let probes = async {
        // Until they have arrived.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        // Each also counts with its buffers and headers.
        let room = 8 * 1024 * 1024 - 2 * LARGE - 3 * (16 + 128) * 1024;
        for (length, status) in [(room, 503), (room - 3000, 200)] {
            // It names no browser, so it is answered at once.
            let probe = sized(length, call("browser_click", json!({})));
            let reply = gateway.send(&group.alice, &probe).await;
            assert_eq!(reply.status, status, "{}", reply.body);
        }
        std::fs::remove_file(&slow).unwrap();
    };
    let (statuses, ()) = tokio::join!(lists, probes);
    assert_eq!(statuses, [200, 200]);
    gateway.stop().await;
}

/// Set in the process that has only this test, so that nothing else changes how much is allocated.
const ALONE: &str = "RAA_TEST_ALONE";

/// Of a call that has reached the MCP server nothing stays in the gateways but what counts until the answer: not in
/// the one that got it, nor in the owner. Nor of one that was lost, or that is refused as its repetition. Of one that
/// waits for its turn, only the text is there, in the owner.
#[test]
fn no_copy_of_a_call_stays_in_memory() {
    if std::env::var_os(ALONE).is_none() {
        let name = "stateless::no_copy_of_a_call_stays_in_memory";
        let alone = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(ALONE, "1")
            .status();
        assert!(alone.unwrap().success());
        return;
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let group = Group::new(2).await;
        let gateways = group.start_all().await;
        let browser = gateways[0].open_browser(&group.alice).await;
        let owner = gateways.iter().position(|g| g.started() == 1).unwrap();
        let session = gateways[owner].open_here(&group.alice).await;
        let calls = || gateways[owner].calls().len();
        let large = |arguments: Value| {
            let mut arguments = arguments;
            arguments["text"] = "x".repeat(4_000_000).into();
            arguments
        };
        // Leaves no copy of the message in the test.
        let begin = async |gateway: &Gateway, session: Option<&str>, message: Value| {
            let mut head = match session {
                Some(session) => vec![format!("Mcp-Session-Id: {session}")],
                None => headers(&message),
            };
            head.push(format!("Authorization: Bearer {}", group.alice));
            let body = message.to_string();
            let (head, length) = (head.join("\r\n"), body.len());
            let request = format!(
                "POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Length: {length}\r\nConnection: close\r\n{head}\r\n\r\n{body}"
            );
            let mut stream = TcpStream::connect(gateway.addr).await.unwrap();
            if let Err(e) = stream.write_all(request.as_bytes()).await {
                let mut answer = String::new();
                let _ = stream.read_to_string(&mut answer).await;
                panic!("{e}: {answer}");
            }
            stream
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        let before = ALLOCATED.load(Ordering::Relaxed);
        // On a busy machine it takes a while to read a message.
        let settles = async |what: &str, expected: std::ops::Range<usize>| {
            let started = std::time::Instant::now();
            let mut since = None;
            loop {
                let more = ALLOCATED.load(Ordering::Relaxed).saturating_sub(before);
                if !expected.contains(&more) {
                    since = None;
                } else if since.get_or_insert_with(std::time::Instant::now).elapsed().as_secs() >= 1 {
                    return;
                }
                assert!(started.elapsed().as_secs() < 60, "{what}: {more} bytes more");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        // The buffers of the connections. One copy of the text would be 4 MB.
        let gone = 0..400_000;
        // Calls hang until this is there.
        let until = gateways[owner].dir.path().join("until");
        let release = || std::fs::write(&until, "").unwrap();
        let has_begun = async |calls_before: usize| {
            while calls() == calls_before {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let answered = async |answer: &mut TcpStream, expected: &str| {
            let mut text = String::new();
            answer.read_to_string(&mut text).await.unwrap();
            assert!(text.contains(expected), "{text}");
        };
        for (n, gateway) in gateways.iter().enumerate() {
            let hang = json!({ "ms": 120_000 + n, "until": until, "browser": browser });
            for in_session in [true, false] {
                let what = format!("owner: {}, in a session: {in_session}", n == owner);
                let calls_before = calls();
                let mut answer = if in_session {
                    let message = super::call("fake_wait", large(hang.clone()));
                    begin(gateway, Some(&session), message).await
                } else {
                    begin(gateway, None, call("fake_wait", large(hang.clone()))).await
                };
                has_begun(calls_before).await;
                settles(&what, gone.clone()).await;
                assert!(answer.try_read(&mut [0]).is_err(), "{what}: answered");
                release();
                answered(&mut answer, "did fake_wait").await;
                std::fs::remove_file(&until).unwrap();
            }
            // Small values, which take many times their text when they are read.
            let calls_before = calls();
            let mut hanging = begin(gateway, None, call("fake_wait", hang.clone())).await;
            has_begun(calls_before).await;
            let values: Value = std::iter::repeat_n(json!([]), 1_300_000).collect();
            let click = json!({ "browser": browser, "values": values });
            drop(values);
            let mut waiting = begin(gateway, None, call("browser_click", click)).await;
            settles("waiting", 3_900_000..4_500_000).await;
            release();
            answered(&mut hanging, "did fake_wait").await;
            answered(&mut waiting, "did browser_click").await;
            std::fs::remove_file(&until).unwrap();
            // Now one whose client leaves, and then its repetition.
            let calls_before = calls();
            let client = begin(gateway, None, call("fake_wait", large(hang.clone()))).await;
            has_begun(calls_before).await;
            drop(client);
            // Until the gateways have seen that.
            tokio::time::sleep(Duration::from_secs(1)).await;
            release();
            settles("lost", gone.clone()).await;
            let mut repeated = begin(gateway, None, call("fake_wait", large(hang))).await;
            answered(&mut repeated, "answer was lost").await;
            settles("repeated", gone.clone()).await;
            std::fs::remove_file(&until).unwrap();
        }
        for gateway in gateways {
            gateway.stop().await;
        }
    });
}
