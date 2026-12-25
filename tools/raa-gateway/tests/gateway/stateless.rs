//! The MCP revision without sessions, 2026-07-28.

use super::requests::{OPEN, VERSION, call, headers, request};
use super::*;

fn told(reply: &Reply) -> (String, bool) {
    assert_eq!(reply.status, 200, "{}", reply.text());
    requests::told(&reply.json())
}

impl Gateway {
    pub async fn ask(&self, token: &str, message: &Value) -> Reply {
        let headers = headers(message);
        let headers: Vec<_> = headers.iter().map(String::as_str).collect();
        self.request_with("POST", Some(token), None, Some(message), &headers)
            .await
    }

    pub async fn open(&self, token: &str) -> Result<String, String> {
        match told(&self.ask(token, &call(OPEN, json!({}))).await) {
            (handle, false) => Ok(handle),
            (error, true) => Err(error),
        }
    }

    /// The echo of a call.
    async fn call(&self, token: &str, browser: &str, tool: &str) -> Value {
        let message = call(tool, json!({ "browser": browser }));
        let (text, is_error) = told(&self.ask(token, &message).await);
        assert!(!is_error, "{text}");
        serde_json::from_str(&text).unwrap()
    }

    /// Of the audit's lines of this kind: the method, the tool and the outcome.
    fn audited(&self, event: &str) -> Vec<[Value; 3]> {
        let lines = self.audit_lines().into_iter();
        let lines = lines.filter(|line| line["event"] == event);
        lines
            .map(|line| ["method", "tool", "outcome"].map(|field| line[field].clone()))
            .collect()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn clients_find_out_what_the_gateway_speaks() {
    let gateway = Gateway::start(Options::default()).await;
    let reply = gateway
        .ask(&gateway.alice, &request("server/discover", json!({})))
        .await;
    assert_eq!(reply.status, 200);
    let result = &reply.json()["result"];
    assert_eq!(
        result["supportedVersions"],
        json!([VERSION, "2025-11-25", "2025-06-18", "2025-03-26"])
    );
    assert_eq!(result["capabilities"], json!({ "tools": {} }));
    assert_eq!(result["resultType"], "complete");
    assert_eq!(result["cacheScope"], "private");
    assert!(result["ttlMs"].as_u64().unwrap() > 0);
    assert!(result["instructions"].as_str().unwrap().contains(OPEN));

    for method in ["ping", "subscriptions/listen", "resources/list"] {
        let reply = gateway
            .ask(&gateway.alice, &request(method, json!({})))
            .await;
        assert_eq!(reply.status, 404, "{method}");
        assert_eq!(reply.json()["error"]["code"], -32601);
    }
    let mut notification = request("notifications/cancelled", json!({}));
    notification.as_object_mut().unwrap().remove("id");
    let reply = gateway.ask(&gateway.alice, &notification).await;
    assert_eq!((reply.status, reply.body.len()), (202, 0));

    let refused = [
        ("ping", "method_not_allowed"),
        ("subscriptions/listen", "method_not_allowed"),
        ("resources/list", "method_not_allowed"),
        ("notifications/cancelled", "notification_dropped"),
    ];
    let refused = refused.map(|(method, why)| [json!(method), Value::Null, json!(why)]);
    assert_eq!(gateway.audited("refusal"), refused);

    let nobody = request("server/discover", json!({}));
    assert_eq!(gateway.ask("wrong", &nobody).await.status, 401);
    // For none of this a browser was needed.
    assert_eq!(gateway.audited("session_start").len(), 0);
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn headers_and_body_must_say_the_same() {
    let gateway = Gateway::start(Options::default()).await;
    let version = format!("MCP-Protocol-Version: {VERSION}");
    let click = call("browser_click", json!({ "browser": "x" }));
    let discover = request("server/discover", json!({}));
    let with = |message: &Value, path: &str, value: Value| {
        let mut message = message.clone();
        *message.pointer_mut(path).unwrap() = value;
        message
    };
    let meta = "/params/_meta";
    let in_meta = |name: &str| format!("{meta}/io.modelcontextprotocol~1{name}");
    let (method, name) = ("Mcp-Method: tools/call", "Mcp-Name: browser_click");
    let encoded = "Mcp-Name: =?base64?YnJvd3Nlcl9jbGljaw==?=";
    let later = with(&discover, &in_meta("protocolVersion"), json!("2027-01-01"));
    let older = with(&discover, &in_meta("protocolVersion"), json!("2025-11-25"));
    for (message, headers, status, code) in [
        (&click, vec![&*version, method, name], 200, None),
        (&click, vec![&version, method, encoded], 200, None),
        (&click, vec![&version, method], 400, Some(-32020)),
        (&click, vec![&version, name], 400, Some(-32020)),
        (&click, vec![method, name], 400, Some(-32020)),
        (
            &click,
            vec![&version, method, name, "Mcp-Name: browser_type"],
            400,
            Some(-32020),
        ),
        (
            &click,
            vec![&version, method, "Mcp-Name: browser_type"],
            400,
            Some(-32020),
        ),
        (
            &click,
            vec![&version, "Mcp-Method: tools/list", name],
            400,
            Some(-32020),
        ),
        (
            &click,
            vec!["MCP-Protocol-Version: 2025-11-25", method, name],
            400,
            Some(-32020),
        ),
        (
            &with(&click, meta, json!({})),
            vec![&version, method, name],
            400,
            Some(-32602),
        ),
        (
            &with(&click, &in_meta("clientCapabilities"), Value::Null),
            vec![&version, method, name],
            400,
            Some(-32602),
        ),
        (
            &with(&click, "/params/name", json!(3)),
            vec![&version, method, name],
            400,
            Some(-32602),
        ),
        (
            &later,
            vec!["MCP-Protocol-Version: 2027-01-01"],
            400,
            Some(-32022),
        ),
        (
            &with(&discover, meta, json!({})),
            vec!["MCP-Protocol-Version: 2027-01-01"],
            400,
            Some(-32602),
        ),
        (
            &older,
            vec!["MCP-Protocol-Version: 2025-11-25"],
            400,
            Some(-32022),
        ),
    ] {
        let reply = gateway
            .request_with("POST", Some(&gateway.alice), None, Some(message), &headers)
            .await;
        let answer = reply.json();
        assert_eq!(reply.status, status, "{headers:?}: {answer}");
        assert_eq!(answer["error"]["code"].as_i64(), code, "{headers:?}");
        assert_eq!(answer["id"], 7);
        if code == Some(-32022) {
            let data = &answer["error"]["data"];
            assert_eq!(data["supported"][0], VERSION);
            assert_eq!(
                data["requested"],
                message
                    .pointer(&in_meta("protocolVersion"))
                    .unwrap()
                    .clone()
            );
        }
    }
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_opens_browsers_and_names_them() {
    let gateway = Gateway::start(Options {
        max_sessions_per_token: 2,
        ..Options::default()
    })
    .await;
    let alice = &gateway.alice;
    let first = gateway.open(alice).await.unwrap();
    let second = gateway.open(alice).await.unwrap();
    assert_ne!(first, second);
    // The answer is the handle and nothing else.
    assert_eq!(first.len(), 22);

    gateway.call(alice, &first, "browser_navigate").await;
    let echo = gateway.call(alice, &second, "browser_click").await;
    assert_eq!(echo["calls"], json!(["browser_click"]));
    let mut message = call(
        "browser_type",
        json!({ "browser": first, "text": "browser" }),
    );
    message["params"]["_meta"]["example.com/x"] = json!(1);
    message["params"]["_meta"]["io.modelcontextprotocol/logLevel"] = json!("info");
    let (echo, _) = told(&gateway.ask(alice, &message).await);
    let echo: Value = serde_json::from_str(&echo).unwrap();
    assert_eq!(echo["calls"], json!(["browser_navigate", "browser_type"]));
    // The MCP server gets what it knows, and was initialized as it expects.
    assert_eq!(echo["arguments"], json!({ "text": "browser" }));
    assert_eq!(echo["meta"], json!({ "example.com/x": 1 }));
    assert_eq!(echo["requests"][0], "initialize");
    assert_eq!(echo["notifications"], json!(["notifications/initialized"]));

    // The rules for tools are the same as ever.
    let reply = gateway
        .ask(
            alice,
            &call("browser_evaluate", json!({ "browser": first })),
        )
        .await;
    assert_eq!(reply.json()["error"]["code"], -32602);
    let private = json!({ "browser": first, "url": "http://127.0.0.1/" });
    let reply = gateway.ask(alice, &call("browser_navigate", private)).await;
    assert_eq!(reply.json()["error"]["code"], -32602);

    let opened = [json!("tools/call"), json!(OPEN), json!("ok")];
    assert_eq!(gateway.audited("session_start"), [opened.clone(), opened]);
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_without_a_browser_of_the_user_is_told_to_open_one() {
    let gateway = Gateway::start(Options::default()).await;
    let bobs = gateway.open(&gateway.bob).await.unwrap();
    let mine = gateway.open(&gateway.alice).await.unwrap();
    for arguments in [
        json!({}),
        json!({ "browser": 3 }),
        json!({ "browser": "" }),
        json!({ "browser": "AAAAAAAAAAAAAAAAAAAAAA" }),
        json!({ "browser": format!("{mine}x") }),
        json!({ "browser": bobs }),
    ] {
        let click = call("browser_click", arguments.clone());
        let reply = gateway.ask(&gateway.alice, &click).await;
        let (text, is_error) = told(&reply);
        assert!(is_error && text.contains(OPEN), "{arguments}: {text}");
    }
    // A header names no browser.
    let click = call("browser_click", json!({}));
    let headers = headers(&click);
    let headers: Vec<_> = headers.iter().map(String::as_str).collect();
    let reply = gateway
        .request_with(
            "POST",
            Some(&gateway.alice),
            Some(&mine),
            Some(&click),
            &headers,
        )
        .await;
    assert!(told(&reply).1);
    for (token, browser) in [(&gateway.alice, &mine), (&gateway.bob, &bobs)] {
        let echo = gateway.call(token, browser, "browser_hover").await;
        assert_eq!(echo["calls"], json!(["browser_hover"]));
    }
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_tools_are_listed_with_the_browser_as_an_argument() {
    let gateway = Gateway::start(Options::default()).await;
    let list = request("tools/list", json!({}));
    let ask = async |token| {
        let reply = gateway.ask(token, &list).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        reply.json()["result"].clone()
    };
    let (alice, bob) = tokio::join!(ask(&gateway.alice), ask(&gateway.bob));
    assert_eq!(alice, bob);
    assert_eq!(alice["cacheScope"], "private");
    assert!(alice["ttlMs"].as_u64().unwrap() > 0);
    let tools = alice["tools"].as_array().unwrap();
    let names: Vec<_> = tools.iter().map(|tool| &tool["name"]).collect();
    assert_eq!(names, [OPEN, "browser_navigate", "browser_click"]);
    assert!(tools[0]["inputSchema"]["properties"].is_null());
    assert!(
        tools[0]["description"]
            .as_str()
            .unwrap()
            .contains("10 minutes")
    );
    for tool in &tools[1..] {
        let schema = &tool["inputSchema"];
        assert_eq!(schema["properties"]["browser"]["type"], "string");
        assert_eq!(schema["required"], json!(["browser", "initScript"]));
        assert!(schema["properties"]["url"].is_object());
    }
    // Another MCP server has other tools, and arguments that are refused.
    let carol = ask(&gateway.carol).await;
    let navigate = &carol["tools"][1];
    assert_eq!(navigate["name"], "navigate_page");
    assert!(navigate["inputSchema"]["properties"]["initScript"].is_null());
    assert_eq!(navigate["inputSchema"]["required"], json!(["browser"]));

    // Each list was read once, and its session leaves room for a browser of the only one that is allowed.
    gateway.open(&gateway.alice).await.unwrap();
    gateway.open(&gateway.bob).await.unwrap();
    let listed = [json!("tools/list"), Value::Null, json!("ok")];
    let mut started = gateway.audited("session_start");
    started.retain(|session| *session == listed);
    assert_eq!(started.len(), 2);
    let ended = gateway.audited("session_end");
    assert!(ended.iter().all(|end| end[2] == "tools_listed"));
    assert_eq!(ended.len(), 2);
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_list_of_tools_ends_no_browser() {
    let gateway = Gateway::start(Options {
        max_sessions: 1,
        ..Options::default()
    })
    .await;
    let list = request("tools/list", json!({}));
    // It is the only one that alice may have, and that there may be, and it is busy.
    let browser = gateway.open(&gateway.alice).await.unwrap();
    let busy = call("browser_wait_for", json!({ "browser": browser }));
    let (busy, reply) = tokio::join!(
        gateway.ask(&gateway.alice, &busy),
        gateway.ask(&gateway.alice, &list)
    );
    assert!(!told(&busy).1);
    assert_eq!(reply.json()["result"]["tools"][0]["name"], OPEN);
    // Not from her browser: the page in it can offer tools too.
    let echo = gateway
        .call(&gateway.alice, &browser, "browser_click")
        .await;
    assert_eq!(
        echo["requests"],
        json!(["initialize", "tools/call", "tools/call"])
    );
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_list_that_nobody_waits_for_is_not_read() {
    let gateway = Gateway::start(Options::default()).await;
    let broken = gateway.dir.path().join("fake-passless.no-list");
    let list = request("tools/list", json!({}));
    std::fs::write(gateway.dir.path().join("fake-passless.slow-start"), "").unwrap();
    std::fs::write(&broken, "").unwrap();
    // The first reads, the others wait for it and leave.
    let leave = || leave(&gateway, &list, Duration::from_millis(400));
    tokio::join!(leave(), leave(), leave(), leave());
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(gateway.audited("session_start").len(), 1);
    // One that fails leaves no session either, when the answer is there.
    assert_eq!(gateway.ask(&gateway.alice, &list).await.status, 503);
    assert_eq!(gateway.audited("session_start").len(), 2);
    assert_eq!(gateway.audited("session_end").len(), 2);
    std::fs::remove_file(&broken).unwrap();
    assert_eq!(gateway.ask(&gateway.alice, &list).await.status, 200);
    gateway.stop().await;
}

/// The revision has clients send a call again whose answer did not arrive.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_whose_answer_was_lost_is_not_repeated() {
    let gateway = Gateway::start(Options::default()).await;
    let alice = &gateway.alice;
    let browser = gateway.open(alice).await.unwrap();
    let click = |target: &str| {
        let arguments = json!({ "browser": browser, "target": target, "ms": 300 });
        call("browser_click", arguments)
    };
    let lose = async |message: &Value| leave(&gateway, message, Duration::from_millis(100)).await;
    let ask = async |message: &Value| told(&gateway.ask(alice, message).await);

    lose(&click("e1")).await;
    // Sent at once, while the first is still under way. The headers and `_meta` can differ.
    let mut again = click("e1");
    again["params"]["_meta"]["progressToken"] = json!(8);
    let (text, is_error) = ask(&again).await;
    assert!(is_error && text.contains("answer was lost"), "{text}");
    // Told once: then the agent means it.
    let calls = async |message: &Value| {
        let (text, is_error) = ask(message).await;
        assert!(!is_error, "{text}");
        let echo: Value = serde_json::from_str(&text).unwrap();
        echo["calls"].as_array().unwrap().len()
    };
    assert_eq!(calls(&click("e1")).await, 2);
    // One whose answer arrived can be repeated, and so can another one.
    assert_eq!(calls(&click("e1")).await, 3);
    lose(&click("e1")).await;
    assert_eq!(calls(&click("e2")).await, 5);
    // To look twice does no harm.
    let look = json!({ "browser": browser, "ms": 300 });
    let look = call("browser_snapshot", look);
    lose(&look).await;
    assert_eq!(calls(&look).await, 7);
    let repeated = [
        json!("tools/call"),
        json!("browser_click"),
        json!("repeated"),
    ];
    assert_eq!(gateway.audited("refusal"), [repeated]);
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn calls_that_waited_do_not_let_a_repetition_through() {
    let gateway = Gateway::start(Options::default()).await;
    let alice = &gateway.alice;
    let browser = gateway.open(alice).await.unwrap();
    let click = json!({ "browser": browser, "ms": 600 });
    let click = call("browser_click", click);
    let hover = call("browser_hover", json!({ "browser": browser }));
    let after = async |ms: u64, message: &Value| {
        tokio::time::sleep(Duration::from_millis(ms)).await;
        told(&gateway.ask(alice, message).await)
    };
    // All wait for the first click, whose client leaves.
    let ((), hovered, again, once_more) = tokio::join!(
        leave(&gateway, &click, Duration::from_millis(200)),
        after(100, &hover),
        after(300, &click),
        after(400, &click),
    );
    assert!(!hovered.1, "{}", hovered.0);
    for (text, is_error) in [again, once_more] {
        assert!(is_error && text.contains("answer was lost"), "{text}");
    }
    let (text, is_error) = after(0, &click).await;
    assert!(!is_error, "{text}");
    let echo: Value = serde_json::from_str(&text).unwrap();
    let calls = ["browser_click", "browser_hover", "browser_click"];
    assert_eq!(echo["calls"], json!(calls));
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_list_of_tools_takes_no_place_from_others() {
    let gateway = Gateway::start(Options {
        max_sessions: 1,
        ..Options::default()
    })
    .await;
    std::fs::write(gateway.dir.path().join("fake-passless.slow-start"), "").unwrap();
    let list = request("tools/list", json!({}));
    let (reply, browser) = tokio::join!(gateway.ask(&gateway.bob, &list), async {
        // While the session that reads the list starts.
        tokio::time::sleep(Duration::from_millis(300)).await;
        gateway.open(&gateway.alice).await
    });
    assert_eq!(reply.status, 200);
    browser.unwrap();
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_browser_does_not_end_one_that_is_in_use() {
    let gateway = Gateway::start(Options {
        max_sessions_per_token: 2,
        replace_after: Duration::from_millis(1500),
        ..Options::default()
    })
    .await;
    let alice = &gateway.alice;
    let list = tools_list(1);
    let status = async |session: &str| {
        let reply = gateway.post(Some(alice), Some(session), &list);
        reply.await.status
    };
    let first = gateway.open(alice).await.unwrap();
    let (session, ..) = gateway.initialize(alice).await;
    let error = gateway.open(alice).await.unwrap_err();
    assert!(error.contains("as many browsers as you may"), "{error}");
    // A client of an older revision takes the place of its like, as ever, but not of a browser that is used.
    let (session, ..) = {
        let next = gateway.initialize(alice).await;
        assert_eq!(status(&session).await, 404);
        next
    };
    gateway.call(alice, &first, "browser_click").await;
    assert_eq!(status(&session).await, 200);

    tokio::time::sleep(Duration::from_millis(1600)).await;
    gateway.call(alice, &first, "browser_click").await;
    let second = gateway.open(alice).await.unwrap();
    assert_eq!(status(&session).await, 404);
    for browser in [&first, &second] {
        gateway.call(alice, browser, "browser_click").await;
    }
    let reply = gateway.post(Some(alice), None, &initialize(1)).await;
    assert_eq!(reply.status, 429);
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_agent_learns_what_became_of_its_browser() {
    let gateway = Gateway::start(Options {
        allowlists: with_fake_tools(),
        max_sessions: 1,
        ..Options::default()
    })
    .await;
    let alice = &gateway.alice;
    let browser = gateway.open(alice).await.unwrap();
    let error = gateway.open(&gateway.bob).await.unwrap_err();
    assert!(error.contains("nothing was done"), "{error}");
    // A complete result, which no client repeats by itself.
    let exit = call("fake_exit", json!({ "browser": browser }));
    let (text, is_error) = told(&gateway.ask(alice, &exit).await);
    assert!(is_error && text.contains("result is unknown"), "{text}");
    let click = call("browser_click", json!({ "browser": browser }));
    let (text, is_error) = told(&gateway.ask(alice, &click).await);
    assert!(is_error && text.contains(OPEN), "{text}");
    gateway.open(alice).await.unwrap();
    gateway.stop().await;
}

/// Send `message` and leave after `wait`.
async fn leave(gateway: &Gateway, message: &Value, wait: Duration) {
    let _client = begin(gateway, message).await;
    tokio::time::sleep(wait).await;
}

/// Send `message` without waiting for its answer.
async fn begin(gateway: &Gateway, message: &Value) -> TcpStream {
    let body = message.to_string();
    let head = format!(
        "POST /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\n{}\r\n\r\n",
        gateway.alice,
        body.len(),
        headers(message).join("\r\n")
    );
    let mut stream = TcpStream::connect(gateway.addr).await.unwrap();
    stream.write_all((head + &body).as_bytes()).await.unwrap();
    stream
}

/// As in `bodies_count_until_the_mcp_server_has_them`, but a call that waits is dropped when its client leaves, and
/// its body with it.
#[tokio::test(flavor = "multi_thread")]
async fn bodies_count_until_they_are_sent_or_dropped() {
    let gateway = Gateway::start(Options {
        allowlists: with_fake_tools(),
        max_sessions_per_token: 2,
        ..Options::default()
    })
    .await;
    const LARGE: usize = 3_700_000;
    // A call of `length` bytes.
    let sized = |length: usize, tool: &str, mut arguments: Value| {
        arguments["text"] = "".into();
        let empty = call(tool, arguments.clone()).to_string().len();
        arguments["text"] = "x".repeat(length - empty).into();
        call(tool, arguments)
    };
    let log = gateway.dir.path().join("fake-passless.log");
    let (mut hanging, mut browsers) = (Vec::new(), Vec::new());
    for n in 1..=2 {
        let browser = gateway.open(&gateway.alice).await.unwrap();
        let hang = sized(LARGE, "fake_hang", json!({ "browser": browser }));
        hanging.push(begin(&gateway, &hang).await);
        let begun = || std::fs::read_to_string(&log).unwrap_or_default();
        for _ in 0..600 {
            if begun().matches("fake_hang").count() == n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(begun().matches("fake_hang").count(), n);
        browsers.push(browser);
    }
    // The second time there is only room if all of the first is gone.
    for _ in 0..2 {
        let mut waiting = Vec::new();
        for browser in &browsers {
            let click = sized(LARGE, "browser_click", json!({ "browser": browser }));
            waiting.push(begin(&gateway, &click).await);
        }
        // Until they have arrived.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        for call in hanging.iter().chain(&waiting) {
            assert!(call.try_read(&mut [0]).is_err(), "answered");
        }
        // Each also counts with its buffers and headers, the first two only with that.
        let room = 8 * 1024 * 1024 - 2 * LARGE - 5 * (16 + 128) * 1024;
        for (length, status) in [(room, 503), (room - 3000, 200)] {
            // It names no browser, so it is answered at once.
            let request = sized(length, "browser_click", json!({}));
            let reply = gateway.ask(&gateway.alice, &request).await;
            assert_eq!(reply.status, status, "{}", reply.text());
        }
        drop(waiting);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    drop(hanging);
    revoke(&gateway.tokens, "alice");
    gateway.stop().await;
}

/// The id stays in memory until the answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_id_is_refused() {
    let gateway = Gateway::start(Options::default()).await;
    let browser = gateway.open(&gateway.alice).await.unwrap();
    let click = call("browser_click", json!({ "browser": browser }));
    let list = request("tools/list", json!({}));
    for mut message in [click, list] {
        for (length, status) in [(1024, 200), (1025, 400)] {
            message["id"] = "x".repeat(length).into();
            let reply = gateway.ask(&gateway.alice, &message).await;
            assert_eq!(reply.status, status, "{length}: {}", reply.text());
        }
    }
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_call_that_waits_is_dropped() {
    let gateway = Gateway::start(Options {
        allowlists: with_fake_tools(),
        ..Options::default()
    })
    .await;
    let browser = gateway.open(&gateway.alice).await.unwrap();
    let wait = call("browser_wait_for", json!({ "browser": browser }));
    let click = call("browser_click", json!({ "browser": browser }));
    // The first has begun when its client leaves, and is completed.
    leave(&gateway, &wait, Duration::from_millis(100)).await;
    leave(&gateway, &click, Duration::from_millis(100)).await;
    let echo = gateway
        .call(&gateway.alice, &browser, "browser_hover")
        .await;
    assert_eq!(echo["calls"], json!(["browser_wait_for", "browser_hover"]));
    let cancelled = [
        json!("tools/call"),
        json!("browser_click"),
        json!("cancelled"),
    ];
    assert_eq!(gateway.audited("refusal"), [cancelled]);
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_browser_that_nobody_waited_for_takes_no_place() {
    let gateway = Gateway::start(Options::default()).await;
    let slow = gateway.dir.path().join("fake-passless.slow-start");
    std::fs::write(&slow, "").unwrap();
    leave(&gateway, &call(OPEN, json!({})), Duration::from_millis(200)).await;
    std::fs::remove_file(&slow).unwrap();
    let ended = async {
        while gateway.audited("session_end").is_empty() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let ended = tokio::time::timeout(Duration::from_secs(20), ended).await;
    ended.expect("the browser ends");
    assert_eq!(gateway.audited("session_end")[0][2], "abandoned");
    gateway.open(&gateway.alice).await.unwrap();
    gateway.stop().await;
}

/// An MCP gateway adds an empty `_meta` to the requests of any revision.
#[tokio::test(flavor = "multi_thread")]
async fn an_empty_meta_does_not_make_a_request_a_new_one() {
    let gateway = Gateway::start(Options::default()).await;
    let mut first = initialize(1);
    first["params"]["_meta"] = json!({});
    // Whatever version it names, `initialize` follows the older rules.
    let version = format!("MCP-Protocol-Version: {VERSION}");
    let reply = gateway
        .request_with(
            "POST",
            Some(&gateway.alice),
            None,
            Some(&first),
            &[&version],
        )
        .await;
    assert_eq!(reply.status, 200);
    let session = reply.header("mcp-session-id").unwrap().to_string();
    let mut list = tools_list(2);
    list["params"]["_meta"] = json!({});
    let reply = gateway
        .request_with(
            "POST",
            Some(&gateway.alice),
            Some(&session),
            Some(&list),
            &["MCP-Protocol-Version: 2025-11-25"],
        )
        .await;
    let result = &reply.json()["result"];
    assert_eq!(result["tools"][0]["name"], "browser_navigate");
    assert!(result["resultType"].is_null());
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_browser_that_does_not_start_is_told_and_takes_no_place() {
    let gateway = Gateway::start(Options::default()).await;
    let alice = &gateway.alice;
    let broken = gateway.dir.path().join("fake-passless.no-start");
    std::fs::write(&broken, "").unwrap();
    let error = gateway.open(alice).await.unwrap_err();
    assert!(error.contains("cannot be started"), "{error}");
    let list = request("tools/list", json!({}));
    assert_eq!(gateway.ask(alice, &list).await.status, 503);
    std::fs::remove_file(&broken).unwrap();
    // It is not taken for the list of tools.
    let reply = gateway.ask(alice, &list).await;
    assert_eq!(reply.json()["result"]["tools"][0]["name"], OPEN);
    gateway.open(alice).await.unwrap();
    gateway.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_free_slot_the_gateway_is_full() {
    let gateway = Gateway::start(Options::default()).await;
    let alice = &gateway.alice;
    let full = gateway.dir.path().join("fake-passless.no-slot");
    std::fs::write(&full, "").unwrap();
    let error = gateway.open(alice).await.unwrap_err();
    assert!(error.contains("The gateway is busy"), "{error}");
    let refused = gateway.post(Some(alice), None, &initialize(1)).await;
    assert_eq!(refused.status, 503, "{}", refused.text());
    std::fs::remove_file(&full).unwrap();
    gateway.open(alice).await.unwrap();
    gateway.stop().await;
}
