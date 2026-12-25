use super::*;

use crate::agent::cdp_filter::AGENT_ID_LIMIT;

use url::Url;

const EXTENSION: &str = "lfbahamapdlbimlffmhiomfdemnjhjkc";
const ROOT: &str = "CLIENT-ROOT";

fn session() -> ClientSession {
    ClientSession::new(ROOT.to_string(), ExtensionCdpFilter::new(EXTENSION))
}

fn read_json(text: &str) -> Option<Value> {
    match parse(text, usize::MAX) {
        Parsed::Message(message, _) => Some(message),
        _ => None,
    }
}

fn info(target: &str) -> Value {
    let (kind, url) = match target {
        "W" => (
            "service_worker",
            format!("chrome-extension://{EXTENSION}/worker.js"),
        ),
        "U" => ("browser_ui", "chrome://tab-strip/".to_string()),
        "D" => ("page", "devtools://devtools/bundled/inspector.html".into()),
        "B" => ("browser", String::new()),
        _ => ("page", "https://rp.test/".to_string()),
    };
    json!({"targetId": target, "type": kind, "title": "", "url": url, "attached": true,
           "canAccessOpener": false})
}

fn sent(session: &mut ClientSession) -> Vec<Value> {
    let messages = std::mem::take(&mut session.output.browser);
    messages
        .iter()
        .map(|text| read_json(text).unwrap())
        .collect()
}

fn received(session: &mut ClientSession) -> Vec<Value> {
    let messages = std::mem::take(&mut session.output.client);
    messages
        .iter()
        .map(|text| read_json(text).unwrap())
        .collect()
}

fn ask(session: &mut ClientSession, request: Value) {
    session.client_message(&request.to_string(), Instant::now());
}

fn tell(session: &mut ClientSession, message: Value) {
    session.browser_message(message, Instant::now());
}

/// Page `P` attached as session `S`, on the client's root session.
fn attach_page(session: &mut ClientSession) {
    tell(
        session,
        json!({"method": "Target.attachedToTarget", "sessionId": ROOT, "params": {
            "sessionId": "S", "targetInfo": info("P"), "waitingForDebugger": false}}),
    );
    received(session);
}

/// Answer the lookups among `commands`.
fn answer_lookups(session: &mut ClientSession, commands: &[Value]) {
    for command in commands {
        if command["id"].as_u64().unwrap() >= AGENT_ID_LIMIT
            && command["method"] == "Target.getTargetInfo"
        {
            let target = command["params"]["targetId"].as_str().unwrap();
            tell(
                session,
                json!({"id": command["id"], "sessionId": ROOT,
                       "result": {"targetInfo": info(target)}}),
            );
        }
    }
}

#[test]
fn the_client_takes_its_own_session_for_the_root_one() {
    let mut s = session();
    ask(
        &mut s,
        json!({"id": 1, "method": "Browser.getVersion", "extra": "x"}),
    );
    assert_eq!(
        sent(&mut s),
        [json!({"id": 1, "method": "Browser.getVersion", "sessionId": ROOT})]
    );
    tell(
        &mut s,
        json!({"id": 1, "result": {"product": "C"}, "sessionId": ROOT}),
    );
    assert_eq!(
        received(&mut s),
        [json!({"id": 1, "result": {"product": "C"}})]
    );
    // It cannot name that session itself.
    ask(
        &mut s,
        json!({"id": 2, "method": "Browser.getVersion", "sessionId": ROOT}),
    );
    assert!(sent(&mut s).is_empty());
    assert!(received(&mut s)[0]["error"].is_object());
}

#[test]
fn what_is_not_the_clients_never_reaches_it() {
    let mut s = session();
    attach_page(&mut s);
    ask(&mut s, json!({"id": 1, "method": "Browser.getVersion"}));
    s.output = Output::default();
    for message in [
        // The answer to a request the client did not make.
        json!({"id": 7, "result": {}, "sessionId": ROOT}),
        // One of the daemon's.
        json!({"id": AGENT_ID_LIMIT + 1000, "result": {"cookies": [{"value": "secret"}]}}),
        // Events of the browser's root session and of sessions it does not know.
        json!({"method": "Target.targetCreated", "params": {"targetInfo": info("P")}}),
        json!({"method": "Runtime.consoleAPICalled", "params": {}, "sessionId": "OTHER"}),
        json!({"id": "1", "result": {}}),
    ] {
        tell(&mut s, message.clone());
        assert!(received(&mut s).is_empty(), "{message}");
    }
    // An answer arrives once, also for a session that is gone (it has no session ID then).
    let gone = json!({"id": 1, "error": {"code": -32001, "message": "gone"}});
    tell(&mut s, gone.clone());
    assert_eq!(received(&mut s), std::slice::from_ref(&gone));
    tell(&mut s, gone);
    assert!(received(&mut s).is_empty());
}

#[test]
fn requests_wait_for_their_targets_and_keep_their_order() {
    let mut s = session();
    attach_page(&mut s);
    ask(
        &mut s,
        json!({"id": 1, "method": "Page.navigate", "sessionId": "S"}),
    );
    ask(&mut s, json!({"id": 2, "method": "Browser.getVersion"}));
    let lookups = sent(&mut s);
    // Only the question about the target went out, on the client's session.
    assert_eq!(lookups.len(), 1);
    assert_eq!(lookups[0]["method"], "Target.getTargetInfo");
    assert_eq!(lookups[0]["sessionId"], ROOT);
    answer_lookups(&mut s, &lookups);
    let ids: Vec<u64> = sent(&mut s)
        .iter()
        .map(|m| m["id"].as_u64().unwrap())
        .collect();
    assert_eq!(ids, [1, 2]);
    assert_eq!((s.waiting(), s.waiting_memory()), (0, 0));
}

#[test]
fn a_hostile_or_unknown_target_refuses_the_request() {
    for target in ["W", "U", "D", "B"] {
        let mut s = session();
        ask(
            &mut s,
            json!({"id": 1, "method": "Target.attachToTarget",
                   "params": {"targetId": target, "flatten": true}}),
        );
        let lookups = sent(&mut s);
        answer_lookups(&mut s, &lookups);
        assert!(sent(&mut s).is_empty(), "{target}");
        assert_eq!(received(&mut s)[0]["error"]["message"], TARGET_DENIED);
        assert_eq!(s.output.refused, ["Target.attachToTarget"]);
    }
    // Nor does the browser know every target, or say what it is.
    for answer in [
        json!({"error": {"code": -32602, "message": "No target with given id found"}}),
        json!({"result": {}}),
    ] {
        let mut s = session();
        attach_page(&mut s);
        ask(
            &mut s,
            json!({"id": 1, "method": "Page.reload", "sessionId": "S"}),
        );
        let mut answer = answer.clone();
        answer["id"] = sent(&mut s)[0]["id"].clone();
        answer["sessionId"] = json!(ROOT);
        tell(&mut s, answer.clone());
        assert!(sent(&mut s).is_empty(), "{answer}");
        assert_eq!(received(&mut s)[0]["error"]["message"], NO_TARGET);
    }
    // Without an answer in time the request is refused, and what waited behind it goes on.
    let mut s = session();
    attach_page(&mut s);
    ask(
        &mut s,
        json!({"id": 1, "method": "Page.reload", "sessionId": "S"}),
    );
    ask(&mut s, json!({"id": 2, "method": "Browser.getVersion"}));
    let lookups = sent(&mut s);
    s.forward_ready(Instant::now() + LOOKUP_TIMEOUT);
    assert_eq!(received(&mut s)[0]["error"]["message"], LOOKUP_LATE);
    assert_eq!(sent(&mut s)[0]["id"], 2);
    // The answer that comes too late changes nothing.
    answer_lookups(&mut s, &lookups);
    assert!(sent(&mut s).is_empty());
}

#[test]
fn a_target_that_turns_hostile_while_a_request_waits_refuses_it() {
    let mut s = session();
    attach_page(&mut s);
    // The first request holds back the second one, whose lookup says that all is well.
    ask(
        &mut s,
        json!({"id": 1, "method": "Target.activateTarget", "params": {"targetId": "Q"}}),
    );
    ask(
        &mut s,
        json!({"id": 2, "method": "Runtime.evaluate", "sessionId": "S"}),
    );
    let lookups = sent(&mut s);
    answer_lookups(&mut s, &lookups[1..]);
    let mut changed = info("P");
    changed["url"] = json!("chrome://settings/");
    tell(
        &mut s,
        json!({"method": "Target.targetInfoChanged", "sessionId": ROOT,
               "params": {"targetInfo": changed}}),
    );
    answer_lookups(&mut s, &lookups[..1]);
    let forwarded: Vec<Value> = sent(&mut s)
        .into_iter()
        .filter(|m| m["id"].as_u64().unwrap() < AGENT_ID_LIMIT)
        .collect();
    assert_eq!(forwarded.len(), 1);
    assert_eq!(forwarded[0]["id"], 1);
    assert_eq!(received(&mut s)[0]["id"], 2);
}

#[test]
fn ids_and_counts_are_bounded() {
    let mut s = session();
    ask(&mut s, json!({"id": 1, "method": "Runtime.enable"}));
    s.output = Output::default();
    for bad in [
        // In use, reserved for the daemon, not an ID.
        json!({"id": 1, "method": "Runtime.enable"}),
        json!({"id": AGENT_ID_LIMIT, "method": "Runtime.enable"}),
        json!({"id": -1, "method": "Runtime.enable"}),
        json!({"id": "x", "method": "Runtime.enable"}),
        json!({"method": "Runtime.enable"}),
        json!({"id": 3}),
    ] {
        ask(&mut s, bad.clone());
        assert!(sent(&mut s).is_empty(), "{bad}");
        assert!(received(&mut s)[0]["error"].is_object(), "{bad}");
    }
    for id in 2..=(MAX_IN_FLIGHT as u64) {
        ask(&mut s, json!({"id": id, "method": "Runtime.enable"}));
    }
    assert_eq!(sent(&mut s).len(), MAX_IN_FLIGHT - 1);
    ask(&mut s, json!({"id": 1_000_000, "method": "Runtime.enable"}));
    assert!(sent(&mut s).is_empty());
    assert!(received(&mut s)[0]["error"].is_object());
}

#[test]
fn a_closed_page_takes_its_unanswered_requests_with_it() {
    let nested = json!({"method": "Target.attachedToTarget", "sessionId": "S", "params": {
        "sessionId": "CHILD", "targetInfo": info("Q"), "waitingForDebugger": false}});
    for end in [
        json!({"method": "Target.detachedFromTarget", "sessionId": ROOT,
               "params": {"sessionId": "S", "targetId": "P"}}),
        json!({"method": "Target.targetDestroyed", "sessionId": ROOT,
               "params": {"targetId": "P"}}),
    ] {
        let mut s = session();
        for round in 0..3u64 {
            attach_page(&mut s);
            tell(&mut s, nested.clone());
            // As many as fit, half of them on a session that hangs on the page's.
            for n in 0..MAX_IN_FLIGHT as u64 {
                let on = if n % 2 == 0 { "S" } else { "CHILD" };
                let id = round * 10_000 + n;
                ask(
                    &mut s,
                    json!({"id": id, "method": "Runtime.evaluate", "sessionId": on}),
                );
                let lookups = sent(&mut s);
                answer_lookups(&mut s, &lookups);
            }
            assert!(received(&mut s).iter().all(|m| m.get("error").is_none()));
            ask(&mut s, json!({"id": 1_000_000, "method": "Runtime.enable"}));
            assert!(received(&mut s)[0]["error"].is_object());
            // The page goes without an answer to any of them.
            tell(&mut s, end.clone());
            assert!(s.in_flight.is_empty());
            s.output = Output::default();
        }
        // One on the root session stays.
        ask(&mut s, json!({"id": 1, "method": "Browser.getVersion"}));
        attach_page(&mut s);
        tell(&mut s, end);
        assert_eq!(s.in_flight.len(), 1);
    }
}

#[test]
fn an_answer_needs_the_session_of_its_request() {
    let mut s = session();
    attach_page(&mut s);
    ask(&mut s, json!({"id": 1, "method": "Browser.getVersion"}));
    ask(
        &mut s,
        json!({"id": 2, "method": "Runtime.evaluate", "sessionId": "S"}),
    );
    let lookups = sent(&mut s);
    answer_lookups(&mut s, &lookups);
    // What was asked before this client came, on the browser's root session or on another one, and
    // an answer on the wrong one of its own sessions.
    for (id, on) in [(1, None), (1, Some("OLD")), (1, Some("S"))]
        .into_iter()
        .chain([(2, None), (2, Some("OLD")), (2, Some(ROOT))])
    {
        for body in [
            json!({"result": {"cookies": "secret"}}),
            json!({"error": {"code": -32000, "message": "secret"}}),
        ] {
            // An error without a session is the browser's word on that ID.
            if on.is_none() && body.get("error").is_some() {
                continue;
            }
            let mut answer = body;
            answer["id"] = json!(id);
            if let Some(on) = on {
                answer["sessionId"] = json!(on);
            }
            tell(&mut s, answer.clone());
            assert!(received(&mut s).is_empty(), "{answer}");
        }
    }
    // The real ones still arrive.
    tell(&mut s, json!({"id": 1, "result": {}, "sessionId": ROOT}));
    tell(&mut s, json!({"id": 2, "result": {}, "sessionId": "S"}));
    assert_eq!(
        received(&mut s),
        [
            json!({"id": 1, "result": {}}),
            json!({"id": 2, "result": {}, "sessionId": "S"})
        ]
    );
}

#[test]
fn an_error_without_a_session_answers_the_request_with_its_id() {
    let mut s = session();
    attach_page(&mut s);
    ask(&mut s, json!({"id": 1, "method": "Browser.getVersion"}));
    ask(
        &mut s,
        json!({"id": 2, "method": "Runtime.evaluate", "sessionId": "S"}),
    );
    let failed = |id: u64| json!({"id": id, "error": {"code": -32600, "message": "bad"}});
    let lookups = sent(&mut s);
    // The browser does not have the second one yet, and never got a third.
    for id in [2, 3] {
        tell(&mut s, failed(id));
        assert!(received(&mut s).is_empty(), "{id}");
    }
    answer_lookups(&mut s, &lookups);
    tell(&mut s, failed(1));
    tell(&mut s, failed(2));
    // The client looks for it on the session of the request.
    let mut second = failed(2);
    second["sessionId"] = json!("S");
    assert_eq!(received(&mut s), [failed(1), second]);
    assert!(s.in_flight.is_empty());
}

#[test]
fn a_page_that_turns_internal_leaves_no_request_without_an_answer() {
    let mut s = session();
    attach_page(&mut s);
    let on_page =
        |id: u64| json!({"id": id, "method": "Runtime.evaluate", "params": {}, "sessionId": "S"});
    ask(&mut s, on_page(1));
    let lookups = sent(&mut s);
    answer_lookups(&mut s, &lookups);
    ask(&mut s, on_page(2));
    s.output.client.clear();
    // The filter hides that the page changed, and that its session ended.
    let mut internal = info("P");
    internal["url"] = json!("chrome://version/");
    tell(
        &mut s,
        json!({"method": "Target.targetInfoChanged", "sessionId": ROOT,
               "params": {"targetInfo": internal}}),
    );
    assert!(
        sent(&mut s)
            .iter()
            .any(|m| m["method"] == "Target.detachFromTarget")
    );
    tell(
        &mut s,
        json!({"method": "Target.detachedFromTarget", "sessionId": ROOT,
               "params": {"sessionId": "S", "targetId": "P"}}),
    );
    ask(&mut s, on_page(3));
    let mut answers = received(&mut s);
    answers.sort_by_key(|answer| answer["id"].as_u64());
    let expected = [1, 2, 3].map(|id| {
        json!({"id": id, "sessionId": "S", "error": {"code": -32000, "message": SESSION_DENIED}})
    });
    assert_eq!(answers, expected);
    assert!(s.in_flight.is_empty());
    assert_eq!((s.waiting(), s.waiting_memory()), (0, 0));
}

#[test]
fn the_id_of_a_request_whose_page_closed_can_be_used_again() {
    let mut s = session();
    attach_page(&mut s);
    ask(
        &mut s,
        json!({"id": 1, "method": "Runtime.evaluate", "sessionId": "S"}),
    );
    let lookups = sent(&mut s);
    let closed = json!({"method": "Target.detachedFromTarget",
                        "params": {"sessionId": "S", "targetId": "P"}});
    let mut on_root = closed.clone();
    on_root["sessionId"] = json!(ROOT);
    tell(&mut s, on_root);
    ask(&mut s, json!({"id": 1, "method": "Browser.getVersion"}));
    answer_lookups(&mut s, &lookups);
    tell(&mut s, json!({"id": 1, "result": {}, "sessionId": ROOT}));
    // The client knows that the page closed, so the first request needs no answer.
    assert_eq!(received(&mut s), [closed, json!({"id": 1, "result": {}})]);
    assert_eq!((s.waiting(), s.waiting_memory()), (0, 0));
}

#[test]
fn a_message_that_would_take_too_much_memory_is_not_read() {
    let parts = |count: usize| format!("[{}0]", r#"{"":0},"#.repeat(count));
    // Text alone counts once.
    let text = format!("\"{}\"", "[{,".repeat(1000));
    assert_eq!(measure(&text), (0, text.len() + 32));
    assert!(measure(&parts(1000)).1 > 600 * 1000);

    let mut s = session();
    let many = parts(MAX_REQUEST_MEMORY / 600);
    let request = |params: &str| {
        format!(r#"{{"params":{params},"id":7,"method":"Runtime.evaluate","other":1}}"#)
    };
    s.client_message(&request(&many), Instant::now());
    assert!(sent(&mut s).is_empty());
    let refused = received(&mut s).remove(0);
    assert_eq!(refused["id"], 7);
    assert_eq!(refused["error"]["message"], TOO_COMPLEX);
    assert_eq!(s.output.refused, ["Runtime.evaluate"]);
    // The ID is free, and the same as a string is no more than its text.
    s.client_message(&request(&json!(many).to_string()), Instant::now());
    assert_eq!(sent(&mut s)[0]["id"], 7);
}

#[test]
fn waiting_requests_count_with_the_memory_they_take() {
    let mut s = session();
    attach_page(&mut s);
    let params = vec![json!({"": 0}); 1000];
    let request = json!({"id": 1, "method": "Runtime.evaluate", "sessionId": "S",
                         "params": {"arguments": params}});
    ask(&mut s, request);
    let lookups = sent(&mut s);
    assert!(s.waiting_memory() > 600 * 1000, "{}", s.waiting_memory());
    answer_lookups(&mut s, &lookups);
    assert_eq!((sent(&mut s).len(), s.waiting_memory()), (1, 0));
}

#[test]
fn a_browser_context_ends_with_the_session_of_its_client() {
    let mut s = session();
    for (id, params) in [
        json!({"id": 1}),
        json!({"id": 1, "params": {}}),
        json!({"id": 1, "params": {"disposeOnDetach": false, "proxyServer": "p"}}),
    ]
    .into_iter()
    .enumerate()
    {
        let mut request = params;
        request["id"] = json!(id + 1);
        request["method"] = json!("Target.createBrowserContext");
        ask(&mut s, request);
        let forwarded = sent(&mut s).remove(0);
        assert_eq!(forwarded["params"]["disposeOnDetach"], true, "{forwarded}");
        assert_eq!(forwarded["sessionId"], ROOT);
    }
}

#[test]
fn a_refusal_is_small_whatever_was_sent() {
    let long = "x".repeat(900 * 1024);
    let mut s = session();
    attach_page(&mut s);
    for request in [
        json!({"id": 1, "method": "Browser.getVersion", "sessionId": long}),
        json!({"id": 1, "method": "Browser.getVersion", "sessionId": [long]}),
        json!({"id": long, "method": "Browser.getVersion"}),
        json!({"id": 1, "method": format!("Extensions.{long}")}),
        json!({"id": 1, "method": "Page.navigate", "params": {format!("{long}Url"): "x:y"}}),
        json!({"id": 1, "method": {"a": long}}),
    ] {
        ask(&mut s, request);
        let answers = std::mem::take(&mut s.output.client);
        assert_eq!(answers.len(), 1);
        assert!(answers[0].len() < 1024, "{} bytes", answers[0].len());
        assert!(read_json(&answers[0]).unwrap()["error"].is_object());
    }
    // A session the client knows is named, and any other answered as the browser would.
    let refused = |s: &mut ClientSession, on: &str| {
        ask(
            s,
            json!({"id": 1, "method": "Extensions.getExtensions", "sessionId": on}),
        );
        received(s).remove(0)
    };
    let known = refused(&mut s, "S");
    assert_eq!(
        (&known["sessionId"], &known["error"]["code"]),
        (&json!("S"), &json!(-32000))
    );
    let unknown = refused(&mut s, "GONE");
    assert_eq!(unknown.get("sessionId"), None);
    assert_eq!(unknown["error"]["code"], SESSION_NOT_FOUND);
}

#[test]
fn a_suspended_browser_takes_no_requests() {
    let mut s = session();
    attach_page(&mut s);
    ask(
        &mut s,
        json!({"id": 1, "method": "Runtime.evaluate", "sessionId": "S"}),
    );
    let lookups = sent(&mut s);
    s.suspended = true;
    answer_lookups(&mut s, &lookups);
    ask(&mut s, json!({"id": 2, "method": "Browser.getVersion"}));
    assert!(sent(&mut s).is_empty());
    let answers = received(&mut s);
    assert_eq!(answers.len(), 2);
    assert!(answers.iter().all(|a| a["error"]["message"] == SUSPENDED));
    s.suspended = false;
    ask(&mut s, json!({"id": 3, "method": "Browser.getVersion"}));
    assert_eq!(sent(&mut s).len(), 1);
}

#[test]
fn only_a_method_name_is_logged() {
    let mut s = session();
    for (method, logged) in [
        (json!("Extensions.loadUnpacked"), "Extensions.loadUnpacked"),
        (json!("Extensions.x cookie=secret"), "<unknown>"),
        (json!("Extensions.\n"), "<unknown>"),
        (
            json!(format!("Extensions.{}", "a".repeat(100))),
            "<unknown>",
        ),
        (json!({"secret": 1}), "<unknown>"),
    ] {
        ask(&mut s, json!({"id": 1, "method": method}));
        assert_eq!(std::mem::take(&mut s.output.refused), [logged]);
    }
}

#[test]
fn half_a_surrogate_pair_does_not_hide_a_message() {
    for (raw, text) in [
        (r#""a\ud800b""#, "a\u{fffd}b"),
        (r#""\udc00\ud83d\ude00\ud83d""#, "\u{fffd}\u{1f600}\u{fffd}"),
        (r#""\\ud800\ud800""#, "\\ud800\u{fffd}"),
        (r#""\ud800\ud800\udc00""#, "\u{fffd}\u{10000}"),
    ] {
        assert_eq!(read_json(raw), Some(json!(text)), "{raw}");
    }
    assert_eq!(read_json(r#"{"a":"\ud800""#), None);
    assert_eq!(read_json("{} {}"), None);
    // The filter sees the text the browser gets.
    let mut s = session();
    s.client_message(
        r#"{"id":1,"method":"Input.insertText","params":{"text":"chrome\ud800://settings"}}"#,
        Instant::now(),
    );
    let forwarded = sent(&mut s);
    assert_eq!(
        forwarded[0]["params"]["text"],
        json!("chrome\u{fffd}://settings")
    );
    // As a URL it does not parse.
    s.client_message(
        r#"{"id":2,"method":"Page.navigate","params":{"url":"chrome\ud800://settings"}}"#,
        Instant::now(),
    );
    assert!(sent(&mut s).is_empty());
}

#[test]
fn deep_messages_are_read_up_to_a_limit() {
    let nested = |depth: usize| format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
    // Deeper than what serde_json reads by itself, and what Chromium writes.
    assert!(read_json(&nested(300)).is_some());
    assert!(read_json(&nested(MAX_DEPTH)).is_some());
    assert!(read_json(&nested(MAX_DEPTH + 1)).is_none());
    assert_eq!(measure(r#"{"a":"[[[[\"[["}"#).0, 1);
}

/// A small random generator: the runs are the same every time.
struct Random(u64);

impl Random {
    fn next(&mut self, below: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % below as u64).unwrap()
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.next(items.len())]
    }
}

/// Random requests against a browser that answers in a random order and changes its targets: no
/// command of a refused kind and no command on a hostile target or a foreign session reaches the
/// browser, and nothing about them or about the client's own session reaches the client.
#[test]
fn random_traffic_keeps_the_filters_promises() {
    const TARGETS: &[&str] = &["P", "Q", "W", "U", "D", "B"];
    const HOSTILE: &[&str] = &["W", "U", "D", "B"];
    const METHODS: &[&str] = &[
        "Runtime.evaluate",
        "Page.navigate",
        "Target.getTargets",
        "Target.getTargetInfo",
        "Target.attachToTarget",
        "Target.setAutoAttach",
        "Target.closeTarget",
        "Target.detachFromTarget",
        "Target.attachToBrowserTarget",
        "Target.sendMessageToTarget",
        "Target.exposeDevToolsProtocol",
        "Extensions.loadUnpacked",
    ];
    let mut forwarded_urls = 0;
    for seed in 1..=300u64 {
        let mut random = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut s = session();
        // The browser: the target of every session it opened, and what it has to answer.
        let mut opened: HashMap<String, String> = HashMap::new();
        let mut pending: Vec<Value> = Vec::new();
        for step in 0..120u64 {
            match random.next(4) {
                0 | 1 => {
                    let mut request = json!({"id": step + 1, "method": random.pick(METHODS)});
                    let mut params = Map::new();
                    if random.next(2) == 0 {
                        params.insert("targetId".into(), json!(random.pick(TARGETS)));
                    }
                    if random.next(4) != 0 {
                        params.insert("flatten".into(), json!(true));
                    }
                    if random.next(8) == 0 {
                        let url = format!("chrome-extension://{EXTENSION}/");
                        params.insert("url".into(), json!(url));
                    } else if random.next(2) == 0 {
                        let url = [
                            *random.pick(&["", "", " ", "\t", "view-source:"]),
                            *random.pick(&["https", "about", "chrome", "Chr\nome", "edge", "x"]),
                            *random.pick(&[":", ":/", "://", ":@", ":\\", ":1", ""]),
                            *random.pick(&["blank", "extensions", "\u{ff45}xtensions", "rp.test"]),
                        ];
                        params.insert("url".into(), json!(url.concat()));
                    }
                    request["params"] = Value::Object(params);
                    if random.next(2) == 0 {
                        let mut known: Vec<String> = opened.keys().cloned().collect();
                        known.sort();
                        known.extend(["OTHER".to_string(), ROOT.to_string()]);
                        request["sessionId"] = json!(random.pick(&known));
                    }
                    ask(&mut s, request);
                }
                2 if !pending.is_empty() => {
                    // The answers of one browser come in order for lookups, and at any time for
                    // the rest: take any.
                    let command = pending.remove(random.next(pending.len()));
                    let target = command["params"]["targetId"].as_str().unwrap_or("B");
                    let mut answer = json!({"id": command["id"], "sessionId": command["sessionId"],
                                            "result": {}});
                    match command["method"].as_str().unwrap() {
                        "Target.getTargetInfo" => {
                            answer["result"] = json!({"targetInfo": info(target)});
                        }
                        "Target.getTargets" => {
                            let all: Vec<Value> = TARGETS.iter().map(|t| info(t)).collect();
                            answer["result"] = json!({"targetInfos": all});
                        }
                        "Target.attachToTarget" => {
                            let new = format!("S{seed}-{step}");
                            opened.insert(new.clone(), target.to_string());
                            answer["result"] = json!({"sessionId": new});
                        }
                        _ => {}
                    }
                    tell(&mut s, answer);
                }
                _ => {
                    // An auto-attach to anything, or an event of any session.
                    let target = *random.pick(TARGETS);
                    let new = format!("A{seed}-{step}");
                    opened.insert(new.clone(), target.to_string());
                    let on = *random.pick(&[ROOT, "OTHER"]);
                    tell(
                        &mut s,
                        json!({"method": "Target.attachedToTarget", "sessionId": on, "params": {
                            "sessionId": new, "targetInfo": info(target),
                            "waitingForDebugger": random.next(2) == 0}}),
                    );
                    tell(
                        &mut s,
                        json!({"method": "Runtime.consoleAPICalled", "sessionId": new,
                               "params": {"from": target}}),
                    );
                }
            }
            for command in sent(&mut s) {
                let own = command["id"].as_u64().unwrap() >= AGENT_ID_LIMIT;
                let method = command["method"].as_str().unwrap();
                let on = command["sessionId"]
                    .as_str()
                    .expect("never on the real root");
                assert!(!command.to_string().contains(EXTENSION), "{command}");
                if own {
                    assert!(
                        [
                            "Target.getTargetInfo",
                            "Target.detachFromTarget",
                            "Runtime.runIfWaitingForDebugger"
                        ]
                        .contains(&method),
                        "{command}"
                    );
                } else {
                    for refused in [
                        "Extensions.",
                        "attachToBrowserTarget",
                        "sendMessageToTarget",
                        "exposeDevToolsProtocol",
                    ] {
                        assert!(!method.contains(refused), "{command}");
                    }
                    if let Some(url) = command["params"]["url"].as_str() {
                        let url = url.trim().trim_start_matches("view-source:");
                        let url = Url::parse(url).expect("a URL the browser can parse");
                        assert!(
                            url.scheme() == "https" || url.as_str() == "about:blank",
                            "{command}"
                        );
                        forwarded_urls += 1;
                    }
                    if let Some(target) = command["params"]["targetId"].as_str() {
                        assert!(!HOSTILE.contains(&target), "{command}");
                    }
                    if on != ROOT {
                        let target = &opened[on];
                        assert!(!HOSTILE.contains(&target.as_str()), "{command}");
                    }
                }
                pending.push(command);
            }
            for message in received(&mut s) {
                let text = message.to_string();
                assert!(!text.contains(EXTENSION), "{text}");
                // A refusal repeats what the client itself sent.
                assert!(
                    message["sessionId"] != ROOT || message["error"].is_object(),
                    "{text}"
                );
                if message.get("method").is_some() {
                    assert!(
                        HOSTILE.iter().all(|h| message["params"]["from"] != *h
                            && message["params"]["targetInfo"]["targetId"] != *h),
                        "{text}"
                    );
                }
                let infos = message["result"]["targetInfos"].as_array();
                for info in infos.into_iter().flatten() {
                    assert!(!HOSTILE.contains(&info["targetId"].as_str().unwrap()));
                }
                // Of the browser itself, its ID and type at most.
                if message["result"]["targetInfo"]["type"] == "browser" {
                    assert_eq!(message["result"]["targetInfo"]["url"], "");
                }
            }
        }
    }
    assert!(forwarded_urls > 100, "{forwarded_urls}");
}
