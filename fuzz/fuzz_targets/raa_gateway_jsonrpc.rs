#![no_main]

//! `raa-gateway`'s handling of what crosses it: the newline framing of a wrapper's JSON-RPC
//! output, and the per-server tool allowlist applied to `tools/list` results and `tools/call`
//! parameters (navigation URL checks included).

use libfuzzer_sys::fuzz_target;
use raa_gateway::allowlist::{Allowlist, McpServer};
use raa_gateway::navigation::{AllowPrivate, check_url};
use raa_gateway::server::{STRIPPED_CAPABILITIES, strip_client_capabilities};
use raa_gateway::session::{Frame, frames};
use serde_json::Value;

/// The framing the bridge must implement: newline-separated lines, a final line without a newline
/// included, lines over `max` bytes reported as oversize.
fn reference(data: &[u8], max: usize) -> Vec<Frame> {
    let mut segments: Vec<&[u8]> = data.split(|byte| *byte == b'\n').collect();
    if segments.last().is_some_and(|last| last.is_empty()) {
        segments.pop();
    }
    segments
        .into_iter()
        .map(|segment| {
            if segment.len() > max {
                Frame::Oversize
            } else {
                Frame::Line(segment.to_vec())
            }
        })
        .collect()
}

fn denied(server: McpServer, tool: &str) -> Vec<&'static str> {
    server
        .denied_arguments()
        .iter()
        .filter(|(name, _)| *name == tool)
        .map(|(_, argument)| *argument)
        .collect()
}

fn url_arguments(server: McpServer, tool: &str) -> Vec<&'static str> {
    server
        .url_arguments()
        .iter()
        .filter(|(name, _)| *name == tool)
        .map(|(_, argument)| *argument)
        .collect()
}

fn check_allowlist(server: McpServer, list: &Allowlist, message: &Value) {
    // tools/list filtering.
    let mut filtered = message.clone();
    let before = message
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .map(Vec::len);
    let removed = list.filter_tools_list(&mut filtered);
    match filtered.pointer("/result/tools").and_then(Value::as_array) {
        Some(tools) => {
            assert_eq!(before.unwrap() - tools.len(), removed);
            for tool in tools {
                let name = tool["name"].as_str().expect("only named tools remain");
                assert!(list.allows(name), "{name} is not allowed");
                for argument in denied(server, name) {
                    if let Some(properties) = tool
                        .pointer("/inputSchema/properties")
                        .and_then(Value::as_object)
                    {
                        assert!(!properties.contains_key(argument));
                    }
                    if let Some(required) = tool
                        .pointer("/inputSchema/required")
                        .and_then(Value::as_array)
                    {
                        assert!(!required.iter().any(|key| key == argument));
                    }
                }
            }
        }
        None => {
            assert_eq!(removed, 0);
            assert_eq!(&filtered, message, "anything else is left unchanged");
        }
    }

    // tools/call checking.
    for params in [message.get("params"), Some(message)] {
        match list.check_call(params) {
            Ok(name) => {
                assert!(list.allows(&name));
                assert_eq!(params.unwrap()["name"], name.as_str());
                if let Some(arguments) = params
                    .and_then(|params| params.get("arguments"))
                    .and_then(Value::as_object)
                {
                    for argument in denied(server, &name) {
                        assert!(!arguments.contains_key(argument));
                    }
                    for argument in url_arguments(server, &name) {
                        if let Some(url) = arguments.get(argument) {
                            let url = url.as_str().expect("a forwarded URL is a string");
                            assert!(check_url(url, &AllowPrivate::default()).is_ok());
                        }
                    }
                }
            }
            Err(refusal) => {
                assert!(!refusal.message.is_empty());
                if let Some(tool) = refusal.tool {
                    assert!(tool.chars().count() <= 64);
                }
            }
        }
    }
}

fuzz_target!(|input: &[u8]| {
    let [max, capacity, data @ ..] = input else {
        return;
    };
    let max = usize::from(*max);
    let capacity = 1 + usize::from(*capacity % 64);

    let framed = frames(data, max, capacity);
    assert_eq!(framed, reference(data, max));

    let lists = McpServer::ALL.map(|server| (server, Allowlist::for_server(server, None)));
    let mut messages: Vec<Value> = framed
        .iter()
        .filter_map(|frame| match frame {
            Frame::Line(line) => serde_json::from_slice(line).ok(),
            Frame::Oversize => None,
        })
        .collect();
    if let Ok(whole) = serde_json::from_slice(data) {
        messages.push(whole);
    }
    // Any text as a URL: the check never panics, and what it allows is an http(s) URL.
    if let Ok(text) = std::str::from_utf8(data)
        && check_url(text, &AllowPrivate::default()).is_ok()
    {
        let lower = text.trim_matches(|c: char| c <= ' ').to_ascii_lowercase();
        assert!(!lower.starts_with("file:") && !lower.starts_with("javascript:"));
    }
    for message in &messages {
        for (server, list) in &lists {
            check_allowlist(*server, list, message);
        }
        // initialize: the capabilities that reach back into the client are gone, nothing else.
        let mut stripped = message.clone();
        strip_client_capabilities(&mut stripped);
        match (
            message
                .pointer("/params/capabilities")
                .and_then(Value::as_object),
            stripped
                .pointer("/params/capabilities")
                .and_then(Value::as_object),
        ) {
            (Some(before), Some(after)) => {
                for name in STRIPPED_CAPABILITIES {
                    assert!(!after.contains_key(*name));
                }
                for (name, value) in before {
                    if !STRIPPED_CAPABILITIES.contains(&name.as_str()) {
                        assert_eq!(after.get(name), Some(value));
                    }
                }
            }
            _ => assert_eq!(&stripped, message),
        }
    }
});
