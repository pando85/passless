//! Requests as clients of the MCP revision without sessions, 2026-07-28, send them.

use serde_json::{Value, json};

pub const VERSION: &str = "2026-07-28";
pub const OPEN: &str = "passless_open_browser";

pub fn request(method: &str, mut params: Value) -> Value {
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": VERSION,
        "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "1" },
        "io.modelcontextprotocol/clientCapabilities": {},
    });
    json!({ "jsonrpc": "2.0", "id": 7, "method": method, "params": params })
}

pub fn call(tool: &str, arguments: Value) -> Value {
    request(
        "tools/call",
        json!({ "name": tool, "arguments": arguments }),
    )
}

/// The headers that go with `message`.
pub fn headers(message: &Value) -> Vec<String> {
    let mut headers = vec![
        format!("MCP-Protocol-Version: {VERSION}"),
        format!("Mcp-Method: {}", message["method"].as_str().unwrap()),
    ];
    let tool = message["params"]["name"].as_str();
    headers.extend(tool.map(|tool| format!("Mcp-Name: {tool}")));
    headers
}

/// The text of a tool's result, and whether it is an error.
pub fn told(answer: &Value) -> (String, bool) {
    let result = &answer["result"];
    assert_eq!(answer["id"], 7, "{answer}");
    assert_eq!(result["resultType"], "complete", "{answer}");
    let server = &result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"];
    assert_eq!(server, "passless-raa");
    // Nothing is added to what the tool says.
    assert_eq!(result["content"].as_array().unwrap().len(), 1, "{answer}");
    let text = result["content"][0]["text"].as_str().unwrap().to_string();
    (text, result["isError"].as_bool().unwrap_or(false))
}
