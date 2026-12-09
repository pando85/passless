//! Tool allowlist (ADR 0015 "MCP gateway"): `tools/list` responses are filtered and `tools/call`
//! for any other tool is answered by the gateway without reaching the wrapper.

use std::collections::BTreeSet;

use serde_json::{Value, json};

/// Default allowlist: Playwright MCP tools that neither run arbitrary code nor expose raw CDP,
/// plus the Passless access tool.
pub const DEFAULT_TOOLS: &[&str] = &[
    "browser_navigate",
    "browser_navigate_back",
    "browser_snapshot",
    "browser_click",
    "browser_type",
    "browser_fill_form",
    "browser_press_key",
    "browser_select_option",
    "browser_hover",
    "browser_wait_for",
    "browser_tabs",
    "browser_take_screenshot",
    "browser_handle_dialog",
    "browser_close",
    "browser_resize",
    "passless_request_access",
];

/// JSON-RPC "invalid params", which MCP uses for an unknown tool.
pub const REFUSED_CODE: i64 = -32602;
/// Longest tool name echoed in an error or the audit log.
const MAX_ECHOED_NAME: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowlist {
    tools: BTreeSet<String>,
}

impl Default for Allowlist {
    fn default() -> Self {
        Self::new(DEFAULT_TOOLS.iter().map(|tool| tool.to_string()))
    }
}

/// Why a `tools/call` was not forwarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The requested tool name, shortened, if one was given.
    pub tool: Option<String>,
    pub message: String,
}

impl Allowlist {
    pub fn new(tools: impl IntoIterator<Item = String>) -> Self {
        Self {
            tools: tools.into_iter().collect(),
        }
    }

    /// `--allow-tool` replaces the default list; no flag keeps it.
    pub fn from_flags(tools: Vec<String>) -> Self {
        if tools.is_empty() {
            Self::default()
        } else {
            Self::new(tools)
        }
    }

    pub fn allows(&self, tool: &str) -> bool {
        self.tools.contains(tool)
    }

    pub fn tools(&self) -> impl Iterator<Item = &str> {
        self.tools.iter().map(String::as_str)
    }

    /// Check the parameters of a `tools/call` request.
    pub fn check_call(&self, params: Option<&Value>) -> Result<String, Refusal> {
        match params.and_then(|params| params.get("name")) {
            Some(Value::String(name)) if self.allows(name) => Ok(name.clone()),
            Some(Value::String(name)) => {
                let shown = shorten(name);
                Err(Refusal {
                    message: format!("Tool '{shown}' is not available through this gateway"),
                    tool: Some(shown),
                })
            }
            _ => Err(Refusal {
                tool: None,
                message: "tools/call requires a tool name".to_string(),
            }),
        }
    }

    /// Remove tools that are not allowed from a `tools/list` response, in place. Anything that is
    /// not a successful `tools/list` result is left unchanged. Returns how many tools were removed.
    pub fn filter_tools_list(&self, response: &mut Value) -> usize {
        let Some(tools) = response
            .get_mut("result")
            .and_then(|result| result.get_mut("tools"))
            .and_then(Value::as_array_mut)
        else {
            return 0;
        };
        let before = tools.len();
        tools.retain(|tool| {
            tool.get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| self.allows(name))
        });
        before - tools.len()
    }
}

/// A JSON-RPC error response.
pub fn error_response(id: &Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    })
}

pub fn shorten(name: &str) -> String {
    name.chars().take(MAX_ECHOED_NAME).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tools_list() -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "tools": [
                    { "name": "browser_navigate", "inputSchema": {} },
                    { "name": "browser_evaluate", "inputSchema": {} },
                    { "name": "browser_run_code", "inputSchema": {} },
                    { "name": "passless_request_access", "inputSchema": {} },
                    { "inputSchema": {} },
                    "junk",
                ],
                "nextCursor": "page-2",
            }
        })
    }

    #[test]
    fn default_list_excludes_code_execution() {
        let list = Allowlist::default();
        assert_eq!(list.tools().count(), DEFAULT_TOOLS.len());
        assert!(list.allows("browser_navigate"));
        assert!(list.allows("passless_request_access"));
        assert!(!list.allows("browser_evaluate"));
        assert!(!list.allows("browser_run_code"));
        assert!(!list.allows("browser_network_requests"));
    }

    #[test]
    fn flags_replace_the_default() {
        assert_eq!(Allowlist::from_flags(vec![]), Allowlist::default());
        let list = Allowlist::from_flags(vec!["browser_evaluate".into()]);
        assert!(list.allows("browser_evaluate"));
        assert!(!list.allows("browser_navigate"));
    }

    #[test]
    fn filters_tools_list_response() {
        let mut response = tools_list();
        assert_eq!(Allowlist::default().filter_tools_list(&mut response), 4);
        let names: Vec<_> = response["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["browser_navigate", "passless_request_access"]);
        // Everything else is untouched, including pagination.
        assert_eq!(response["result"]["nextCursor"], "page-2");
        assert_eq!(response["id"], 2);
    }

    #[test]
    fn leaves_other_responses_alone() {
        let list = Allowlist::default();
        let mut error = error_response(&json!(1), -32000, "boom");
        let before = error.clone();
        assert_eq!(list.filter_tools_list(&mut error), 0);
        assert_eq!(error, before);
        let mut odd = json!({ "jsonrpc": "2.0", "id": 1, "result": { "tools": "x" } });
        assert_eq!(list.filter_tools_list(&mut odd), 0);
    }

    #[test]
    fn refuses_calls_outside_the_list() {
        let list = Allowlist::default();
        assert_eq!(
            list.check_call(Some(&json!({ "name": "browser_click", "arguments": {} }))),
            Ok("browser_click".to_string())
        );
        let refusal = list
            .check_call(Some(
                &json!({ "name": "browser_evaluate", "arguments": {} }),
            ))
            .unwrap_err();
        assert_eq!(refusal.tool.as_deref(), Some("browser_evaluate"));
        assert!(refusal.message.contains("browser_evaluate"));

        let long = "x".repeat(1000);
        let refusal = list.check_call(Some(&json!({ "name": long }))).unwrap_err();
        assert_eq!(refusal.tool.unwrap().len(), MAX_ECHOED_NAME);

        for params in [None, Some(json!({})), Some(json!({ "name": 3 }))] {
            let refusal = list.check_call(params.as_ref()).unwrap_err();
            assert_eq!(refusal.tool, None);
        }
    }
}
