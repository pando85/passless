//! Tool allowlists (ADR 0015 "MCP gateway"), one per browser MCP server: `tools/list` responses
//! are filtered and `tools/call` for any other tool is answered by the gateway without reaching
//! the wrapper. A few allowed tools also have arguments the gateway refuses (and removes from the
//! advertised schema), where that one argument would undo the reason the tool is safe, and URL
//! arguments it checks (see [`crate::navigation`]).

use crate::navigation::{AllowPrivate, UrlRefusal, check_name, check_url};
use crate::share::Full;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The browser MCP server a session runs: `passless agent mcp <server>`.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    clap::ValueEnum,
)]
#[serde(rename_all = "kebab-case")]
pub enum McpServer {
    /// Playwright MCP (`@playwright/mcp`).
    #[default]
    Playwright,
    /// chrome-devtools-mcp.
    ChromeDevtools,
}

impl McpServer {
    pub const ALL: [McpServer; 2] = [McpServer::Playwright, McpServer::ChromeDevtools];

    /// The `passless agent mcp` subcommand, also the name used in configuration.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Playwright => "playwright",
            Self::ChromeDevtools => "chrome-devtools",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|server| server.as_str() == name)
    }

    /// The tools allowed when the configuration names none.
    pub fn default_tools(self) -> &'static [&'static str] {
        match self {
            Self::Playwright => PLAYWRIGHT_TOOLS,
            Self::ChromeDevtools => CHROME_DEVTOOLS_TOOLS,
        }
    }

    /// Whether a call of `tool` changes nothing in the browser, so that it can be repeated.
    pub fn is_read_only(self, tool: &str) -> bool {
        let tools: &[&str] = match self {
            Self::Playwright => &[
                "browser_snapshot",
                "browser_take_screenshot",
                "browser_wait_for",
                "passless_list_accounts",
                "passless_list_sites",
                "passless_scrape",
            ],
            Self::ChromeDevtools => &[
                "list_pages",
                "passless_list_sites",
                "take_screenshot",
                "take_snapshot",
                "wait_for",
            ],
        };
        tools.contains(&tool)
    }

    /// Whether `tool` answers in JSON, without text of a page. Its result stays as it is.
    pub fn answers_in_json(self, tool: &str) -> bool {
        match self {
            Self::Playwright => matches!(
                tool,
                "passless_list_accounts"
                    | "passless_list_sites"
                    | "passless_request_access"
                    | "passless_sign_in"
            ),
            Self::ChromeDevtools => matches!(tool, "passless_list_sites" | "passless_sign_in"),
        }
    }

    /// Arguments refused on allowed tools: `(tool, argument)`.
    pub fn denied_arguments(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Playwright => PLAYWRIGHT_DENIED_ARGUMENTS,
            Self::ChromeDevtools => CHROME_DEVTOOLS_DENIED_ARGUMENTS,
        }
    }

    /// Arguments that name a page to open: `(tool, argument)`.
    pub fn url_arguments(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Playwright => PLAYWRIGHT_URL_ARGUMENTS,
            Self::ChromeDevtools => CHROME_DEVTOOLS_URL_ARGUMENTS,
        }
    }
}

impl fmt::Display for McpServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Default Playwright MCP allowlist: tools that neither run arbitrary code nor expose raw CDP,
/// plus the Passless access tool and the signed-in scrape (listed only when configured) and the list
/// of the sites where the profile may sign in, and the sign-in itself.
pub const PLAYWRIGHT_TOOLS: &[&str] = &[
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
    "passless_list_sites",
    "passless_request_access",
    "passless_scrape",
    "passless_sign_in",
];

/// The tools that a wrapper has with `--with-site-tools`.
const SITE_TOOLS: &[&str] = &["passless_list_sites", "passless_sign_in"];

/// Default chrome-devtools-mcp allowlist (tool names of chrome-devtools-mcp 1.12): navigation,
/// page management, snapshots, input, waiting and screenshots; and the list of the sites where the
/// profile may sign in, and the sign-in itself.
///
/// Left out: script evaluation (`evaluate_script`); network and console inspection, which shows
/// request headers, cookies and page data (`list_network_requests`, `get_network_request`,
/// `list_console_messages`, `get_console_message`); file upload from the gateway host
/// (`upload_file`); performance traces, heap snapshots, screencasts and Lighthouse audits (page
/// internals, files written on the gateway host); CSS inspection; and `emulate` (it sets arbitrary
/// request headers).
pub const CHROME_DEVTOOLS_TOOLS: &[&str] = &[
    "list_pages",
    "new_page",
    "select_page",
    "close_page",
    "navigate_page",
    "wait_for",
    "take_snapshot",
    "take_screenshot",
    "click",
    "hover",
    "drag",
    "fill",
    "fill_form",
    "type_text",
    "press_key",
    "handle_dialog",
    "resize_page",
    "passless_list_sites",
    "passless_sign_in",
];

/// chrome-devtools-mcp arguments refused even on allowed tools: `navigate_page.initScript` runs a
/// script in every new document (script evaluation by another name), and `filePath` writes the
/// snapshot or screenshot to a file on the gateway host instead of returning it.
pub const CHROME_DEVTOOLS_DENIED_ARGUMENTS: &[(&str, &str)] = &[
    ("navigate_page", "initScript"),
    ("take_snapshot", "filePath"),
    ("take_screenshot", "filePath"),
];

/// Playwright MCP arguments that name a file on the gateway host (Playwright MCP 0.0.7x): written
/// to (`filename` of a screenshot, snapshot, PDF, trace or listing, instead of returning it) or
/// read from (`paths` of an upload or a drop, `filename` of code or storage state to load).
/// Refused on every tool, so that they stay refused when an operator allows the tool; only the
/// screenshot and snapshot tools are in the default list.
pub const PLAYWRIGHT_DENIED_ARGUMENTS: &[(&str, &str)] = &[
    ("browser_take_screenshot", "filename"),
    ("browser_snapshot", "filename"),
    ("browser_console_messages", "filename"),
    ("browser_network_requests", "filename"),
    ("browser_network_request", "filename"),
    ("browser_evaluate", "filename"),
    ("browser_find", "filename"),
    ("browser_pdf_save", "filename"),
    ("browser_start_video", "filename"),
    ("browser_storage_state", "filename"),
    ("browser_set_storage_state", "filename"),
    ("browser_run_code_unsafe", "filename"),
    ("browser_file_upload", "paths"),
    ("browser_drop", "paths"),
    ("browser_route", "bodyFile"),
];

/// Playwright MCP arguments that open a URL (`browser_tabs` with `action: "new"`). `passless_sign_in` opens
/// `https://<site>/` without a `url`; a host alone is checked like that URL.
pub const PLAYWRIGHT_URL_ARGUMENTS: &[(&str, &str)] = &[
    ("browser_navigate", "url"),
    ("browser_tabs", "url"),
    ("passless_scrape", "url"),
    ("passless_sign_in", "site"),
    ("passless_sign_in", "url"),
];

/// chrome-devtools-mcp arguments that open a URL (`navigate_page` with `type: "url"`).
pub const CHROME_DEVTOOLS_URL_ARGUMENTS: &[(&str, &str)] = &[
    ("navigate_page", "url"),
    ("new_page", "url"),
    ("passless_sign_in", "site"),
    ("passless_sign_in", "url"),
];

/// JSON-RPC "invalid params", which MCP uses for an unknown tool.
pub const REFUSED_CODE: i64 = -32602;
/// Longest tool name echoed in an error or the audit log.
const MAX_ECHOED_NAME: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowlist {
    tools: BTreeSet<String>,
    /// Tool name to the arguments refused on it.
    denied_arguments: BTreeMap<String, BTreeSet<String>>,
    /// Tool name to its arguments that must be an allowed navigation URL.
    url_arguments: BTreeMap<String, BTreeSet<String>>,
    /// The private sites those URLs may name.
    allow_private: AllowPrivate,
}

impl Default for Allowlist {
    /// The Playwright default.
    fn default() -> Self {
        Self::for_server(McpServer::Playwright, None)
    }
}

/// Why a `tools/call` was not forwarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The requested tool name, shortened, if one was given.
    pub tool: Option<String>,
    pub message: String,
    /// The audited outcome: `refused` (tool or argument), `url_refused` or `lookup_limit`.
    pub outcome: &'static str,
}

impl Allowlist {
    /// Exactly these tools, with no argument restrictions.
    pub fn new(tools: impl IntoIterator<Item = String>) -> Self {
        Self {
            tools: tools.into_iter().collect(),
            denied_arguments: BTreeMap::new(),
            url_arguments: BTreeMap::new(),
            allow_private: AllowPrivate::default(),
        }
    }

    /// The allowlist of `server`: `tools` when given (replacing the default list), else the
    /// server's default. The server's argument restrictions apply either way.
    pub fn for_server(server: McpServer, tools: Option<Vec<String>>) -> Self {
        let tools = match tools {
            Some(tools) => tools,
            None => server
                .default_tools()
                .iter()
                .map(|tool| tool.to_string())
                .collect(),
        };
        let mut list = Self::new(tools);
        for (tool, argument) in server.denied_arguments() {
            list.denied_arguments
                .entry(tool.to_string())
                .or_default()
                .insert(argument.to_string());
        }
        for (tool, argument) in server.url_arguments() {
            list.url_arguments
                .entry(tool.to_string())
                .or_default()
                .insert(argument.to_string());
        }
        list
    }

    /// `--allow-tool` replaces the default Playwright list; no flag keeps it.
    pub fn from_flags(tools: Vec<String>) -> Self {
        Self::for_server(McpServer::Playwright, (!tools.is_empty()).then_some(tools))
    }

    pub fn allows(&self, tool: &str) -> bool {
        self.tools.contains(tool)
    }

    /// Whether it allows a tool that the wrapper has only with `--with-site-tools`.
    pub fn has_site_tools(&self) -> bool {
        SITE_TOOLS.iter().any(|tool| self.allows(tool))
    }

    pub fn tools(&self) -> impl Iterator<Item = &str> {
        self.tools.iter().map(String::as_str)
    }

    fn denied(&self, tool: &str) -> Option<&BTreeSet<String>> {
        self.denied_arguments.get(tool)
    }

    /// [`Self::check_call`], then the addresses that the host names in its URL arguments resolve to. Each
    /// question to the resolver takes a `place`.
    pub async fn check_call_resolved<P: Send + 'static>(
        &self,
        params: Option<&Value>,
        place: impl Fn() -> Result<P, Full>,
    ) -> Result<String, Refusal> {
        let tool = self.check_call(params)?;
        let arguments = params
            .and_then(|params| params.get("arguments"))
            .and_then(Value::as_object);
        for argument in self.url_arguments.get(&tool).into_iter().flatten() {
            let Some(url) = arguments
                .and_then(|arguments| arguments.get(argument))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let refused = |refusal| url_refusal(&tool, argument, refusal);
            for name in check_url(url, &self.allow_private).map_err(refused)? {
                check_name(&name, &self.allow_private, &place)
                    .await
                    .map_err(refused)?;
            }
        }
        Ok(tool)
    }

    /// Check the parameters of a `tools/call` request: an allowed tool, none of its refused
    /// arguments, and an allowed URL in each of its URL arguments.
    pub fn check_call(&self, params: Option<&Value>) -> Result<String, Refusal> {
        match params.and_then(|params| params.get("name")) {
            Some(Value::String(name)) if self.allows(name) => {
                let arguments = params
                    .and_then(|params| params.get("arguments"))
                    .and_then(Value::as_object);
                let denied = self
                    .denied(name)
                    .and_then(|denied| arguments?.keys().find(|key| denied.contains(key.as_str())));
                if let Some(argument) = denied {
                    return Err(Refusal {
                        tool: Some(shorten(name)),
                        message: format!(
                            "Argument '{}' of tool '{}' is not available through this gateway",
                            shorten(argument),
                            shorten(name)
                        ),
                        outcome: "refused",
                    });
                }
                let urls = self.url_arguments.get(name.as_str());
                for (argument, value) in arguments
                    .into_iter()
                    .flatten()
                    .filter(|(key, _)| urls.is_some_and(|urls| urls.contains(key.as_str())))
                {
                    let checked = match value {
                        Value::String(url) => check_url(url, &self.allow_private).map(|_| ()),
                        _ => Err(UrlRefusal::NotAString),
                    };
                    if let Err(refusal) = checked {
                        return Err(url_refusal(name, argument, refusal));
                    }
                }
                Ok(name.clone())
            }
            Some(Value::String(name)) => {
                let shown = shorten(name);
                Err(Refusal {
                    message: format!("Tool '{shown}' is not available through this gateway"),
                    tool: Some(shown),
                    outcome: "refused",
                })
            }
            _ => Err(Refusal {
                tool: None,
                message: "tools/call requires a tool name".to_string(),
                outcome: "refused",
            }),
        }
    }

    /// Remove tools that are not allowed from a `tools/list` response, in place, and refused
    /// arguments from the input schemas of the others. Anything that is not a successful
    /// `tools/list` result is left unchanged. Returns how many tools were removed.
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
        let removed = before - tools.len();
        for tool in tools.iter_mut() {
            let Some(denied) = tool
                .get("name")
                .and_then(Value::as_str)
                .and_then(|name| self.denied(name))
                .cloned()
            else {
                continue;
            };
            let Some(schema) = tool.get_mut("inputSchema").and_then(Value::as_object_mut) else {
                continue;
            };
            if let Some(properties) = schema.get_mut("properties").and_then(Value::as_object_mut) {
                properties.retain(|key, _| !denied.contains(key));
            }
            if let Some(required) = schema.get_mut("required").and_then(Value::as_array_mut) {
                required.retain(|key| key.as_str().is_none_or(|key| !denied.contains(key)));
            }
        }
        removed
    }
}

/// The allowlist of each server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowlists {
    lists: BTreeMap<McpServer, Allowlist>,
}

impl Default for Allowlists {
    fn default() -> Self {
        Self::new(BTreeMap::new())
    }
}

impl Allowlists {
    /// `overrides` replaces the default list of the servers it names.
    pub fn new(mut overrides: BTreeMap<McpServer, Vec<String>>) -> Self {
        let lists = McpServer::ALL
            .into_iter()
            .map(|server| {
                (
                    server,
                    Allowlist::for_server(server, overrides.remove(&server)),
                )
            })
            .collect();
        Self { lists }
    }

    /// Let the browser of every server open these private sites.
    pub fn allow_private(mut self, allow: AllowPrivate) -> Self {
        for list in self.lists.values_mut() {
            list.allow_private = allow.clone();
        }
        self
    }

    pub fn get(&self, server: McpServer) -> &Allowlist {
        self.lists
            .get(&server)
            .expect("every server has an allowlist")
    }
}

fn url_refusal(tool: &str, argument: &str, refusal: UrlRefusal) -> Refusal {
    Refusal {
        tool: Some(shorten(tool)),
        message: format!(
            "Argument '{argument}' of tool '{}' is refused by this gateway: {}",
            shorten(tool),
            refusal.reason()
        ),
        outcome: refusal.outcome(),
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

    #[test]
    fn read_only_tools_are_allowed_ones() {
        for server in McpServer::ALL {
            let tools = server.default_tools().iter();
            let read_only = tools.filter(|tool| server.is_read_only(tool)).count();
            assert_eq!(read_only, 5);
        }
        assert!(!McpServer::Playwright.is_read_only("browser_click"));
        assert!(!McpServer::Playwright.is_read_only("passless_sign_in"));
        assert!(!McpServer::ChromeDevtools.is_read_only("browser_snapshot"));
    }

    #[test]
    fn a_sign_in_opens_no_private_site() {
        for server in McpServer::ALL {
            let list = Allowlist::for_server(server, None);
            let check = |arguments: Value| {
                let params = json!({ "name": "passless_sign_in", "arguments": arguments });
                list.check_call(Some(&params))
                    .map_err(|refusal| refusal.outcome)
            };
            let allowed = Ok("passless_sign_in".to_string());
            assert_eq!(check(json!({ "site": "example.com" })), allowed);
            let url = "https://login.example.com/in";
            assert_eq!(check(json!({ "site": "example.com", "url": url })), allowed);
            for private in [
                "localhost",
                "127.0.0.1",
                "10.0.0.1",
                "0x7f.1",
                "169.254.169.254",
            ] {
                assert_eq!(
                    check(json!({ "site": private })),
                    Err("url_refused"),
                    "{private}"
                );
                let url = format!("https://{private}/");
                let both = json!({ "site": "example.com", "url": url });
                assert_eq!(check(both), Err("url_refused"), "{private}");
            }
        }
    }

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
        assert_eq!(list.tools().count(), PLAYWRIGHT_TOOLS.len());
        assert!(list.allows("browser_navigate"));
        assert!(list.allows("passless_request_access"));
        assert!(!list.allows("browser_evaluate"));
        assert!(!list.allows("browser_run_code"));
        assert!(!list.allows("browser_network_requests"));
    }

    #[test]
    fn chrome_devtools_default_excludes_scripts_network_and_files() {
        let list = Allowlist::for_server(McpServer::ChromeDevtools, None);
        assert_eq!(list.tools().count(), CHROME_DEVTOOLS_TOOLS.len());
        for allowed in [
            "navigate_page",
            "new_page",
            "list_pages",
            "take_snapshot",
            "take_screenshot",
            "click",
            "fill",
            "wait_for",
        ] {
            assert!(list.allows(allowed), "{allowed}");
        }
        for refused in [
            "evaluate_script",
            "list_network_requests",
            "get_network_request",
            "list_console_messages",
            "get_console_message",
            "upload_file",
            "performance_start_trace",
            "performance_stop_trace",
            "performance_analyze_insight",
            "take_heapsnapshot",
            "emulate",
            "lighthouse_audit",
            "screencast_start",
            "get_css_styles",
            // Playwright names mean nothing to chrome-devtools-mcp.
            "browser_navigate",
        ] {
            assert!(!list.allows(refused), "{refused}");
        }
        // Every denied argument belongs to an allowed tool.
        for (tool, _) in CHROME_DEVTOOLS_DENIED_ARGUMENTS {
            assert!(list.allows(tool), "{tool}");
        }
    }

    #[test]
    fn servers_parse_and_print() {
        for server in McpServer::ALL {
            assert_eq!(McpServer::parse(server.as_str()), Some(server));
            assert_eq!(server.to_string(), server.as_str());
            let json = serde_json::to_value(server).unwrap();
            assert_eq!(json, server.as_str());
        }
        assert_eq!(McpServer::parse("chrome_devtools"), None);
        assert_eq!(McpServer::default(), McpServer::Playwright);
    }

    #[test]
    fn flags_replace_the_default() {
        assert_eq!(Allowlist::from_flags(vec![]), Allowlist::default());
        let list = Allowlist::from_flags(vec!["browser_evaluate".into()]);
        assert!(list.allows("browser_evaluate"));
        assert!(!list.allows("browser_navigate"));
    }

    #[test]
    fn overrides_are_per_server_and_keep_argument_restrictions() {
        let lists = Allowlists::new(BTreeMap::from([(
            McpServer::ChromeDevtools,
            vec!["navigate_page".to_string()],
        )]));
        assert_eq!(lists.get(McpServer::Playwright), &Allowlist::default());
        let devtools = lists.get(McpServer::ChromeDevtools);
        assert_eq!(devtools.tools().collect::<Vec<_>>(), ["navigate_page"]);
        assert!(
            devtools
                .check_call(Some(&json!({ "name": "navigate_page",
                    "arguments": { "url": "https://x", "initScript": "alert(1)" } })))
                .is_err()
        );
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
    fn playwright_file_arguments_are_refused_and_hidden() {
        let list = Allowlist::default();
        // The default list's tools with a file argument.
        for (tool, argument) in [
            ("browser_take_screenshot", "filename"),
            ("browser_snapshot", "filename"),
        ] {
            assert!(list.allows(tool), "{tool}");
            let refusal = list
                .check_call(Some(
                    &json!({ "name": tool, "arguments": { argument: "x" } }),
                ))
                .unwrap_err();
            assert_eq!(refusal.outcome, "refused");
            assert!(refusal.message.contains(argument), "{}", refusal.message);
            assert!(
                list.check_call(Some(
                    &json!({ "name": tool, "arguments": { "type": "png" } })
                ))
                .is_ok()
            );
        }
        // An operator who allows a tool with a file argument still cannot use the argument.
        let list = Allowlist::for_server(
            McpServer::Playwright,
            Some(vec![
                "browser_file_upload".into(),
                "browser_pdf_save".into(),
            ]),
        );
        for (tool, argument) in [
            ("browser_file_upload", "paths"),
            ("browser_pdf_save", "filename"),
        ] {
            assert!(
                list.check_call(Some(
                    &json!({ "name": tool, "arguments": { argument: [] } })
                ))
                .is_err(),
                "{tool}"
            );
        }
        let mut response = json!({ "jsonrpc": "2.0", "id": 1, "result": { "tools": [
            { "name": "browser_file_upload", "inputSchema": { "type": "object",
                "properties": { "paths": {} } } },
            { "name": "browser_pdf_save", "inputSchema": { "type": "object",
                "properties": { "filename": {} } } },
        ]}});
        assert_eq!(list.filter_tools_list(&mut response), 0);
        for tool in response["result"]["tools"].as_array().unwrap() {
            assert_eq!(tool["inputSchema"]["properties"], json!({}), "{tool}");
        }
    }

    #[test]
    fn strips_refused_arguments_from_schemas() {
        let list = Allowlist::for_server(McpServer::ChromeDevtools, None);
        let mut response = json!({ "jsonrpc": "2.0", "id": 1, "result": { "tools": [
            { "name": "navigate_page", "inputSchema": { "type": "object",
                "properties": { "url": {}, "type": {}, "initScript": {} },
                "required": ["type", "initScript"] } },
            { "name": "take_screenshot", "inputSchema": { "properties": { "filePath": {} } } },
            { "name": "take_snapshot", "inputSchema": "odd" },
            { "name": "click", "inputSchema": { "properties": { "uid": {}, "filePath": {} } } },
            { "name": "evaluate_script", "inputSchema": {} },
        ]}});
        assert_eq!(list.filter_tools_list(&mut response), 1);
        let tools = &response["result"]["tools"];
        assert_eq!(
            tools[0]["inputSchema"],
            json!({ "type": "object", "properties": { "url": {}, "type": {} },
                "required": ["type"] })
        );
        assert_eq!(tools[1]["inputSchema"]["properties"], json!({}));
        assert_eq!(tools[2]["inputSchema"], "odd");
        // Restrictions are per tool.
        assert_eq!(
            tools[3]["inputSchema"]["properties"],
            json!({ "uid": {}, "filePath": {} })
        );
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

    #[test]
    fn refuses_denied_arguments() {
        let list = Allowlist::for_server(McpServer::ChromeDevtools, None);
        let call = |arguments: Value| {
            list.check_call(Some(
                &json!({ "name": "navigate_page", "arguments": arguments }),
            ))
        };
        assert_eq!(
            call(json!({ "type": "url", "url": "https://rp.example" })),
            Ok("navigate_page".to_string())
        );
        // Present at all, even null, is refused.
        for value in [json!("fetch('/x')"), Value::Null] {
            let refusal = call(json!({ "type": "url", "initScript": value })).unwrap_err();
            assert_eq!(refusal.tool.as_deref(), Some("navigate_page"));
            assert!(
                refusal.message.contains("'initScript'"),
                "{}",
                refusal.message
            );
        }
        // Not an object: nothing to refuse; the server validates its own arguments.
        assert!(call(json!("initScript")).is_ok());
        let refusal = list
            .check_call(Some(&json!({ "name": "take_screenshot",
                "arguments": { "filePath": "/etc/x" } })))
            .unwrap_err();
        assert!(refusal.message.contains("filePath"));
        assert!(
            list.check_call(Some(&json!({ "name": "click",
                "arguments": { "uid": "1_2", "filePath": "x" } })))
                .is_ok()
        );
    }

    #[test]
    fn checks_url_arguments() {
        for server in McpServer::ALL {
            let list = Allowlist::for_server(server, None);
            for (tool, argument) in server.url_arguments() {
                assert!(list.allows(tool), "{tool}");
                let call = |url: Value| {
                    list.check_call(Some(&json!({ "name": tool,
                        "arguments": { "type": "url", "action": "new", *argument: url } })))
                };
                assert_eq!(call(json!("https://rp-a.test/login")), Ok(tool.to_string()));
                for refused in [
                    json!("http://127.0.0.1:9222/json"),
                    json!("localhost:3000"),
                    json!("http://[::ffff:127.0.0.1]/"),
                    json!("file:///etc/passwd"),
                    json!("javascript:alert(1)"),
                    json!(["https://rp-a.test"]),
                    Value::Null,
                ] {
                    let refusal = call(refused.clone()).unwrap_err();
                    assert_eq!(refusal.tool.as_deref(), Some(*tool), "{refused}");
                    assert_eq!(refusal.outcome, "url_refused");
                    assert!(refusal.message.contains(argument), "{}", refusal.message);
                    // The URL is not echoed.
                    assert!(
                        !refusal.message.contains("127.0.0.1"),
                        "{}",
                        refusal.message
                    );
                }
            }
        }
        // Calls without the argument (browser_tabs list, navigate_page back) are not affected.
        let list = Allowlist::default();
        assert!(
            list.check_call(Some(&json!({ "name": "browser_tabs",
                "arguments": { "action": "list" } })))
                .is_ok()
        );
        // URL checks apply to the server's tools only: an allowlist override keeps them.
        let list =
            Allowlist::for_server(McpServer::Playwright, Some(vec!["browser_navigate".into()]));
        assert!(
            list.check_call(Some(&json!({ "name": "browser_navigate",
                "arguments": { "url": "http://localhost/" } })))
                .is_err()
        );
    }
}
