//! `raa-gateway`: an authenticated MCP Streamable HTTP endpoint for remote agents (ADR 0015).
//!
//! Each MCP session is one `passless agent mcp <server> --profile P` process (Playwright MCP or
//! chrome-devtools-mcp), bridged over stdio. Static bearer tokens, or access tokens of an OIDC
//! provider ([`oidc`]), select the profile and, optionally, the server; a per-server tool allowlist, an authentication back-off and an audit log apply to
//! every request.

pub mod allowlist;
pub mod audit;
pub mod audit_share;
pub mod backoff;
pub mod config;
pub mod connections;
pub mod daemon;
pub mod drain;
pub mod files;
pub mod handle;
mod logfile;
pub mod lookup;
pub mod metrics;
pub mod navigation;
pub mod oidc;
pub mod peer;
mod public_issuer;
pub mod ready;
pub mod refusals;
pub mod resource;
pub mod rules;
pub mod server;
pub mod session;
pub mod share;
pub mod snapshot;
pub mod starts;
pub mod temp_files;
pub mod tls;
pub mod token;
pub mod unlock;
