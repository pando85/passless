//! `raa-gateway`: an authenticated MCP Streamable HTTP endpoint for remote agents (ADR 0015).
//!
//! Each MCP session is one `passless agent mcp playwright --profile P` process, bridged over
//! stdio. Bearer tokens select the profile; a tool allowlist and an audit log apply to every
//! request.

pub mod allowlist;
pub mod audit;
pub mod server;
pub mod session;
pub mod token;
