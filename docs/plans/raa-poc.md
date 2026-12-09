# RAA proof of concept: remote passkey sign-in

Implements Phases 1–3 of [ADR 0015](../decisions/0015-remote-agent-authentication.md) as a
proof of concept.

**Goal.** A remote MCP client drives a browser inside a Passless container and signs in to a
relying party with a passkey. Policy is enforced and audited; the agent never receives a key, a
CDP endpoint or a cookie API.

**Approach.** `passless agent mcp playwright --profile P` is already a stdio MCP server bound to a
principal session (`commands/mcp_session.rs`). A gateway authenticates remote requests, maps each
MCP session to one such wrapper process and bridges Streamable HTTP to stdio. The daemon protocol
does not change; the daemon only gains an agents-only mode.

```text
remote MCP client ─HTTPS, Bearer─▶ raa-gateway ─stdio─▶ passless agent mcp playwright ─▶ daemon (--agents-only)
                                   token check          (wrapper + @playwright/mcp)       policy, audit, sign
                                   tool allowlist                  │ CDP (loopback)
                                   session map                     ▼
                                                           managed Chromium + extension
```

The container is the trust boundary: inside it `same-user` mode and port-mode CDP are acceptable.

## W1. Agents-only daemon

- Enabled by `--agents-only`, environment `PASSLESS_AGENTS_ONLY`, or `agents_only = true` in the
  config file (CLI wins, as for every other option).
- The daemon creates no UHID device and starts no human CTAP loop. It starts the agent runtime as
  today and runs until shutdown (Ctrl+C / SIGTERM), then joins the runtime.
- Requires agents to be enabled; refuses to start otherwise with an actionable error.
- An escalation (`request` rule) in agents-only mode is refused before any D-Bus access and audited
  as a policy refusal with reason `headless`.
- The default (non agents-only) path is unchanged.

## W2. `raa-gateway`

A new workspace crate, `tools/raa-gateway`, binary `raa-gateway`. It stays out of the `passless`
binary so the authenticator gains no HTTP dependencies.

### Commands

```text
raa-gateway token create --tokens FILE --id ID --profile PROFILE   # prints the token once
raa-gateway token revoke --tokens FILE --id ID
raa-gateway token list   --tokens FILE                              # ids and profiles only
raa-gateway serve --tokens FILE --listen ADDR [--passless PATH] [--idle-timeout SECS]
                  [--max-sessions-per-token N] [--allow-tool NAME]... [--with-access-tool]
                  [--audit-log FILE]
```

### Tokens

- 256 random bits, encoded URL-safe; only the SHA-256 is stored (TOML, file mode 0600).
- Entry: `id`, `sha256`, `profile`, `created`. Comparison is constant-time.
- The token file is re-read on change or on each authentication, so `revoke` takes effect without
  restart; live sessions of a revoked token are closed on their next request.

### HTTP surface (MCP Streamable HTTP, request/response subset)

| Request | Behaviour |
|---|---|
| no or invalid `Authorization: Bearer` | `401` with `WWW-Authenticate: Bearer` |
| `POST /mcp` `initialize`, no session header | spawn a wrapper for the token's profile, forward, return `Mcp-Session-Id` |
| `POST /mcp` with `Mcp-Session-Id` | forward to that session's wrapper; `404` if unknown or owned by another token |
| `POST /mcp` notification (no `id`) | forward, `202` |
| `DELETE /mcp` | end the session: close the wrapper's stdin, wait, then kill |
| `GET /mcp` | `405` (no server-initiated stream in the POC) |
| `GET /healthz` | `200`, no authentication |

- Session IDs are random (128 bits or more) and bound to the token ID.
- Live sessions per token are capped (default 1); over the cap returns `429`.
- Idle sessions are ended after `--idle-timeout` (default 900 s).
- Responses are `application/json`. Server-to-client notifications and requests from the wrapper
  are dropped and logged.

### Bridge

- One wrapper per MCP session: `passless agent mcp playwright --profile P` (plus
  `--with-access-tool` when enabled), stdio piped, environment inherited.
- Newline-delimited JSON-RPC. A request is written, and lines are read until the response with the
  same `id`. One request in flight per session (requests are serialized).
- A wrapper that exits ends its session; the next request returns `404`.

### Tool allowlist

- `tools/list` responses are filtered; `tools/call` for a tool not in the allowlist is answered by
  the gateway with a JSON-RPC error and never forwarded.
- Default allowlist (Playwright MCP names): `browser_navigate`, `browser_navigate_back`,
  `browser_snapshot`, `browser_click`, `browser_type`, `browser_fill_form`, `browser_press_key`,
  `browser_select_option`, `browser_hover`, `browser_wait_for`, `browser_tabs`,
  `browser_take_screenshot`, `browser_handle_dialog`, `browser_close`, `browser_resize`, and
  `passless_request_access`.
- `--allow-tool` replaces the default list.

### Audit

One JSON line per event (session start/end, call, refusal) with time, token ID, session ID,
method, tool and outcome. Never the token, never tool arguments or results.

## W3. Container (`contrib/raa/`)

- Image: `passless` (built with `--features agent`), `raa-gateway`, Playwright Chromium,
  Node.js with a pinned, preinstalled `@playwright/mcp`; non-root user; `tini` as init.
- Entrypoint starts `passless --agents-only` and `raa-gateway serve`.
- Daemon config: local backend on the `/data` volume; one `same-user` profile `remote` with
  `browser_cdp_expose = "port"`; example rules.
- No `/dev/uhid`, no hidraw devices. TLS is terminated by a reverse proxy in front of the gateway.
- README with build, token creation, run and an MCP client configuration example.

## W4. Validation

| ID | Check |
|---|---|
| R1 | Agents-only daemon: allow and deny work without UHID or a notification server; `request` is refused with `headless`. |
| R2 | Gateway authentication: no token, wrong token and revoked token are refused. |
| R3 | A session ID used with another token returns `404`. |
| R4 | `browser_evaluate` is absent from `tools/list`, and calling it returns an error. |
| R5 | Happy path through the gateway: registration seed, then passkey sign-in, verified by the test RP. |
| R6 | `DELETE` and idle timeout end the principal session; the browser exits; the audit records the end. |
| R7 | The existing agent E2E CI subset still passes. |

R1–R6 are scenarios in `tests/agent-e2e`. A manual demo runs the container with a real MCP client.

## Status

Complete. R1 is E2E-67, R2–R3 E2E-68, R4 E2E-69, R5 E2E-70, R6 E2E-71; R7 is the existing CI
subset. `contrib/raa/smoke.sh` runs R2, R4, R5 and R6 against the container image (agents-only
daemon, no UHID, no D-Bus, Chromium sandbox enabled through `contrib/raa/seccomp.json`).

Known gaps, to address before the MVP:

- The daemon audit has no principal launch or exit record for sessions opened by the MCP wrapper;
  session end is visible only through the browser lease records.
- The gateway's audit is separate from the daemon's; token IDs do not reach daemon records.
- The container image is about 1 GB, mostly Chromium and its system libraries.
- TLS through a reverse proxy is documented, not tested.

## Not in the POC

`identity = "remote"` in the daemon, OIDC, pipe mode, the session broker, remote approvals and
multi-user support. See ADR 0015.
