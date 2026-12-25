# Connecting MCP clients

The gateway is an MCP server over Streamable HTTP at `https://<RAA_DOMAIN>/mcp`, authenticated with
`Authorization: Bearer <token>`. Create one token per client ([deploy](deploy.md#tokens)).
What happens behind that address: [architecture](architecture.md).

## Claude Code

```bash
claude mcp add --transport http passless https://raa.example.org/mcp \
  --header "Authorization: Bearer $RAA_TOKEN"
claude mcp list        # passless should be listed as connected
```

Add `--scope user` to use it in every project. Then ask Claude to open a site and sign in; the
browser runs in the container, and only sites with an `allow` rule in `config.toml` can use a
passkey.

## opencode

In `opencode.json` (opencode 2):

```json
{
  "mcp": {
    "servers": {
      "passless": {
        "type": "remote",
        "url": "https://raa.example.org/mcp",
        "headers": { "Authorization": "Bearer {env:RAA_TOKEN}" }
      }
    }
  }
}
```

## Behind agentgateway

Set `statefulMode: stateful` on the MCP backend. With `stateless`, agentgateway opens and closes a session for
every call, so each call gets a new, empty browser.

```yaml
policies: { backendAuth: { passthrough: {} } } # the client's token goes on to raa-gateway
backends:
  - mcp:
      targets: [{ name: passless, mcp: { host: raa, port: 8080, path: /mcp } }]
      statefulMode: stateful
```

It passes the gateway's 404 to the client, so recovery depends on the client. For users of an identity
provider, see [OIDC](oidc.md).

## In the same cluster

With the [Helm chart](../../charts/passless-raa/README.md), an agent in a pod uses the `Service`, without TLS:
`http://passless-raa.<namespace>.svc:8080/mcp`. Keep its token in a Secret of its namespace. If the chart's
network policy limits who may connect (`networkPolicy.from`), list that namespace. To encrypt this hop, give the gateway
[a certificate](architecture.md#tls-inside-the-cluster).

## Other MCP clients

Any client with the Streamable HTTP transport and custom headers works. The usual configuration:

```json
{
  "mcpServers": {
    "passless": {
      "type": "http",
      "url": "https://raa.example.org/mcp",
      "headers": { "Authorization": "Bearer <token>" }
    }
  }
}
```

- Clients that send an `Origin` header (web applications) get 403 unless that origin is in
  `allowed_origins` of `gateway.toml`. Command-line and desktop clients send none.
- A client that can only authenticate with OAuth needs an identity provider that the gateway
  [advertises](oidc.md#clients-that-sign-in-by-themselves).
- For a test deployment on a `*.localhost` or `*.internal` name, the client must trust Caddy's root
  certificate (for Node clients: `NODE_EXTRA_CA_CERTS=caddy-root.crt`).

Checking by hand:

```bash
curl -sS https://raa.example.org/mcp -H "Authorization: Bearer $RAA_TOKEN" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"0"}}}'
```

The reply names the browser server; its `Mcp-Session-Id` header identifies the session for the next
requests, and `DELETE /mcp` with that header ends it.

## Playwright or chrome-devtools

Each session runs one browser MCP server, chosen by the token (`token create --server`) or, for
tokens without one, by `server` in `gateway.toml` (default `playwright`). Both drive the same managed
Chromium and the same passkey rules; they differ in tools.

| | `playwright` (`@playwright/mcp`) | `chrome-devtools` (`chrome-devtools-mcp`) |
| --- | --- | --- |
| Tools | `browser_navigate`, `browser_snapshot`, `browser_click`, `browser_type`, `browser_fill_form`, tabs, dialogs, screenshots | `navigate_page`, `take_snapshot`, `click`, `fill`, `type_text`, `list_pages`, dialogs, screenshots |
| Pages | the current tab | every call names a `pageId` (from `list_pages`) |
| Use it for | the default; what the image's smoke tests sign in with | clients and prompts written for chrome-devtools-mcp |

With Firecrawl configured, `playwright` sessions also have `passless_scrape`, which reads a signed-in page
as Markdown ([guide](firecrawl.md)).

Script evaluation, network and console inspection and file access are not available on either
([allowlists](../../tools/raa-gateway/README.md#servers-and-allowlists)). A refused tool returns an
error and an audit `refusal`. So does a navigation to a URL that is not `http` or `https`, names the
container itself (`localhost`, `127.0.0.1`), or is on a private network and not in the gateway's
`allow_private`: JSON-RPC error -32602.

## Sessions

- A token has at most `max_sessions_per_token` live sessions, 4 by default, so that an agent and its
  subagents can each have one. One more `initialize` replaces the session idle the longest, whose next
  request gets 404. Give each client its own token, or they can end each other's sessions: over the limit,
  clients that open a new session by themselves take the browser from each other at every call.
- All tokens together have at most `max_sessions` (8 in the image and the chart); over it, 503. A client
  that exits without `DELETE` leaves its session, and its browser, open until `idle_timeout`.
- A session ends on `DELETE`, when a new one replaces it, after `idle_timeout` seconds without a request (default 900), on
  revocation of its token, or on a restart. Its next request then gets 404, and the client must
  initialize again. With several gateways, a restart lets sessions in use go on for up to 10 minutes (`drain_timeout`).
- Each session gets its own principal session in the daemon, limited by the profile's
  `max_session_ttl` and `max_operations` ([configuration](../agents/configuration.md)).

### When a session ends under a running client

Tested on 2026-12-23 with the container built from master (after 0.32.0) and its default `playwright` server. The
session was ended under a client process that kept running, which then called a tool again.

| Client | Tool calls, passkey sign-in | Session ended (404) | Connection dropped during a call | Gateway down, then back |
| --- | --- | --- | --- | --- |
| Claude Code 2.1.357 | work | opens a new session and repeats the call | the call fails, the next one works | calls fail, then it opens a new session |
| opencode 2.6.6 | work | opens a new session and repeats the call | the call fails, the next one works | calls fail, then it opens a new session |
| Claude Code and opencode behind agentgateway 1.8.1 (`stateful`) | calls work; sign-in not tested | the same: agentgateway passes the 404 on | the call fails with "failed to send message", the next one works | the same |
| Cursor | not tested | not tested | not tested | not tested |

- The user does not have to do anything. Older versions of these clients were not tested.
- The 404 came from a restart of the container, and in direct connections also from `idle_timeout`.
- If the new session is refused too (503), the call fails, and a later call tries again. Tested without agentgateway.
- Neither client repeated a call whose connection was dropped. The browser may have done it all the same: look at
  the page before repeating a click.
- **The agent is not told that its browser is new.** It finds an empty page (`about:blank`), or a click fails with
  `Ref e6 not found in the current page snapshot`. What it had open or typed is gone, and it must sign in to
  sites again; its passkeys are kept. It may help to say so in the agent's instructions: "If the page is
  `about:blank`, the browser was replaced: open the site and sign in again. Do not create a new passkey."

## Errors

| Status | Meaning |
| --- | --- |
| 401 | no token, or a wrong or revoked one |
| 403 | an `Origin` not in `allowed_origins`, or an OIDC user without the scope or a profile ([more](oidc.md#refusals)) |
| 404 | the session ended: initialize again |
| 408 | the request did not arrive within 30 seconds |
| 413 | the request is larger than 4 MiB |
| 429 | too many wrong tokens from this address (`Retry-After`), or the token's sessions are at the limit and all busy |
| 502 | the browser server did not start: see `docker compose logs raa` |
| 503 | `max_sessions` live sessions already, from all tokens; too many or too large requests at once, of this user or in all ([limits](../../tools/raa-gateway/README.md#connections)); the identity provider's keys cannot be fetched; or the gateway is stopping: retry later |

A passkey refused by policy is not an HTTP error: the page's WebAuthn call fails, and the daemon
audit records a `policy.deny` with its reason.
