# raa-gateway

Authenticated MCP (Streamable HTTP) endpoint for remote agents. Each MCP session runs one
`passless agent mcp <server> --profile P` process, chosen by the caller's bearer token, with
`PASSLESS_AGENT_EXTERNAL_PRINCIPAL=token:<token id>` (or `oidc:<name>:<subject>`) in its environment. Tool calls are filtered
by an allowlist and audited. See
[ADR 0015](../../docs/decisions/0015-remote-agent-authentication.md) and the
[RAA proof of concept plan](../../docs/plans/raa-poc.md).

The release tarballs and both AUR packages (`passless`, `passless-bin`) install `raa-gateway` next
to `passless`. From source: `cargo install --path tools/raa-gateway`. For a ready container
behind TLS, see the [RAA deployment guide](../../docs/raa/README.md).

```bash
# Create a token for the `remote` profile (printed once; only its SHA-256 is stored)
raa-gateway token create --tokens tokens.toml --id agent1 --profile remote
# A token that runs chrome-devtools-mcp instead of the gateway's default server
raa-gateway token create --tokens tokens.toml --id agent2 --profile remote --server chrome-devtools

# Serve on 127.0.0.1:8080; put a TLS reverse proxy in front of it, or see "HTTPS"
raa-gateway serve --tokens tokens.toml --audit-log audit.jsonl

# Revoke: takes effect immediately, live sessions of the token end
raa-gateway token revoke --tokens tokens.toml --id agent1
```

MCP client configuration:

```json
{
  "mcpServers": {
    "passless": {
      "type": "http",
      "url": "https://gateway.example/mcp",
      "headers": { "Authorization": "Bearer <token>" }
    }
  }
}
```

## Configuration

Every `serve` option can be set in a TOML file (`--config FILE` or `RAA_GATEWAY_CONFIG`), in an
`RAA_GATEWAY_*` environment variable, or as a flag. Precedence, per option: flag, then
environment, then file, then default. Relative paths of files in it are
relative to the file. `raa-gateway serve --print-config` prints the resolved settings, defaults
included, and exits; `serve --help` lists the flags and their variables.

```toml
tokens = "tokens.toml"
audit_log = "/var/log/raa-gateway/audit.jsonl"
audit_max_bytes = 52428800       # 50 MiB; 0: never rotated (see below)
audit_mib_per_day = 0            # for the requests of each token; over it they are only counted (see below). 0: any amount
audit_stdout = false             # true: to standard output too, for a log collector
reload_on_change = false         # true: apply changed users and rules without a restart (file only; see below)
listen = "127.0.0.1:8080"
# tls_cert = "tls.crt"           # HTTPS on `listen` instead of plain HTTP (see "HTTPS")
# tls_key = "tls.key"
metrics_listen = "127.0.0.1:9090"  # Prometheus metrics at /metrics, without a token; none by default
server = "playwright"            # or "chrome-devtools"; a token's own `server` wins
idle_timeout = 900
max_sessions_per_token = 4       # over it: the longest idle one is replaced
max_session_starts_per_hour = 0  # for each token, after 20 in a row; over it: 429. 0: no limit
max_sessions = 32                # all tokens together; over it: 503
max_connections = 416            # see "Connections"; without it, what the open files allow
allowed_origins = ["https://claude.ai"]
trusted_proxies = ["127.0.0.1", "10.0.0.0/8"]
allow_private = ["wiki.corp.example"]  # private sites agents may open: addresses, networks, names
pass_env = ["HTTPS_PROXY"]       # extra variables for the wrappers (see below)

[backoff]
after = 5            # wrong tokens before a client must wait (0 disables)
initial_ms = 1000    # first wait, doubled per further failure
max_secs = 300
window_secs = 900    # failures are forgotten this long after the last one

[allowlist]          # replaces a server's default list
chrome-devtools = ["list_pages", "navigate_page", "take_snapshot", "click", "fill"]

[[oidc]]             # accept an identity provider's access tokens (file only)
name = "idp"
issuer = "https://idp.example/oauth2/openid/mcp"
audiences = ["mcp"]
required_scopes = ["mcp_passless"]

[[oidc.users]]
subject = "5f0c1a2e-..."
profile = "alice"    # `server` is optional, as for a token

[sync]               # take passkeys from the users' own passless (file only; see below)
issuer = "https://idp.example/oauth2/openid/passless-sync"
audiences = ["passless-sync"]
required_scopes = ["passless_sync"]  # the default
users_of = "idp"     # whose `[[oidc.users]]` these tokens are for
# jwks_url = "..."   # as in `[[oidc]]`
```

The audit log is rotated before it gets larger than `audit_max_bytes` (0, or at least 1 MiB): `audit.jsonl` becomes
`audit.jsonl.1`, then `.2` and `.3`, and the oldest is deleted. Before that, a line with the event `audit_deleted` says
how many lines go (`null`: the file could not be read), from when, and which ten users or tokens had the most of them. In the file,
`in_all` adds up all deletions so far, for up to 100 users: who is listed there stays. The new file has the mode and group of
the one before, 0600 at first. If rotation fails, for example because the gateway may not write to the directory or another process
holds the file's lock for a minute, it goes on in the same file, logs an error and tries again after ten minutes.
A symbolic link or a device is not rotated. Set 0 if
something else rotates the log. Lines on standard output do not depend on any of this.

With `audit_mib_per_day` (at most 1024), the requests of each token or user write only so much into the file in a day, and what they
have used comes back evenly over the day. Over it they are served as before. Every ten minutes, a line with `suppressed` says how many
there were of each session, method, tool and outcome; after 40 of these lines for a user,
the others name only the session and the outcome, and after 20 more only the outcome. The gateway's log names whoever is only counted, at most once an hour. This
concerns `request` and `sync` alone: all other events are written as before, and standard output gets every line. A restart begins
with a full share for everybody. If the gateway is killed, the counts of the last ten minutes are lost.

`[[oidc]]` is described in [Users from an identity provider](../../docs/raa/oidc.md), also `[[oidc.rules]]`, which gives
[one profile to a group](../../docs/raa/oidc.md#one-profile-for-a-group), `resource`, which lets
[clients sign in by themselves](../../docs/raa/oidc.md#clients-that-sign-in-by-themselves), and `sole_audience`, which
refuses [tokens that are also for others](../../docs/raa/oidc.md#which-audiences-are-accepted). In the audit
log its users appear in `token_id` as `oidc:<name>:<subject>`; "token" below means them too.

### Changing users without a restart

With `reload_on_change = true` the gateway looks at its file every 5 seconds, and applies a change once it was the same twice.

- **Applied are** `[[oidc.users]]`, `blocked` included, and `[[oidc.rules]]`. A session ends if its user would now be refused or
  get another profile; the audit has `session_end` with `access_changed`. All others go on.
- **Any other change needs a restart.** Then nothing of the file applies, not even a user who is blocked in it. The same goes for
  a mistake in the file, and for a profile that the passless daemon does not have. For that one the gateway asks again every 30
  seconds. A tool that writes this file together with the daemon's can put another text into `restart_id`, so that neither
  applies before the restart ([the same key of the daemon](../../docs/agents/configuration.md#agents)).
- **The log says** what was applied or why not, and who still has access although the file no longer gives it to them. Two
  [metrics](../../docs/raa/metrics.md) tell the same without names.
- **Whoever is only deleted from the list may still have access,** through a rule that matches their token: [how to remove a
  user](../../docs/raa/oidc.md#removing-a-user).
- **In a container, mount the directory** with the file, not the file alone: most editors replace a file, and the container
  would keep the old one.

`--allow-tool [SERVER:]NAME` (`RAA_GATEWAY_ALLOW_TOOLS`, comma-separated) does the same from the
command line; a name without `SERVER:` belongs to the default server.

## Servers and allowlists

- `playwright`: navigation, snapshots, input, tabs, dialogs, screenshots, `passless_list_sites`,
  `passless_sign_in`, `passless_request_access` and `passless_scrape` (listed when `[agents.firecrawl]` is configured:
  [reading pages with Firecrawl](../../docs/raa/firecrawl.md)). Not `browser_evaluate`, `browser_run_code`, file upload, network or
  console inspection. Arguments that name a file on the gateway host (`filename` of
  `browser_take_screenshot`, `browser_snapshot` and the other tools that save or load a file,
  `paths` of `browser_file_upload` and `browser_drop`) are refused and hidden from the tool
  schemas, whatever the allowlist.
- Both have `passless_list_sites`, which says [where the agent may sign in](../../docs/agents/browser-tools.md#where-the-agent-may-sign-in),
  and `passless_sign_in`, which [opens a page and says what became of the sign-in](../../docs/agents/browser-tools.md#signing-in-with-a-result).
  If you set `[allowlist]`, add them there to have them. `passless_sign_in` opens pages also when your list has no other tool
  that does. A session gets the tools through `--with-site-tools`, which `passless` needs to know: upgrade it together with
  the gateway.
- `chrome-devtools`: `list_pages`, `new_page`, `select_page`, `close_page`, `navigate_page`,
  `wait_for`, `take_snapshot`, `take_screenshot`, `click`, `hover`, `drag`, `fill`, `fill_form`,
  `type_text`, `press_key`, `handle_dialog`, `resize_page`, `passless_list_sites`, `passless_sign_in`. Left out: `evaluate_script` (arbitrary
  script), network and console tools (they show request headers, cookies and page data),
  `upload_file` (reads files on the gateway host), performance traces, heap snapshots,
  screencasts and Lighthouse (page internals, files written on the host), CSS inspection, and
  `emulate` (sets arbitrary request headers). On allowed tools, `navigate_page.initScript`
  (script evaluation by another name) and `filePath` of `take_snapshot` and `take_screenshot`
  (writes on the gateway host) are refused and hidden from the tool schemas, whatever the
  allowlist.

URLs (`browser_navigate.url`, `browser_tabs.url`, `passless_scrape.url`, `navigate_page.url`,
`new_page.url`) must be `http` or `https`, and neither the address in them nor any that their host
name resolves to may be:

- the gateway host: loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0/8`, `::`), link-local
  (`169.254.0.0/16`, `fe80::/10`), `localhost` and `*.localhost`;
- private: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7` and the other networks
  outside the public Internet (`192.0.0.0/24`, `198.18.0.0/15`, `224.0.0.0/3`, `fec0::/10`, `ff00::/8`), and
  Azure's platform address (`168.63.129.16`), unless `allow_private` lists the address, its network, or the host
  name (which includes its subdomains).

Any spelling counts (numeric, hex or short IPv4, IPv4 inside IPv6, trailing dots, case, user info). A name
that does not resolve passes; one without an answer after 6 seconds is refused. An error that took a second or
longer is no answer: the resolver may have given up. A name with IPv4 addresses needs an answer about IPv6 too, at least
that it has none, and the other way round; without one it is refused. Names in `/etc/hosts` need only what is there.
Refused calls get -32602 and an audit `refusal` with outcome `url_refused`. At most 16 questions for each user and 128
in all are on their way to the resolver; a URL above that is refused with outcome `lookup_limit`, and can be tried again a few
seconds later. The check sees only the URL in the call. A redirect, what a page requests by itself, and a name that
resolves differently for the browser are not caught: block those with the browser policy and a firewall or
`NetworkPolicy`.

## Sessions

A token at `max_sessions_per_token` that sends `initialize` again gets a new session in place of
its longest idle one (audit `session_end`, outcome `replaced`), so a client that exited without
`DELETE` is not locked out. It gets 429 only while every session of the token has a request in
flight. Clients that share a token over the limit end each other's sessions: give each its own. The default
of 4 gives an agent and its subagents a browser each. Keep the profile's `max_concurrent_sessions`
at least one higher: over it, sessions and their browser calls are refused, and the gateway needs one for a moment to read the list
of tools for [clients without sessions](#clients-without-sessions). If `max_sessions` is below 4, it is the
default here too: with a higher value, a client that exited without `DELETE` finds the gateway full (503) until
`idle_timeout`.

**New sessions can be limited too,** with `max_session_starts_per_hour`: each costs a login to the user's store, a browser and
lines in the audits. A token or user may start 20 in a row, then as many an hour as you say. All of a user's agents count
together, and so does a start that fails or replaces a session. Sessions that are open go on.

```mermaid
flowchart LR
    s["a new session"] --> n{"does the user have<br/>a start left?"}
    n -- yes --> ok["it starts"]
    n -- no --> f{"did their last<br/>start fail?"}
    f -- no --> r["429, with the time to wait"]
    f -- yes --> u["503: clients try again<br/>by themselves"]
```

Over the limit:

- **429** with `Retry-After`, and `start_limit` in the audit. An agent without sessions reads in how many seconds to try again.
- **503** instead if the user's last start failed, for example while Vault was down: clients try again by themselves after 503,
  but not all of them after 429. With 60 an hour, a user with four agents has them all back four minutes after the outage.
- With several gateways, each counts the sessions that it opens.

A [rule](../../docs/raa/oidc.md#one-profile-for-a-group) can give each of its users fewer sessions at a time, with `max_sessions`.

`Mcp-Session-Id` is an opaque handle of 22 characters. It is a name, not a credential: each request also needs the
token that opened the session, or a newer access token of the same user. One that ended, never existed or belongs to
someone else gets the same 404. In the
audit log, `session_id` is the handle; the log shows its first 8 characters.

The first tool result in a session that a client opened has one more text at its end, which says that the session is new and that
an earlier page may be gone: clients that replace an ended session do not tell the agent. `passless_request_access`,
`passless_list_accounts`, `passless_list_sites` and `passless_sign_in` answer in JSON: after them, the next call gets it.

A Playwright MCP snapshot taken after an action is written to a file and answered with a link; the
gateway puts the content (up to 4 MiB) in the response instead. Not for profiles whose MCP server
runs inside the principal session.

### Clients without sessions

MCP 2026-07-28 has no `initialize` and no `Mcp-Session-Id`. `/mcp` serves it beside the older revisions
([how it works](../../docs/raa/architecture.md#how-an-agent-names-its-browser)). `initialize` always follows the older rules. Any other
request follows the new ones if its `MCP-Protocol-Version` is 2026-07-28 or later, or its `_meta` has
`io.modelcontextprotocol/protocolVersion`.

| Request | Answer |
| --- | --- |
| `server/discover` | The versions, `tools` as the only capability, and instructions to open a browser |
| `tools/list` | The allowed tools, with the argument `browser`, and `passless_open_browser`, which every allow-list has. Read once, from a session opened for it, and kept until the gateway stops. That session does not count in the gateway's limits (with `chrome-devtools` it starts a browser for a moment) and does not open the user's passkeys: some clients go on without the tools when their first list fails. One of [several gateways](#several-gateways) that has not read the list asks the user's |
| `tools/call` of `passless_open_browser` | A new session. The text of the result is its handle |
| `tools/call` of another tool | As in a session. If `browser` is missing, or not a live browser of this user: a result with `isError` that says to open one |
| Any other method | 404 with -32601; notifications get 202 and are dropped |

- Clients may keep the first two answers for 5 minutes, for this user only (`ttlMs`, `cacheScope`).
- `MCP-Protocol-Version`, `Mcp-Method` and, for calls, `Mcp-Name` must be there once and say the same as the body: else
  400 with -32020. An unsupported version gets 400 with -32022 and the supported ones, `_meta` without the version or
  `clientCapabilities` 400 with -32602. `Mcp-Session-Id` is ignored.
- **What the agent can act on is a tool result**, not an HTTP status: no such browser, too many browsers, a full gateway, and an
  unknown result. For other methods it is a JSON-RPC error with 503 and `Retry-After`. What is refused before the body is
  read is an HTTP status for all clients: 503 for too many requests or too much memory, 408 and 413.
- **At `max_sessions_per_token`** a new browser replaces the longest idle one of those not used for 5 minutes. An
  `initialize` follows the same rule for browsers that agents opened, and replaces sessions of its own kind as described above.
- Each handle is a browser of its own only if the profile has `browser_scope = "session"`, which is the default. With
  `"profile"`, all of a profile's sessions share one browser, and its sign-ins.
- A call whose client was gone when it ended is not carried out a second time: repetitions with the same tool and arguments get a
  result with `isError` that says so (audit `refusal`, outcome `repeated`). After one such answer, or another call that came
  more than 10 seconds later, the same call is carried out again: then the agent means it. Except for
  `browser_snapshot`, `browser_take_screenshot`, `browser_wait_for`, `passless_list_accounts`, `passless_scrape`, `passless_list_sites`, and with chrome-devtools
  `list_pages`, `take_snapshot`, `take_screenshot` and `wait_for`. The gateway notices only that
  its own connection has ended: not an answer that breaks off after it was sent, nor a client that has left a proxy which goes on
  waiting.
- A call whose client disconnects before its turn is dropped: audit `refusal`, outcome `cancelled`. If the client is gone when its
  browser is open, the browser ends (`abandoned`).

### Several gateways

Several gateways can serve one address, behind any proxy. A session lives on one of them, and each sends the requests that
it gets for another one's sessions on to it. One that stops lets its sessions [finish](#with-other-gateways). The Helm
chart sets this up: [high availability](../../docs/raa/high-availability.md).

```toml
peer_address = "10.0.0.7"       # this gateway's own IP address, as the others reach it; not loopback
peer_listen = "10.0.0.7:8443"   # the default: port 8443 of that address; the same port on all gateways
peer_service = "raa-peers.raa.svc.cluster.local"  # a DNS name with the addresses of all of them, which their certificate must have
peer_cert = "peers/tls.crt"     # these three, and the name, are the same on all gateways
peer_key = "peers/tls.key"
peer_ca = "peers/ca.crt"
drain_timeout = 600             # seconds that sessions may go on after SIGTERM; 0: end them at once
drain_idle = 300                # a session without a request for this long counts as finished then
```

The gateways must have the same configuration otherwise too. Static tokens work only if all have the same token file;
several gateways are meant for `[[oidc]]` users with passkeys in Vault.

- **A request for a session** goes to its owner, whose address is in the handle. If the owner cannot be reached within 2
  seconds, the session is lost with it: 404, or for clients without sessions a tool error.
- **A new session** goes to the user's gateway: the addresses of `peer_service`, in an order that depends only on the user. If
  the first cannot be reached or has no room, the next one is asked. One that could not be reached is left out for 10
  seconds. If the user is at the limit of their sessions or their store cannot be opened, that is the answer: the next
  gateway would only multiply the limit, or the outage. The limits are per gateway, not for all together. The name is looked up at
  most every 5 seconds.
- **A user whom this gateway does not know**, with a valid token, may be known to another one while a change of the configuration
  is on its way to all of them. So all are asked before the user is refused, and then not again for 10 seconds. If not all
  can be asked, the answer is 503. The audit has one `auth_failure`, on the gateway that got the request.
  If their request names a browser with the argument `browser`, the small limits for unknown users apply until then: 64 KiB for a
  request, 192 KiB for all of theirs at once.
  A removed user in turn keeps their access until the last gateway with the old configuration is gone:
  [how to cut it at once](../../docs/raa/oidc.md#removing-a-user).
- **If a gateway breaks off during a request**, the client is told that the result is unknown: for a tool call this is
  a result with `isError`, otherwise a JSON-RPC error. It is never sent again, as a click may have been carried out. A
  gateway that is gone without a word is noticed within 20 seconds. The audit has `result_unknown` for it on the gateway that
  got the request.
- **A new gateway** is ready ([`/readyz`](#http-behaviour)) only when all the others that the name lists have answered it once, since a client gives up
  a session whose owner cannot be reached. In Kubernetes a `NetworkPolicy` may let it through only after some seconds. It
  waits for 15 seconds at most, then logs which ones are missing and is ready without them. The first gateway also waits
  that long if the name has no address yet. What becomes of the others later does not count.
- What a gateway gets from another one it never sends on.
- **503** means that nothing was started, and that the client may try again: the gateway, or the session's owner, has too
  many requests, or the user has too many or too large ones at once. A user can have 8 times `max_sessions_per_token` requests
  at other gateways. One whose client is gone counts for 5 seconds more there, except for [clients without sessions](#clients-without-sessions). `DELETE` does not count there, so that a
  session that hangs can be ended; 8 at once may be on their way, or `max_sessions_per_token` if that is more, but no
  more than half of what all users may have.

With `peer_address`, handles also hold that address and a MAC over it and the user: 48 characters, or 64 with
IPv6. `session_id` in the audit is then only the random part of the handle.

`peer_listen` serves only `/peer/v1/mcp`, with TLS 1.3, to callers with a certificate of `peer_ca`. **Make that CA for these
gateways alone:** whoever has a certificate of it is believed about the client's address. The users' tokens are
checked there again. The certificate must have `peer_service` as a DNS name (subject alternative name), and be valid for both ends
of a connection (server and client authentication) or have no extended key usage. A gateway
sends nothing to an address before it has seen that certificate. The gateway does not start with files that are
missing or do not fit together. It looks at them every 10 seconds and uses changed ones for new connections; if they are broken,
it logs that and keeps the previous ones. In the last third of the certificate's
time, but at most 7 days before it expires, it says so in the log once a day. Let only the other gateways reach the
port.

To change the CA, take three steps: add the new one to `peer_ca`, then change the certificate and its key, then remove the
old CA. **Before each next step, wait until all gateways use the files of the last one**: Kubernetes may take a minute
or more to update a mounted secret, and the gateway up to 10 seconds to read it. Gateways that do not accept each other's
certificate lose each other's sessions until they do, and a request between them may end with an unknown result.

The key of the MAC is `RAA_GATEWAY_HANDLE_KEY`, the same on all gateways: 32 random bytes in base64 or hexadecimal
(`openssl rand -base64 32`). It is read only from the environment, and then wiped there; the gateway does not start
with a missing or weak one. To change it without ending sessions, take two steps, each on all gateways before the next: first set
`RAA_GATEWAY_HANDLE_PREVIOUS_KEY` to the new key, then swap the two. Remove the old one after the last session it
signed has ended.

## Passkeys from the users' own passless

With `[sync]`, the gateway also serves `/sync/v1`: a user's own passless sends copies of their passkeys there, for their
agents to sign in with. Without it, these paths do not exist (404).

```mermaid
sequenceDiagram
    participant P as The user's passless
    participant G as raa-gateway
    participant D as passless daemon
    participant V as Vault or local store
    P->>G: PUT /sync/v1/passkeys/<id><br>token for the sync, sealed passkey
    G->>G: verify the token, find its user and profile,<br>check the limits, then read the body
    G->>D: agent-admin sync put <profile><br>token and request on standard input
    D->>D: open the sealed passkey
    D->>V: store it, with this token's own login
    D-->>G: created
    G-->>P: 200 {"result": "created"}
```

Only the daemon can open a passkey; neither a proxy in front nor the gateway's logs see it.

**Who may use it.** The user, their profile and the token that opens their store all come from the one token of the request.
Nothing else in it names a user.

- The token is an access token of `issuer` with one of `audiences` and all of `required_scopes`. Its subject must be in the
  `[[oidc.users]]` of the provider that `users_of` names, so both must give a user the same `sub`. If `issuer` is that
  provider's own, the two kinds of token differ in audience or scope.
  If the two issuers are on different hosts, there is a warning at start: whoever can choose their `sub` at the one for the
  sync can sync as any user.
- Static tokens, agents' tokens and users known only by `[[oidc.rules]]` cannot use it.
- **No token with all of `required_scopes` opens `/mcp`** (401, or 403 if it is valid there otherwise). One that `/mcp` would take without them, because it also has the
  audience and the scopes of agents, does not open the sync either (`mixed_scopes`). The gateway does not
  start with settings that would make every token of one kind good for the other.
- **The profile is the user's alone.** If any other `[[oidc.users]]` entry has it too, even with the same `sub` at another provider,
  the user cannot sync (`shared_profile`), and there is a warning at start. A static token with the profile of a user of `users_of` is
  refused at `/mcp` (403, audit outcome `profile_of_oidc_user`).

**Before a profile with a `local` store gets a second user or another one, empty its store.** The gateway does not know what is in it, and
the new user's agents could sign in with the passkeys of the one before. `passless sync logout --delete-copies` on that user's computer
deletes the copies that they sent, but not what their agents registered. With `storage.vault`, each `sub` has a folder of its own.

| Request | Answer |
| --- | --- |
| `GET /sync/v1/info` | The daemon's public key, the name of the user's store and how it counts signatures |
| `GET /sync/v1/passkeys?after=<id>` | IDs and sites of the passkeys in the store, up to 64, and `next` for the rest |
| `PUT /sync/v1/passkeys/<id>` | `{"result": ..}`: `created`, `updated` or `unchanged` |
| `DELETE /sync/v1/passkeys/<id>` | `{"result": "deleted"}`, also if there is none |

Everything else is `{"error": "<name>"}`:

| Status | Names |
| --- | --- |
| 400 | `malformed`, `version` (this server knows only version 1) |
| 401 | `expired`, `unauthorized`: a new login helps |
| 403 | About the user: `not_listed`, `blocked`, `shared_profile`. About the token: `insufficient_scope`, `mixed_scopes`. About the daemon: `no_own_store` (the profile has no encrypted store of its own), `off`. `origin_not_allowed`: from a web page |
| 408, 413 | `timeout`, `too_large` (a request has at most 4 KiB) |
| 409 | `different_key`, `unknown_key`, `counter_mode`, `deleted_in_vault`, `not_synced` (a deletion of a passkey that did not come this way), `too_many` (512 in the store), `clock` (the two clocks differ by more than 10 minutes; `time` is the server's) |
| 422 | `cannot_open`: sealed for another key, store, site or ID |
| 429 | `busy`, `too_many_requests`, with `Retry-After` |
| 503 | `unavailable`, with `Retry-After`: the daemon, Vault or the identity provider. The change may have been made; the same request again is safe |

**Limits,** for each gateway: a user has one request at a time and may send 20 at once, then one a second. Eight run at the same time
for all users. The limits below for connections and memory apply as well. A body must arrive within 10
seconds. A request that has reached the daemon goes on to its end, at most 12 seconds, if the client is gone.

**Several gateways:** whichever gets a request answers it. Nothing is sent on to another one, and `peer_listen` does not serve
these paths. While a new configuration is on its way to all of them, a new user may get `not_listed` from some.

**Audit:** one line for each request, with the user in `token_id` and `sync/info`, `sync/list`, `sync/put` or `sync/delete` in
`method`. The event is `sync` if the daemon was asked, with its answer as `outcome`; `refusal` for a limit or a bad request, and
`auth_failure` for the token. The [limits for refusals](#http-behaviour) hold here too. No log and no metric has the token, the ID of a passkey or its
site; the daemon's own audit has the site and a short reference to the passkey.

## Connections

Idle or slow connections do not keep others from the gateway, nor use up the files it may have open (`ulimit -n`):

- A connection serves one request. Its head must arrive within 10 seconds, its body within 30 more (408). How long
  the request or its answer take is not limited, unless the client is gone or takes nothing for a minute.
- The token is checked before anything of the body is read. A request that is refused for it is answered at once; what
  the client still sends is thrown away, for 30 seconds or 4 MiB at most, so that it sees the answer.
- The requests in memory have at most 8 MiB per user and 32 MiB in all; over it: 503, and nothing was started. Each counts
  with its body until the MCP server or another gateway has that, and until it is answered with its headers, 16 KiB, and as
  much again as its body, but at most 128 KiB, for buffers. So a large call that hangs in the browser leaves room for
  others, but those that wait behind it do not.
- A user may have 8 requests open for each session of `max_sessions_per_token`, but at most half of all; over it: 503.
  Clients that share a token are one user. A call whose client is gone does not count, but still runs to its end
  and takes its memory until then. `DELETE` does not count either, so that a session that hangs can be ended: a user may
  send 8 at once, or `max_sessions_per_token` if that is more, but at most a quarter of all.
- At most `max_connections` are open, from 16 to 1048576. By default that is half of what the open files leave after 64
  for the gateway and 4 per session of `max_sessions`, and at most 1024: 416 with 1024 open files and 32 sessions. The
  log says it at start, with a warning if there are too few open files. The gateway raises its limit to the hard one
  (`ulimit -Hn`); the wrappers get the one that it was started with. A gateway with peers leaves room for theirs too:
  768 files more, or 256 and 16 for each session of `max_sessions` if that is more.
- At the limit, a new connection takes the place of the one that has waited longest for its request, if that is a
  quarter of a second or more; one whose token is accepted and whose body is on its way only when there is no other. A
  request whose token is being checked, or that is being served, keeps its place. An eighth of the places may be taken
  by requests that wait for new keys of an identity provider. Each provider has its own part of them, all the same
  and at least one, so with many providers and few connections it can be more than an eighth. Further requests get 503
  at once, and tokens whose key is known never wait. Another eighth of the places, at most 32, are not for requests to
  `/mcp`: when the others are taken, those get 503 with `Retry-After`, and `/healthz`, `/readyz` and the OAuth metadata
  still answer.
- There is no share per client address: behind a proxy or an MCP gateway all clients have the same.

## HTTPS

With `tls_cert` (`--tls-cert`, `RAA_GATEWAY_TLS_CERT`) and `tls_key`, two PEM files, `listen` speaks HTTPS and nothing else.
It is for connections that nothing else encrypts, such as those inside a cluster:
[when to use it](../../docs/raa/architecture.md#tls-inside-the-cluster). Towards the Internet, keep a proxy in front, which
also gets the certificates.

- **The certificate** comes first in its file, then those between it and its CA. The gateway does not start with one that has
  expired, is not valid yet, or is for another key. It does not know which CA its clients trust, nor under which name they come:
  that name must be in the certificate.
- **A new certificate needs no restart.** The gateway looks at the files every 10 seconds and uses what changed for the next
  connection; sessions and open requests go on. If it cannot use the new files, it logs why and keeps the previous certificate.
- **Its end** is in the log from a week before (or the last third of its time, if that is shorter), once a day, and as
  an error once it has expired.
- TLS 1.2 and 1.3, HTTP/1.1. The gateway asks clients for no certificate: they still show their token.
- A handshake has 10 seconds, and counts as waiting for a request ([Connections](#connections)). The log has at most one
  failed handshake a minute.
- `metrics_listen` stays plain HTTP, and the [port of the peers](#several-gateways) has certificates of its own.

## Stopping

On SIGTERM the gateway opens no more sessions, and `/readyz` gets 503. What happens to the sessions that it has depends on
whether others can take new ones meanwhile.

### Alone

A gateway without peers stops quickly, as nobody can sign in until it is replaced. It accepts no more connections and gives the
open requests 10 seconds. Then it ends all sessions at once (the result of a call that still runs is unknown, and its
answer says so), which takes 14 seconds at most, and locks the passkey stores
(`unlock_store`), 10 at most. With the daemon's 5 that is about 40 seconds: give the container 45, as the chart and
`contrib/raa/compose.yaml` do. Docker's default is 10. The 14 seconds are for the default `shutdown_grace` of 5: each
second more there takes 2 more here, and no longer fits into the 45.

### With other gateways

A gateway [with peers](#several-gateways) drains first, so that an update cuts no session that is in use
([diagram](../../docs/raa/architecture.md#when-a-pod-is-replaced)):

- It still answers, and sends new sessions to the other gateways.
- It serves its own sessions until they have ended or were idle for `drain_idle`, and still sends on requests for the
  sessions of others. This takes at least 5 seconds, until proxies have noticed.
- After `drain_timeout` it ends what is left, all at the same time. A tool call that is cut off has an unknown result,
  also one that it had sent on.

**Give the container 45 seconds more than `drain_timeout`** before it is killed: `terminationGracePeriodSeconds` in
Kubernetes, `stop_grace_period` in Compose. That is 645 with the default of 600; a longer `shutdown_grace` needs more, as above.
With `drain_timeout = 0` the gateway stops like one that is alone; the most is 86400, a day.

### At once

SIGINT (Ctrl+C), or a second SIGTERM, does not wait for sessions or open requests, with or without peers: it ends all sessions
now. The container does so too when the passless daemon exits, since no browser works without it.

## Wrapper processes

Each session's wrapper runs in a fresh `raa-tmp-*` directory (mode 0700) in the gateway's
temp dir, removed with its contents when the session ends. The MCP servers write their output and their
temporary files there, so the files of sessions do not mix. After each call the gateway deletes the oldest of
them if a session has more than 32 MiB or 1000 files, but not the newest one, nor those of the last ten seconds. Agents
cannot open these files anyway.

The gateway holds a lock (`flock`) on each directory. At its start and every minute it deletes those without one: their
gateway was killed, or a process still wrote there when the session ended. Several gateways can share a temp dir.

A profile whose sessions run as another Unix user is an exception: its MCP servers cannot write to this
directory, and nothing deletes their files.

`raa_gateway_temp_volume_used_bytes` and `raa_gateway_temp_volume_size_bytes` tell how full the volume of the temp dir
is. When it is full, calls fail in all sessions. The gateway then logs a warning, and adds a note to each call that failed.

The wrapper's environment is not the gateway's: it gets `PATH`, `HOME`, `USER`, `LOGNAME`,
`LANG`, `LANGUAGE`, `LC_*`, `TZ`, `TMPDIR`, `XDG_RUNTIME_DIR`, `XDG_{CONFIG,DATA,STATE,CACHE}_HOME`,
`PASSLESS_CONFIG`, `PASSLESS_FIRECRAWL_API_KEY`, `PASSLESS_AGENT_RUNTIME_DIR`, `PASSLESS_LOG_LEVEL`, `PASSLESS_LOG_STYLE`,
`PLAYWRIGHT_BROWSERS_PATH`, `CHROME_DEVTOOLS_MCP_NO_USAGE_STATISTICS` and
`CHROME_DEVTOOLS_MCP_NO_UPDATE_CHECKS` when set, the variables named by `pass_env`
(`--pass-env NAME`, `RAA_GATEWAY_PASS_ENV`, comma-separated), and
`PASSLESS_AGENT_EXTERNAL_PRINCIPAL`, which only the gateway sets. `TMPDIR` and `PASSLESS_AGENT_TEMP_DIR` are the directory of the
session.

## HTTP behaviour

- `Origin`: a request carrying one must match `allowed_origins` exactly (scheme, host, port), or
  it gets 403 before authentication. Requests without `Origin` (non-browser clients) are accepted.
- `MCP-Protocol-Version`: accepted values are `2025-03-26`, `2025-06-18`, `2025-11-25` and the
  version the session negotiated in `initialize`; other older ones get 400. From `2026-07-28` on,
  [other rules](#clients-without-sessions) apply, also for methods. A request without the
  header is treated as `2025-03-26`, as the specification says.
- `GET /healthz` gets 200 while the gateway runs. `GET /readyz` gets 200 when it can serve agents and 503
  otherwise, without saying why: the log does. Ready means that the passless daemon answers and that the keys of
  one `[[oidc]]` provider were fetched once, that a new gateway has reached [the others](#several-gateways) or has tried for
  15 seconds, and that it is not [stopping](#stopping). The keys of all are fetched at start, and retried until then: the
  log names the providers that do not answer. While the token file has tokens, `/readyz` does not wait for them. Neither needs a token. The daemon is
  asked every 5 seconds: `/readyz` changes at once if nobody listens on its socket, and after 90 seconds without an
  answer. Without `[[oidc]]`, a token file that cannot be read is not ready either. The socket is
  looked for as `passless agent-admin` does, below `XDG_RUNTIME_DIR` or `PASSLESS_AGENT_RUNTIME_DIR`.
- `GET /.well-known/oauth-protected-resource/...` gets the OAuth metadata of this server (RFC 9728) if an `[[oidc]]` table
  has `resource`, else 404. It needs no token. `WWW-Authenticate` then names its URL and the required scopes in every 401,
  and in the 403 for a missing scope.
- `GET /mcp` gets 405 with `Allow: POST, DELETE`: the gateway offers no server-initiated stream.
- The head of a request has at most 64 KiB (else 431).
- A request has at most 4 MiB (else 413) and arrives within 30 seconds (else 408), and its JSON-RPC `id` has at most
  1 KiB (else 400). There are more [limits](#connections) on what is open at once.
- An MCP server that does not answer `initialize` within 120 seconds is ended, and the answer is 502.
- If the MCP server ends during a tool call, or the session does, the answer is a result with `isError` that says that the result is unknown:
  the call may have been carried out. The next request gets 404.
- Methods: only `initialize` (to open a session), `ping`, `tools/list` and `tools/call` reach the
  server; any other request gets -32601 (a second `initialize`, -32600). Only
  `notifications/initialized` is forwarded; other notifications get 202 and are dropped. A message
  without a method (a response to a server request) gets 400. Each is audited as a `refusal`
  (`method_not_allowed`, `already_initialized`, `notification_dropped`, `no_method`). The client
  capabilities `roots`, `sampling` and `elicitation` are removed from `initialize`.
- Authentication back-off (static tokens only): after `after` wrong bearer tokens from one client address, the client
  waits `initial_ms`, doubled per further failure up to `max_secs`; while it waits every request
  gets 429 with `Retry-After`, without its token being checked. The check, the token comparison
  and the failure count are one atomic step, so concurrent requests get no extra guesses. Missing
  or non-Bearer credentials do not count. IPv6 clients are grouped by /64. `X-Forwarded-For` is used only when the
  connection comes from a `trusted_proxies` address (the rightmost untrusted address is the
  client). At most 4096 clients are tracked; when full, the stalest entry is dropped first. The
  audit log records `auth_failure` (with `client`; `no_credentials` or `unauthorized`) and `auth_backoff` (`blocked` when a wait
  starts, `throttled` on its first refused request).
- Refusals cannot fill the audit log. Per minute it gets at most:
  - 30 lines for requests without a token, 30 for wrong tokens and 30 for `auth_backoff`, all clients together;
  - 60 lines for each user that a token proved, for the first 50 such users with a refusal;
  - within these, 10 lines with the same event, outcome, client and user, or 30 `refusal` lines with the same
    outcome in one session;
  - and one line for each of the first 10 tool names refused to each of these users, also past the other limits.

  The rest, and all those of further users, are counted: when the minute is over, and when the gateway stops, lines
  with `suppressed` say how many.
  A count has the event, the outcome and the user, but no method and no tool; it has the client and the session only if a
  refusal like it was written. After 1,000 counts in a minute, new users are counted together, without a name.
  If the gateway is killed, the counts of the last minute are lost. Requests are answered all the same.

## Client compatibility

Claude Code 2.1.340, HTTP transport (checked against a stand-in wrapper, not a browser):
`claude mcp add --transport http passless https://gateway.example/mcp --header "Authorization: Bearer <token>"`
then `claude mcp list` reports it connected. It sends no `Origin`, negotiates `2025-11-25`, and
sends `initialize`, `notifications/initialized` and `tools/list`.

To check a client against a real deployment:

1. Add the gateway with the client's HTTP transport and the bearer header; it should connect and
   list only the allowlisted tools.
2. Ask it to open a page and take a snapshot; the gateway audit shows `tools/call` requests with
   outcome `ok`.
3. Ask it for a tool outside the allowlist (`browser_evaluate`, `evaluate_script`); it should get
   an error, and the audit a `refusal`.
4. Use a wrong token: the client reports 401; after `backoff.after` attempts, 429.
5. Remove the server or quit the client; the session ends on `DELETE` or after `idle_timeout`
   (audit `session_end`).
