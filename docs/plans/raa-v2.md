# RAA V2 plan

What follows [RAA V1](raa-v1.md). First, high availability with Vault: several pods serve the same users, so
an upgrade or a lost node ends the sessions of one pod only. Then, a browser no longer shares the daemon's UID
or another user's, and users no longer have to be listed one by one. It completes phases 4, 8 and 9 of
[ADR 0015](../decisions/0015-remote-agent-authentication.md), and the hardening V1 left open. Passkeys only.

**Out of V2:** the session broker (phase 5), password and TOTP login (phase 6, which needs the broker), remote
approvals and the management API (phase 7).

## Usage it is built for

- The V1 Helm chart in either mode, single-user or multi-user: one replica, or several with Vault and OIDC.
- People connect through an MCP gateway or directly with OAuth. Agents that are pods in the same
  cluster present a projected service-account token with the RAA's audience. Static tokens stay for
  clients that support neither.
- Headless: rules are `allow` or `deny`; `request` keeps failing closed.

```text
agent pod ─Bearer <SA JWT>─▶ raa-gateway ─────────────▶ passless daemon ──pipe (filtered)──▶ Chromium
person ─Bearer <JWT>───────▶ PrincipalAuthenticator       policy, audit, signing             browser UID
                              ├ StaticToken               CDP relay ◀─ MCP servers           per user, own
                              └ OidcJwt (IdP, k8s SA, CI)                                    network namespace
                             sign_in / list_sites tools                                     egress proxy
```

## V2-A. Identity beyond listed subjects

V1 validates access tokens of listed subjects ([V1-K](raa-v1.md#v1-k-oidc-behind-an-mcp-gateway)).
V2 builds on the same validation:

- **Claim rules.** `[[oidc.rules]]` maps claims (a group, a scope, a service account, a repository) to a
  profile and a server, after `[[oidc.users]]`. The first match wins; no match is refused. A rule that
  matches several people gives them one profile, and so one set of passkeys: allowed for a team
  account only when the rule says so (`shared = true`), and never with `unlock_store`: a Vault profile
  belongs to one user.
- **Workload identity.** The Kubernetes service-account issuer and CI issuers such as GitHub Actions are
  `[[oidc]]` entries like any other. Pods use projected tokens with `audience` set to the RAA URL and a
  short `expirationSeconds`; the agent's MCP client reads the file on each connection (Claude Code
  `headersHelper`), so kubelet rotation needs nothing else.
- **Clients without an MCP gateway.** Opt-in OAuth protected resource metadata (RFC 9728) and the
  matching `WWW-Authenticate` challenge, so that a client runs the OAuth flow against the IdP by
  itself. Off by default: behind an MCP gateway it advertises the wrong URL, and some clients (Cursor)
  stop sending static headers once a server advertises it. An IdP without dynamic client registration
  needs a client registered beforehand.
- **Token exchange.** The MCP gateway, or an agent, exchanges the caller's token (RFC 8693) for one
  whose only audience is this RAA, which ends the shared-audience replay described in V1-K. For RAA it
  is configuration: accept only that audience. To verify: which IdPs and MCP gateways support it.
- Optional TLS listener in the gateway (rustls), for in-cluster traffic without a mesh.

**Decision: JWKS validation or `TokenReview`.** Recommended: JWKS, as in V1. It needs no Kubernetes API
access or RBAC and also serves CI and other IdPs. `TokenReview` would also refuse a token whose pod was
deleted; with JWKS that token stays valid until it expires, which short expiry bounds.

## V2-B. Process separation

The browser, the MCP servers, the gateway and the daemon share UID 10001 in V1. Target: the browser
cannot read `/data`, reach the daemon's administrative socket, or hold an unfiltered CDP endpoint.

- **Pipe mode for the hosted MCP servers.** The daemon starts the browser with
  `--remote-debugging-pipe` and serves each MCP server a CDP WebSocket on loopback with a secret path,
  relaying every frame through the existing filter (`cmd/passless/src/agent/cdp_filter.rs`). The
  relay refuses connections with an `Origin` header and checks the connecting process as
  `cdp_owner.rs` does. Playwright MCP connects with `--cdp-endpoint` as today; chrome-devtools-mcp
  needs `--wsEndpoint` instead of `--browserUrl`, which fetches `/json/version` at the URL's root
  (to verify). Today both refuse pipe-mode profiles (`commands/agent_browser.rs`).
- **Separate UIDs.** The extension's native-messaging relay already reaches the daemon through a
  per-browser-UID sign socket checked with `SO_PEERCRED` (ADR 0014), so the bridge works across UIDs.
  Allow `browser_user` for the RAA profile (today refused for `isolated` profiles,
  `docs/agents/isolated.md`).
- **Per user in a multi-user instance.** This is what makes one safe for users who do not trust each
  other, since there is no pod per user. Browsers of different profiles run as different UIDs, so one user's
  browser cannot read another's profile directory or signal its processes.
- **Rename** the wrapper's internal `agent mcp-session-broker`
  (`cmd/passless/src/commands/mcp_session.rs`), so it is not confused with the ADR's session broker.

**Decision: how the browser gets its own UID in Kubernetes.**

| Option | For | Against |
|---|---|---|
| Daemon as root with only `SETUID`/`SETGID`/`KILL`/`CHOWN`/`FOWNER`, spawning the browser as 10002 | One container, closest to the current code | Root in the pod: refused by the `restricted` Pod Security Standard |
| **Multi-container pod (recommended):** gateway and MCP servers (10001), daemon (10002), a browser launcher (10003). Sockets on a shared `emptyDir`; the launcher starts each Chromium on the daemon's request and passes the CDP pipe to the daemon over the socket (`SCM_RIGHTS`) | No root, passes `restricted`; `/data` and the token Secret are mounted only where needed, so the browser container has neither | New launcher protocol; containers of a pod share loopback, so the gateway's port is reachable from the browser (still behind a token, and loopback navigation stays blocked) |

The compose deployment follows the same split with services sharing a socket volume.

## V2-C. Egress control

V1 blocks private and loopback addresses by URL and, in Kubernetes, with a `NetworkPolicy`. Neither
stops a public name that resolves to a private address (DNS rebinding), nor requests a page makes
itself.

- The browser runs in its own network namespace (bubblewrap `--unshare-net` inside the browser
  container), whose only way out is a proxy reached through a Unix socket.
- The proxy resolves names itself, refuses loopback, private, CGNAT, link-local and metadata
  addresses and the pod's own, and connects to the address it checked. Candidates: smokescreen
  (whether it pins the checked address must be verified) or a small proxy in the gateway crate.
- Chromium: `ProxySettings` policy, `--proxy-bypass-list=<-loopback>` (otherwise loopback bypasses
  the proxy), `WebRtcIPHandling=disable_non_proxied_udp`; Local Network Access policies if Chrome for
  Testing honours them (to verify).

## V2-D. Gateway tools and sessions

- **`list_sites`**: the RP IDs the principal's profile may sign in to, from the daemon's policy.
- **`sign_in(site)`**: navigates and runs the passkey ceremony, then returns `signed_in`,
  `policy_denied` (with the reason the daemon audited) or `failed`. Today an agent sees a policy
  denial only as a failed WebAuthn call in the page.
- **Browser sessions owned by the principal**, not by the connection: an agent that reconnects within the
  idle limit gets its browser back. The 2026-07-28 MCP revision gives this through a handle that stays in
  the conversation ([V2-F6](#v2-f6-the-next-mcp-revision)).
- Tell the client when its browser was replaced (TTL expiry, crash), and restart the
  chrome-devtools server's browser after a crash as the Playwright path already does.

## V2-E. Operations and users

- **Quotas per user:** live sessions (all of a user's tokens and agents together), operations per day
  and browser memory. A user at the limit is refused without affecting the others.
- **Audit per user:** the daemon's audit can be queried and exported by external principal, and the
  gateway logs the same principal, so one user's activity can be handed out without the others'.
- `/healthz` for liveness; a readiness check that includes the daemon and the credential backend.
- **Prometheus metrics** (phase 9a), at `/metrics` on a port of its own, off by default, so that whoever
  reaches the MCP endpoint does not reach them:
  - gateway: live sessions and their limits, session starts and ends by reason, authentication failures
    by reason, refused calls, request duration;
  - daemon: ceremonies by result, policy denials, Vault or `pass` errors and latency, browser starts,
    crashes and memory. The gateway collects them over the administrative socket.
  - No label names a user, a site, a token or a session: that is what the audit logs are for, and it
    keeps the number of series bounded.
  - In the chart: a `ServiceMonitor`, alerts (authentication failures, storage errors, sessions at the
    limit) and a Grafana dashboard, each optional.
- Gateway audit with rotation and a JSON-lines stdout option for cluster log collection; the daemon's
  hash-chained audit stays in `/data`.
- Policy changes from the ConfigMap applied with the daemon's policy reload where it allows them,
  instead of always rolling the pod.

## V2-F. High availability with Vault

The first step, before V2-A to V2-D. The users of a pod that ends can sign in again at once on another.

| | |
|---|---|
| Supported | Passkeys in Vault, users of an identity provider (OIDC), Kubernetes, two or more pods |
| One pod, as in V1 | `local` and `pass` stores, static tokens, compose |
| Not a goal | Moving a live browser to another pod. Chromium's state cannot be handed over; the agent signs in again |
| Assumed | Vault, the identity provider and the ingress are highly available themselves |

Only that combination has no state of its own in the pod: the passkeys are in Vault, encrypted with a key
that every pod gets from the same Secret; the user's access token opens the store; and profiles in Vault
refuse static tokens already, so there is no token file to share.

**What a pod holds today:**

| State | Where | With several pods |
|---|---|---|
| Passkeys | Vault | Unchanged |
| Live session: MCP server, browser, cookies | Memory and processes | Stays; requests are routed to it (V2-F2) |
| Vault token of an open store | Daemon's memory | Stays; each pod logs in with the token of the request |
| Cached passkeys, up to a minute old | Daemon's memory | Stays; a conflict is read again (V2-F1) |
| Audit logs, the daemon's hash-chained | `/data` | One chain per pod, also to standard output (V2-F4) |
| Granted rules | `/data` | None: only the configuration's rules. Approvals already fail closed without a desktop |
| Session limits, authentication back-off | Gateway's memory | Per pod. A user's sessions normally share a pod; during a rollout they can have twice the limit |

### V2-F1. Two pods, one passkey

Vault refuses a write that does not name the version it replaces, but the counter is not safe yet:

- A pod whose cached copy is old fails the sign-in; only the next attempt reads again.
- `sign.rs` reads the passkey and `VaultStorage::store` takes the version from a read of its own. If the
  cache expires in between, an old counter replaces a newer one, and a counter is used twice.

Change: `CredentialStorage` gets a counter step of its own, which `sign.rs` calls instead of `write`. The
default writes the counter plus one, as today. Vault's takes the counter and the version from the same read;
on a conflict it reads again and repeats, within 10 seconds in all, and returns the counter it stored, which
is the one signed. If anything but the counter changed, or a write's result is unknown, the sign-in fails.

Tests: two stores on one fake Vault, alternating, at once, and with the cache expiring in between: no counter
is used twice. A site may still see two sign-ins arrive in the other order, which no design here prevents.

### V2-F2. Requests reach the pod with the session

**Decided: the gateways forward requests to each other.**

| Option | For | Against |
|---|---|---|
| Sticky sessions in the proxy | No code | Needs a proxy that can hash a header, which many MCP gateways cannot |
| Shared store (Redis) of sessions | Common pattern | Another service to run, secure and keep available, to store one name per session |
| **The gateways forward to each other** | Works behind any proxy; nothing else to run | Traffic between pods to protect; a second hop |

**Session handles.** One opaque string: the owner's address, 128 random bits, and a MAC over both and the user,
under a key that all pods share. A gateway connects only to an address it can verify, so a client cannot name
one, and a session on a pod that started a second ago is found without waiting for DNS. A bad MAC, which includes
another user's handle, is answered like an unknown session. Logs show the random part.

**New sessions** go to the user's pod. A headless `Service` lists the pods, also the ones that are not ready;
each gateway orders them in a way that depends only on the user (rendezvous hashing on issuer and subject)
and takes the first that accepts. So a user's sessions normally share one open store and one limit. The chart
keeps a `Deployment`: a `StatefulSet` does not replace a pod whose node is lost until someone removes it.

What makes it try the next pod:

| The user's pod says | Then |
|---|---|
| Nothing: the connection fails (2 seconds) | Next, and skip that pod for a while |
| `draining`, `pod_full` or `unknown_user`, marked as such and sent before it starts anything | Next |
| The user is at their session limit; Vault refuses or is down | Answer the client. Trying on would multiply the limit, or the outage |
| Nothing, after the request was sent | Answer the client that the result is unknown |

A pod that does not know a valid token's user yet (a rollout) asks the others before it refuses. A draining
pod still routes new sessions that reach its public port. Tool calls are never sent twice.

**The hop.**

- A separate port that only serves peers and never forwards, under a versioned path (`/peer/v1/mcp`).
- Mutual TLS, mostly so that an address that another pod got meanwhile is not taken for a peer. One
  certificate for all pods, from a CA used for this release only; both are read again when they change.
  Without it the gateway refuses to start with peers.
- The first gateway authenticates before it forwards, and the owner again. A peer is believed only for the
  client's address.
- Keep-alive finds a dead peer within 20 seconds. A request in flight then gets "result unknown", not 404,
  which would invite the client to repeat a click.
- The chart's network policy opens the peer port between the release's own pods.

**The next MCP revision** (2026-07-28) removes `initialize` and `Mcp-Session-Id`. So the route is defined as:
the owner of the session handle if there is one, else the user's pod. [V2-F6](#v2-f6-the-next-mcp-revision) says
where the handle travels.

### V2-F3. Upgrades without cutting sessions

- **Draining**, only with several pods: refuse new sessions, keep serving, and stop when no session is left or
  after `drain_timeout` (10 minutes). A session idle for 5 minutes counts as finished; both are settings. What
  is left then ends in parallel. With one pod the default is 0: the new pod waits for the old one, so draining
  would be an outage. If the daemon dies, the gateway stops at once.
- **`/readyz`:** the daemon answers, the gateway is not draining, and it has had each identity provider's keys
  once. Not whether Vault or the provider answer now: an outage would take every pod out together.
- **Chart:** `replicaCount`, `RollingUpdate`, `PodDisruptionBudget`, spread over nodes, a grace period derived
  from the drain limit. Refused at install unless users come from `oidc`, passkeys are in Vault, and the peer
  certificate and key are set. `/data` is an `emptyDir`.
- **Room.** Kubernetes does not wait for draining pods, so a rollout can have twice the pods for a while.
- **Two-step changes.** Rotating the encryption key: first add the new one as the previous key, then swap
  them. The same for a new CA and, over two releases, for the stored format. The second step must wait until
  no old pod is left, which `kubectl rollout status` does not tell; the README gives the command.
- **Revoking at once.** Draining pods keep the old users and rules. To remove someone immediately, delete the
  old pods without grace; `docs/raa/oidc.md` must say so.

### V2-F4. Metrics and audit

- Metrics, only what this needs: sessions and their ends, forwards and failures, counter conflicts, storage and
  Vault errors, drain time and sessions cut. The rest of [V2-E](#v2-e-operations-and-users), with alerts and the
  dashboard, comes later.
- The gateway's and the daemon's audit also to standard output, as JSON lines with the pod's name and, for the
  daemon, the fields of its hash chain, so that collected lines can be verified. The chain is per pod.
- "No record, no signature" holds for the pod's own file. If a node dies before its last lines are collected,
  they are lost: several pods need a log collector, and accept that window. Standard output that blocks never
  holds up a signature; a metric counts the lines dropped.

### V2-F5. Users and restarts

Adding a user changes the configuration and replaces the pods, whose sessions drain. The claim rules of V2-A do
not end that: a Vault profile belongs to one user, and the daemon cannot add profiles while it runs. Only
[V2-G](#v2-g-users-without-a-restart) does.

Several pods do not separate users better than one does. A browser exploit in V2-F can also read the peer
certificate, and the tokens that pass through its pod. Until [V2-B](#v2-b-process-separation), share an
instance only between users who trust each other.

### V2-F6. The next MCP revision

The revision [2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/changelog) has no `initialize`
and no `Mcp-Session-Id`. State that spans requests "**MUST** be referenced by an explicit identifier the client
passes on each request" ([Statelessness](https://modelcontextprotocol.io/specification/2026-07-28/basic/index#statelessness)),
an ordinary tool argument that the model carries
([Stateful Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#stateful-tools),
[SEP-2567](https://modelcontextprotocol.io/seps/2567-sessionless-mcp)).

**Decided: the agent opens its browser and names it in every call.** The gateway adds a tool,
`passless_open_browser`, which starts a session and returns its handle, and a required argument `browser` to
every other tool. A call without it, or with a handle that is unknown, ended, forged or another user's, gets a
tool error that says to open a browser; it is never matched to one that is already open. The result of
`passless_open_browser` is the handle and nothing else: opencode's model writes code that passes the whole result on.

| Instead | Why not |
|---|---|
| The handle in `_meta`, a header or a cookie | A server cannot make clients send one back |
| What clients put in `_meta` themselves | No common key: opencode names the agent (`ai.opencode/sessionID`), Claude Code only the call |
| Without a handle, use the user's only browser | Two agents would click in each other's pages: subagents share a connection |
| Without a handle, open a new one | An agent that ignores the handle opens one per call |

**Several agents of one user** each open a browser, up to `max_sessions_per_token`. Now the model decides when to
open one, and in a test one agent opened four for one task. So at the limit only a browser idle for 5 minutes is
replaced, the longest idle first; otherwise the call gets a tool error that says so. Sessions of the older
revisions are replaced as today. Agents share a browser only if one gives the other its handle, and their calls
then take turns. There is no `DELETE`: a browser ends by the idle timeout, which the tool's description states.

**Allow-lists.** `passless_open_browser` is always allowed, since an operator's own list does not name it; an MCP
gateway that filters tools must add it. `browser` is required on the `passless_*` tools too: `passless_scrape`
reads with that browser's cookies.

**The handle is a name, not a credential.** It will be in transcripts and prompts. Every request still needs the
user's token, and the session must belong to that user (or static token); with several pods the MAC also refuses
another user's handle before anything is forwarded. So a page that names a handle cannot lead an agent to another
user's browser. People who share one static token are one user here, and can use each other's handles. It is the
handle of V2-F2, short because a model copies it: 48 characters with an IPv4 owner, 22 with one pod. It is not
mirrored into a header (`x-mcp-header`), which would put it in proxy logs; the gateways read the body anyway.

**Both revisions on `/mcp`**, which
[Versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning#backward-compatibility-with-initialization-based-versions)
allows. Origin and token are checked first, as today. `initialize` always follows the old rules. Any other request
follows the new ones if its `MCP-Protocol-Version` is 2026-07-28 or later, or its `_meta` has
`io.modelcontextprotocol/protocolVersion`; an empty `_meta` does not count, since agentgateway adds one to old
requests. The rest is served as today. Under the new rules:

| Request | Answer |
|---|---|
| `server/discover` | The versions, `tools` as the only capability, and instructions to open a browser. Any pod, no browser |
| `tools/list` | Any pod, no browser. The list depends only on the browser server, so each pod reads it once from a session that it opens and ends for that, and keeps it |
| `tools/call` | `passless_open_browser` goes to the user's pod, any other to the owner of its handle |
| Anything else | 404 with -32601. Without `listChanged`, clients have no reason for `subscriptions/listen` |
| Headers missing or different from the body; a version not supported; `_meta` incomplete | 400 with -32020; -32022 and the versions; -32602 |
| `Mcp-Session-Id` | Ignored |

The first two also carry the required `ttlMs` (5 minutes) and `cacheScope` (`private`: the token chooses the browser
server).

**The gateway translates.** `@playwright/mcp` 0.0.88 and `chrome-devtools-mcp` 1.17.0 answer `server/discover` with
"method not found", and `initialize` for 2026-07-28 with 2025-11-25. So the gateway opens each session with an
`initialize` of its own, removes `browser` and the revision's `_meta` fields from a call (chrome-devtools-mcp and
the `passless_*` tools refuse unknown arguments), and adds `resultType` and the server's name to the result. The
wrapper does not change.

**Failures.** A lost pod is a tool error too, so recovery no longer depends on the client (V2-F0), only on the
model. "Result unknown" must be a complete tool result: when a response breaks off, clients "**MUST** re-issue"
the request (changelog, major change 9), which would repeat a click. If the pod that took the request dies while
the owner lives, that can still happen. A client that disconnects cancels its request: a call that still waits for its
turn is dropped, one that has started completes, as today.

**What clients speak** (tested on 2026-12-23 against today's gateway and a stand-in for the new revision):

| | Today's gateway | The new revision |
|---|---|---|
| Claude Code 2.1.357 | Tries `server/discover`, falls back to `initialize` | Uses it |
| opencode 2.6.6 | The same; one session per directory | Uses it; one connection for all directories |
| agentgateway 1.8.1, one target | Passes both on; the client falls back | Passes it on; a call's arguments arrive unchanged |

So nothing is broken today, and the old revision stays for clients that know no other.

**Do models keep the handle?** In short runs with a stand-in that requires it, yes: Claude Code (Haiku) and
opencode made about 200 calls, with subagents and one `/compact` in Claude Code. The one wrong handle was the whole
text of a result that held more than the handle. After their browser was ended, both opened another. Claude Code
ignored a page that told it to use a different handle.

**What it changes in V2-F2**, so that neither part is built twice:

- *Handles:* the format above, for both revisions. Finding and opening a session take a user and a handle, not
  headers and an `initialize` message.
- *Forwarding:* the gateway reads the body before it chooses a pod. A peer gets the body and the MCP headers as they
  came. What a peer answers is a marker, which the first gateway turns into the client's form: 404 or a tool error.
- *Release:* together with the first one that has several pods. Clients remember which revision a server speaks, so
  a rollout must not mix pods with and without it. Later, it would need a setting, turned on once all pods know it.

**Not verified:** hours-long conversations, compaction in opencode (test both before the release); Cursor;
agentgateway with several targets; whether a pod can read the tool list when it starts. If not, its first
`tools/list` must not end a browser of the user who asks to make room.

### V2-F0. Before building: do clients recover?

A lost pod means 404 for its sessions, and the MCP client must open a new one. Clients have only recently
started to, and not all do. Check Claude Code, opencode, Cursor and an MCP gateway by ending a session under
each. **If one that matters does not recover**, the gateway opens the new session itself and tells the agent
that its browser is new; that work then joins step 2.

## V2-G. Users without a restart

Decided: this was "Later" (phase 8c), and is the last part of V2. A valid token of a user in an allowed group gets a profile from a
template, with their own Vault folder; no configuration change and no restart. Removing the user from the
group ends it.

It needs process separation first, since it lets anyone in that group into the instance; the daemon must learn
to add profiles while it runs; and the gateway must stop refusing users it was not started with.

## Release gate

High availability, on kind with three pods on several nodes, the network policy on, a real Vault, and Kanidm
behind an MCP gateway:

- Kill a pod during use: the others' sessions go on, and its users sign in again at the first try. Cut a node
  off: the same within a minute. A tool call in flight says that its result is unknown.
- Start a session on a pod that has just started and use it at once through another.
- Replace all pods while agents work, twice within one drain: no session active within the idle limit is cut.
  Add and remove a user meanwhile.
- Kill the daemon of one pod: that pod ends at once.
- Two agents of one user, through different pods, sign in with one passkey at once: no counter is used twice.
- The V1 cross-user negative tests, sent to a pod that is not the owner. Refused: a changed session handle, a
  peer without a certificate or from another CA, and a valid peer without the user's token.
- Vault sealed, then the identity provider down, a minute each, also during a rollout: ready pods stay ready,
  live pages go on, sign-ins fail clearly, and all recovers without a restart.
- Both MCP revisions at once, through different pods: two agents of one user have a browser each, a user with
  another's handle gets the error of an unknown one, an ended browser is a tool error, and an agent that opens too
  many does not end the browser another one is using.
- Rotate the encryption key, and renew the peer certificate, during use.
- From V1 to this release, with its expected interruption. From then on, every release with pods of both.

The rest:

- E2E: a pod's service-account token maps to the right profile; wrong audience, expired, unknown
  issuer and bad signature are refused; the daemon audit names the service account on every record.
- E2E: a client without an MCP gateway signs in through the advertised metadata.
- E2E: a new user of an allowed group signs in with a passkey from their own Vault folder, with no pod
  replaced; once out of the group, their access ends when their token expires. Others are refused.
- The V1 cross-user negative tests, repeated from a compromised browser's UID: another user's store,
  browser profile, CDP endpoint and session are unreachable. One user's quota does not affect another.
- E2E: from the browser's UID, `/data`, the token Secret, the administrative socket and the
  browser's unfiltered CDP pipe are unreachable.
- The RAA smoke's browser-escape checks pass, plus DNS-rebinding checks against the egress proxy.
- The chart passes the `restricted` Pod Security Standard.
- Security review of all V2 changes.

## Order

Each step is a release of its own.

| Step | What | Needs |
|---|---|---|
| 0. Close V1 | Security review and its fixes; real clients and V2-F0; design of the next MCP revision | |
| 1. Foundations | V2-F1; the metrics and audit output of V2-F4; `/readyz` | 0 |
| 2. High availability | V2-F2, V2-F3, the next MCP revision, the gate above | 1 |
| 3. Isolation | V2-B pipe relay, then a UID per browser; V2-C egress control | 1 |
| 4. Users and operations | V2-A claim rules and workload identity; V2-G; V2-D tools; quotas, audit per user, dashboard | 2, 3 |

One-way sync ([V1-O](raa-v1.md#v1-o-one-way-sync-from-the-client)) is independent. Its counters based on the
clock replace the "plus one" of V2-F1, so V2-F1 keeps that rule in one place.

V2-B's pipe-mode relay is also the base for the session broker (phase 5), whose filter mode denies
cookie access and redacts cookie headers so an authenticated session cannot be exported.
