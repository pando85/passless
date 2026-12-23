# RAA V2 plan

What follows [RAA V1](raa-v1.md), in two steps. First, high availability with Vault: several pods serve the
same users, so an upgrade or a lost node ends the sessions of one pod only. Then, users and agents no longer
have to be listed one by one, and a browser no longer shares the daemon's UID or another user's. It
completes phases 4, 8 and 9 of [ADR 0015](../decisions/0015-remote-agent-authentication.md) except automatic
user provisioning, plus the hardening V1 left open. Passkeys only.

**Out of V2:** automatic user provisioning (phase 8c), the session broker (phase 5), password and TOTP
login (phase 6, which needs the broker), remote approvals and the management API (phase 7).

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
  account only when the rule says so (`shared = true`).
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
- **Browser sessions owned by the principal**, not by `Mcp-Session-Id`: a client that reconnects, or
  idles within the profile's TTL, gets its browser back. The 2026-07-28 MCP revision retires
  `Mcp-Session-Id` and the initialize handshake; the gateway negotiates up to 2025-11-25
  (`tools/raa-gateway/src/server.rs`) and must support the stateless revision before clients drop
  the older ones.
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
| Session limits, authentication back-off | Gateway's memory | Per user limits hold through routing; the back-off stays per pod |

### V2-F1. Two pods, one passkey

Writing the signature counter checks the version it replaces, so pods cannot overwrite each other. But a pod
whose cached copy is old fails the sign-in: the write is refused, and only the next attempt reads again.

- On that conflict, read the passkey again and retry the whole step, up to three times, before signing. The
  counter in the signature is always the one that was stored.
- Never sign after an unknown result (a timeout): fail, as today.
- Test: two daemons on one Vault sign with the same passkey, alternating and at once; every sign-in
  succeeds and every counter is used once.

Useful on its own: today a passkey shared with another client of the same Vault folder fails the same way.

### V2-F2. Requests reach the pod with the session

**Decided: the gateways forward requests to each other.**

| Option | For | Against |
|---|---|---|
| Sticky sessions in the proxy | No code | Needs a proxy that can hash a header; many MCP gateways cannot, and it depends on `Mcp-Session-Id`, which the 2026-07-28 MCP revision retires |
| Shared store (Redis) of sessions | Common pattern | Another service to run, secure and keep available, to store one name per session |
| **The gateways forward to each other** | Works behind any proxy; nothing else to run | Traffic between pods to protect; a second hop |

How:

- A `StatefulSet` with a headless `Service` gives every pod a stable name. A session ID carries the number
  of its pod; the gateway maps it to a configured peer, never to an address from the request.
- A **new** session goes to the user's pod: the same user always hashes to the same ready pod (rendezvous
  hashing on issuer and subject). So a user's sessions share one open store and one limit, and conflicts
  of V2-F1 only happen while pods come and go. If that pod is full, the next one in the user's order.
- The owner checks the user's access token again. A forwarded request is trusted for nothing but the client
  address, and is never forwarded twice.
- Between pods: mutual TLS with a certificate from a Secret (cert-manager), since the hop carries access
  tokens. Refuse to start with peers and without it, unless the operator states that the network
  encrypts (a mesh).
- If the owner is gone: 404, which tells an MCP client to start a new session.

The stateless MCP revision needs no more than this: without a session ID, the user's pod is the route.

### V2-F3. Upgrades without cutting sessions

- `/readyz`: the daemon answers, Vault and the identity provider's keys were reachable lately. `/healthz`
  stays for liveness. An outage of Vault must not take every pod out at once: live sessions go on.
- On SIGTERM: not ready, no new sessions, live ones go on until they are idle or `drainTimeout` passes
  (default 10 minutes, below `terminationGracePeriodSeconds`). A forwarded request still arrives.
- Chart: `replicas`, one pod at a time, `PodDisruptionBudget`, spread over nodes. More than one replica is
  refused at install without OIDC and Vault.
- No volume in this mode: `/data` is an `emptyDir`.

### V2-F4. Audit

- The metrics of [V2-E](#v2-e-operations-and-users) come before, since the rest is hard to run blind. Several
  pods add: forwarded requests and their failures, sessions by pod, counter conflicts, drain time and the
  sessions cut by it, Vault logins.
- The gateway's and the daemon's audit to standard output as JSON lines, with the pod's name. The daemon
  keeps its rule: no record, no signature. Its hash chain is per pod and starts with a record that says so;
  the log collector keeps it once the pod is gone.

### V2-F5. Users and restarts

Adding a user changes the configuration, and so restarts the pods one by one, each waiting for its live
sessions. Accepted for this step; the claim rules of [V2-A](#v2-a-identity-beyond-listed-subjects) end it.

Several pods do not separate users better than one does: until
[V2-B](#v2-b-process-separation), share an instance only between users who trust each other.

## Release gate

High availability, on kind with three pods, a real Vault and Kanidm behind an MCP gateway:

- Kill a pod during use: the others' sessions go on; its users sign in on another pod at the first try.
- Roll all pods while agents work: no session that ends within the drain limit is cut.
- Two agents of one user, started through different pods, sign in with one passkey at once.
- The V1 cross-user negative tests, sent to a pod that is not the owner; a forged pod number, a replayed
  forwarded request and a client pretending to be a peer are refused.
- Vault sealed for a minute: live pages go on, sign-ins fail clearly, all recovers without a restart.

The rest:

- E2E: a pod's service-account token maps to the right profile; wrong audience, expired, unknown
  issuer and bad signature are refused; the daemon audit names the service account on every record.
- E2E: a client without an MCP gateway signs in through the advertised metadata.
- The V1 cross-user negative tests, repeated from a compromised browser's UID: another user's store,
  browser profile, CDP endpoint and session are unreachable. One user's quota does not affect another.
- E2E: from the browser's UID, `/data`, the token Secret, the administrative socket and the
  browser's unfiltered CDP pipe are unreachable.
- The RAA smoke's browser-escape checks pass, plus DNS-rebinding checks against the egress proxy.
- The chart passes the `restricted` Pod Security Standard.
- Security review of all V2 changes.

## Order

```text
V2-F1 ───────────────────────────────────┐
V2-E (metrics) ─▶ V2-F4 ─▶ V2-F2 ─▶ V2-F3 ┴─▶ release: high availability

V2-A ───────────────────────────────┐
V2-B (pipe relay ─▶ UIDs) ─▶ V2-C ──┼─▶ release: the rest
V2-D, V2-E (quotas, audit per user) ┘
```

V2-F1 also helps with one pod and can ship at any time.

V2-B's pipe-mode relay is also the base for the session broker (phase 5), whose filter mode denies
cookie access and redacts cookie headers so an authenticated session cannot be exported.
