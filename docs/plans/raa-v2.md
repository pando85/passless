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

- `CredentialStorage` gets a counter step of its own, which `sign.rs` calls instead of `write`. The default
  writes the counter plus one, as today. Vault's, on a conflict, reads the passkey again and repeats, up to
  three times, and returns the counter it stored: that one is signed.
- If anything but the counter changed meanwhile, or the result of a write is unknown (a timeout), it fails.
- Tests: two stores on one fake Vault, alternating and at once: every sign-in succeeds and no counter is
  used twice. The same with a real Vault in the agent E2E.

Useful with one pod too: another client of the same Vault folder causes the same conflict.

### V2-F2. Requests reach the pod with the session

**Decided: the gateways forward requests to each other.**

| Option | For | Against |
|---|---|---|
| Sticky sessions in the proxy | No code | Needs a proxy that can hash a header, which many MCP gateways cannot |
| Shared store (Redis) of sessions | Common pattern | Another service to run, secure and keep available, to store one name per session |
| **The gateways forward to each other** | Works behind any proxy; nothing else to run | Traffic between pods to protect; a second hop |

**Finding pods.** A headless `Service` that also lists pods that are not ready (a draining pod still has
sessions). Each gateway resolves it every few seconds. No Kubernetes API access. The chart keeps a
`Deployment`: a `StatefulSet` does not replace a pod whose node is lost until someone removes it, and cannot
start the new pod before it stops the old one.

**Session IDs.** `<pod tag>.<256 random bits>`; the tag is a short hash of the pod's address. The gateway
compares it with the tags of the pods it resolved, so a request can never name an address. An unknown tag, or
a pod that is gone, is 404: the MCP client starts a new session.

**New sessions** go to the user's pod: the pods in an order that depends only on the user (rendezvous hashing
on issuer and subject), the first that accepts. So a user's sessions share one open store and one limit. A
pod that drains, is full, or does not yet know the user (a rollout) refuses, and the next is tried. Only
`initialize` is ever tried twice, and only if the first pod refused it or could not be reached; a tool call
never is.

**The hop.**

- A separate port that only serves peers, and never forwards. Mutual TLS: one certificate for all pods from
  a Secret, checked against its CA and a fixed name; read again when it changes (cert-manager renews it).
- The first gateway authenticates the request before it forwards it, so that nobody can use it to load
  another pod. The owner authenticates the user's access token again and applies every check itself: a peer
  is believed only for the client's address.
- Without the certificate the gateway refuses to start with peers. There is no plain-text mode: the hop
  carries access tokens.
- Connecting times out after 2 seconds; a tool call has no limit of its own, as today.

The path has a version (`/peer/v1/mcp`), since pods of two releases talk to each other during an upgrade.

### V2-F3. Upgrades without cutting sessions

- **Draining.** Today SIGTERM closes the listener at once. New order: refuse new sessions, keep serving both
  ports, and stop when no session is left or after `drain_timeout` (10 minutes by default). A session that is
  idle for a minute counts as finished. The entrypoint already stops the daemon after the gateway.
- **`/readyz`:** the daemon answers and the gateway is not draining. Not Vault nor the identity provider: an
  outage would take every pod out at once, and with them the live sessions. Those are metrics and alerts.
- **Chart:** `replicaCount`, `RollingUpdate` with one pod more and none less, `PodDisruptionBudget`, spread
  over nodes, grace period above the drain limit. More than one replica is refused at install unless every
  user comes from `oidc`, passkeys are in Vault, and the peer certificate is set. `/data` is an `emptyDir`.
- **Rotating the encryption key** takes two rollouts, since old and new pods read the same passkeys: first
  add the new key as the previous one, so that every pod can read it, then swap them. `helm upgrade` cannot
  check that; the README says so.
- **Stored format.** A release that changes the passkey envelope must read the new format one release before
  it writes it.

### V2-F4. Metrics and audit

First, since the rest is hard to run blind.

- The metrics of [V2-E](#v2-e-operations-and-users). Several pods add: forwarded requests and failures,
  sessions by pod, counter conflicts, drain time and sessions cut by it, Vault logins and errors.
- The gateway's and the daemon's audit also to standard output as JSON lines, with the pod's name. The daemon
  keeps its rule: no record, no signature. Its hash chain is per pod and starts with a record that says so.
  Once a pod is gone only the collected copy is left, so several replicas need a log collector.

### V2-F5. Users and restarts

Adding a user changes the configuration, and so replaces the pods one by one, each after its sessions end.
Accepted for this step; the claim rules of [V2-A](#v2-a-identity-beyond-listed-subjects) end it.

Several pods do not separate users better than one does: until
[V2-B](#v2-b-process-separation), share an instance only between users who trust each other.

### V2-F0. Before building: do clients recover?

All of this counts on MCP clients opening a new session after a 404. Check it first with Claude Code,
opencode, Cursor and an MCP gateway, by ending a session under each. If one does not, its users see an error
until they reconnect by hand, and that decides how much effort draining is worth.

## Release gate

High availability, on kind with three pods, a real Vault and Kanidm behind an MCP gateway:

- Kill a pod during use, and separately cut its node off: the others' sessions go on; its users sign in on
  another pod at the first try.
- Roll all pods while agents work: no session that ends within the drain limit is cut.
- Two agents of one user, started through different pods, sign in with one passkey at once.
- The V1 cross-user negative tests, sent to a pod that is not the owner; a forged pod tag, a replayed
  forwarded request and a client pretending to be a peer are refused.
- Vault sealed for a minute: every pod stays ready, live pages go on, sign-ins fail clearly, and all
  recovers without a restart.
- Rotate the encryption key and the peer certificate during use.
- An upgrade from the previous release, with pods of both at once.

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

Each step is a release of its own.

| Step | What | Needs |
|---|---|---|
| 0. Close V1 | Security review and its fixes; real clients, with V2-F0 | |
| 1. Foundations | V2-F1; metrics; audit to standard output; `/readyz` and draining. All help with one pod | 0 |
| 2. High availability | V2-F2, the chart with several replicas, the gate above | 1 |
| 3. Isolation | V2-B pipe relay, then a UID per browser; V2-C egress control | 1 |
| 4. Identity and operations | V2-A claim rules and workload identity; V2-D tools; quotas and audit per user | 2 |

One-way sync ([V1-O](raa-v1.md#v1-o-one-way-sync-from-the-client)) is independent. Its counters based on the
clock replace the "plus one" of V2-F1, so V2-F1 keeps that rule in one place.

V2-B's pipe-mode relay is also the base for the session broker (phase 5), whose filter mode denies
cookie access and redacts cookie headers so an authenticated session cannot be exported.
