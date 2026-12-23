# RAA V2 plan

The release after [RAA V1](raa-v1.md): users and agents no longer have to be listed one by one, and
a browser no longer shares the daemon's UID or another user's. It completes phases 4 and 8 of
[ADR 0015](../decisions/0015-remote-agent-authentication.md) except automatic user provisioning, plus
the hardening V1 left open. Passkeys only.

**Out of V2:** automatic user provisioning (phase 8c), the session broker (phase 5), password and TOTP
login (phase 6, which needs the broker), remote approvals and the management API (phase 7), and
[high availability](#after-v2-high-availability) (phase 9b).

## Usage it is built for

- The V1 Helm chart in either mode, one replica: single-user or multi-user.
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

## Release gate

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
V2-A ───────────────────────────────┐
V2-B (pipe relay ─▶ UIDs) ─▶ V2-C ──┼─▶ release
V2-D ───────────────────────────────┤
V2-E ───────────────────────────────┘
```

## After V2: high availability

One pod serves everyone today, so an upgrade or a node failure ends every session. The target is that it
ends only the sessions of that pod, and that their users can start again at once. Moving a live browser to
another pod is not a goal: Chromium's state cannot be handed over, and a new passkey sign-in is cheap.

**Vault mode only.** Vault writes already check the version they replace, so two pods cannot overwrite each
other's changes. `local` and `pass` stay at one replica: their stores have a single writer.

What has to change first:

- **Routing.** A session lives in the pod that started it. Either the proxy in front keeps a session on
  its pod by `Mcp-Session-Id`, or a pod forwards a request to the owner. Recommended: forwarding, because
  not every MCP gateway can do the former, and V2-D's sessions by principal need it anyway.
- **State on `/data`.** Token hashes from a Secret, audit to stdout with a chain per pod, granted rules
  only from the configuration. The pods then need no volume.
- **Conflicts.** Two pods that sign with the same passkey at once: the second counter write is refused by
  Vault. It must read again and retry, never return a signature with a stale counter.
- **Limits and lockouts.** Sessions per user and the authentication back-off count per pod today. Decide
  whether to share them or to document them as per pod.
- **Upgrades.** A stopping pod refuses new sessions and waits for the live ones, up to a limit. The chart
  moves to `RollingUpdate` with a `PodDisruptionBudget` and spreads the pods over nodes.

It needs the session work of V2-D and the metrics of V2-E.

V2-B's pipe-mode relay is also the base for the session broker (phase 5), whose filter mode denies
cookie access and redacts cookie headers so an authenticated session cannot be exported.
