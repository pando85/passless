# RAA V2 plan

The release after [RAA V1](raa-v1.md): agents in the same Kubernetes cluster authenticate with their
service-account tokens, and the browser no longer shares the daemon's UID. It covers phase 4 of
[ADR 0015](../decisions/0015-remote-agent-authentication.md) plus the hardening V1 left open. Still
one user per instance, passkeys only.

**Out of V2** (ADR order, unchanged): the session broker (phase 5), password and TOTP login
(phase 6, which needs the broker), remote approvals and the management API (phase 7), multi-user
(phase 8).

## Usage it is built for

- One RAA instance per user, deployed with the V1 Helm chart, one replica.
- Agents are pods in the same cluster. Each presents a projected service-account token with the
  RAA's audience; the gateway maps it to a profile. Static tokens stay for clients outside the
  cluster (a laptop's Claude Code, claude.ai connectors).
- Headless: rules are `allow` or `deny`; `request` keeps failing closed.

```text
agent pod ─Bearer <SA JWT>─▶ raa-gateway ─────────────▶ passless daemon ──pipe (filtered)──▶ Chromium
                             PrincipalAuthenticator       policy, audit, signing             browser UID,
                              ├ StaticToken               CDP relay ◀─ MCP servers           own network
                              └ OidcJwt (k8s SA, CI)                                         namespace
                             sign_in / list_sites tools                                     egress proxy
```

## V2-A. Principal authenticator and workload identity

- Extract the `PrincipalAuthenticator` interface the ADR describes; V1 checks tokens inline
  (`tools/raa-gateway/src/server.rs`, `Gateway::authenticate`). `Principal` stops being a token:
  `{scheme, subject, profile, server}`, with the external principal built from it
  (`token:<id>`, `k8s:<namespace>/<service account>`, `oidc:<issuer name>:<sub>`).
- `OidcJwt`: issuers in `gateway.toml`, each with discovery or a JWKS URL, accepted audiences,
  allowed algorithms, clock skew, and rules mapping claims to a profile and a server. The first
  issuer is the cluster's service-account issuer; GitHub Actions OIDC works the same way.
- Kubernetes: projected tokens with `audience` set to the RAA URL and a short `expirationSeconds`;
  the agent's MCP client reads the file on each connection (Claude Code `headersHelper`), so kubelet
  rotation needs nothing else. The chart gains values for the issuer and for the `NetworkPolicy`
  that lets the gateway fetch the JWKS.
- Every use is audited with the scheme and subject; the token is never logged.
- Static tokens and JWTs can be enabled together. OAuth protected resource metadata is not
  advertised by default: some clients (Cursor) stop sending static headers once a server does.
- Optional TLS listener in the gateway (rustls), for in-cluster traffic without a mesh.

**Decision: JWKS validation or `TokenReview`.** Recommended: JWKS. It needs no Kubernetes API access
or RBAC and also serves CI and other IdPs. `TokenReview` would also refuse a token whose pod was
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

## V2-E. Operations

- `/healthz` for liveness; a readiness check that includes the daemon and the credential backend.
- Prometheus metrics: sessions, authentication failures, refusals, ceremonies, browser memory.
- Gateway audit with rotation and a JSON-lines stdout option for cluster log collection; the daemon's
  hash-chained audit stays in `/data`.
- Policy changes from the ConfigMap applied with the daemon's policy reload where it allows them,
  instead of always rolling the pod.

## Release gate

- E2E: a pod's service-account token maps to the right profile; wrong audience, expired, unknown
  issuer and bad signature are refused; the daemon audit names `k8s:<ns>/<sa>` on every record.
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

V2-B's pipe-mode relay is also the base for the session broker (phase 5), whose filter mode denies
cookie access and redacts cookie headers so an authenticated session cannot be exported.
