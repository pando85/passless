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
agent pod ─Bearer <SA JWT>─▶ raa-gateway ─────────────▶ passless daemon ──pipe (filtered)──▶ a slot per session:
person ─Bearer <JWT>───────▶ PrincipalAuthenticator       policy, audit, signing             Chromium, MCP server,
                              ├ StaticToken               CDP relay                          own container, UID and
                              └ OidcJwt (IdP, k8s SA, CI)                                    network namespace,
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

The browser, the MCP servers, the gateway and the daemon share UID 10001 in V1. Target: a browser that a page has
taken over reaches its own session and nothing else: not `/data`, a Secret, the daemon's administrative socket,
another user's browser, or the network behind the pod.

**Decided: everything that handles page content runs in a slot.** A slot is a container of the same image with its
own UID and nothing mounted from `/data` or a Secret. It runs one session at a time: Chromium and its MCP server.
The gateway and the daemon stay together in the `raa` container, as UID 10001.

```text
container raa (10001)                         container browser-1 (10011), browser-2 (10012), ...
┌──────────────────────────────┐              ┌──────────────────────────────────────────────┐
│ raa-gateway                  │  launcher    │ launcher (PID 1), egress proxy               │
│ passless daemon ◀────────────┼── socket ────┼─┐ starts, kills, wipes                       │
│   CDP relay + filter         │  (SCM_RIGHTS)│ ▼ own user, network, IPC namespaces for each │
│   sign transport             │              │ ┌──────────────────────────────────────────┐ │
│ /data, Secrets               │              │ │ MCP server ──▶ relay socket (daemon)     │ │
└──────────────────────────────┘              │ │ Chromium ──pipe──▶ daemon                │ │
                                              │ │   └ extension ──▶ sign socket (daemon)   │ │
                                              │ │   └ pages ──▶ 127.0.0.1:1080 (proxy)     │ │
                                              │ └──────────────────────────────────────────┘ │
                                              └──────────────────────────────────────────────┘
```

| Option | For | Against |
|---|---|---|
| A daemon or launcher that changes UID | One container | Needs root with `SETUID`, `SETGID` and `KILL`: refused by the `restricted` Pod Security Standard. A setuid helper needs `allowPrivilegeEscalation`, refused too |
| One UID, a sandbox (bubblewrap) per browser | One container, no root | Needs `mount` in the seccomp profile, and a masked `/proc` cannot be mounted again: the browsers would see each other's processes under one UID |
| One UID; user, PID and network namespaces and Landlock per session | One container, any number of sessions | Between users only Landlock protects the files, on nodes that have it; one memory limit for all |
| A pod per browser | Separate network and limits | Rights on the Kubernetes API, seconds per start; nothing for compose |
| **A fixed number of browser containers** | No root, no capability, no setuid; processes, files and memory are separate because the containers are; works in compose | Containers that wait idle (a few MB each, but the scheduler counts what each requests); their number is set at install |

The slots belong to no user, so [V2-G](#v2-g-users-without-a-restart) needs no new container for a new user. An
earlier plan put the gateway and the daemon in containers of their own as well. With the MCP servers in the slots,
neither handles page content any more, and the gateway may start a session for any user anyway. It would also need
root once, to give files in `/data` to another UID. It stays possible later.

### Components and privileges

| | UID | Mounts | May |
|---|---|---|---|
| Gateway, daemon | 10001 | `/data`, configuration, Secrets, the launcher socket's directory | Everything, as today. No longer creates namespaces, so the runtime's default seccomp profile should be enough |
| Launcher | 10011 and up, one per slot | The launcher socket's directory (read-only), memory volumes for `/browser`, `/tmp` and `/dev/shm` | Create namespaces (Chromium's sandbox needs the same seccomp profile already), start and kill the others |
| Proxy, a new process per session | The slot's | The same | Open connections for the browser. In a user namespace of its own, so it cannot touch the launcher |
| Chromium, MCP server | The slot's | The same, seen from their own namespaces | Talk to the three sockets above. No network interface but a loopback of their own |

All drop every capability and run with `no-new-privileges` and a read-only root. Chromium keeps its sandbox.
`fsGroup` 10001 (`group_add` in compose) only lets the slots open the launcher socket.

### The launcher

A small Rust program (`raa-browser`), PID 1 of the slot. It has no configuration but the socket's path, and opens
no port: it connects to the daemon and waits for work.

- **Before it connects**, it tries what a session needs: the namespaces, with their loopback interface up (some hosts
  allow the namespace but nothing in it). If that fails it says which host setting is missing and exits. There is no
  mode without the namespaces. It also empties the volumes, which survive a restart of the container.
- **One connection, for the launcher's whole life.** The daemon refuses a second one from the same UID
  (`SO_PEERCRED`) while the first is open, and for a second after it closed unexpectedly. The browser has the same UID:
  if the connection closed at the end of each session, a browser that was taken over could connect before it is
  killed, pose as a free slot and get the next user's session. The daemon also refuses its own UID, and 65534, which
  is how it sees a container of another user namespace.
- **Start.** The daemon sends the command line, the files (extension with the session's bearer, native messaging
  manifest, preferences) and its ends of the pipes. The launcher creates the namespaces, and in them three listening
  sockets: the proxy's, and the relay's and the sign transport's, which it passes to the daemon. The daemon accepts on
  them from its own container, so no path or port is shared between slots.
- **The MCP server starts first**, its standard streams connected to the gateway's wrapper by such pipes, and the
  browser at the first tool call, as today. The seccomp profile refuses `setns`, so the browser gets namespaces of its
  own: the MCP server's have the relay's port only, the browser's the proxy's only.
- **Snapshots.** The gateway puts Playwright's snapshot files into its answers. The launcher sends it their content,
  with today's checks (that one name, a regular file, 4 MB); the gateway opens no path that the MCP server named.
- **End.** The daemon says so and hands out nothing more. The launcher kills every process but itself, empties the
  memory volumes, removes its UID's message queues (`/dev/mqueue`, which a pod's containers share), and answers that
  it is clean. Only then is the slot free. If something is left, it exits, and the container is restarted.
- **Stop.** Kubernetes and compose send `SIGTERM` to all containers at once. An idle launcher exits; a busy one goes
  on until its session ends or the daemon is gone. Otherwise [draining](#v2-f3-upgrades-without-cutting-sessions)
  would end every session at its start.
- **Limits.** It sets a limit on the processes of its UID, since Kubernetes only limits them per pod, and a small
  seccomp filter: no sockets but Unix, IP and netlink. VM sockets ignore network namespaces, and the chart's
  `Unconfined` allows them.

### What the daemon accepts from a slot

A slot is hostile once its browser was taken over, and the daemon holds the passkeys of everyone.

- It creates every pipe itself, so a slot shares no open file with it whose flags it could change. From a slot it
  takes one descriptor with the start of the MCP server and one with each start of the browser, and checks that it is
  a listening socket of the expected kind. More, another kind or a truncated message end the session.
- The slot's socket decides the session, never what arrives on it: a bearer of another session is refused, and the
  sign transport still checks the UID.
- Messages have a size limit on the pipe, the relay, the sign transport and the launcher connection, and what waits
  to be sent has one per slot. Each slot has threads of its own, so one that stalls holds up nobody else.

### The CDP relay

The daemon starts the browser with `--remote-debugging-pipe` and serves one WebSocket client, through the existing
filter (`cmd/passless/src/agent/cdp_filter.rs`). It requires a secret path and refuses an `Origin` header.
Playwright MCP gets it as `--cdp-endpoint`, chrome-devtools-mcp as `--wsEndpoint`. The desktop can use the same
relay on loopback, where it also checks the connecting process as `cdp_owner.rs` does; today both servers refuse
pipe-mode profiles.

- The filter must let the answer to `Target.getTargetInfo` without a target pass: it describes the browser itself,
  and Playwright asks for it when it connects.
- The browser opens `about:blank`. The filter hides Chromium's own new-tab page, so the servers would find no page.
- `passless_scrape` reads cookies over a second connection today. The daemon asks on the pipe instead, with IDs of
  its own.
- `browser_scope = "profile"`, one browser for several sessions, stays with port mode: a relay has one client.

### Failures

| What ends | Then |
|---|---|
| Browser or MCP server | The daemon is told; the session ends or starts a browser again, as today |
| Launcher, or the slot runs out of memory | That container restarts; the daemon sees the connection close and ends that session only |
| Daemon | Every launcher kills its browser and connects again |
| No free slot | The session is refused like one over `max_sessions` (503; `pod_full` with several pods) |
| A slot that restarts often | Kubernetes waits longer each time, up to 5 minutes: one slot fewer meanwhile. There, going over the memory limit always ends the whole slot |
| The host refuses the namespaces (seccomp, AppArmor on Ubuntu, another runtime) | No slot connects, so no session starts. `/readyz` waits for the first slot, so the install fails visibly |
| A slot of another version | Refused, and logged |

### Compose, chart and existing installs

- **Chart:** `browsers.count` (8, today's `maxSessions`, which then follows it), and `browsers.resources`,
  `shmSize` and `extraVolumeMounts` for the slots. `seccomp` applies to the slots only; `env` and `envFrom` do not
  apply to them. The requests are small, since they count for every slot; `resources` no longer covers the browsers.
  Compose: four services that share one YAML anchor and differ in `user`, on a network without `raa` and Caddy.
- **Unchanged:** `/data` and its owner, tokens, passkeys, `docker compose exec raa ...`. Going back to the old
  version works, with the old configuration: it needs the line below.
- **Switched on by one setting**, the launcher socket, which the chart and the compose file set. The image alone,
  or with an old compose file, runs in one container as in V1, in the mode its `config.toml` says, and logs that
  browsers are not separated.
- **An own `config.toml`** with `browser_cdp_expose = "port"` is refused with slots, in a message that names the
  line. Every compose install has it, copied from the shipped file, so removing it is a step of the upgrade guide.
  Proxy flags in `browser_command` are refused too.
- **OpenShift** gives all containers of a pod one UID by default, which the daemon refuses. It needs a security
  context constraint that allows the chart's UIDs and seccomp profile. Not tested.

### What it does not protect

- **The session itself.** A browser that was taken over controls its pages and cookies, and can ask for the
  sign-ins that its user's rules allow while it runs. It can send what it reads to the Internet.
- **Against the kernel.** The containers of a pod share one. A `runtimeClassName` with a virtual machine is the
  answer there; not tested.
- **The gateway from the daemon.** They share a UID, so a flaw in the gateway reaches the passkeys and their key.
- **The pod's network from a flaw in the proxy.** A network policy is per pod, so what `extraEgress` opens for the
  daemon (Vault, an identity provider) is open to the slots' containers too, though not to the browser.
- **Availability.** A browser can end its own container, and use the node's CPU unless `browsers.resources` limits it.

## V2-C. Egress control

V1 blocks private and loopback addresses by URL and, in Kubernetes, with a `NetworkPolicy`. Neither stops a public
name that resolves to a private address (DNS rebinding), nor requests a page makes itself.

**Decided: the browser has no network but a proxy.** In its network namespace there is only a loopback interface,
where the slot's SOCKS5 proxy listens; the proxy itself runs outside, in the container's network. Chromium's
sandbox already needs the unprivileged user namespaces that this takes, so it adds no requirement.

- **The proxy** supports only `CONNECT` with TCP. Chromium gives it names, not addresses. It resolves the name,
  refuses it if any of its addresses is loopback, private, CGNAT, link-local, metadata or the container's own, and
  connects to an address it checked. The rules are those of the gateway (`tools/raa-gateway/src/navigation.rs`),
  moved to a place that both use.
- **`allow_private`** must be the same list in both. The daemon sends it with the start; the chart fills both from
  one value. The gateway keeps its check, for a clear message to the agent.
- **More networks to refuse** are a setting too, which the chart fills from `networkPolicy.blockedNetworks` and
  `blockedNetworks6`. Address ranges alone do not tell a cluster whose nodes, pods or Services have public addresses,
  which is usual with IPv6. `allow_private` opens parts of them, as with the private ones.
- **Chromium settings** are not what protects, since a browser that was taken over ignores them. Two make it work
  well: `--proxy-server` and `--proxy-bypass-list=<-loopback>`, so that loopback URLs get the proxy's refusal.
- **smokescreen** also connects to the address it checked (read in its code), but is a second program in Go with an
  HTTP parser. SOCKS5 needs none, and one mechanism covers `http`, `https` and `ws`.
- **The network policy stays**, for the pod as a whole.

Not covered: what is sent to public addresses, and private sites in `allow_private`, which every user of the
instance can open. A network whose only way out is an HTTP proxy of its own is not supported with slots: that proxy
would resolve the names. Such an install stays in one container.

## What was tested for V2-B and V2-C

On 2026-12-23, with a prototype of the launcher, the proxy and the relay (which compiles the real `cdp_filter.rs`),
the image's Chromium 160, `@playwright/mcp` 0.0.88 and `chrome-devtools-mcp` 1.17.0, in Docker 29 and in a kind
cluster (Kubernetes 1.37) in a namespace that enforces the `restricted` standard with `seccomp.json` as a
`Localhost` profile:

| Question | Result |
|---|---|
| Do both servers work through a filtered relay to a pipe? | Yes, by WebSocket URL alone: neither fetches `/json/version` nor sends `Origin`. Navigation, snapshots, clicks, screenshots and tabs worked, isolated contexts with chrome-devtools-mcp, after the two changes above |
| Can the MCP server run in the slot, with the relay in another container? | Yes, both, on a listening socket passed with `SCM_RIGHTS`. 230 to 270 MB for the slot in use |
| Do descriptors pass between containers? | Yes: pipes and listening sockets. The peer's PID reads as 0 there, so nothing may depend on it |
| Does the extension reach the daemon? | Its hello, through the real worker and `sign-proxy`, arrives on the passed socket with the slot's UID. A whole ceremony was not tried |
| Is Chromium's sandbox on? | Yes: renderers have their own user, PID and network namespaces and a second seccomp filter |
| Can a process change UID without root? | No: not with `SETUID` added for a user that is not root, nor with a second UID in a user namespace |
| What do containers of one pod share? | Loopback ports, abstract sockets, SysV IPC, `/dev/mqueue` and, unless a volume is mounted there, `/dev/shm`. Processes and files are separate. IPC and `/dev/shm` are then protected by UID only. A message queue outlives its session, and another slot can read it |
| Can a browser pose as a free slot? | Yes, at the first try, when the connection closes at the end of a session, as in the prototype. Not in three sessions with one connection for the launcher's life, against more than 380,000 attempts |
| Can it pose as another UID? | No: whatever its user namespace maps, the daemon sees the slot's UID. A daemon in another user namespace sees 65534 for every slot |
| Can it reach the launcher's process? | No, already because of its user namespace: also with a launcher that is dumpable |
| What if the host refuses namespaces? | With Docker's default seccomp profile nothing starts, but the prototype still offered itself as a free slot; hence the check before connecting |
| What does a process in the browser's place reach? | None of those. Not `/data`, the launcher's memory, descriptors or network; a second launcher connection is closed; the socket's directory is read-only |
| What is left after a session? | Nothing: detached processes are killed and the volumes empty within 40 ms |
| Failures | A slot over its memory limit restarts alone; killing the daemon's container ends all browsers, and the slots connect again |
| DNS rebinding | A name that changed to a private address was refused when it changed. The private site saw no request, also by redirect, `fetch` or address |
| What bypasses the proxy? | In the namespace, with `seccomp.json`, nothing: without any proxy setting Chromium has no network. With `Unconfined`, a VM socket reached the host. Without the namespace, WebRTC sends UDP directly; the policy `WebRtcIPHandling` stops it, the command-line switch did not |
| Gateway and daemon in separate containers, with today's code | Fails: the daemon ends a session when it cannot see its client's PID |

Not tested: the design's changes to the prototype (separate namespaces for the MCP server and the browser, the proxy
as a process of its own, pipes made by the daemon, `SIGTERM`), hosts that restrict user namespaces with AppArmor (the
requirement in [deploy](../raa/deploy.md#requirements) stays), other runtimes than Docker and containerd, arm64, the
compose file itself, long sessions and large pages (which decide the default memory limit). Local Network Access
policies and DNS over HTTPS were not looked at separately, since the namespace makes them irrelevant.

## How V2-B and V2-C are built

Each PR leaves master usable; they are released together.

| PR | What | Tests |
|---|---|---|
| 3.1 | Rename the wrapper's internal `agent mcp-session-broker` (`cmd/passless/src/commands/mcp_session.rs`), so it is not confused with the ADR's session broker | The present ones |
| 3.2 | CDP relay in the daemon, and pipe mode for both servers; the image uses it, still in one container | Filter and relay units: wrong path, `Origin`, second client, size limits. E2E with both servers and `passless_scrape`. The smoke finds no DevTools port |
| 3.3 | Launcher and its protocol, slots in the daemon, MCP server in the slot; off unless the socket is set | A fake launcher for the daemon and a fake daemon for the launcher: each row of the failure table, a browser that keeps connecting while sessions end, `SIGTERM` during a session, wrong or too many descriptors, endless messages, processes, files and queues left behind. A smoke with two slots and a sign-in |
| 3.4 | Network namespace and proxy | Address rules shared with the gateway, also for IPv6; names that change; the smoke with a page that tries `fetch`, WebSocket, WebRTC and redirects |
| 3.5 | Compose, chart, documentation, migration, and the gate | Chart unit tests; the gate on kind and with compose; an upgrade from the last release and back |

**The gate.** The tests put a program in the place of Chromium, and then of the MCP server, in one slot (the daemon
starts what is at the configured path), so it runs exactly where a browser that was taken over would, while another
user has a session in another slot. It tries to reach:

- `/data`, Secrets, the administrative socket, the gateway's port and the launcher's memory, descriptors and
  socket;
- the other slot: its processes, files, `/dev/shm`, IPC, abstract sockets, CDP relay and sign socket;
- the cluster's API, the node, the other pods, the metadata address and the Internet, without the proxy and with
  it;
- the next session of its own slot, with processes and files it leaves behind, and by connecting to the daemon all
  the time.

It runs with `seccomp.json` and with `Unconfined`, on amd64 and arm64. On a node that refuses user namespaces, no
session may start. With several pods, the drain test of V2-F is repeated with slots.

The same program runs in the `raa` container as a control, where it must find `/data` and the administrative
socket: a check that cannot fail proves nothing.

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
- `/healthz` for liveness; `/readyz` for readiness ([V2-F3](#v2-f3-upgrades-without-cutting-sessions)).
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
another user's handle, is answered like an unknown session. Logs show the random part. Done, as is forwarding, but not yet
the answers `draining`, `pod_full` and `unknown_user` below, nor "result unknown".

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
  and, with [slots](#v2-b-process-separation), a slot once. Not whether Vault or the provider answer now: an
  outage would take every pod out together. The keys do not count while there are static tokens. Done, except for
  draining and slots.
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
  holds up a signature; a metric counts the lines dropped. Built: `audit_stdout`,
  [the audit on standard output](../raa/security.md#the-audit-on-standard-output). The metric is not.
- The gateway's audit file is rotated by size. Built: `audit_max_bytes`.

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

Result (2026-12-23): Claude Code 2.1.357 and opencode 2.6.6 recover by themselves, directly and behind agentgateway
1.8.1, which passes the 404 on ([details](../raa/clients.md#when-a-session-ends-under-a-running-client)). So the
gateway does not open sessions itself. Cursor is not tested yet. Agents are not told that the browser is new.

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
- The gate of [V2-B and V2-C](#how-v2-b-and-v2-c-are-built), from the place of a browser that was taken over.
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
| 3. Isolation | V2-B relay, then slots; V2-C egress control ([PRs](#how-v2-b-and-v2-c-are-built)) | 1 |
| 4. Users and operations | V2-A claim rules and workload identity; V2-G; V2-D tools; quotas, audit per user, dashboard | 2, 3 |

One-way sync ([V1-O](raa-v1.md#v1-o-one-way-sync-from-the-client)) is independent. Its counters based on the
clock replace the "plus one" of V2-F1, so V2-F1 keeps that rule in one place.

V2-B's pipe-mode relay is also the base for the session broker (phase 5), whose filter mode denies
cookie access and redacts cookie headers so an authenticated session cannot be exported.
