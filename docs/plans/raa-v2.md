# RAA V2 plan

**How far it is, and what comes next: [status and roadmap](raa-status.md).**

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

- **[Claim rules](#claim-rules)** map a group, a scope or a repository to a profile, instead of one subject.
- **Workload identity.** The Kubernetes service-account issuer and CI issuers such as GitHub Actions are
  `[[oidc]]` entries like any other. Pods use projected tokens with `audience` set to the RAA URL and a
  short `expirationSeconds`; the agent's MCP client reads the file on each connection (Claude Code
  `headersHelper`), so kubelet rotation needs nothing else. Done: [workloads](../raa/oidc.md#workloads).
- **Clients without an MCP gateway.** Opt-in OAuth protected resource metadata (RFC 9728) and the
  matching `WWW-Authenticate` challenge, so that a client runs the OAuth flow against the IdP by
  itself. Off by default: behind an MCP gateway it advertises the wrong URL, and some clients (Cursor)
  stop sending static headers once a server advertises it. An IdP without dynamic client registration
  needs a client registered beforehand. Done: [`resource`](../raa/oidc.md#clients-that-sign-in-by-themselves).
- **Token exchange.** The MCP gateway, or an agent, exchanges the caller's token (RFC 8693) for one
  whose only audience is this RAA, which ends the shared-audience replay described in V1-K. For RAA it
  is configuration: accept only that audience. Done: [`sole_audience`](../raa/oidc.md#which-audiences-are-accepted). To
  verify: which IdPs and MCP gateways support it.
- Optional TLS listener in the gateway (rustls), for in-cluster traffic without a mesh. Done:
  [`tls_cert`](../raa/architecture.md#tls-inside-the-cluster).

**Decision: JWKS validation or `TokenReview`.** Recommended: JWKS, as in V1. It needs no Kubernetes API
access or RBAC and also serves CI and other IdPs. `TokenReview` would also refuse a token whose pod was
deleted; with JWKS that token stays valid until it expires, which short expiry bounds.

### Claim rules

```toml
[[oidc]]                           # name, issuer, audiences, required_scopes as today
unlock_store = true

[[oidc.users]]                     # first, as today: one subject, one profile
subject = "5f0c1a2e-..."
profile = "alice"

[[oidc.users]]
subject = "9b7d3c44-..."
blocked = true                     # refused, whatever the rules say

[[oidc.rules]]                     # then the rules, in order: the first that matches decides
claims = { "/realm_access/roles" = ["raa-staff", "raa-admins"] }
template = "staff"                 # each person gets a profile of their own (V2-G)

[[oidc]]                           # another issuer: a CI
[[oidc.rules]]
claims = { repository_id = "123456789", ref = "refs/heads/main" }
profile = "deploy"                 # one profile, and so one set of passkeys, for all who match
shared = true
server = "chrome-devtools"         # optional, as for a user
```

- **A match:** every claim of the rule, and one value of each list. The claim is a text or a list of texts only,
  compared exactly. No patterns and no numbers. `scope` and `scp` are each read as a list of scopes, also when they are
  one text.
- **Names:** one that begins with `/` is a JSON Pointer into nested claims, any other a claim of exactly that name.
  Vault reads the names in a role's `bound_claims` the same way, so one name serves both. A path with dots would be
  ambiguous: `kubernetes.io` is a name. The pointer goes through objects, not to a position in a list, whose order
  means nothing.
- **Only claims that the user cannot change:** groups, roles, scopes. Not `email`, `preferred_username` or other parts
  of an account's own profile, of which the log warns. With a public issuer, such as GitHub's, anyone can get a token
  for any audience: the rule itself must name the owner, or the gateway does not start.
- **Nothing is allowed by omission.** A claim that is missing or of another type does not match, and without a match
  the answer is 403, `unassigned_subject`, as today. There are no negative rules, since a missing claim would pass
  them: exceptions go by subject, which every token has (`blocked`). That is an outcome of its own,
  `blocked_subject`, and final: no other pod is asked.
- **Refused at start:**
  - a rule without claims, with both or neither of `template` and `profile`, or with a key or value of another kind;
    an empty value, or one with `*`, which would look like a pattern and can be one in Vault;
  - `profile` without `shared = true`, or with `unlock_store`, since a Vault profile belongs to one user;
  - `profile` with one that an `[[oidc.users]]` of any issuer has, or everyone who matches would get that person's
    passkeys. One subject more for a shared profile is a rule on `sub`;
  - `template` without `unlock_store`, or with a second `[[oidc]]` that has `unlock_store`: the folders in Vault are
    named by subject alone;
  - `template` without a scope, in `required_scopes` or in the rule. Otherwise a token that a person in the group gave
    to another server, or an ID token, would do.
- **A shared profile** also shares its limits, and with `browser_scope = "profile"` the browser and its sign-ins.
- **Evaluated on every request**, like the token. A session belongs to the user and to what they were mapped to. If a
  new token maps to something else, the old session is answered like an unknown one. So all clients of a person should
  get tokens that match the same rule.
- **Subjects** are no longer known at start. One with other characters than printable ASCII, or that makes the
  principal longer than 128 bytes, is refused. Today's `printable()` replaces and cuts, which is right for a log, but
  would make one user of two.

| Provider | What to match | Checked |
|---|---|---|
| Kanidm | `scope`, which a scope map gives to a group. Its access tokens have no `groups`, even with that scope; only the ID token has | Tested, 1.12.4 |
| Keycloak | `/realm_access/roles`, or a claim of a group mapper. Both also after a refresh or a token exchange, which look at the roles again | Tested, 26.7.5 |
| Entra ID | `roles`. `groups` holds object IDs, and is missing for people in more than 200 groups, who are then refused | Its documentation |
| Kubernetes | `/kubernetes.io/namespace`; for one service account, its subject in `[[oidc.users]]` | Its documentation |
| GitHub Actions | `repository_id` and `ref`. Not `repository`, a name that others can take once it is free, nor `sub`, whose format can be changed | Its documentation |
| GitLab | `job_project_id`, `ref` and `pipeline_source`. Not `user_login` or `user_email`, which users can change | Its documentation |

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
no port: it connects to the daemon and waits for work. [Browser slots](../raa/slots.md) describes it as built.

- **Before it connects**, it tries what a session needs: the namespaces, with their loopback interface up (some hosts
  allow the namespace but nothing in it). If that fails it says which host setting is missing and exits. There is no
  mode without the namespaces. It also empties the volumes, which survive a restart of the container, and refuses a
  volume that is not a tmpfs with a size of its own: that is the hard limit on what a browser can fill up.
- **One connection, for the launcher's whole life.** The daemon refuses a second one from the same UID
  (`SO_PEERCRED`) while the first is open, and for a second after it closed unexpectedly. The browser has the same UID:
  if the connection closed at the end of each session, a browser that was taken over could connect before it is
  killed, pose as a free slot and get the next user's session. The daemon also refuses its own UID, and 65534, which
  is how it sees a container of another user namespace.
- **No process of a session can connect there at all.** One connection alone leaves a gap while the daemon starts
  again. So the launcher socket is of the type `SOCK_SEQPACKET`, and the session's seccomp filter refuses to make
  sockets of that type, which the kernel requires on both sides.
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
  seccomp filter: no sockets but Unix, IP and netlink, and no io_uring, which makes sockets past the filter. VM
  sockets ignore network namespaces, and the chart's `Unconfined` allows them.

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

- **`passless_list_sites`** (done): the sites where the principal's profile may sign in, from the rules in force and what a
  person approved, and what holds for all others under `*`.
- **`passless_sign_in(site)`** (done): opens the page, waits for its passkey request, and returns `passkey_used`,
  `policy_denied` (with the reason the daemon audited), `failed` or what else happened, such as `other_site`. It does not say "signed in": only
  the site knows that. It does not press buttons.
- **Browser sessions owned by the principal**, not by the connection: an agent that reconnects within the
  idle limit gets its browser back. The 2026-07-28 MCP revision gives this through a handle that stays in
  the conversation ([V2-F6](#v2-f6-the-next-mcp-revision)).
- Tell the client when its browser was replaced (TTL expiry, crash), and restart the
  chrome-devtools server's browser after a crash as the Playwright path already does.

## V2-E. Operations and users

- **Quotas per user:** live sessions (all of a user's tokens and agents together), session starts, what they write into the
  audit, and browser memory. A user at the limit is refused without affecting the others. Not operations per day: a session
  has its limit of them already, and the two quotas before bound the rest. Built: session starts
  (`max_session_starts_per_hour`), `max_sessions` of a claim rule, and the audit (`agents.quota`; for requests in the gateway's log `audit_mib_per_day`).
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
  instead of always rolling the pod. Built: `reload_on_change`, in the daemon for the rules for sites and in the gateway for
  users and claim rules ([in the chart](../../charts/passless-raa/README.md#changing-the-rules)).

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
another user's handle, is answered like an unknown session. Logs show the random part. Done, as are the rules for new sessions and
the hop below.

**New sessions** go to the user's pod. A headless `Service` lists the pods that are ready;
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

A pod that does not know a valid token's user yet (a rollout) asks the others before it refuses, but not for a
subject that is `blocked`. If all refuse, it remembers that for 10 seconds: with [claim rules](#claim-rules), everyone
at the provider who is not in the group has a valid token. A draining pod still routes new sessions that reach its
public port. Tool calls are never sent twice.

**The hop.**

- A separate port that only serves peers and never forwards, under a versioned path (`/peer/v1/mcp`).
- Mutual TLS, mostly so that an address that another pod got meanwhile is not taken for a peer. One
  certificate for all pods, from a CA used for this release only; both are read again when they change.
  Without it the gateway refuses to start with peers.
- The first gateway authenticates before it forwards, and the owner again. A peer is believed only for the
  client's address.
- Keep-alive finds a dead peer within 20 seconds. A request in flight then gets "result unknown", not 404,
  which would invite the client to repeat a click.
- The chart's network policy opens the peer port between the release's own pods. Built.

**The next MCP revision** (2026-07-28) removes `initialize` and `Mcp-Session-Id`. So the route is defined as:
the owner of the session handle if there is one, else the user's pod. [V2-F6](#v2-f6-the-next-mcp-revision) says
where the handle travels.

### V2-F3. Upgrades without cutting sessions

- **Draining**, only with several pods: refuse new sessions, keep serving, and stop when no session is left or
  after `drain_timeout` (10 minutes). A session idle for 5 minutes counts as finished; both are settings. What
  is left then ends in parallel. Without peers the default is 0: the new pod waits for the old one, so draining
  would be an outage. If the daemon dies, the gateway stops at once. Done.
- **`/readyz`:** the daemon answers, the gateway is not draining, and it has had the keys of one identity provider
  and, with [slots](#v2-b-process-separation), a slot once. At its start, a gateway with peers also waits until each
  of them has answered it once, 15 seconds at most. One provider is enough, so that another that is down does not keep
  out everybody; the log names it. With several replicas, a pod without the keys of one provider can then get its
  users: the high availability gate looks at this again. Not whether Vault or the provider answer now: an outage would
  take every pod out together. The keys do not count while there are static tokens. Done, except for slots.
- **Chart:** `replicaCount`, `RollingUpdate`, `PodDisruptionBudget`, spread over nodes, a grace period derived
  from the drain limit. Refused at install unless users come from `oidc`, passkeys are in Vault, and the peer
  certificate and key are set. `/data` is an `emptyDir`. Built: `peers`, which one pod can have too, so that its updates
  cut no session ([high availability](../raa/high-availability.md)).
- **Room.** Kubernetes does not wait for draining pods, so a rollout can have twice the pods for a while.
- **Two-step changes.** Rotating the encryption key: first add the new one as the previous key, then swap
  them. The same for a new CA and, over two releases, for the stored format. The second step must wait until
  no old pod is left, which `kubectl rollout status` does not tell;
  [the command](../raa/high-availability.md#changes-in-two-steps) is in the docs.
- **Revoking at once.** Draining pods keep the old users and rules. To remove someone immediately, tell the
  old pods to stop at once ([how](../raa/high-availability.md#removing-a-user-at-once)). [V2-G](#what-ends-when) has a way that keeps the others.

### V2-F4. Metrics and audit

- Metrics, only what this needs: sessions and their ends, forwards and failures, counter conflicts, storage and
  Vault errors, drain time and sessions cut. The rest of [V2-E](#v2-e-operations-and-users), with alerts and the
  dashboard, comes later.
- The gateway's and the daemon's audit also to standard output, as JSON lines with the pod's name and, for the
  daemon, the fields of its hash chain, so that collected lines can be verified. The chain is per pod.
- "No record, no signature" holds for the pod's own file. If a node dies before its last lines are collected,
  they are lost: several pods need a log collector, and accept that window. Standard output that blocks never
  holds up a signature; a metric counts the lines dropped. Built: `audit_stdout`,
  [the audit on standard output](../raa/security.md#the-audit-on-standard-output).
- The gateway's audit file is rotated by size. Built: `audit_max_bytes`.
- Built: the [metrics](../raa/metrics.md) of the gateway and of the daemon.

### V2-F5. Users and restarts

Adding a user changes the configuration and replaces the pods, whose sessions drain. The claim rules of V2-A do
not end that: a Vault profile belongs to one user, and the daemon cannot add profiles while it runs. Only
[V2-G](#v2-g-users-without-a-restart) does.

Several pods do not separate users better than one does. A browser exploit in V2-F can also read the peer
certificate, and the tokens that pass through its pod. Until [V2-B](#v2-b-process-separation), share an
instance only between users who trust each other.

### V2-F6. The next MCP revision

Done: [how an agent names its browser](../raa/architecture.md#how-an-agent-names-its-browser). Still open is what is "not
verified" at the end.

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
| `tools/list` | The user's pod, or any that knows the list. The list depends only on the browser server, so a pod reads it once, from a session that it opens and ends for that, and keeps it |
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
the owner lives, the owner notices that nobody waits for the answer, and refuses the repetition. A client that disconnects cancels its request: a call that still waits for its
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
agentgateway with several targets. A pod reads the tool list for the first user who asks, not when it starts: a session
needs a user. It ends no browser for that, and the session does not count for the user.

### V2-F0. Before building: do clients recover?

A lost pod means 404 for its sessions, and the MCP client must open a new one. Clients have only recently
started to, and not all do. Check Claude Code, opencode, Cursor and an MCP gateway by ending a session under
each. **If one that matters does not recover**, the gateway opens the new session itself and tells the agent
that its browser is new; that work then joins step 2.

Result (2026-12-23): Claude Code 2.1.357 and opencode 2.6.6 recover by themselves, directly and behind agentgateway
1.8.1, which passes the 404 on ([details](../raa/clients.md#when-a-session-ends-under-a-running-client)). So the
gateway does not open sessions itself. Cursor is not tested yet. The first browser result in a new session tells the agent that its
page may be gone.

## V2-G. Users without a restart

Decided: this was "Later" (phase 8c), and is the last part of V2. A person in an allowed group connects and has a
profile, with their passkeys in their own Vault folder. No configuration change, no restart.

It needs the slots of [V2-B](#v2-b-process-separation) first, since it lets anyone in that group into the instance.
The slots belong to no user, so a new user needs no new container.

**Decided: a user's profile exists while they use it.** The daemon makes it from a template when their first session
starts, and drops it after their last one. Nothing about it is stored: the passkeys are in Vault, and the name is
computed. So there is no list of users to keep, share between pods or clean up, and leaving the group needs no
removal.

| Instead | Why not |
|---|---|
| The gateway writes `config.toml` and reloads the policy | It could then write any rule |
| One profile for all, with a store per session | Rules, limits, browsers and audit are per profile: all that separates users would be built again |
| Profiles that stay, with a list on disk or in Vault | State that pods must share, and a removal that somebody must remember |
| All users written into the configuration | Each needs two open files and 22 kB in the daemon, connected or not. With 400 the answer to `profile list` is over the 16 KiB of a message and the container does not start; with 600, over the 1,024 open files (measured) |

### The template

```toml
[agents.templates.staff]           # the keys of a profile
mode = "same-user"
principal_user = "passless"
max_session_ttl = 3600
max_operations = 32
[agents.templates.staff.storage.vault]

[[agents.templates.staff.rules]]
rp_id = "example.com"
authenticate = "allow"
register = "allow"
```

- A template is not a profile: nothing can start a session with it. A daemon may have templates and no profiles, which
  it refuses today.
- Everything is checked at start as for a profile, users and encryption key included, so that a mistake stops the
  daemon and not the first user. The lists of acknowledged profiles may name templates.
- Only for agents-only daemons, `same-user` and `storage.vault`. Refused is what belongs to one person or browser:
  `credential_refs`, `browser_cdp_port`, `browser_user`, `browser_scope = "profile"`. Refused too: a template with the
  name of a profile, and `user_claim` in `[agents.vault]` other than `sub`: the folder, the name and `blocked` must go
  by one claim, and it must be the one that never changes.
- `local`, `pass` and static tokens stay as they are, with profiles written by hand. A directory or a password store
  per user has to be set up by somebody, and a static token cannot open Vault.
- A policy reload applies a template's new rules to its live users. It can also add a template, or remove one, which ends the
  access of its users as with a profile that is removed. A new profile needs a restart.

### Opening a profile

```text
gateway: token valid ─▶ rule: template "staff" ─▶ a place within the session limits
   │ passless agent-admin profile open --template staff --principal oidc:idp:<sub>     (token on standard input)
   ▼
daemon: login to Vault with the token ─▶ profile, store open ─▶ its name: u-3f9c...
   │
gateway: starts the session with that name, as today
```

1. The gateway takes a place in `max_sessions` and `max_sessions_per_token` first, as today.
2. `OpenUserProfile { template, external_principal, user_token }` is one new administrative request. It carries no
   rule, path or name. It replaces `UnlockProfile` for these users, also when the store is opened again every five
   minutes.
3. The daemon logs in to Vault with the token, and makes the profile only if Vault accepts it. Until then nothing
   exists, so a refusal leaves nothing behind.
4. It takes issuer and subject from the token that Vault has just verified, not from the gateway. The subject must be
   the one in the external principal, which until now is only the gateway's word. A session for the profile with another
   principal is refused, so no static token can use it.
5. The profile gets what others get at start: socket, policy, session list, audit record. That does not count as a
   policy change: the generation and its digest cover the configuration only. Each profile has a revocation epoch of its own,
   so nobody else's session ends.
6. Making a profile, starting a session in it, disabling it and dropping it exclude each other. The login to Vault
   runs before, without that lock, and what it found is checked again under it. So a login that ends after a
   `profile disable` makes nothing, and no session starts in a profile that is being dropped: the gateway is told that
   there is none, and opens it again, once.

**The name** is `u-` and the first 32 hexadecimal digits of a SHA-256 over issuer and subject, exactly as in the token,
with a line break between them. An issuer or subject with a control character is refused.

- It is the same in every pod, after a restart, and when a user comes back. It does not change with the issuer's short
  name, the template or the encryption key.
- 128 bits do not collide by accident, and a name whose issuer and subject are not the ones of the live profile is
  refused. Configured profiles may not have names of this form.
- It hides the subject where the name appears alone: command lines, directories, error messages. It is not a secret:
  who knows a subject can compute it, and the audit has both.

### Vault

Nothing per user. The policy in [Passkeys in Vault](../raa/vault.md) already gives each user the folder of their
subject, the key is the instance's, and a folder that does not exist is an empty store.

- **Put the group into the role's `bound_claims`.** Vault then checks it too, whatever the gateway says. Tested:
  nested claims by JSON Pointer, lists, a missing claim (refused). There is one role, all its claims must hold, and it
  also applies to users written by hand. So several rules need something in common, best one scope for everyone who
  uses Vault. A scope in one text needs `bound_claims_type = "glob"`, as in [Passkeys in Vault](../raa/vault.md), which
  then applies to the role's other claims as well (tested).
- One Vault login serves one identity provider, since `[agents.vault]` has one `auth_mount`. Folders are named by
  subject alone, so do not let one mount accept two providers. Kanidm has an issuer for each OAuth client: all agents
  use the same client.
- **Users who [sync](../raa/sync-server.md)** need the same: a template for the sync, which leads to the same folder as the one of
  their agents. Its rules do not count, since the sync signs nothing.
- **If the provider changes a person's subject,** for example with another client or a new installation, they are a new user with
  an empty store. The old folder has to be copied in Vault.
- **A subject must stay with one person.** Who gets the subject of somebody who left gets their passkeys. Two that
  differ only in case are one user for Vault (tested). Random IDs, the default of most providers, are fine; user names
  or email addresses as `sub` are not.
- Nothing deletes the passkeys of a person who left. `vault.md` gets the commands for that, and one to check that a
  user's token opens no other folder.
- **Users with a profile written by hand** keep it: `[[oidc.users]]` comes first. If their entry is removed and a rule
  matches, they get a profile from the template with the same passkeys, since the folder follows the subject. Their own
  rules are replaced by the template's. So deleting an entry is no way to remove a person: that is `blocked`. In the audit the profile's name changes, the principal does not. During the
  rollout both can be in use, in different pods, which V2-F1 allows. Passkeys in a `local` store do not move.

### What a compromised gateway can do

It has the daemon's UID and administrative socket. Today it can already start a session in any profile, open the store
of a listed user with their token, and stop the daemon. New is only that it can open a profile for a person whose
token it has and Vault accepts, although no rule names them, or from another template. `bound_claims` closes the
first; the second only changes which rules apply to that person's own passkeys. It can lift a `profile disable`, but
not a block in Vault. It cannot choose a rule, a path or a name, nor open a profile without a token of that very person.

### What ends when

The profile is dropped when its store is locked and it has no session, no browser and no request in progress. The
daemon's loop does this, also if the gateway forgot, and never waits for Vault; the store locks by itself after 15
minutes. If a user comes back under another template, the old profile is ended first.

| What happens | New sessions | Live sessions |
|---|---|---|
| The account is disabled at the provider | Refused when the last access token expires | Get no more requests from then on; the browser ends after `idle_timeout` (15 minutes) |
| The user leaves the group | The same, **if the provider looks at the group when a client refreshes its token** | The same |
| `blocked` in the configuration | Refused by every pod once it has the new file, within two minutes | End at the same time |
| Their rule is removed | The same | The same |
| They are deleted from `[[oidc.users]]`, but a rule matches | **Accepted**, with a profile from the template | End, and may start again |
| Their entity is disabled in Vault | Refused at once, in every pod | A sign-in fails at its next write to Vault (with `constant_signature_counter`, within a minute); the session ends when the store is opened again, within 5 minutes of use |
| `profile disable` in a pod | Refused by that pod until its daemon restarts | End at once |

**Kanidm does not look at the group again** (tested with 1.12.4): a refreshed token has the scopes of the login. An agent
that keeps working keeps its access until the login session ends, by default after a day (from its code, not tested;
the account policy can shorten it). To be faster, disable the account, which refuses the next refresh (tested), or use
one of the other rows. Keycloak looks at the roles again at each refresh
and token exchange (tested with 26.7.5). What Entra ID does is not verified.

Two changes make the last two rows true:

- **Vault says no.** Today a failure to open the store again is only logged. A 403, which the command will report with
  an exit status of its own, will end the user's sessions; anything else does not, as today. So one change in Vault
  reaches every pod: `vault write identity/entity/id/<id> disabled=true`. Tested with 1.15.6: both the login and a
  Vault token already issued get 403. A 400 is about one token, not the person: another client's audience, or a new
  signing key while the provider is down (tested). It ends nothing, but the store still locks after 15 minutes.
- **`profile disable` as a block.** It ends the sessions and browsers today. It will also lock the store, and accept a
  user who is not connected (`--issuer`, `--subject`: the name is computed). A disabled profile is not dropped, so the
  user cannot come back by connecting again, and the gateway does not try another pod for them. It is kept in memory,
  per pod, until `profile enable`.

The entity must be disabled, not deleted: the next login makes a new one (tested). It exists only after a user's first
login, so for somebody who never connected use `blocked`. Disabling it also ends whatever else that entity uses Vault
for.

**To remove someone at once:** disable them at the provider, then in Vault, then run `profile disable` in each pod.
The second step also covers a pod that starts later. `docs/raa/oidc.md` gets the commands.

### Several pods

Nothing is shared. The user's pod (V2-F2) opens the profile; if it is full, the next one does, under the same name.
Each pod asks Vault itself. If no [slot](#v2-b-process-separation) is free once the profile is open, that is `pod_full`
too, and the profile is dropped again. Two pods with the same user are the case that V2-F1 solves. All pods have the
same rules, except during a rollout, when a pod that does not know a user asks the others, as designed.

### Limits

| What | Limit |
|---|---|
| Users of the instance | None: the group is the list |
| Live users in a pod | 64, fixed. In practice `max_sessions` (8 in the chart), since a profile lives with a session |
| Sessions of a user | `max_sessions_per_token` in the gateway (4), `max_concurrent_sessions` in the template |
| New profiles | One Vault login each. A user's openings wait for each other, a failed one for 5 seconds, and all need a place in `max_sessions` before the login, so there are never more at once than sessions |
| Memory | 22 kB in the daemon for a profile with a locked store and five rules (measured); an open one was not measured. Browsers are limited by their slots |

Each session start is a login to Vault and a few audit records. The daemon deletes its oldest records over 512 MiB
(`audit_max_mib`), and each user may write 8 MiB a day (`agents.quota`).

Two users with four sessions each fill a pod of eight slots. For a large group, set `max_sessions_per_token` to 1 or 2.

### Audit

- `profile.create` gets the template, the external principal and the issuer from the token, since the principal has
  only the gateway's short name for it. `profile.destroy`, which exists but is not used yet, is written when a profile
  is dropped. No record, no profile; but a profile is dropped also when that cannot be recorded.
- A user who comes back has the same name and the same principal, in the same chain, and in the other pods' chains.
  Nothing has to be remembered for that.
- Dropping a profile resets nothing that protects: the budget of operations belongs to a session, and granted rules
  do not exist without a desktop.
- `profile show` tells template and principal. `profile list` stays as short as it is, because of the message limit.

### Chart

```yaml
oidc:
  rules:
    - name: staff                  # the template
      claims: {scope: [mcp_passless]}
      rules: []                    # sites for these users only, besides the shared `rules`
```

`users` may then be empty. Refused without `vault.enabled`, or with another `vault.userClaim` than `sub`. The README
says how to write the Vault role.

### Left out

- Templates for `local`, and moving passkeys from `local` to Vault.
- Several Vault logins, one for each provider. Until then, workloads next to people use profiles written by hand, or a
  shared one.
- Patterns, negative rules and numbers in claims, and asking the provider about a user (userinfo, introspection, SCIM).
- An upper age of the login (`auth_time`), after which the user must sign in again. The provider's own session limit
  does that.
- A block that all pods share, other than Vault's.
- A setting for the 64, and quotas per group.

### How V2-G is built

Each PR leaves master usable. The first two need nothing from V2-B, but the second touches the same code as its
slots, so it comes after them. Release only with V2-B in place.

| PR | What | Tests |
|---|---|---|
| G1 | Gateway: claim rules to shared profiles, `blocked`. Only in `gateway.toml`: `template` is an unknown key until G4, and the chart follows in G5 | A table of tokens against rules: order, lists, lists with other types, nested names, positions in a list, names with dots and slashes, missing and wrong types, `scope` as text and list, subjects too long or not printable; settings that must not start, such as a rule to a listed user's profile; the start warns of a rule's profile that the daemon lacks; `blocked_subject` and `unassigned_subject` differ; two people of one shared profile cannot use each other's session |
| G2 | Daemon: the set of profiles behind one lock, each profile shared by reference; no other change | The present ones, with the lock order checks |
| G3 | Daemon: templates, `profile open`, dropping, `profile disable` as a block, audit; `passless_scrape` asks the daemon for the rules, which it reads from the file today | With a fake Vault: refused token leaves nothing; another subject, principal or template; a second user while the first one signs (their session goes on); opening while it is dropped or disabled; a killed gateway; the limit; reload with live users; no open files left after 1,000 users |
| G4 | Gateway: rules to templates; a 403 from Vault ends the sessions, a 400 or an outage does not | A fake daemon; `smoke-oidc.sh` with a user who is in no file |
| G5 | Chart, `oidc.md`, `vault.md`, `security.md`, and the gate | Chart unit tests; the gate |

**The gate**, on kind with three pods, a real Vault and Kanidm, no pod replaced from start to end:

- A person is created, added to the group, creates a passkey in their first session, and signs in with it through
  another pod. Another person cannot see their profile, store or session.
- Someone outside the group is refused by the gateway. With the gateway's rule removed from the test, Vault refuses
  them too.
- Each row of [What ends when](#what-ends-when), with its time, while other users work. None of theirs is cut.
- 100 people come and go in turns, more at once than there are places: the ones over the limit get a clear answer, and
  open files, memory and Vault tokens return to where they were.
- The provider goes down and comes back with a new signing key: no session of a user who may stay is cut.
- An existing user moves from their own entry to the rule and keeps their passkeys.
- The audit of all pods, collected, gives one person's activity by name and by principal, over a return.
- Then a security review: this is what lets people in whom no operator has listed.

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

`make chart-ha-gate` does this, each part on a kind cluster of its own: [RELEASE.md](../../RELEASE.md#several-pods) has
the parts and what runs in CI, and [the measured times](../raa/high-availability.md#measured-times) are from it.
Only `proxy` has the MCP gateway in front, and only `owner`, `bystander`, `builds` and `release` have three pods; the
others have the one or two that they need. A daemon is killed in `charts/passless-raa/tests/e2e-ha.sh`, while its pod drains.

Open: on 2026-12-24 one sign-in failed while the encryption key was changed, probably on a pod that drained. The cause is
not known: what the website said and the log of the pod were not kept, as they are now. It did not happen again in 36
changes with about 1,900 sign-ins.

With several gateways, a passkey that a user deleted could come back at the server: if the connection broke while it was
sent, one gateway could store it after another had deleted it. Since #828 passless sends such a deletion once more, 90
seconds after the sending ended. Part `sync` of the gate shows this with the real passless and two pods: a proxy between them
holds the sending back until the other pod has deleted the passkey.

The rest:

- E2E: a pod's service-account token maps to the right profile; wrong audience, expired, unknown
  issuer and bad signature are refused; the daemon audit names the service account on every record.
- E2E: a client without an MCP gateway signs in through the advertised metadata.
- The gate of [V2-G](#how-v2-g-is-built): users come and go, with no pod replaced.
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
