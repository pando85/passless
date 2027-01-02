# RAA security

Read the [agent security model](../agents/security.md) first: RAA is agent mode with a network
front end, and the same limit applies. Passless controls which sites the agent may sign in to with
which passkey; after a sign-in, the agent can do whatever that browser session can. The parts, and
[where the data is](architecture.md#where-the-data-is), are in the [architecture](architecture.md).

## The trust boundary is the container

The `remote` profile is `same-user`: the daemon, the browser and the MCP server share one UID in the
container. Rules, session limits and the audit log restrict the agent; no process boundary does.
Inside the container:

- **Anyone with a token** can use every passkey its profile's rules allow, within the profile's
  `max_session_ttl` and `max_operations`.
- **Anyone with the `raa-data` volume** has the encrypted passkeys (`local` backend), the clone of your
  store (`pass`), the token hashes and the audit logs. With `local` the passkeys need `PASSLESS_ENCRYPTION_KEY`
  too. With `pass` the container's GPG key and deploy key are in the volume as well: only a passphrase on the GPG key
  protects the passkeys there. Whoever controls the Docker daemon on the host has everything.
- **The key stays with the daemon.** The gateway, the browser and the MCP servers do not inherit it.
  The container's first process (`tini`) and its entrypoint keep every secret variable of the
  container, `RAA_GATEWAY_HANDLE_KEY` too, in `/proc/<pid>/environ`, which code running as the
  container's user can read. With [Vault](vault.md) the key alone opens nothing.
- **Nothing reaches the host's authenticator.** There is no `/dev/uhid` and no D-Bus: the host sees
  no security key, and the container cannot sign for a browser outside it.
- **The browser opens no DevTools port.** In the image's configuration and in the chart the MCP servers
  reach the browser through the daemon's filtering [relay](../agents/browser-tools.md#pipe-mode)
  (`browser_cdp_expose = "pipe"`), which refuses every other process and every request of a web page.
  With `"port"` the browser listens on 127.0.0.1 inside the container instead. Do not publish that port, and
  see [the browser's own endpoints](#the-browsers-own-endpoints) for why the agent's browser must not reach
  it either.

The compose file runs the container with no capabilities, `no-new-privileges`, a read-only root
file system and a seccomp profile that adds only what Chromium's sandbox needs. Only Caddy publishes
ports; the gateway's plain HTTP stays on the compose network.

## The space of a browser

What websites store, and the cache, are in the browser's profile below `/run/passless`. Each browser may take
`agents.browser_profile_mib` for it: 128 in the image's configuration and in the Helm chart. One site can then store about
47 MiB; two that each do so can take the browser over the limit ([details](../agents/configuration.md#the-space-of-a-browser)).

```mermaid
flowchart LR
    P[Page] -->|stores data| C[Chromium]
    C -->|a site has half of the limit| Q[QuotaExceededError]
    C -->|its cache has a sixteenth, at most 32 MiB| V[(Volume of the profiles)]
    C --> V
    D[Daemon] -->|looks every 25 ms whether more is used| V
    D -->|over the limit: ends this browser| C
    D -->|profile_over_limit| A[Audit, and the agent]
```

Give the volume at least this limit for each session that `raa-gateway` allows. The chart gives it exactly this limit for
each session, for at least eight. A browser that finds no space does not start (`no_space`).

The daemon notices afterwards that a browser is over its limit, so this is not a hard limit of the volume:

- **One page** does not get far. Chromium gives each site at most half of the limit, and the daemon ends the browser when
  several sites in it store too much. In our tests a page that used 20 to 80 sites for this took at most 295 MiB of the
  volume before its browser was gone; the chart's volume has 1024 MiB.
- **One user with four sessions** that all write at full speed can fill the volume for a moment, until the browsers are
  closed. Browsers of other users may then not start (`no_space`), and those that run can end. A larger volume (`runSize` in
  the chart) makes this less likely.

## Temporary files

The MCP servers write screenshots, snapshots and logs to `/tmp`, which is in memory and has a size: 512 MiB in `compose.yaml` and,
for eight sessions, in the chart (`tmpSize`). The sessions share it, so the gateway keeps them apart:

- Each session has a directory of its own there. File arguments of the MCP servers, for tools that you allow yourself, reach
  only this one, also through symlinks.
- The directory goes with the session. If the gateway is killed, the next one deletes what is left.
- After each call, the oldest files go if a session has more than 32 MiB or 1000 files. The newest one and those of the last ten
  seconds stay. Agents do not notice: they cannot open the files, only read their paths in some answers.

Only a few tools that are off by default open a file of an earlier call, such as the heap snapshots of chrome-devtools-mcp. If that
file is gone, the call says that it does not exist, and the agent has to take it again.

If `/tmp` is full all the same, calls fail in all sessions until some of them end. The agent gets a note that says so, the
gateway logs a warning, and [metrics](metrics.md) show how full it is. A single call that writes a very large file can do that for a moment.

## What the shared user exposes

Web pages are untrusted, and Chromium's sandbox is what keeps one from the rest of the container. The MCP
server has no sandbox. Code that gets out of either runs as the daemon's own user, and can:

- read everything in `/data` and the encryption key, so with the `local` and `pass` backends **every user's
  passkeys**, not only those of the session it came from. With Vault, it can use the stores that are open;
- read the key of the gateway's certificate, if it [has one](architecture.md#tls-inside-the-cluster), and pose as the gateway
  elsewhere until that ends;
- with [several pods](high-availability.md#security), read the certificate and the key for session IDs that they share, and pose as
  one of them to the others. They still check every token;
- use the daemon's administrative socket: start sessions for any profile, under any name in the audit log;
- control the other users' browsers, with the sites they are signed in to;
- add a token to `tokens.toml`, unless it is mounted read-only, and come back with it later;
- connect to whatever the container can reach. The gateway checks the addresses of pages, not these connections;
- change the audit logs in `/data`, but not the lines that a [log collector](#the-audit-on-standard-output) already has.

It does not reach the host, except through a flaw in its kernel. Until the browser is isolated, for which V2 has a
[plan](../plans/raa-v2.md#v2-b-process-separation), share a container only between users who trust each
other, and give it only passkeys that agents need.

## What a token grants

A token is a bearer secret bound to one profile and one browser server. With it a client can:

- start MCP sessions (up to `max_sessions_per_token` at a time, 4 in the image), each with its own
  principal session in the daemon;
- call the server's allowlisted tools: navigate anywhere, read pages, type and click. Script
  evaluation, network and console inspection and file access are refused
  ([allowlists](../../tools/raa-gateway/README.md#servers-and-allowlists));
- sign in, or register, at the sites the profile's rules `allow`, as the passkey's user.

It does not grant the daemon's administrative interface, the configuration, or a shell. Tokens have
no expiry: rotate them yourself, or use an identity provider's
[access tokens](oidc.md) instead. A static token may not have the profile of a user who can [sync](#passkeys-that-users-send).

The gateway stores only each token's SHA-256. It checks `Origin` (403 before authentication when not
in `allowed_origins`), and after `backoff.after` wrong tokens from one address it answers 429 for a
growing interval. It identifies that address from Caddy's `X-Forwarded-For`, believed only from
Caddy's fixed address, so a client cannot choose the address it is throttled and audited as.

## The browser's own endpoints

"Navigate anywhere" includes the container itself. The browser reads the container's files, and with
`browser_cdp_expose = "port"` its DevTools port is on its own loopback. So without the layers below, an agent
with only allowlisted tools could:

- open `http://127.0.0.1:<port>/json/list` or the DevTools inspector, and drive the browser
  through its CDP WebSocket with every command the gateway's allowlist refuses;
- open `file:///data/` and read the passkeys (`local` backend), the token hashes and the logs;
- through CDP, make the browser download files into `/data`, for example a `.gitconfig` that runs
  a command on the next git operation of the `pass` backend.

Three layers close this, with either setting:

- **Chromium policy in the image.** A managed policy
  ([chromium-policy.json](../../contrib/raa/chromium-policy.json), installed root-owned and
  read-only in `/etc/opt/chrome_for_testing/policies/managed/`, and in
  `/etc/chromium/policies/managed/` for a plain Chromium) blocks navigation to loopback (`127.0.0.1`,
  `localhost` and its subdomains, `[::1]`, `0.0.0.0`), `file://`, `chrome://`, `devtools://`,
  `view-source:` and every extension but Passless's. It also blocks downloads, file pickers,
  printing and the File System Access API. A blocked page shows `ERR_BLOCKED_BY_ADMINISTRATOR`.
- **The daemon** no longer starts the browser with `--remote-allow-origins=*`, so a WebSocket a
  web page opens to the DevTools port is refused; CDP clients, which send no `Origin`, still
  connect.
- **The gateway** refuses navigation tool calls (`browser_navigate`, `browser_tabs`,
  `navigate_page`, `new_page`) whose URL is not `http` or `https`, or whose host is or resolves to a
  local address, in any spelling ([raa-gateway](../../tools/raa-gateway/README.md#servers-and-allowlists)). It sees only
  the URL in the call: a page that redirects to `http://127.0.0.1:<port>/` gets past it, and the
  policy stops that.

With `"port"`, do not set `browser_cdp_port` in the RAA profile. Unset, every browser picks a random loopback
port, so a page does not know where the endpoint is (a fixed one would be in this documentation),
and concurrent sessions, each with its own browser, do not collide: the daemon refuses a fixed
port with more than one session per profile.

`contrib/raa/smoke.sh` tries each of these URLs, with Playwright and with chrome-devtools, both
directly and through a redirect from an allowed page, and fails if one loads.

Two exceptions keep the browser usable. `chrome://omnibox-popup.top-chrome` is allowed: headless
Chromium loads it as a page, and blocking it stalls clicks. `DeveloperToolsAvailability: 2` is not
set: it also refuses the CDP sessions of the MCP servers.

The policy matches URLs as written and applies to navigations. A host name that resolves to
loopback is not on the list, and requests a page makes itself (`fetch`, WebSocket) are not
navigations; the daemon's `Origin` check above covers the DevTools WebSocket.

## Your network

The browser runs inside your network or cluster, where services often trust whoever can reach them. The
gateway refuses navigation tool calls whose host is, or resolves to, a private address, unless
`allow_private` lists it. Like the check above, it sees only the URL in the call. A redirect and what a
page requests by itself (`fetch`, images) need a firewall, or in Kubernetes the chart's `networkPolicy`.

## Rotation and revocation

```bash
docker compose exec raa raa-gateway token revoke --id laptop     # immediate; its sessions end
```

To rotate, create a token with a new ID, switch the client to it, then revoke the old one. Changes
to the token file apply to the next request, without a restart. To cut off every client at once,
stop the service (`docker compose stop raa`).

If you suspect a token leaked, revoke it, then read the audit trail below for what it did. To take
a passkey away from the agent, remove its rule from `config.toml` and restart, or delete the
passkey at the site. With the Helm chart, add a rule with `authenticate: deny` for the site instead: a
user without any rule may sign in at every site. The running pods apply it
[within about two minutes, or at once](../../charts/passless-raa/README.md#changing-the-rules).

To end a user's [sync](#passkeys-that-users-send), set `blocked = true` or [end their login](sync-server.md#ending-a-login) at the
identity provider. The copies that they sent stay: delete them in the store, and before somebody else gets the profile, empty it.

## The audit trail

Two logs, both in the volume:

- **The gateway's**, `/data/gateway-audit.jsonl`: one JSON line per session start and end, request,
  tool refusal and authentication failure, with `token_id`, the gateway's `session_id`, method and
  tool. Failures carry the `client` address. Repeated refusals are counted instead of written, so that nobody
  fills the volume with them: `suppressed` says how many. At 50 MiB (`audit_max_bytes`) the file becomes
  `gateway-audit.jsonl.1`, and so on up to `.3`: four files, 200 MiB. A log that was larger before an upgrade
  is kept until the third rotation after its own. Older lines are deleted: first a line with the event `audit_deleted`
  says how many go, from when, and which ten users or tokens had the most of them. Its `in_all` has the same for all
  lines deleted so far, with up to 100 of them.

  Some answers to a user with a valid token leave no line: what the gateway is and its list of tools, for clients
  without sessions; 404 for a session that has ended, never existed or is
  someone else's, or the tool error that says so to clients without sessions; 503 for too many or too large requests at once; 408 and 413; and 400, except for a message without a
  method in a session. (At `/sync/v1` they do leave one, except for 404.) The [metrics](metrics.md) count them by status code, without the user. A connection that is
  closed before its request has arrived leaves no line either, nor does the 503 at the
  [limit of connections](../../tools/raa-gateway/README.md#connections), which can come before the token is checked.
- **The daemon's**, `/data/agent-audit/`: hash-chained records of every policy decision, ceremony,
  browser lease and principal session ([audit](../agents/audit.md)). The gateway launches each
  session with the external principal `token:<token id>` (`oidc:<name>:<subject>` for [OIDC
  users](oidc.md)), and every record of that session carries
  it as `external_principal` ([external principal](../agents/audit.md#external-principal)). It takes 512 MiB at most
  (`audit_max_mib`). Then the oldest 64 MiB are deleted, and a record in the same chain, `audit.delete`, says which records
  went and [of which profiles](../agents/audit.md#deleting-old-records).

```mermaid
flowchart LR
    u["A user or agent<br>with very many requests"] --> f["Audit files in /data<br>limited: the oldest go"]
    f -->|"what goes, and whose it was"| r["audit_deleted, audit.delete"]
    f -->|"each record, if turned on"| o["Standard output"] --> c["Your log collector<br>keeps everything"]
    r --> o
```

**In the daemon's audit, one user cannot push out the records of the others.** Each may write 8 MiB a day (`audit_mib_per_day`),
about 4000 sign-ins. Whoever has used that up begins nothing new until some is free again, and [a record says
so](../agents/audit.md#a-quota-for-each-user). In your own `config.toml` this is off until you set it.

**In the gateway's log, very many requests of one user do not push out the lines of the others.** They may write 8 MiB a day too
(the same key in `gateway.toml`), about 30,000 requests. Over that nobody is refused, but the file has only numbers of them:

```mermaid
flowchart LR
    q["request, sync"] --> s{"8 MiB of this user<br>used up?"}
    s -->|"no"| f["A line each<br>in the file"]
    s -->|"yes"| c["Every 10 minutes: how many of each<br>session, method, tool and outcome"]
    e["Starts, ends, refusals,<br>failed sign-ins"] --> f2["As before<br>in the file"]
    q -->|"each one, if turned on"| o["Standard output"]
```

- **What is only counted:** requests that were served, and calls of the sync. What is missing is the time of each one, not that
  there were some, of whom, in which session and with which tool. Of a user with more than 40
  different ones in ten minutes, it has the others by session and outcome, and after 20 more by outcome alone. The gateway's log warns when somebody is only counted.
- **What still has its lines:** each session's start and end, also the end because somebody was blocked, refusals within [their own
  limits](../../tools/raa-gateway/README.md#http-behaviour) and failed sign-ins. All that was signed is in the daemon's audit.

**Only collected logs keep everything.** Older records of both logs go in time. The newest record about a deletion says how many
were deleted of whom, since the first one. To keep all of them, turn on [standard output](#the-audit-on-standard-output) and collect
it elsewhere: it has every request, also those that the file only counts.

**When the volume is full**, nothing is signed any more. The daemon first deletes its oldest file, also below its limit,
and tries again, but only twice in 24 hours. Once it has stopped, make room and restart it. So watch the free space: both
logs together can take 712 MiB. In Kubernetes without a volume of its own, `/data` is on the node's disk, and **both audit
logs end with the pod**: collect them elsewhere then.

**Users of one pod share its disk, memory and CPU.** A full disk of the node shows as `DiskPressure` on the node and as pods
with the status `Evicted`, and the sessions of those pods are lost. Share a pod only between people who trust each other.

So the token ID joins the two: what a client asked for in the gateway log, what it signed in the
daemon log.

The sync has events of its own: `sync` at the gateway, with `method` (`sync/put`, `sync/delete`...), the user and the outcome, and
`sync.put`, `sync.delete` and `sync.refused` at the daemon, with the site. If the gateway stops while a change is on its way, only the
daemon's line may be there.

```bash
docker compose exec raa sh -c "grep -h '\"token_id\":\"laptop\"' /data/gateway-audit.jsonl*" | sort  # by time
docker compose exec raa passless agent-admin audit verify
docker compose exec raa passless agent-admin --output json audit export --format json  # prints the export's path
docker compose exec raa cat /data/agent-audit/audit-export-<time>.jsonl \
  | jq -c '.event | select(.external_principal == "token:laptop") | {ts, kind, action, rp_id, result}'
```

The label is the gateway's word: the daemon records it as asserted over its administrative socket.
Keep both logs if you keep either; back them up with the volume ([deploy](deploy.md#backups)).

### The audit on standard output

For a log collector, both processes can also write their audit to the container's standard output, as JSON
lines. It is off by default. Set `audit.stdout: true` in the Helm chart; elsewhere `audit_stdout = true` in
each configuration file (in `config.toml` above the first `[table]`), or `PASSLESS_AUDIT_STDOUT=true` and
`RAA_GATEWAY_AUDIT_STDOUT=true`.

- **Standard output has only these lines; messages for people are on standard error.** Every line is a JSON
  object that starts with `audit`, the process that wrote it (`daemon` or `gateway`), and `pod`, the pod's or
  container's name. In a collector that mixes both streams, keep the lines that start with `{"audit":"`.
- **The files stay authoritative.** Nothing is signed without a record in the daemon's file, and the
  daemon writes a line only for a record that its file has. The gateway also writes the line when its file could
  not be written. Standard output delays neither a signature nor a request: when it blocks, up to 4 MiB wait in memory and later lines are
  dropped. A line with `dropped` then says how many, once the output goes on; `passless agent-admin audit
  status` shows the daemon's total (`stdout_dropped`).
- **Lines can be lost** that way, on their way to the collector, or with a node that dies. Where the files do
  not outlive the pod, those records are gone.
- **More people read logs than `/data`.** The lines have what the files have, no more: no token, cookie or key,
  but the names of users, the sites they sign in to, and the notes of agents.
- No line is longer than 4096 bytes, since longer ones of two processes would mix. The daemon splits a longer
  record into `parts`; the gateway cuts long names and adds `truncated`.

The daemon's lines carry its hash chain, so what was collected can be [verified](../agents/audit.md#collected-lines):

```bash
docker compose logs raa | docker compose exec -T raa passless agent-admin --output plain audit verify-lines
```

The check holds the lines in memory. For large logs run it elsewhere, not in the container that serves agents:
`docker run --rm -i --network none <image> passless agent-admin --output plain audit verify-lines <collected.log`.

## Passkeys that users send

With [sync](sync.md), users' computers send copies of their passkeys. Each user has a login for it at the identity provider, whose
token has a scope of its own. In the diagram, look at what each of the two tokens opens, and at what neither does:

```mermaid
flowchart LR
    st["Token for the sync<br>on the user's computer"]
    at["Token for agents"]
    subgraph gw["raa-gateway"]
        s["/sync/v1"]
        m["/mcp"]
    end
    subgraph own["The user's own store"]
        sent["Passkeys that the user sent"]
        reg["Passkeys that an agent registered"]
    end
    st -->|"add, rename, delete"| s
    st --x|"401 or 403"| m
    at --x|"401 or 403"| s
    at --> m
    s --> sent
    s -.->|"site and ID only"| reg
    m -->|"sign in, where the rules allow it"| sent
    m --> reg
```

- **Nobody gets a passkey out.** `/sync/v1` lists IDs and sites, and takes passkeys. No request returns one.
- **A user reaches only their own store.** The user, the profile and the login at Vault all come from the one token of the request. A
  profile that somebody else has too is refused.
- **A stolen token for the sync** can list the sites, add passkeys of the thief's own accounts, delete what came through the sync, and
  hold up its user's own requests. Another key under the ID of a passkey is refused, so it cannot replace one.
- **Agents cannot reach it.** There is no tool for it, and `/mcp` and `/sync/v1` refuse each other's tokens. An agent that can sign in at
  the identity provider as the user could get any token, so leave that site out of the user's passkeys; `*` does so by itself.
- **Passkeys are sealed for the daemon** by the user's computer. Proxies and logs never have one in the clear. The key comes from
  `PASSLESS_ENCRYPTION_KEY`: whoever gets that, also years later, can open recorded requests.
- **A new place needs a yes.** Before the user's computer sends passkeys to another server, to a new key of the server or from more
  sites, it [asks on the desktop](sync.md#the-question-on-the-desktop). In the automatic mode it doesn't.
- **A compromised server has everything that was sent to it.** The user's page says
  [what that means and what to do](sync.md#what-a-compromised-server-means).

## Headless means fail-closed

The container runs the daemon with `--agents-only`: there is no human to ask. A ceremony or pre-request
that a `request` rule would put to a desktop prompt is refused instead, and audited as
`policy.deny` with reason `headless`. A site without a rule is denied. So the agent can use exactly
the sites with an `allow` rule, and the shipped `config.toml`, with none, allows nothing. The Helm chart differs: for a
user without any rule it writes one that allows sign-in at every site. Prefer
exact RP IDs to `*`, `register = "deny"` where the agent only signs in, and
[`isolated`](../agents/isolated.md) identities where the site allows a separate account.

## `pass` backend

- **Give the container a dedicated encryption subkey** for the passkeys directory (`fido2/.gpg-id`),
  never your main key ([deploy](deploy.md#your-password-store-pass-backend)). It can then decrypt
  the passkeys and nothing else in your store. It can still sign in to every site those passkeys
  are for, within the rules.
- **Whoever can push to the remote gets the passkeys.** The container encrypts each passkey it
  writes, after every sign-in, to the recipients in the store's `.gpg-id` as last pulled. Someone
  who adds their key there receives every passkey the container signs with from then on. Protect
  the deploy key and the remote (who can push, branch protection, review of `.gpg-id` changes) as
  you protect the passkeys themselves.
- **The deploy key can push to the whole repository.** A compromised container could rewrite or
  delete other entries (it cannot decrypt them). Use a repository-scoped deploy key, keep history you can
  restore from, and review unexpected commits (the container's author is `RAA_PASS_GIT_USER_NAME`).
- **Using the store from your machine at the same time.** Every sign-in rewrites the passkey's file
  with the next signature counter, as one commit and push; passless pulls before writes and at most
  every 2 seconds before reads. Counters follow the clock, so a sign-in also works before the other
  side's last one has arrived.
  - Your machine needs the same: a passless with [counters from the clock](../SIGNATURE_COUNTER.md)
    and the right time. Otherwise its next sign-in after one by the container can have a lower
    counter, and a site that checks it refuses the sign-in.
  - Writes on both sides in the same second race: one push is refused, and that side's next pull
    merges. The container merges with `-X theirs` (the remote's file wins a conflict). Set the same
    on your clone, or git stops at "divergent branches" until you merge by hand:
    `git -C ~/.password-store config pull.rebase false` and
    `git -C ~/.password-store config branch.main.mergeOptions "-X theirs"` (with your branch).
  - A passkey deleted on one side while the other signs with it comes back: the merge keeps the
    modified file. Delete it again once the container is idle.
  - Nothing is lost or corrupted (each passkey is its own file, written atomically), but two
    sign-ins in the same second can still use the same counter; signing in again fixes it. A failed
    pull or push is logged and retried with the next write; an unreachable remote adds up to 10
    seconds to a sign-in.

## Known limitations

- **Same-user mode in one container** ([what it exposes](#what-the-shared-user-exposes)). The browser runs
  without bubblewrap: the daemon logs that native-path containment is not required, since the container has
  no hidraw devices.
- **Bearer tokens only.** No mutual TLS. Anyone who sees a static token can use it until it is
  revoked, and an [OIDC access token](oidc.md) until it expires; it travels in every request, so TLS in front is required.
- **One trusted hop.** Client addresses are right only when Caddy is the only proxy. Behind a CDN
  or load balancer, every client appears as that proxy's address, in the audit log and for the
  back-off, unless Caddy is configured to trust it.
- **Addresses only on failures.** The gateway audit records `client` on authentication failures
  and back-off events, not on successful requests; Caddy's access log (off by default) has them.
- **Policy is per profile, not per token.** Tokens bound to the same profile share its rules and
  passkeys; for different permissions, define another profile and bind tokens to it.
- **A stolen token for the sync can keep its user from syncing.** Each user has one request at a time, and a slow one can take 10
  seconds. The user's own sign-ins, and their agents, do not notice.
- **No prompts.** `request` rules and escalations cannot be approved from the container.
- **Unprivileged user namespaces** must be allowed on the host for Chromium's sandbox
  ([requirements](deploy.md#requirements)).
