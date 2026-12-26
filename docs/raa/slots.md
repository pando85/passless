# Browser slots

**In development, not for use yet.** By default no session runs in a slot. With the setting `agents.launcher_socket` the
browsers of sessions and their MCP servers do. The launcher is in the image, and compose and the chart do not start it yet. This page is for people who work on RAA or review it. What there is
today, and its limits, is in the [architecture](architecture.md) and in [security](security.md).

Today the browsers, the gateway and the daemon are processes of one container with one user. A page that takes over its
browser, sandbox included, has everything in that container. With slots it has its own session and nothing else. The
decisions behind this are in the [V2 plan](../plans/raa-v2.md#v2-b-process-separation).

| Part | State |
| --- | --- |
| The launcher `raa-browser` and its protocol | This page |
| The daemon's side: who may connect, and which slot is free | This page |
| The browser in a slot | This page |
| The MCP server in a slot | This page |
| No network but a proxy that checks addresses | This page |
| Compose and chart | Last |

- [What a slot is](#what-a-slot-is)
- [A session in a slot](#a-session-in-a-slot)
- [The MCP server](#the-mcp-server)
- [The browser](#the-browser)
- [The network](#the-network)
- [When there is no slot for a session](#when-there-is-no-slot-for-a-session)
- [Which slot is free](#which-slot-is-free)
- [Between the launcher and a program](#between-the-launcher-and-a-program)
- [Nobody can pose as a launcher](#nobody-can-pose-as-a-launcher)
- [What a browser can fill up](#what-a-browser-can-fill-up)
- [What ends when](#what-ends-when)
- [Why a slot does not connect](#why-a-slot-does-not-connect)

## What a slot is

A slot is a container of its own with a Unix user of its own. It runs one session at a time, for any user. Look at the
arrows that cross the border: the daemon made every pipe itself, and the two sockets are handed to it, so there is no
port or path that slots share. Only the launcher uses the socket on the left.

```mermaid
flowchart LR
    subgraph raa["RAA container, user 10001"]
        daemon["passless daemon<br/>rules, passkeys, CDP filter"]
    end
    subgraph slot["Slot 1, user 10011"]
        launcher["raa-browser<br/>PID 1"]
        subgraph s["Session: namespaces of its own for each program"]
            mcp["MCP server"]
            chromium["Chromium"]
        end
        proxy["Proxy: the only way<br/>to the network"]
        vol[("Memory volumes with a size<br/>/browser, /tmp, /dev/shm")]
    end
    subgraph slot2["Slot 2, user 10012"]
        other["another user's session"]
    end

    launcher ---|"launcher socket"| daemon
    launcher -->|"starts, kills, empties"| s
    chromium ---|"pipes: CDP"| daemon
    chromium ---|"sign socket"| daemon
    mcp ---|"relay socket"| daemon
    chromium -->|"names, no addresses"| proxy
    proxy --> net(["Public Internet"])
    s --- vol
```

| Between | Kept apart by |
| --- | --- |
| A session and the passkeys, keys and tokens | The slot's container: it has no volume or secret of the daemon |
| Two sessions at the same time | Two containers with two users: files, processes, memory limit |
| A session and the next one in the slot | The launcher kills everything and empties all that a session can write to |
| A session and its launcher | A user and a PID namespace, and another process group: the session cannot look into the launcher, and cannot name it to stop it or to change its limits. With Landlock it reads no file about it in `/proc` either |
| The MCP server and the browser of a session | The same two namespaces, and a network for each. They share the volumes |
| A browser and everything else on the network | It has none, but a proxy that connects to checked addresses: see [below](#the-network) |

## A session in a slot

The two sides talk in messages of at most 128 KiB over one connection that stays open for the launcher's whole life. Look
at `Clean`: before it, the daemon gives the slot to nobody.

```mermaid
sequenceDiagram
    participant D as passless daemon
    participant L as raa-browser
    participant P as Programs of the session

    L->>L: check the container, empty the volumes
    L->>D: connect
    D->>L: Challenge
    L->>D: Hello: version, limits of memory and swap, volumes with size and number
    Note over D,L: the slot is free
    D->>L: Start MCP server, with its pipes
    L->>P: start it
    L->>D: Started, with one listening socket
    D->>L: Start browser, with its files and pipes
    L->>P: start it
    L->>D: Started, with one listening socket
    Note over D,P: the session goes on, without the launcher
    D->>L: End
    L->>P: kill all
    L->>L: empty the volumes and message queues
    L->>D: Clean
    Note over D,L: the slot is free again
```

- **`Exited`** says that a program ended, with its exit code. If a signal ended it, that is 128 and the signal's number, as in
  a shell. A program can also exit with such a code by itself, so the daemon decides nothing by it. All that the program
  started ends with it: the kernel ends the whole PID namespace.
- **A program that asks to be traced** (`PTRACE_TRACEME`) gets the first process of its PID namespace as the tracer. It then only
  stops, and has not ended.
- **No program has the launcher's log.** Its standard descriptors are the daemon's pipes, or `/dev/null` for the browser.
- **`Alive`** comes from the launcher every second. It says that the launcher works, and nothing about the session.
- **`StopBrowser`** ends only the browser, for a session whose browser is replaced. The MCP server and what it started go on.
- **A message out of turn**, one that was cut or one with too many descriptors ends the connection, and with it the session.
- **Killing reaches everything.** The launcher is PID 1 of its container, so one system call kills all other processes at once,
  detached ones and those that start new ones all the time too.
- **No program can make the launcher wait longer than its deadline.** Each step has one, and the launcher ends programs with `SIGKILL` only,
  which they cannot refuse or stop.
- **If killing or emptying fails**, the launcher exits. The container then starts again. Kubernetes keeps the volumes when it
  does, so the launcher also empties them before it connects.

What a session could leave behind, and what happens to it:

| Place | At the end of a session |
| --- | --- |
| `/browser`, `/tmp`, `/dev/shm` | Emptied, and their own mode and times are set again |
| Extended attributes and access rules, also of those three directories | The filter refuses to set them |
| Message queues of the slot's user | Removed |
| `/dev/termination-log`, a file on the node's disk | Emptied, whatever its mode is |
| Swap on the host's disk | Not cleared: see [below](#what-a-browser-can-fill-up) |
| Kernel keyrings: the launcher's own is shared with what it starts | The filter refuses all calls to them |
| System V memory, semaphores and queues, abstract sockets | Gone with the session's namespaces |
| The flags `nodump` and `noatime` of a volume's directory | Stay, if the slot's user owns the directory. They are two bits |
| Every other place | Not writable: the launcher checks the list of mounts, and does not connect if one is |

The messages are defined in `passless-core/src/slot.rs`, the launcher is in `tools/raa-browser`, and the daemon's side in
`cmd/passless/src/agent/slots.rs`.

## The MCP server

The MCP server reads what pages send, so it runs in the slot of its browser. `passless agent mcp`, which the gateway starts for
each session, stays next to the daemon as its *wrapper*. Look at the three ways between the two sides: the server has no
other one, since its network has only a loopback.

```mermaid
flowchart LR
    gw["raa-gateway"] ---|"stdio"| w
    subgraph raa["RAA container"]
        w["Wrapper<br/>passless agent mcp"]
        d["passless daemon"]
        w ---|"link: which browser?<br/>snapshots"| d
    end
    subgraph slot["Slot"]
        subgraph ns["Network of its own"]
            m["MCP server"] -->|"127.0.0.1:9222"| p["port"]
        end
        f[("/browser/server")]
        l["raa-browser"]
        m --- f
        l -->|"copies a snapshot"| f
    end
    w ---|"1. three pipes: stdin, stdout, stderr"| m
    p ---|"2. a socket that the daemon got"| d
    l ---|"3. launcher socket"| d
```

The browser starts when the server first asks for it, as without slots:

```mermaid
sequenceDiagram
    participant W as Wrapper
    participant D as passless daemon
    participant S as MCP server in the slot
    participant B as Chromium

    W->>D: StartServer: command, environment, three pipes, one end of the link
    D->>D: take a slot
    D->>S: start it, through the launcher
    W->>S: initialize, tools/list
    W->>S: tools/call browser_navigate
    S->>D: GET /json/version at port 9222
    D->>W: link: which browser?
    W->>D: ensure_browser, in its session
    D->>B: start it in the same slot
    D->>S: address of the relay, with a new secret path
    S->>D: CDP
    D->>B: what the filter lets through
    S->>W: result, with a link to a snapshot file
    W->>D: link: read that snapshot
    D->>W: its content, which the launcher copied
```

- **The slot belongs to the MCP session, not to the browser.** A session keeps its slot when its browser is closed, when it crashed, and when
  the daemon's own session reached `max_session_ttl` and the wrapper got a new one (`BindServer`). The next browser starts in the
  same slot. Only a session of the same profile and the same user can take a server over.
- **When the wrapper ends, the slot does.** The link closes, even if the wrapper was killed, and the daemon ends the browser and the slot. When
  the server ends, or the slot is lost, the wrapper ends too, and the client starts a new session.
- **A restart of the daemon ends all MCP sessions**, unlike without slots: the launcher ends every program when its connection does.
- **The server never has the client's own stdio.** The wrapper makes three pipes, and the daemon refuses anything else: a slot could change
  a terminal or a file for everybody who has it. Of what the server writes to stderr, the first MiB is passed on.
- **Of the wrapper's environment it gets** `PATH`, the language, the time zone, and what is meant for it: `PLAYWRIGHT_MCP_*` but not what says
  which browser to use, and `CHROME_DEVTOOLS_MCP_*`.
- **The port needs no password.** Nobody but the server and what it started is in that network. It has no secret that would give it
  more: every message passes the same CDP filter, and the relay serves one client at a time.
- **Snapshots** are files in the slot, and the client gets their content. The gateway cannot open them, so the launcher copies the file
  into memory that the daemon made. It takes only names of the form `.playwright-mcp/page-<stamp>.yml`, follows no link, and copies 4 MiB at
  the most. The wrapper puts the content in the place of the link.
- **chrome-devtools-mcp runs the same way.** Without slots it needs a browser before it starts; here it gets one with its first call.
- **`passless agent run`** starts the program that somebody gives it next to the daemon, as before, and also an MCP server that is started inside.

The daemon's side is in `cmd/passless/src/agent/slot_server.rs`, the wrapper's in `cmd/passless/src/commands/mcp_slot.rs`.

## The browser

With `agents.launcher_socket` set, every browser that an agent asks for runs in a slot. The daemon never starts one next to
itself then, not even when no slot is there. Look at who talks to whom: the launcher only starts the browser, and the daemon
then drives it through its own pipes.

```mermaid
sequenceDiagram
    participant A as MCP server
    participant D as passless daemon
    participant L as raa-browser
    participant B as Chromium and its extension

    A->>D: ask for a browser, see above
    D->>D: tie the session's bearer to the user of the slot
    D->>L: Start: files, command line, two pipes, limit
    L->>B: start it
    L->>D: Started, with the sign socket
    B->>D: sign socket: hello with the bearer
    Note over D,B: only now the session has a browser
    D->>A: address of the CDP relay
    A->>D: CDP
    D->>B: what the filter lets through, by pipe
    Note over D,B: the browser is closed
    D->>D: cut the relay, revoke the bearer
    D->>L: StopBrowser
    L->>D: Exited
```

A browser without an MCP server in a slot, such as one for `passless agent run`, takes a slot of its own and ends it.

- **It gets four files from the daemon**: the two of the extension that intercepts WebAuthn, the entry for its helper program, and the
  settings of the profile. The extension holds the session's bearer. A browser that was taken over can read and change them, as it
  can without slots, and gets no further than its own session with that.
- **Of the daemon's environment it gets `PATH` and the language.** Its home is a directory in `/browser`.
- **The sign socket of a slot takes one bearer from one user**: the bearer of the session in the slot, from the slot's user. The user
  alone would not do, since the next session in the slot has the same one. It takes 8 connections at the most, so that no browser takes
  those of the others.
- **CDP, its filter, cookies for `passless_scrape` and the audit log are the same** as for a browser next to the daemon. The record of
  the launch names the slot's user (`slot_user`).

### How much it may store

`agents.browser_profile_mib` holds in a slot too. The launcher counts, because the daemon cannot look into the volume: four times a second it asks the
kernel how full `/browser` is. It does not walk through directories, so a session cannot slow it down. Over the
limit it says `OverLimit` once, and the daemon ends the browser and tells the agent why.

```mermaid
flowchart LR
    v[("/browser<br/>256 MiB")] -->|"statfs, 4 times a second"| l{"more than<br/>the limit?"}
    l -->|"yes: OverLimit"| d["The daemon ends the browser,<br/>audit: profile_over_limit"]
    l -->|"no"| v
```

A browser hangs when its disk is full and does not say so. So a sixteenth of the volume always stays free: with
`browser_profile_mib` at 256 or more and a volume of 256 MiB, the limit is 240 MiB.

### What does not go with slots

The daemon does not start, and takes no changed configuration, with:

| Setting | Why |
| --- | --- |
| `browser_cdp_expose = "port"` | The port would be in another container |
| `browser_scope = "profile"` | A slot belongs to one session, and this shares a browser among several |
| Proxy flags in `browser_command` | The browser has the slot's own proxy |

A browser with a window (`headed`) is refused when an agent asks for it: a slot has no screen.

## The network

A browser runs what any website sends it, and it sits next to services that trust whoever can reach them: a cluster's
Services, the cloud's metadata address, the router at home. So the browser of a slot has no network. In its network
namespace there is a loopback interface and one port, behind which a small proxy listens. Look at the border: the proxy is
outside of the browser's namespaces, and what crosses is one socket that it listens at.

```mermaid
flowchart LR
    subgraph slot["Slot"]
        subgraph ns["Network of the browser: loopback only"]
            b["Chromium"] -->|"SOCKS5 CONNECT<br/>site.example:443"| s["127.0.0.1:1080"]
        end
        s --- p["Proxy<br/>raa-browser proxy"]
    end
    p -->|"asks"| dns["DNS"]
    p -->|"connects to the address<br/>that it checked"| site(["site.example"])
    p -.->|"refuses"| priv["Private and blocked networks,<br/>the pod itself, other slots"]
```

What happens with each connection:

```mermaid
flowchart TB
    a["CONNECT to a name or an address"] --> n{"A name?"}
    n -->|"yes"| d["Ask DNS"] --> r{"Any answer<br/>within 6 s?"}
    r -->|"no"| no
    r -->|"yes"| c
    n -->|"no"| c{"Is any address the slot's own,<br/>loopback or link-local?"}
    c -->|"yes"| no["Refused, without a reason"]
    c -->|"no"| p{"Is any address private<br/>or in blocked_networks?"}
    p -->|"yes, and allow_private<br/>does not list it"| no
    p -->|"no, or it is listed"| ok["Connect to these addresses,<br/>without another question to DNS"]
```

- **A name that changes gets nowhere.** A site can give its name another address after a check (DNS rebinding). The proxy connects to
  the address that it checked, and every connection is checked again.
- **It sees every request**, not only what the agent opens: links, redirects, `fetch`, WebSocket, workers, frames and downloads. The
  gateway's [own check](security.md#your-network) stays, because it gives the agent a clear message.
- **Nothing goes around it.** The proxy passes on TCP connections and no packets, so there is no UDP: QUIC falls back to HTTP/2, and
  WebRTC finds no address to connect from. Chromium's settings are not what protects: a browser that was taken over is still in a
  network without any interface.
- **IPv4 addresses inside IPv6 ones** (mapped, NAT64, 6to4) count as what they are inside. Of the other IPv6 addresses only those in
  `2000::/3` are public.
- **The proxy has a user, PID and IPC namespace of its own**, no capabilities, and a stricter filter: it starts no program, makes no
  namespace and has no Unix sockets. The browser cannot read its memory or files, or stop it. It is one process for each browser,
  and ends with it.
- **The proxy cannot open the files of its session**, such as cookies: with the kernel's Landlock it gives up all but `/etc` and the
  system's libraries. It works without Landlock too (a kernel older than 5.13 or without `landlock` in its `lsm` list, or a seccomp
  profile that refuses it), and a proxy that was taken over could then read those files.
- **Full protection needs Linux 5.19 or newer.** On 5.13 to 5.18 Landlock protects the files from the proxy, but not the connections of
  other users from a session ([below](#what-the-network-of-a-slot-does-not-do)): there it would keep every program from moving a file
  to another directory. The slot says at its start what it has: `Landlock is active (ABI 5)`, or a warning that names what is not protected.
  The metric `passless_browser_slots_without_landlock` counts the slots with that warning.
- **It logs no site.** At most once a minute it writes to the slot's log how many connections to private or blocked addresses it
  refused, and how often DNS did not answer. If sites of yours stopped working, look there, and list them in `allow_private`.
- **An agent learns that a site can't be reached, and not why.** A private name, one that does not exist and one without an answer
  look the same to it, so that no page can find out what there is on your network.

### What the network of a slot does not do

- **It does not limit what is sent to public addresses.** A question to DNS is a way out too: a name such as
  `secret.attacker.example` gets to the attacker's DNS server.
- **It does not know which public services trust you.** A site that lets in your outgoing address without a password lets in the
  browser as well.
- **It cannot tell sites of `allow_private` apart by user.** They are open for all.
- **It hides the connections of other users only with Landlock.** The containers of a pod share a network, and the kernel lists its
  connections in `/proc/<pid>/net` of every process there. A session cannot read these files of other processes. Without Landlock, or
  on a kernel older than 5.19, it can: whoever took over a browser, with code outside of Chromium's own sandbox, then sees which addresses the browsers of *other*
  users are connected to, with the Unix user of their slot, and the addresses of the gateway's clients. They cannot use or read these
  connections. People who must not share that need pods of their own there.
- **It does not hide how much the pod sends and receives.** `/sys/class/net` has the sums for its network interfaces, with no addresses.
- **It was not tested on hosts with IPv6 only.** NAT64 with the usual prefix `64:ff9b::/96` is recognised, so private IPv4 addresses behind it are
  refused. If yours has another prefix, list that in `blocked_networks`.

### Its limits and settings

| Limit for each browser | Value | Over it |
| --- | --- | --- |
| Connections at once | 512 | More wait until one ends |
| New connections | 300 at once, then 30 each second | More wait. The slots of a pod share the ports that connections come from |
| Questions to DNS at once | 32 | More wait, up to the 6 s |
| Time to say where to go | 10 s | The connection is closed |
| Time for DNS, then to connect | 6 s, 10 s | Host unreachable |
| Addresses tried for a name | 8, each 300 ms after the one before | |

The settings are in the daemon's configuration, and the daemon sends them with each start of a browser. Give the gateway the
same two lists (`allow_private` and `blocked_networks`), so that both say the same:

```toml
[agents.slot_network]
allow_private = ["10.20.0.0/16", "wiki.corp.example"]   # networks, or names with their subdomains
blocked_networks = ["2001:db8:5::/48"]                  # nodes, pods and services with public addresses
```

`allow_private` can open parts of `blocked_networks` too. Nothing opens the slot's own addresses: the containers of a pod share
them, so there are the gateway's port and the metrics.

**List your own machines in `blocked_networks` if they have public addresses**: the nodes of a cluster, or the one Docker host, such as
a rented server. The proxy cannot know them, and a container often reaches services there that the firewall closes to the outside. The
slot only logs a warning if its own container has an address in a public network.

The proxy is in `tools/raa-browser/src/proxy.rs`, and the rules for addresses, which the gateway uses too, are in
`passless-core/src/addresses.rs`.

## When there is no slot for a session

```mermaid
flowchart TB
    a["A session starts its MCP server"] --> f{"Is a slot free?"}
    f -->|"yes"| s["Start it there"]
    f -->|"no, but one is being cleaned,<br/>or the daemon just started"| w["Wait up to 2 s"] --> f2{"free now?"}
    f2 -->|"yes"| s
    f -->|"no"| b
    f2 -->|"no"| b["busy: when to try again.<br/>Counted as a refusal"]
    s --> l{"Slot lost<br/>while it starts?"}
    l -->|"yes, the first time"| f
    l -->|"yes, again"| e["Error"]
    l -->|"no"| ok["The session has a slot"]
```

- **The gateway refuses the session** as if it was over `max_sessions`: with status 503, or `pod_full` for another gateway to try. The wrapper tells
  it with exit code 75.

- **An agent that asks without the gateway is told when to ask again**: "no browser slot is free" comes with the minutes until the first browser is closed because its
  time is over. It may be sooner, when a session closes its browser. "no browser slot is connected" is for the operator.
- **A slot is lost** when its connection ends without `Leaving`, for example when its container is killed or runs out of memory, or when its
  launcher says nothing for 10 seconds. The browser is recorded as crashed and the slot as not clean, and the MCP session
  ends with its server. No other session notices.
- **There should be as many slots as `max_sessions` of the gateway.** With fewer, some sessions are refused. The gateway counts them
  30 seconds after it started, and logs a warning if the numbers differ.
- **`passless_browser_slots`**, another gauge and two counters show free, used and lost slots, and those without Landlock: see
  [metrics](metrics.md).

## Which slot is free

The daemon keeps a table with one entry for each Unix user that is connected. Look at the way back from "in use" to "free":
the only one is through `Clean`. Everything that goes wrong leads out of the table, and the slot comes back as a new one,
which its launcher has emptied.

```mermaid
stateDiagram-v2
    state "greeting" as greeting
    state "free" as free
    state "in use" as used
    state "ending" as ending
    state "gone: connection closed" as gone

    [*] --> greeting: a launcher connects
    greeting --> free: Hello, same version, volumes of its own
    free --> used: a session takes it
    used --> ending: the session ends
    ending --> free: Clean
    greeting --> gone: refused, or 5 s pass
    free --> gone: the launcher stops, or the daemon mounted its volume
    used --> gone: the launcher ends, or is silent for 10 s
    ending --> gone: 60 s pass
    gone --> [*]
```

- **The slot that is free the longest is taken first.** When none is free, see [above](#when-there-is-no-slot-for-a-session).
- **No volume is shared.** `Hello` has the number of the file system of each volume. The daemon refuses a slot if it has one of them
  mounted itself, or if another slot has it. It looks again each time a session takes the slot.
- **Each reason for a refusal is logged once**, though the launcher tries again every second.
- **A message has to fit the state.** The daemon takes `Started` only as the answer to a start, with one socket of the right kind that
  listens, and `Exited` only for a program that runs. Anything else ends the connection, and with it this session and no
  other.
- **A slot cannot hold up the daemon.** Each connection has a thread of its own that reads it, every answer has a time limit, and so
  has every message to it. A socket can also make whoever closes it wait. So the daemon closes what a slot sent on
  a thread of its own, and refuses a user with more than a few that are stuck.
- **What a launcher that lies can do.** The launcher is trusted, and no session gets at it. One that was replaced could make the daemon
  wait with so many closes that no new slot can connect, until its container is stopped. The log names its user. Slots that are
  connected go on.
- **The daemon makes all pipes.** If a slot made one, it could change how the daemon's end behaves.

## Who can connect

A program that connects as a slot gets the next session. So three things have to fit, one after the other:

```mermaid
flowchart LR
    p["A program"] --> g{"In the group<br/>of the slots?"}
    g -->|"no"| n1["The file system refuses:<br/>directory 0710, socket 0660"]
    g -->|"yes"| u{"Which user,<br/>says the kernel?"}
    u -->|"root, the daemon's, one of a profile,<br/>one that has a slot, an unknown one"| n2["The daemon refuses"]
    u -->|"another one"| t{"Can it make a socket<br/>of this type?"}
    t -->|"no: it is in a session"| n3["The filter refuses,<br/>see below"]
    t -->|"yes"| ok["The launcher of a slot"]
```

- **The group** is that of the daemon, 10001 in the image. Add it to the slots (`group_add` in compose, `supplementalGroups` or `fsGroup` in
  Kubernetes), and to nothing else. Outside of containers, make a group for the slots alone and name it in
  `agents.launcher_group`, by name or number. The daemon's user has to be a member.
- **The users of the profiles** are those of `principal_user` and `browser_user`: agents and browsers that run next to the daemon.
  "Unknown" is a user of another user namespace, which the kernel does not name.
- **The directory of the socket** belongs to the daemon's user and holds nothing but the socket, since the slots mount it. The daemon sets
  its group and mode, and locks it, so that no second daemon takes the socket over. It creates the directory if only
  that is missing.
- **Nobody but root and the daemon's user may write to a directory above it**, or they could put another directory in its place. `/tmp` does
  not do, and neither does a path that leads over a link. The daemon checks this at its start. In Kubernetes everybody can
  write to the root of an `emptyDir`. So an init container with the daemon's user makes a directory in it, and all
  containers mount only that one (`subPath`).
- **The daemon does not start** if one of this cannot be had.
- **Mount the directory read-only** in the slots: a browser that replaces the socket would be the daemon for the other slots.

## Between the launcher and a program

The launcher starts itself again as a small helper, which prepares everything and starts the program. Look at the order: when
the program begins, it can no longer change any of the steps before.

```mermaid
flowchart TB
    a["Helper starts: only the program's pipes,<br/>and an environment from the daemon"]
    b["Session and process group of its own, no terminal,<br/>signals as a program expects them"]
    b2["User namespace that knows one user,<br/>PID namespace"]
    c["IPC namespace, and a network<br/>with only a loopback"]
    d["Open the listening sockets, hand them to the daemon<br/>and to the browser's proxy, close the own copies"]
    e["First process of the PID namespace:<br/>seccomp filter, for good"]
    f["The program, with no capability"]
    a --> b --> b2 --> c --> d --> e -->|"starts, and waits for its end"| f
```

The filter refuses:

| What | Why |
| --- | --- |
| Sockets that are not Unix, IP or netlink | VM sockets (`AF_VSOCK`) ignore network namespaces and reach the host |
| Unix sockets of type `SOCK_SEQPACKET` | The launcher socket has this type, see below |
| io_uring | It makes sockets without the call that the filter looks at |
| Kernel keyrings, extended attributes | They would outlive the session |
| 32-bit system calls | Their numbers mean something else |

It works together with the container's own seccomp profile, and also where there is none (`Unconfined`).

## Nobody can pose as a launcher

The browser has the same Unix user as its launcher and can see the launcher socket. If it could connect there, it could offer
itself as a free slot and get the next user's session. The daemon alone cannot tell the two apart: the user is the same,
and the kernel shows no process ID across containers.

So the browser is kept from making the connection at all. The kernel connects a Unix socket only to one of the same type. The
launcher socket has the type `SOCK_SEQPACKET`, and no process of a session can make a socket of that type.

```mermaid
flowchart TB
    l["Launcher"] -->|"socket(SEQPACKET)"| ok["made"] -->|"connect"| s["launcher socket"]
    b["Browser, MCP server,<br/>all they start"] -->|"socket(SEQPACKET)"| no["refused by the filter"]
    b -->|"socket(STREAM), connect"| type["refused by the kernel:<br/>wrong type"]
    b -->|"end of a socketpair, connect"| pair["refused by the kernel:<br/>it is connected already"]
```

- **It does not depend on time.** It also holds while the launcher is stopped or slow, and while the daemon starts again.
- **It needs no privilege**, so it works in a pod of the `restricted` standard, with the profile of the chart and without one.
- **If the launcher is killed**, the kernel kills everything else in the container, since it was PID 1. In the moment between, the
  filter still holds.
- **Beside it**, the daemon takes one connection for each user, and none right after it started or lost one. The launcher
  has to answer its challenge.

## What a browser can fill up

All that a session can write to is memory with a hard size: a tmpfs for each of `/browser` (profile and downloads), `/tmp` and
`/dev/shm`. When one is full, the browser gets "no space left on device", and nobody else notices.

- **The size has to be set.** Without one the launcher does not connect. Kubernetes sets it from `sizeLimit` of an `emptyDir` with
  `medium: Memory`. A disk volume does not do: there `sizeLimit` ends the whole pod, some time after it was passed.
- **A memory limit has to be set for the container.** Without one the launcher does not connect. The size of a volume counts the
  contents of files, not the files: an empty one takes about 1 KiB of the kernel's memory. Only the container's limit
  covers them, and the kernel ends a program of the slot when it is passed.
- **Turn swap off**, on the host or for the slot's container (`memswap_limit` equal to `mem_limit` in compose). The memory limit does
  not count swap, and what is swapped out, such as cookies, gets to the host's disk. Kubernetes gives a pod no swap unless the node
  is set up for it. The launcher logs a warning if its container may swap and the host has any, and tells the daemon.
- **Profile data counts as the slot's memory.** The limit has to cover the volumes and the browser. The launcher logs both.
- **The number of files** can be limited with Docker's `nr_inodes=` beside `size=`. Kubernetes has nothing like it. The
  launcher logs when a session left 100,000 files or more.
- **`/dev/shm` always needs a volume of its own in Kubernetes.** Without one, all containers of a pod share theirs, RAA's
  included. The launcher sees that another slot uses it, but not that RAA's container does. So it tells the
  daemon the number of each volume's file system, and the daemon refuses a slot that shares one with it. Neither sees a
  third container that shares it, such as a sidecar.
- **One file is no larger than the largest volume.** Kubernetes puts a file of the node's disk into each container that everybody
  may write to (`/dev/termination-log`), and this limits it.
- **4,096 processes and threads.** The kernel counts them for the Unix user, over all containers of a host.

## What ends when

| What happens | Then |
| --- | --- |
| The browser ends | The launcher tells the daemon. The next call gets a new browser in the same slot |
| The browser's proxy ends | The launcher ends the browser, as above |
| The MCP server ends | The launcher tells the daemon, which ends the browser and the slot. The wrapper ends |
| The wrapper ends or is killed | The daemon ends the browser and the slot |
| The browser stores more than it may | The launcher tells the daemon, which ends the browser |
| The launcher says nothing for 10 s | The daemon gives the slot up. If the launcher goes on, it finds the connection closed, kills the session and connects again |
| `SIGTERM`, and the slot is free | It says `Leaving` and exits |
| `SIGTERM` during a session | It says `Leaving`, the session goes on to its end, and the slot is not used again |
| A second `SIGTERM`, or `SIGINT` | The session ends at once |
| A program signals the launcher | It cannot: there is no process ID for the launcher in its PID namespace. Signals to stop also count only when they come from outside of the container |
| The daemon goes away | The launcher kills the session, empties the volumes and connects again, every second until it works. After a `SIGTERM` it exits instead |
| The launcher ends in any other way | The kernel kills the session, the container starts again |

## Why a slot does not connect

The launcher tries out what a session needs before it connects, and says in the container's log what is missing:

| It says | What to do |
| --- | --- |
| `... has no size limit`, `is not a memory volume`, `is a part of a volume` | Give each of the three paths a tmpfs of its own with a size |
| `... is used by another slot` | Two slots share a volume: give each its own |
| `WARNING: the container may swap` | It connects all the same. Turn swap off, see [above](#what-a-browser-can-fill-up) |
| `/ can be written to` | Make the root of the container read-only |
| `WARNING: Landlock is not active` | It connects all the same. Use Linux 5.19 or newer with `landlock` in its `lsm` list, and the seccomp profile `contrib/raa/seccomp.json`, see [above](#the-network) |
| An MCP server or a program of its own says `EACCES` for a file in `/proc` | With Landlock, only the first program of a session can read about itself in `/proc/self`, and what it starts cannot. Both read general files such as `/proc/meminfo` |
| `WARNING: this container is in the public network ...` | It says this with the first browser. If the machines there are yours, list the network in `blocked_networks`, see [above](#the-network) |
| `/data can be written to`, or another path | Mount nothing there that the slot's user can write to. The image declares a volume at `/data`, so a container has one even with a read-only root: mount an empty one over it, read-only (`--tmpfs /data:ro,size=4k`, or an `emptyDir` with `readOnly: true`) |
| `the container has no memory limit` | Set one that covers the volumes and the browser |
| `cannot read the memory limit` | The host needs control groups of version 2 |
| `user namespaces are refused` | Use the seccomp profile `contrib/raa/seccomp.json`, and allow them on the host |
| `kernel.apparmor_restrict_unprivileged_userns=0` | Ubuntu lets programs make user namespaces and not use them. Set this on the host |
| `cannot connect to ...: Permission denied` | Give the slot the group of the socket, see [above](#who-can-connect) |
| `this has to be the first process of a container` | Run it without an init and without a shared process namespace |
| `this must not run in a terminal` | Remove `tty: true`. A session could open the terminal and stop its output, and the launcher would wait forever with its next line for the log |
| `this must not run as root` | Give each slot a user of its own |
| `the browser could open /dev/hidraw...` or `/dev/bus/usb/...` | Do not give security keys to the container: a browser could sign with them past the rules |
