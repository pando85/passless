# RAA V2 plan: high availability with Vault

The release after [RAA V1](raa-v1.md): several pods serve the same users, so an upgrade or a lost node ends
the sessions of one pod only, and those users can sign in again at once. Phases 9a and 9b of
[ADR 0015](../decisions/0015-remote-agent-authentication.md). What was planned as V2 before (process
separation, egress control, identity without listed subjects) is now [V3](raa-v3.md).

## Scope

| | |
|---|---|
| Supported | Passkeys in Vault, users of an identity provider (OIDC), Kubernetes, two or more pods |
| One pod, as in V1 | `local` and `pass` stores, static tokens, compose |
| Not a goal | Moving a live browser to another pod. Chromium's state cannot be handed over; the agent signs in again |
| Assumed | Vault, the identity provider and the ingress are highly available themselves |

Only that combination has no state of its own in the pod: the passkeys are in Vault, encrypted with a key
that every pod gets from the same Secret; the user's access token opens the store; and profiles in Vault
refuse static tokens already, so there is no token file to share.

## What a pod holds today

| State | Where | In V2 |
|---|---|---|
| Passkeys | Vault | Unchanged |
| Live session: MCP server, browser, cookies | Memory and processes | Stays; requests are routed to it (V2-B) |
| Vault token of an open store | Daemon's memory | Stays; each pod logs in with the token of the request |
| Cached passkeys, up to a minute old | Daemon's memory | Stays; a conflict is read again (V2-A) |
| Audit logs, the daemon's hash-chained | `/data` | One chain per pod, also to standard output (V2-D) |
| Granted rules | `/data` | None: only the configuration's rules. Approvals already fail closed without a desktop |
| Session limits, authentication back-off | Gateway's memory | Per user limits hold through routing; the back-off stays per pod |

## V2-A. Two pods, one passkey

Writing the signature counter checks the version it replaces, so pods cannot overwrite each other. But a pod
whose cached copy is old fails the sign-in: the write is refused, and only the next attempt reads again.

- On that conflict, read the passkey again and retry the whole step, up to three times, before signing. The
  counter in the signature is always the one that was stored.
- Never sign after an unknown result (a timeout): fail, as today.
- Test: two daemons on one Vault sign with the same passkey, alternating and at once; every sign-in
  succeeds and every counter is used once.

Useful on its own: today a passkey shared with another client of the same Vault folder fails the same way.

## V2-B. Requests reach the pod with the session

**Decision: who routes.**

| Option | For | Against |
|---|---|---|
| Sticky sessions in the proxy | No code | Needs a proxy that can hash a header; many MCP gateways cannot, and it depends on `Mcp-Session-Id`, which the 2026-07-28 MCP revision retires |
| Shared store (Redis) of sessions | Common pattern | Another service to run, secure and keep available, to store one name per session |
| **The gateways forward to each other (recommended)** | Works behind any proxy; nothing else to run | Traffic between pods to protect; a second hop |

How:

- A `StatefulSet` with a headless `Service` gives every pod a stable name. A session ID carries the number
  of its pod; the gateway maps it to a configured peer, never to an address from the request.
- A **new** session goes to the user's pod: the same user always hashes to the same ready pod (rendezvous
  hashing on issuer and subject). So a user's sessions share one open store and one limit, and conflicts
  of V2-A only happen while pods come and go. If that pod is full, the next one in the user's order.
- The owner checks the user's access token again. A forwarded request is trusted for nothing but the client
  address, and is never forwarded twice.
- Between pods: mutual TLS with a certificate from a Secret (cert-manager), since the hop carries access
  tokens. Refuse to start with peers and without it, unless the operator states that the network
  encrypts (a mesh).
- If the owner is gone: 404, which tells an MCP client to start a new session.

The stateless MCP revision needs no more than this: without a session ID, the user's pod is the route.

## V2-C. Upgrades without cutting sessions

- `/readyz`: the daemon answers, Vault and the identity provider's keys were reachable lately. `/healthz`
  stays for liveness. An outage of Vault must not take every pod out at once: live sessions go on.
- On SIGTERM: not ready, no new sessions, live ones go on until they are idle or `drainTimeout` passes
  (default 10 minutes, below `terminationGracePeriodSeconds`). A forwarded request still arrives.
- Chart: `replicas`, one pod at a time, `PodDisruptionBudget`, spread over nodes. More than one replica is
  refused at install without OIDC and Vault.
- No volume in this mode: `/data` is an `emptyDir`.

## V2-D. Metrics and audit

First, since the rest is hard to run blind.

- Prometheus metrics as in [V3-E](raa-v3.md#v3-e-operations-and-users), plus: forwarded requests and their
  failures, sessions by pod, counter conflicts, drain time and sessions cut by it, Vault logins.
- The gateway's and the daemon's audit to standard output as JSON lines, with the pod's name. The daemon
  keeps its rule: no record, no signature. Its hash chain is per pod and starts with a record that says so;
  the log collector keeps it once the pod is gone.

## Release gate

On kind, with three pods, a real Vault and Kanidm behind an MCP gateway:

- Kill a pod during use: the others' sessions go on; its users sign in on another pod at the first try.
- Roll all pods while agents work: no session that ends within the drain limit is cut.
- Two agents of one user, started through different pods, sign in with one passkey at once.
- The V1 cross-user negative tests, sent to a pod that is not the owner; a forged pod number, a replayed
  forwarded request and a client pretending to be a peer are refused.
- Vault sealed for a minute: live pages go on, sign-ins fail clearly, all recovers without a restart.

## Order

```text
V2-A ─────────────┐
V2-D ─▶ V2-B ─▶ V2-C ─▶ release
```

V2-A and V2-D also help with one pod and can ship before.

## Open decisions

1. V2 is high availability only, and process separation moves to V3. Until then, only users who trust each
   other should share an instance, however many pods it has.
2. Forwarding between gateways, rather than Redis or sticky sessions.
3. OIDC and Vault as the only highly available combination.
4. Adding a user changes the configuration and so rolls every pod. Accept it with draining, or bring
   forward the claim rules of [V3-A](raa-v3.md#v3-a-identity-beyond-listed-subjects).
