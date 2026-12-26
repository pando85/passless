# ADR 0015: Remote Agent Authentication and Session Delegation

- **Status:** Accepted (2026-12-24) for the scope of [RAA V1](../plans/raa-v1.md): the rows marked Done in the [roadmap](#high-level-roadmap). What the others leave open remains a proposal
- **Date:** 2026-12-09
- **Decision owners:** Passless maintainers
- **Implementation status:** Phases 1–3 (headless mode, gateway-asserted remote identity, MCP gateway) implemented; so are OIDC behind an MCP gateway (4a), signed-in scraping (7a), a credential store per user (8a), encrypted stores and Vault, and the Kubernetes chart; see [RAA V1](../plans/raa-v1.md). Of [RAA V2](../plans/raa-v2.md), high availability is released; process separation (V2-B, V2-C) and users without a restart (V2-G) are in work: see the [status](../plans/raa-status.md)

## Context

[ADR 0014](0014-agent-delegation.md) defines policy-controlled WebAuthn for
local agents using a Passless-managed browser. Remote agents need equivalent
authentication authority without access to the user's credential store.

Remote Agent Authenticator (RAA) extends this model into an open-source,
self-hosted authentication and session broker. Forkline is an intended consumer,
not a dependency. Existing local and desktop behavior must remain compatible.

Three properties of the current implementation shape this proposal:

- **Principal identity is local.** ADR 0014 §3 authenticates a principal with a
  launcher capability plus peer credentials, process ancestry, namespace and
  cgroup checks, and states that a copied capability outside that boundary is
  insufficient. A remote agent has no OS relationship with the daemon.
- **The agent runtime depended on the desktop.** It started only after the
  UHID device was created, and escalations are approved only through the D-Bus
  notification server (ADR 0014 §8). V1 adds `--agents-only`, which runs it
  without either.
- **The agent can already read browser state in port mode.** With
  `browser_cdp_expose = "port"` the agent holds CDP and can read every cookie;
  only in pipe mode does the daemon alone hold CDP.

## Proposed architecture

Authenticate once through a trusted browser and delegate the resulting session
to an authorized consumer when portable. Keep the authentication engine
independent from browser automation and content extraction.

```mermaid
flowchart TD
    A[Remote agent] --> M[MCP gateway / service API]
    M --> I[Principal authenticator]
    I --> P[Identity, policy, approvals and audit]
    P --> H[Authentication engine]
    H --> C[Managed Chromium]
    H --> K[Credential providers: pass / TPM]
    M --> T[Hosted browser MCP servers]
    T --> C
    C --> S[Session broker]
    P --> S
    S --> F[Future session consumers, e.g. Firecrawl]
```

- **Authentication engine:** reuse the existing WebAuthn bridge and delegation
  engine; later add protected password and TOTP login.
- **Principal authenticator:** maps a network credential to a profile and a
  principal session. It lives in the gateway, not in the daemon (see
  [Remote principal identity](#remote-principal-identity)).
- **MCP gateway:** Passless hosts browser-controlling MCP servers server-side
  and fronts them with an authenticated HTTP endpoint (see
  [MCP gateway](#mcp-gateway)).
- **Session broker:** manage scoped, opaque session handles, encrypted state
  (when persisted), leases, expiry and reauthentication.
- **Session consumers:** trusted adapters that use an authenticated session
  without returning its credentials to the agent.
- **Service interfaces:** remote MCP for agent operations and a management API
  for provisioning, policies, approvals and lifecycle. Authorization belongs in
  the core, not in MCP.

### Remote principal identity

Locally the kernel identifies the principal. Remotely the only proof is a
credential presented in the request. **The gateway authenticates; the daemon
authorizes and records.** The gateway checks the credential and then launches
the principal session over the daemon's administrative interface, as any local
administrative client does, asserting the remote identity as an *external
principal*. In V1 the gateway spawns `passless agent mcp` with the label in its
environment and that wrapper sends the launch request: a bounded label such as `token:<token_id>`
(`LaunchPrincipal { profile_id, command, external_principal }`). The daemon's
own principal checks (ADR 0014 §3) are unchanged: the session it launches is a
local process with a launcher capability, so the ADR 0014 §3 rule that a
capability alone is insufficient still holds.

- Only the administrative interface can set the external principal, and only at
  launch; no principal request carries it, so an agent can neither set nor
  change it.
- The daemon records it as asserted. It is the administrative client's word,
  trusted as far as the administrative socket is (the daemon user), which is
  acceptable because the deployment unit is an isolated instance whose container
  is the trust boundary (see [Deployment model](#deployment-model)).
- Every audit record of the session carries it (audit schema 7), from
  `principal.launch` through leases, escalations and signatures to
  `principal.exit`, so one token can be followed from the gateway's audit
  through the daemon's.
- An earlier draft planned a daemon identity mode, `identity = "remote"`, with a
  `PrincipalAuthenticator` in the daemon. It is dropped: the daemon would have
  had to accept network credentials and relax ADR 0014 §3, and the gateway has
  to authenticate requests anyway to route them.

Authentication is behind one interface in the gateway so mechanisms can be
added without changing session, lease or policy handling in the daemon. V1
implements both mechanisms below
([V1-K](../plans/raa-v1.md#v1-k-oidc-behind-an-mcp-gateway)):

```text
HTTP request ─▶ gateway: PrincipalAuthenticator ─▶ (profile, principal_id)
                 ├─ StaticToken   (MVP)               │
                 └─ OidcJwt       (V1)                ▼
              daemon: LaunchPrincipal{profile, external_principal} ─▶ principal session ─▶ policy
```

**MVP: static bearer tokens issued by Passless.**

```text
operator                     Passless                              remote agent
   │ raa-gateway token create     │                                     │
   │   --profile coding ─────────▶│ stores sha256(token) → profile      │
   │◀──────── token (shown once) ─│                                     │
   │──── configures token in the agent's MCP client ───────────────────▶│
   │                              │◀── Authorization: Bearer <token> ───│
   │                              │ hash, look up → profile → session   │
```

- Tokens are random (256 bits), shown once, stored only as hashes in a file
  the gateway reads on every request, bound to one profile and one browser
  server, and listed and revoked with `raa-gateway token`. In Kubernetes the
  file is a Secret mounted read-only and revocation is a Secret update.
- The gateway itself serves plain HTTP. TLS is terminated in front of it (Caddy
  in compose, an Ingress in Kubernetes); in-cluster traffic relies on a mesh or
  network policy until the gateway terminates TLS itself (V2).
- Every token use is audited with its token ID, never the token.
- Accepted risk: a copied token impersonates the agent until revoked.

**OIDC/JWT from an external identity provider.**

```text
IdP (Keycloak, Forkline,      remote agent                       Passless
k8s SA, CI OIDC)                   │                                 │
   │◀── authenticate workload ─────│                                 │
   │── JWT {iss, aud, sub, exp} ──▶│── Bearer <JWT> ────────────────▶│
   │◀─────────────────────── fetch JWKS; verify signature, iss, aud, │
   │                         exp, nbf; map sub/claims → user, profile│
```

- Short-lived tokens bound to a workload replace long-lived secrets, and a
  platform such as Forkline can provision agents dynamically.
- The first use is behind an MCP gateway, which runs the OAuth flow with the
  client and forwards the caller's access token. The RAA gateway validates the
  token itself: signature against the issuer's JWKS, exact issuer, audience,
  expiry, required scope and a listed subject. It never trusts an identity
  header: anything that reaches its port could set one.
- The external principal is `oidc:<issuer name>:<sub>`. Sessions are bound to
  issuer and subject, not to the token, so a refresh keeps the browser.
- A gateway often shares one audience between its backends; the scope required
  per MCP server then stops another backend from replaying a token here, except
  for tokens that hold every scope. Exchanging the token for one whose only
  audience is this RAA removes the problem
  ([`sole_audience`](../raa/oidc.md#which-audiences-are-accepted)).
- Kubernetes service-account tokens and claim rules use the same
  validation ([V2-A](../plans/raa-v2.md#v2-a-identity-beyond-listed-subjects)).
- Claims map to a **user** (credential owner) and a **profile** (authority).
  This separation is the basis for multi-user support (see
  [Multi-user target](#multi-user-target)).
- mTLS was considered and not chosen: common MCP clients only send header
  tokens to remote MCP servers.

### MCP gateway

Passless reuses existing browser MCP servers rather than defining its own
browser tools. It already wraps Playwright MCP and chrome-devtools-mcp locally
(`passless agent mcp`); remote mode hosts the same servers, attached over CDP to
the principal session's managed browser, and exposes them through one
authenticated HTTP endpoint.

```text
remote agent ─HTTPS+token─▶ MCP gateway ─▶ browser MCP server ─CDP─▶ managed Chromium
                            │ authenticate   (Playwright first,       + extension
                            │ principal      chrome-devtools-mcp, …)  → daemon signs
                            │ tool allowlist
                            └ audit
```

- Playwright MCP is the first supported server.
- The gateway filters `tools/list` and `tools/call` against an allowlist per
  server. Tools that run arbitrary code or expose raw CDP are excluded by
  default: page-level evaluation can read local storage and non-HttpOnly
  cookies.
- The browser MCP server and the browser run inside the instance; CDP is never
  reachable from outside it.
- Because the gateway is an MCP proxy, a later consumer adapter can inject
  session state into a consumer MCP call (for example a Firecrawl MCP) on the
  server side, without the agent seeing it.

### Escalation in headless mode

An escalation is the ADR 0014 §8 flow in which a rule resolving to `request`
asks a human, through a desktop notification, to approve the access once and
persist it as a grant. A headless instance has no notification server.

- **MVP:** in headless mode `request` fails closed like `deny`, and the refusal
  is audited. Operators preconfigure `allow` rules for remote profiles.
- **Later:** approvals move to the management API (list, approve, deny) and to
  platform notifications. The approval channel must authenticate the human
  approver separately from the agent's principal credential.

### Session delegation and Firecrawl

Session delegation is meaningful only in pipe mode: in port mode the agent
already holds CDP and can read the session itself.

Authenticate in Passless-managed Chromium, then transfer only the session state
required for the authorized destination directly to a consumer. Do not expose
a generic Cookie header or export operation to agents. Cookie transfer is not
universally sufficient: local storage, partitioned cookies, device binding or
other browser state may prevent portability; in that case retain the original
managed browser.

Firecrawl is the first external consumer, in a narrow form that needs no broker:
`passless_scrape` reads one page with the browser's session and returns its text
([V1-M](../plans/raa-v1.md#v1-m-signed-in-pages-through-firecrawl)). Reusing a
session across requests or consumers waits for the broker. Before any consumer is
enabled, a proof of concept must show that its
cookie handling preserves domain scoping across redirects and that
authenticated requests stay out of shared caches, logs and other tenants.

**Implemented first step: `passless_scrape`.** The MCP wrapper, not a broker in the
daemon, reads the cookies for one URL over the CDP endpoint it already holds and
sends them to Firecrawl's REST API with that request. It is limited to the sites in
`[agents.firecrawl]` where the profile may sign in.

- In pipe mode the wrapper cannot open a second CDP connection, so the daemon reads
  the cookies and checks the site against its own configuration (ADR 0014 section
  4.3).
- Behind the gateway the remote agent has no CDP, so the session stays hidden from
  it. A local agent could read the session anyway; for it the tool adds
  convenience, not a boundary.
- Nothing is stored: the browser is the session's only holder, so there are no
  handles, leases or renewal yet. Those remain phase 5, with pipe mode.
- Proof of concept (self-hosted images pinned in `compose.firecrawl.yaml`): cookies
  did not follow a redirect or a subresource to another site, a later request
  without them got the signed-out page, and the API logs, Redis, RabbitMQ logs and
  PostgreSQL held none. The Playwright service logs request headers; the deployment
  filters that log. It also gives cookies to the whole parent domain; the deployment
  keeps them on the page's host. Separate Firecrawl tenants were not tested.
- The Firecrawl MCP server cannot be used: it drops the `headers` argument.

### Password and TOTP login

The agent controls the managed browser, so it could read a password typed into
a page it drives. Password and TOTP login therefore run in a separate,
broker-controlled browser context that agents cannot instrument, and the
resulting session is moved into the agent's context by the session broker.
This makes the session broker a prerequisite for password and TOTP support.

### Deployment model

The deployment unit is one Passless instance, single-user or multi-user,
packaged as a container holding the daemon, the managed browser and the hosted MCP servers.
The container is the trust boundary that replaces ADR 0014's OS-level
principal checks. Such an instance runs agents-only: no UHID device and no
desktop dependencies.

The target platform is Kubernetes, through a Helm chart: one pod, for a single
user or for several. A pod per user is not planned: isolation between users is
the instance's job. It has one replica
(gateway sessions are in memory and the `pass` store is pushed from one place), or several with Vault, which
[work together](../raa/high-availability.md),
tokens and `pass` inputs from Secrets, policy from a ConfigMap. The
deployment is the isolation: its passkeys are not meant to be used from a host
at the same time, so remote profiles stay `same-user`. In V1 every process of
the pod shares one UID; V2 separates the browser into its own container and UID
([V2-B](../plans/raa-v2.md#v2-b-process-separation)).

### Multi-user target

The end state is one deployment serving several users, with OIDC identities:

- each request resolves to a user and a profile from validated token claims;
- each user has separate credential storage, policy, grants, audit and browser
  profiles; no lease, session or credential is reachable across users;
- quotas and resource limits apply per user.

It is reached in steps. First, one instance holds several listed users, each with
a profile and a credential store of their own; grants, limits and browsers are
already per profile or session. This separates users by policy: every process
still shares one UID, so the container stays the only boundary and the users of
an instance have to trust each other. Then each user's browser gets its
own UID, with quotas and audit per user. Only after that are users provisioned
automatically from their token. No step ships without negative tests for
cross-user access.

## High-level roadmap

Phase numbers name the work; the order is the one of this table.

| Order | Phase | Scope | Acceptance milestone |
| --- | --- | --- | --- |
| Done | 1. Headless mode | Agents-only daemon: no UHID device, no D-Bus; escalation fails closed. | Existing agent E2E scenarios pass without UHID and without a notification server. |
| Done | 2. Remote identity | Static tokens, token administration and audit; the gateway asserts the token as the session's external principal over the administrative interface. | A token maps to the right profile; missing, wrong and revoked tokens are refused; the daemon audit names the token on every record of its sessions. |
| Done | 3. MCP gateway | Host browser MCP servers over HTTP behind the gateway, with a tool allowlist; container packaging. | **MVP:** a remote MCP client signs in with an existing passkey; policy and audit apply. |
| Done | 4a. OIDC behind an MCP gateway | Validate the forwarded access token: JWKS, issuer, audience, expiry, scope; listed subjects. | Two users connect through a real MCP gateway, each with their own profile; every invalid token is refused; a refresh keeps the browser. |
| Done | 8a. Store per user | A credential store per `same-user` profile in agents-only mode. | Negative tests: no user can reach another's passkeys, sessions or grants through the gateway. |
| Done | 7a. Signed-in scraping | `passless_scrape` through Firecrawl for listed sites. | The page text is returned; no cookie reaches the agent, a log or another host. |
| Done | Encrypted stores and Vault (V1-N) | One envelope for `local` and Vault KV v2; Vault unlocked by the user's login. | A copied volume, or a user's token used directly against Vault, yields no passkey. |
| Done | One-way sync (V1-O) | The user's client pushes chosen passkeys to the gateway. | A passkey made on a desktop signs in remotely; an agent's token can neither push nor read one. |
| Done | Kubernetes chart (V1-H) | One pod: single-user, or multi-user listing its users. | Both modes install on kind and pass the smoke checks; the multi-user one passes the cross-user tests. |
| Done | 9a. Metrics (V2-E) | Prometheus metrics of the gateway and the daemon on their own port; `ServiceMonitor`, alerts and a dashboard in the chart. | A scrape on kind shows a sign-in, a refusal and a failed login; no metric names a user, a site or a session. |
| Done | 9b. High availability (V2-F) | Several replicas in Vault mode: signature counters with a shared Vault; requests are forwarded to the gateway that holds their session; a pod that stops drains first; several replicas in the chart; a release gate on several nodes. | On kind with two replicas, killing one pod leaves the other's sessions alone and its users can sign in again at once; an upgrade ends no active session before the drain limit. |
| Partly | Process separation (V2-B, V2-C) | Done: pipe-mode CDP behind a filtering relay. Next: a slot with a UID and a network namespace of its own for each session. | From a browser's UID, every store, the administrative socket and other browsers are unreachable. |
| Done | 4b. Identity without listed subjects | Done: claim and group rules for a shared profile; RFC 9728 metadata; exchanged tokens; workload identity. | A pod and a client without an MCP gateway authenticate; with an exchanged audience, a token of another backend is refused whatever its scopes. |
| Partly | 8b. Quotas and audit per user | Done: limits on sessions, their starts and the audit; every record names the principal. Next: memory, with the slots; an export of one user's records alone. | One user at the limit does not affect another; one user's records can be exported alone. |
| Next | 8c. User provisioning (V2-G) | A valid token of a new user in an allowed group creates a profile from a template, with the user's own Vault folder. | A new user signs in with their own passkey with no operator action and no restart; removing the user ends sessions and access. |
| Later | 5. Session broker | Extract session state in pipe mode; scoped leases, expiry, revocation and renewal. | Authorized session reuse and rejection of expired or unauthorized leases. |
| Later | 6. Password and TOTP | Credential providers and policy for passwords and TOTP; broker-controlled login context; Password Store interoperability. | Authorized password and TOTP login without exposing secrets to the agent. |
| Later | 7b. Platform | Remote approvals, management API, dynamic provisioning, further consumers. | A platform such as Forkline provisions instances and approves escalations remotely. |

Phases 1–3 form the remote passkey MVP. V1 adds the rows from 4a to the chart; V2
is what the "Partly" and "Next" rows leave open. Cross-user negative tests are a release gate from V1
on. 8c needs process separation first: it lets anyone the IdP accepts into the
instance, and the daemon must learn to add profiles without a restart.

## Security and scope

- Preserve ADR 0014 invariants except the local principal checks, which remote
  mode replaces as described above: daemon-owned signing, policy rechecks,
  replay protection, pre-use audit and fail-closed behavior. Do not equate
  agent verification evidence with human UV.
- Distinguish workload identity, credential owner and session consumer. Bind
  grants to authenticated principals, permitted connections and destinations;
  validate issuer, audience, expiry and scope of remote tokens.
- Never expose private keys, passwords, TOTP seeds/codes or session tokens to
  agents. Restrict browser tools and keep raw CDP, arbitrary code execution and
  credential-bearing traces outside the agent interface.
- Treat session consumers as trusted infrastructure: a session cookie is a
  credential. Enforce origin/domain and redirect restrictions, network
  isolation, cache isolation, and secret redaction.
- Revocation must stop local access, renewal and active consumer leases. It
  does not guarantee invalidation at the relying party. Authentication
  delegation is not application-level authorization.
- Prefer scoped OAuth, service accounts and workload identity when available.
- Require negative and end-to-end tests for remote authorization, session
  leakage, cross-user access, redirects, revocation, provider failure and
  regression of the local authenticator.

## Non-goals and open decisions

RAA is not a new browser automation or web crawling platform. It does not depend
on Forkline, expose a raw credential API to agents, or require integrating
WebAuthn into every consumer. Forkline-specific provisioning and product UX
belong in Forkline.

Exact protocol schemas, crate boundaries, session storage formats, the gateway's
default tool allowlist and deployment topologies remain implementation
decisions.
