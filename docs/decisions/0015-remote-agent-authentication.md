# ADR 0015: Remote Agent Authentication and Session Delegation

- **Status:** Proposed
- **Date:** 2026-12-09
- **Decision owners:** Passless maintainers
- **Implementation status:** Roadmap only

## Context

[ADR 0014](0014-agent-delegation.md) defines policy-controlled WebAuthn for
local agents using a Passless-managed browser. Remote agents need equivalent
authentication authority without access to the user's credential store.

Remote Agent Authenticator (RAA) extends this model into an open-source,
self-hosted authentication and session broker. Forkline is an intended consumer,
not a dependency. Existing local and desktop behavior must remain compatible.

## Proposed architecture

Authenticate once through a trusted browser and delegate the resulting session
to an authorized consumer when portable. Keep the authentication engine
independent from browser automation and content extraction.

```mermaid
flowchart TD
    A[Remote agent] --> M[Remote MCP / service API]
    M --> P[Identity, policy, approvals and audit]
    P --> H[Authentication engine]
    H --> C[Managed Chromium]
    H --> K[Credential providers: pass / TPM]
    C --> S[Session broker]
    P --> S
    S --> B[Playwright: interactive browsing]
    S --> F[Firecrawl: authenticated extraction]
    S --> O[Future session consumers]
```

- **Authentication engine:** reuse the existing WebAuthn bridge and delegation
  engine; add protected password and TOTP login.
- **Session broker:** manage scoped, opaque session handles, encrypted state
  (when persisted), leases, expiry and reauthentication.
- **Session consumers:** trusted adapters that use an authenticated session
  without returning its credentials to the agent. Playwright is the reference
  interactive consumer; self-hosted Firecrawl is the first external extraction
  consumer. Consumers may have different capabilities.
- **Service interfaces:** remote MCP for agent operations and a management API
  for provisioning, policies, approvals and lifecycle. Authorization belongs in
  the core, not in MCP.

### Firecrawl integration

Authenticate in Passless-managed Chromium, then transfer only the session state
required for the authorized destination directly to Firecrawl. Start with
cookie-based sessions and authenticated scrape; use structured cookie injection
where supported, preserving domain, path, expiry and security attributes.
Do not expose a generic Cookie header or export operation to agents. Prefer a
trusted self-hosted Firecrawl deployment and isolate authenticated requests from
shared caches, logs and other tenants.

Validate cookie transfer, redirects, session renewal and extraction against
representative applications. Cookie transfer is not universally sufficient:
local storage, partitioned cookies, device binding or other browser state may
prevent portability. In that case retain the original managed browser. Native
WebAuthn bridges in third-party browser providers are optional future work, not
a prerequisite for the Firecrawl adapter.

## High-level roadmap

| Phase | Scope | Acceptance milestone |
| --- | --- | --- |
| 0. Architecture | Define remote trust boundaries, provider contracts, session delegation and threat model; validate Firecrawl portability early. | Design review and a controlled cookie-transfer proof of concept. |
| 1. Server mode | Decouple local process identity and IPC from the delegation engine; add optional headless mode without UHID or desktop dependencies, external identity validation, remote MCP and service API. | A remote agent authenticates with an existing passkey through managed Chromium. |
| 2. Authentication | Extend credential providers and policy to passwords and TOTP; protect login and preserve Password Store interoperability. | Authorized password and TOTP login without exposing secrets to the agent. |
| 3. Session broker | Extract supported session state, scope access, manage leases, expiry, revocation and renewal; persist encrypted state only when needed. | Authorized session reuse and rejection of expired or unauthorized leases. |
| 4. Session consumers | Adapt Playwright and self-hosted Firecrawl; negotiate capabilities and fall back to the original browser when transfer fails. Consider an HTTP adapter later. | Authenticated extraction through Firecrawl without cookies in agent-visible output. |
| 5. Platform integration | Management API, dynamic provisioning, remote policy approvals, OCI packaging, deployment examples and audit/metrics integration. | A platform such as Forkline provisions isolated instances and delegates access to remote workloads. |
| 6. Enterprise readiness | Evaluate native multi-tenancy, external storage, quotas and further hardening. | Shared deployments only after explicit isolation and security validation. |

Phases 0–1 form the remote passkey MVP. The session broker and Firecrawl
integration can be developed against existing passkeys before password/TOTP
support is complete.

## Security and scope

- Preserve ADR 0014 invariants: daemon-owned signing, policy rechecks, replay
  protection, pre-use audit and fail-closed behavior. Do not equate agent
  verification evidence with human UV.
- Distinguish workload identity, credential owner and session consumer. Bind
  grants to authenticated principals, permitted connections and destinations;
  validate issuer, audience, expiry and scope of remote tokens.
- Never expose private keys, passwords, TOTP seeds/codes or session tokens to
  agents. Restrict browser tools and keep raw CDP, arbitrary code execution and
  credential-bearing traces outside the agent interface. Password login requires
  a broker-controlled context that agents cannot instrument.
- Treat session consumers as trusted infrastructure: a session cookie is a
  credential. Enforce origin/domain and redirect restrictions, network
  isolation, cache isolation, and secret redaction.
- Revocation must stop local access, renewal and active consumer leases. It
  does not guarantee invalidation at the relying party. Authentication
  delegation is not application-level authorization.
- Prefer scoped OAuth, service accounts and workload identity when available.
  Use isolated Passless instances per user initially; defer a shared
  multi-tenant daemon until the security model is validated.
- Require negative and end-to-end tests for remote authorization, session
  leakage, cross-user access, redirects, revocation, provider failure and
  regression of the local authenticator.

## Non-goals and open decisions

RAA is not a new browser automation or web crawling platform. It does not depend
on Forkline, expose a raw credential API to agents, or require integrating
WebAuthn into every consumer. Forkline-specific provisioning and product UX
belong in Forkline.

Exact protocol schemas, crate boundaries, session storage formats and deployment
topologies remain implementation decisions. Firecrawl session interoperability
and containment must be demonstrated before enabling it for real accounts.
