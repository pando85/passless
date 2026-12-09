# RAA V1 release plan

Turns the [proof of concept](raa-poc.md) into the first release of Remote Agent Authentication
([ADR 0015](../decisions/0015-remote-agent-authentication.md)): one user per container, static
tokens, passkeys only.

**Out of V1:** OIDC, multi-user deployments, the session broker, password and TOTP login,
Firecrawl, remote approvals, pipe-mode CDP.

## Decisions

| Topic | Decision |
|---|---|
| Identity | The gateway authenticates; the daemon authorizes and records. The gateway passes an external principal (the token ID) when it launches a principal session. |
| Existing passkeys | The container uses the `pass` backend with git sync against the user's password store. |
| Distribution | Multi-arch OCI image on `ghcr.io`, with SBOM and signature; `raa-gateway` also in the release tarballs. |
| Browser MCP servers | Playwright MCP and chrome-devtools-mcp, each with its own tool allowlist. |

```text
remote agent ─Bearer─▶ raa-gateway ─────────────────────────────▶ passless --agents-only
                       token → {token_id, profile}                 LaunchPrincipal{profile,
                       server: playwright | chrome-devtools         external_principal}
                       allowlist per server                        policy, audit (external_principal),
                       audit (token_id, session_id)                pass backend ⇄ git remote
```

## V1-A. External principal

- `AdminRequest::LaunchPrincipal` gains an optional `external_principal` (bounded, validated
  label). Only the administrative interface can set it; a principal can never set or change it.
- `passless agent mcp playwright|chrome-devtools` accepts `--external-principal LABEL` (or an
  environment variable set by the gateway) and passes it on every launch, including relaunches
  after a daemon restart.
- The gateway sets it to `token:<token_id>`.
- ADR 0015 is updated: remote identity is asserted by the gateway over the administrative
  interface; `identity = "remote"` in the daemon is no longer planned.

## V1-B. Audit completeness

- Every audit record of a principal session carries `external_principal` when it is set.
- Principal sessions opened by the MCP wrapper get `principal.launch` and `principal.exit`
  records like `agent run` sessions.
- Audit schema version is bumped; `docs/agents/audit.md` updated.
- E2E: one token can be followed from the gateway audit through the daemon audit to each
  signature.

## V1-C. Gateway hardening

- TOML config file (`--config`), with flags and `RAA_GATEWAY_*` overriding it.
- `--server playwright|chrome-devtools`, per profile or per token; a default allowlist per server.
- MCP Streamable HTTP compliance: validate `Origin` (reject untrusted origins), accept and check
  `MCP-Protocol-Version`, keep `GET /mcp` → `405`.
- Back-off on repeated authentication failures, per client address.
- Fuzz target for JSON-RPC framing and filtering.
- Tested with real clients: Claude Code (HTTP transport with header), Cursor, opencode.

## V1-D. Existing passkeys through pass and git

- Container inputs: git URL of the password store, an SSH deploy key, and a GPG key (as Docker
  secrets or mounted files). Document how to use a dedicated subkey, and how a passphrase is
  supplied (gpg-agent preset) if the key has one.
- First start clones the store into `/data`; later starts pull. Writes (registrations, counters)
  commit and push through the existing git sync.
- Investigate and document concurrent use with a host `passless` on the same store: which
  operations write, conflict behavior, and whether a dedicated `pass_path` is required.
- Smoke test with a local bare git remote: a passkey created on the host is used from the
  container.

## V1-E. Packaging and release

- Release workflow builds and pushes `ghcr.io/pando85/passless-raa:<version>` and `:latest` for
  amd64 and arm64, with SBOM and a keyless signature.
- `raa-gateway` binaries in the release tarballs.
- Smaller image (Chromium system libraries, layers).
- Renovate tracks `@playwright/mcp`, `chrome-devtools-mcp` and the Playwright Chromium version.

## V1-F. Deployment and docs

- `contrib/raa/compose.yaml`: RAA plus Caddy terminating TLS; tested by the smoke script.
- `docs/raa/`: quick start, client configuration, tokens (create, rotate, revoke), the pass and
  git setup, backup and upgrade of `/data`, security model. Kept short.

## V1-G. Release gate

- ADR 0015 accepted, threat model updated for V1.
- Security review of all V1 changes.
- Full agent E2E matrix, RAA smoke and compose tests pass.
- Manual real-client matrix recorded.

## Order

```text
V1-A ─▶ V1-B ─────────────┐
V1-C ─────────────────────┼─▶ V1-F ─▶ V1-G ─▶ release
V1-D ─▶ V1-E ─────────────┘
```

## Status

V1-A to V1-F are implemented on `feat/raa-v1`. V1-G gate results:

| Check | Result |
|---|---|
| Lints, workspace tests | clean; 2940 passed |
| Agent E2E (`make test-agent-e2e`) | PASS=75, incl. E2E-72 (external principal), E2E-75 (chrome-devtools), E2E-76..79 (security regressions) |
| `contrib/raa/smoke.sh`, `smoke-pass.sh`, `smoke-compose.sh` | pass, incl. 120 browser-escape checks (direct and through redirects) |
| Security review | 1 critical (agent reaching the loopback CDP port through the browser), 1 high (Playwright `filename` writes under `/data`), 1 medium, 6 low: all fixed or documented in [RAA security](../raa/security.md) |
| Claude Code | `initialize` and `tools/list` over HTTP verified; tool calls through a real client still manual |

Open before tagging:

- ADR 0015 acceptance.
- First tag run of the image publishing jobs (push by digest, manifest, attestations, signature) and an arm64 smoke run, including the Chromium policy path of the arm64 browser.
- Manual client matrix (Claude Code tool calls, Cursor, opencode).

Known V1 limitations: the browser runs as the daemon's UID; a DNS name resolving to loopback is not blocked by URL; `pass` concurrency races documented in `contrib/raa/README.md`.
