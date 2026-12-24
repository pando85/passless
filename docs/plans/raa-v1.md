# RAA V1 release plan

Turns the [proof of concept](raa-poc.md) into the first release of Remote Agent Authentication
([ADR 0015](../decisions/0015-remote-agent-authentication.md)): static tokens or OIDC access tokens
forwarded by an MCP gateway, one or several users per container, passkeys only. The deployment
target is Kubernetes; compose stays for single hosts.

**Out of V1:** users that are not listed in the configuration, isolation between users by process,
the session broker, password and TOTP login, remote approvals, pipe-mode CDP. The next release is
planned in [RAA V2](raa-v2.md); the [ADR roadmap](../decisions/0015-remote-agent-authentication.md#high-level-roadmap)
has the order of everything.

## Decisions

| Topic | Decision |
|---|---|
| Identity | The gateway authenticates; the daemon authorizes and records. The gateway passes an external principal (`token:<id>` or `oidc:<issuer name>:<sub>`) when it launches a principal session. |
| Behind an MCP gateway | The MCP gateway runs the OAuth flow with the client and forwards the caller's access token. `raa-gateway` validates that token again and never trusts identity headers. |
| Several users | One profile and one credential store per user. They are separated by policy, not by process, so until [process separation](raa-v2.md#v2-b-process-separation) a multi-user instance is for users who trust each other. |
| Existing passkeys | Single user: the `pass` backend with git sync, or `local`. Several users: each user's own Passless client pushes the passkeys they choose, one way ([V1-O](#v1-o-one-way-sync-from-the-client)). |
| Multi-user storage | Vault KV v2, unlocked by each user's login ([V1-N](#v1-n-encrypted-stores-and-vault)). `pass` is not supported for several users: it would need a PGP key and a repository per user in the container. |
| Encryption at rest | One envelope for `local` and Vault, under a key the operator gives to Passless. |
| Distribution | Multi-arch OCI image on `ghcr.io`, with SBOM and signature; `raa-gateway` also in the release tarballs. |
| Browser MCP servers | Playwright MCP and chrome-devtools-mcp, each with its own tool allowlist. |
| Deployment | Kubernetes through a Helm chart: one instance, single-user or multi-user; one replica; tokens from a Secret. Agents run in the same cluster. |
| Credential isolation | The deployment is the isolation: its passkeys are not used from a host `passless` at the same time, so profiles stay `same-user` (with their own store when there are several users) and no `isolated` profile is required. Sharing a store with a host remains possible with the races documented in [RAA security](../raa/security.md#pass-backend). |
| Known limitation at the tag | The browser shares the daemon's UID. V1 is tagged as experimental with this documented; process separation is the first item of [RAA V2](raa-v2.md#v2-b-process-separation). |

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

## V1-H. Kubernetes (Helm chart)

- Chart in `charts/passless-raa/`, published on tags as `oci://ghcr.io/pando85/helm-charts/passless-raa`,
  signed like the image.
- One `Deployment`, `replicas: 1`, strategy `Recreate`: gateway sessions are in memory, `/data` is
  `ReadWriteOnce`, and two pods would race on the `pass` git remote.
- `/data` on a PVC. Inputs from Secrets (`existingSecret` values): `PASSLESS_ENCRYPTION_KEY` as an
  environment variable (required unless the backend is `pass`), the token file, and for `pass` the
  SSH deploy key, `known_hosts`, the GPG key and its passphrase, mounted where `entrypoint.sh` reads
  them. Mounted as directories, never with `subPath`, so updates reach the pod.
- The daemon's `config.toml` (profiles and rules) and `gateway.toml` from ConfigMaps; a checksum
  annotation rolls the pod when they change.
- Pod security: `runAsNonRoot` (10001), `fsGroup`, read-only root file system,
  `allowPrivilegeEscalation: false`, all capabilities dropped. Chromium's sandbox needs unprivileged
  user namespaces: a `Localhost` seccomp profile built from `contrib/raa/seccomp.json` (installed on
  the nodes, for example with the Security Profiles Operator), since `RuntimeDefault` refuses them;
  the node requirements are documented as for compose.
- `/dev/shm` as a memory `emptyDir` with a size limit; memory requests sized from `max_sessions`.
- `Service` (ClusterIP) for in-cluster agents; optional `Ingress` with TLS for clients outside the
  cluster, with the gateway's `trusted_proxies` set to the ingress controller's addresses.
- `NetworkPolicy`: ingress only from the ingress controller and the agent namespaces named in the
  values; egress to DNS, the git remote and the internet, refusing the cluster's pod and service
  ranges and private addresses. This is the first layer against the browser reaching cluster
  services; it needs a CNI that enforces egress policies.
- Liveness and readiness on `/healthz`.
- CI: `helm lint`, template tests, and an install on kind that runs the `smoke.sh` checks through the
  `Service`.
- The chart's README: install, the node requirements, the token workflow (below), in-cluster
  agent configuration, upgrades and backups of the PVC.

**Tokens from a Secret.** The operator runs `raa-gateway token create` against a local file and
stores that file in the Secret; the token, shown once, goes into a Secret of the agent's namespace,
which the agent's MCP client sends as `Authorization: Bearer` (Claude Code: `headersHelper` reading
the mounted file). Revocation is an update of the Secret: it applies when the kubelet refreshes the
mount (about a minute), not on the next request as with `raa-gateway token revoke`. In-cluster
traffic to the `Service` is plain HTTP; a service mesh or the `NetworkPolicy` above protects the
token on the pod network until the gateway terminates TLS or validates short-lived tokens
([V2-A](raa-v2.md#v2-a-identity-beyond-listed-subjects)).

**Two modes, one chart.**

- *Single user (default):* one profile and one store, with static tokens or OIDC.
- *Multi-user:* the same single pod, whose values list the users; each gets a profile, a store under
  `/data` ([V1-L](#v1-l-one-store-per-user)) and an `[[oidc.users]]` entry. Memory is sized from
  `max_sessions`, not from the number of users.

There is no mode with a pod per user: it would need routing per user in the MCP gateway and a browser
stack for each. Isolation between users comes from process separation inside the instance
([V2-B](raa-v2.md#v2-b-process-separation)).

Values cover the OIDC issuers, and the `NetworkPolicy` then lets the gateway fetch their JWKS and
accepts ingress only from the MCP gateway.

## V1-I. Gateway fixes for clusters

Implemented: #729, then the image's default of `max_sessions_per_token`.

- **Read-only token file.** `serve` already only reads it and rereads it on every request. Accept a
  root-owned file that the gateway's group can read (a Secret mounted with `fsGroup`): warn only when
  others can read it or anyone but its owner can write it (`tools/raa-gateway/src/main.rs`,
  `warn_if_open`).
- **Token file format.** `version = 1` in `tokens.toml`; an unknown version is refused, so later
  formats cannot be misread.
- **Profile check.** `token create` and `serve` warn about a profile that the daemon does not have,
  instead of only failing with 502 at `initialize`.
- **Private addresses.** The navigation filter also refuses RFC 1918, `100.64.0.0/10` and
  `fc00::/7` (cluster pod and service ranges fall in these), and names that resolve to them, with an `allow_private` list for sites
  an operator needs on a private network (`tools/raa-gateway/src/navigation.rs`).
- **Sessions per token.** The image and chart default `max_sessions_per_token` to 4, still bounded by
  `max_sessions`, so an agent with subagents is not refused with 429.

## V1-K. OIDC behind an MCP gateway

Implemented (#713), and tested with Kanidm and agentgateway (#721).

```text
client ─OAuth─▶ MCP gateway ─Bearer <same access token>─▶ raa-gateway ─▶ profile of that user
       ◀─ IdP ─┘ checks token, scope                      checks token again: signature (JWKS),
                                                          issuer, audience, expiry, scope, subject
```

- `gateway.toml` lists issuers and their users; a subject that is not listed is refused:

  ```toml
  [[oidc]]
  name = "idp"
  issuer = "https://idp.example.com"
  audiences = ["mcp-gateway"]
  required_scopes = ["mcp_passless"]
  # jwks_url: from the issuer's discovery document when absent

  [[oidc.users]]
  subject = "6f1c..."
  profile = "alice"
  server = "playwright"     # optional
  ```

- The external principal is `oidc:<name>:<sub>`, in both audits. The token is never logged.
- A session belongs to its issuer and subject, so a client that refreshes its token keeps its
  browser. Every request still needs a valid token.
- Static tokens keep working next to it.
- The MCP gateway must pass the caller's `Authorization` header through and keep sessions sticky
  (`Mcp-Session-Id`).

**Token replay.** MCP gateways often use one audience for all their backends, so any backend that
receives a token could present it here. The scope required per MCP server is what stops that: a token
issued for another server lacks `mcp_passless`. It does not help for tokens that hold every scope, as
workload tokens often do: give agents tokens with only the scopes of the server they call, and forward
tokens only to backends you trust. Removing the shared audience is
[V2-A](raa-v2.md#v2-a-identity-beyond-listed-subjects).

## V1-L. One store per user

Implemented (#714).

- `same-user` profiles may set `storage` in agents-only mode; roots must not overlap. With a desktop
  daemon the rule stays as it is: `same-user` uses the human backend.
- Rules, grants, session limits and operation budgets are already per profile. The daemon's audit is
  one log, whose records name the profile and the external principal.
- E2E: a passkey of one user cannot be listed, used or registered over from another user's profile.
- Limit, documented in `docs/raa/security.md`: all users' stores, browsers and daemon sockets share one
  UID, so a browser escape in one user's session reaches every user's passkeys until
  [V2-B](raa-v2.md#v2-b-process-separation).

## V1-M. Signed-in pages through Firecrawl

Implemented: `passless_scrape` reads one page as Markdown with
the browser's session, for sites the operator lists. The agent never sees the session. It stores
nothing and needs no session broker, which stays in phase 5. In a shared instance, whoever runs
Firecrawl can see every user's sessions.

## V1-N. Encrypted stores and Vault

**Envelope.** Records are encrypted by Passless before they reach a backend, the same way for `local`
and Vault.

- Master key: 32 random bytes in `PASSLESS_ENCRYPTION_KEY`, which the container requires unless it uses
  `pass`; a file on a desktop. Never a passphrase. Only the daemon gets the variable, and erases it from
  its environment at startup.
- For each write, HKDF-SHA256 over the master key with a new 32-byte salt and the user as context gives
  a one-time key for AES-256-GCM. No nonce can repeat under a key.
- The format version, key ID, user, RP ID and credential ID are authenticated, so a record moved to
  another user or site does not decrypt.
- The key ID allows rotation: new writes use the current key, old ones stay readable until re-encrypted.
- PIN state is encrypted too. File names and Vault paths still show the site and credential ID.
- A command encrypts an existing `local` store. With a key configured, a plaintext record is refused.
- Not covered: whoever can write to the store can delete records or restore old ones, and a compromised
  Passless process has the key.

**Vault backend.** The gateway hands the user's access token to the daemon at session start and again
every few minutes while they are active. The daemon logs in to Vault with it (JWT auth, role bound to
audience and scope). The store locks, and its Vault token is revoked, when the user's last session ends or
15 minutes after they were last active. Vault tokens are not renewed.

- The encryption key is mandatory with Vault.
- One secret per passkey, `<prefix>/<user>/<site>:<credential ID>`.
- While a store is open, the names are cached for a minute and the ciphertext for five. A repeated sign-in
  reads nothing from Vault, and private keys are decrypted per use only. `local` needs no such cache.

- One policy, templated on the token's subject, covers all users: nothing is provisioned per user.
- The agent's client holds the same access token and could read the user's entries from Vault itself. It
  gets envelopes it cannot open, so both the user's token and the master key are needed. The master key
  must not be readable with a user's token.
- Writes use check-and-set; deletion removes all versions.
- Static tokens cannot unlock a user's Vault store.
- E2E: a user cannot read another's entries; the user's token alone yields no passkey; access ends with
  the session.

Registration by agents stays optional: the server's purpose is signing in. It is denied unless a rule
allows it for an exact site, and no user needs it once their passkeys are synced (V1-O).

## V1-O. One-way sync from the client

`passless sync` on the user's machine reads their own store and pushes to an endpoint of the gateway.

- Not an MCP tool: passkeys must not pass through a model, nor be replaceable by an agent. The endpoint
  needs a scope of its own (`passless_sync`) that agents' tokens do not get. It accepts, lists by ID and
  deletes; it never returns a passkey.
- Only sites the user adds are sent. IDs are compared first, so an unchanged store is not decrypted.
- Deleting a synced passkey deletes the copy. Passkeys registered on the server are left alone, and
  registration by agents is off by default for synced users.
- Prerequisite: a signature counter based on the clock, on both sides, since two copies of a counter
  drift apart and a site may take the lower one for a clone.
- First by hand, then after each change and on a timer.
- TPM-bound passkeys cannot be sent. Stopping the sync does not undo a copy already sent.

## V1-J. Documentation and ADR

Implemented.

- ADR 0015 amended to match V1 (token administration in the gateway, launch through the wrapper,
  Kubernetes deployment, OIDC access tokens forwarded by an MCP gateway, a store per user); accepted
  at the release gate.
- `docs/raa/security.md`: [what the shared user exposes](../raa/security.md#what-the-shared-user-exposes).
- `docs/raa/clients.md`: agents in the same cluster, and clients behind an MCP gateway.

## V1-G. Release gate

- ADR 0015 accepted, threat model updated for V1.
- Security review of all V1 changes.
- OIDC negative tests: wrong issuer, audience, scope, signature or algorithm, expired token and
  unlisted subject are refused.
- Cross-user negative tests: with two users in one instance, neither can use the other's
  `Mcp-Session-Id`, passkeys, browser session or grants, or read a page with the other's session.
- End to end through a real MCP gateway: two users sign in as themselves, and a token refresh keeps
  the browser.
- Full agent E2E matrix, RAA smoke and compose tests pass; the chart installs on kind and passes the
  smoke checks.
- Manual real-client matrix recorded.

## Order

```text
V1-A ─▶ V1-B ─────────────┐
V1-C ─────────────────────┼─▶ V1-F ─┐
V1-D ─▶ V1-E ─────────────┘         │
V1-K, V1-L, V1-M ─┬───────▶ V1-H ───┼─▶ V1-J ─▶ V1-G ─▶ release
V1-I ─────────────┘                 │
V1-N ─▶ V1-O ───────────────────────┘
```

## Status

V1-A to V1-F are implemented and merged (#677). V1-K to V1-N too: #713 (K), #714 (L),
#715 (M), #717 and #718 (N). V1-H is merged (#723), and so are V1-I (#729, #737) and V1-J (#754). ADR 0015 is
accepted for this scope with 0.33.0. V1-O comes in a later release.
V1-G gate results so far:

| Check | Result |
|---|---|
| Lints, workspace tests | clean; 2940 passed |
| Agent E2E (`make test-agent-e2e`) | PASS=75, incl. E2E-72 (external principal), E2E-75 (chrome-devtools), E2E-76..79 (security regressions) |
| Full agent E2E matrix (`make test-agent-e2e-full`) on 0.33.0 | PASS=860; 12 more, headed with two browsers, pass since a fix of the test harness. Skipped: 48 that need the human device, and 12 for browser-use and agent-browser, which were not installed |
| `contrib/raa/smoke.sh`, `smoke-pass.sh`, `smoke-compose.sh` | pass, incl. 120 browser-escape checks (direct and through redirects) |
| arm64 image (`contrib/raa/smoke.sh` on an arm64 runner, in CI) | pass, incl. the Chromium policy; the test fails without it |
| Multi-user with Vault (E2E-84) | pass with a real Vault and a stand-in identity provider: two users sign in with their own passkeys after a daemon restart |
| Chart on kind with several users (`charts/passless-raa/tests/e2e-multi-user.sh`) | pass with Kanidm and Vault behind a private CA: agents in a pod sign in through the `Service`, neither user can use the other's passkeys or session, an unlisted user is refused, and a new pod without a volume finds the passkeys |
| Cross-user grants and `passless_scrape` (E2E-85, E2E-81/cross-user) | pass: a user cannot use, see or withdraw another's grants and requests, nor read a page with another's session. Grants are tested next to a human authenticator, as in the container nobody can approve a request; Firecrawl is a stand-in |
| OIDC refusals (gateway tests) | pass: wrong issuer, audience, scope, signature and algorithm, expired token, unlisted subject |
| Security review | 1 critical (agent reaching the loopback CDP port through the browser), 1 high (Playwright `filename` writes under `/data`), 1 medium, 6 low: all fixed or documented in [RAA security](../raa/security.md) |
| Security review of 0.32.0 | 2 medium, 6 low: fixed (#729, #730, #731, #733, #734) or documented (#737) |
| Security review of the changes from 0.32.0 to 0.33.0 | done; findings fixed or documented |
| Threat model | [RAA security](../raa/security.md), with what the shared user exposes |
| Kanidm, agentgateway and Vault (`contrib/raa/smoke-oidc.sh`) | pass with the published 0.31.0 image: two users sign in through the MCP gateway, neither can use the other's passkeys or session |
| Claude Code 2.1.357, opencode 2.6.6 | pass: tool calls, passkey sign-in, and a new session after theirs ended ([results](../raa/clients.md#when-a-session-ends-under-a-running-client)) |

Not in 0.34.0:

- V1-O, the one-way sync: a later release.
- Cursor in the manual client matrix.

Known V1 limitations: the browser runs as the daemon's UID; the gateway checks only the URL of a navigation call, so a redirect, or a name that resolves differently for the browser, gets past it; `pass` concurrency races documented in `contrib/raa/README.md`.
