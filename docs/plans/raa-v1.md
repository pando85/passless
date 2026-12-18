# RAA V1 release plan

Turns the [proof of concept](raa-poc.md) into the first release of Remote Agent Authentication
([ADR 0015](../decisions/0015-remote-agent-authentication.md)): one user per container, static
tokens, passkeys only. The deployment target is Kubernetes; compose stays for single hosts.

**Out of V1:** OIDC, multi-user deployments, the session broker, password and TOTP login,
Firecrawl, remote approvals, pipe-mode CDP. The next release is planned in [RAA V2](raa-v2.md).

## Decisions

| Topic | Decision |
|---|---|
| Identity | The gateway authenticates; the daemon authorizes and records. The gateway passes an external principal (the token ID) when it launches a principal session. |
| Existing passkeys | The container uses the `pass` backend with git sync against the user's password store. |
| Distribution | Multi-arch OCI image on `ghcr.io`, with SBOM and signature; `raa-gateway` also in the release tarballs. |
| Browser MCP servers | Playwright MCP and chrome-devtools-mcp, each with its own tool allowlist. |
| Deployment | Kubernetes through a Helm chart: one instance per user, one replica, tokens from a Secret. Agents run in the same cluster. |
| Credential isolation | The deployment is the isolation: its passkeys are not used from a host `passless` at the same time, so profiles stay `same-user` and no `isolated` profile is required. Sharing a store with a host remains possible with the races documented in [RAA security](../raa/security.md#pass-backend). |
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

- Chart in `contrib/raa/chart/`, published on tags as `oci://ghcr.io/pando85/charts/passless-raa`,
  signed like the image.
- One `Deployment`, `replicas: 1`, strategy `Recreate`: gateway sessions are in memory, `/data` is
  `ReadWriteOnce`, and two pods would race on the `pass` git remote.
- `/data` on a PVC. Inputs from Secrets (`existingSecret` values): the token file, and for `pass` the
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
- `docs/raa/kubernetes.md`: install, the node requirements, the token workflow (below), in-cluster
  agent configuration, upgrades and backups of the PVC.

**Tokens from a Secret.** The operator runs `raa-gateway token create` against a local file and
stores that file in the Secret; the token, shown once, goes into a Secret of the agent's namespace,
which the agent's MCP client sends as `Authorization: Bearer` (Claude Code: `headersHelper` reading
the mounted file). Revocation is an update of the Secret: it applies when the kubelet refreshes the
mount (about a minute), not on the next request as with `raa-gateway token revoke`. In-cluster
traffic to the `Service` is plain HTTP; a service mesh or the `NetworkPolicy` above protects the
token on the pod network until the gateway terminates TLS or validates short-lived tokens
([V2-A](raa-v2.md#v2-a-principal-authenticator-and-workload-identity)).

## V1-I. Gateway fixes for clusters

- **Read-only token file.** `serve` already only reads it and rereads it on every request. Accept a
  root-owned file that the gateway's group can read (a Secret mounted with `fsGroup`): warn only when
  others can read it or anyone but its owner can write it (`tools/raa-gateway/src/main.rs`,
  `warn_if_open`).
- **Token file format.** `version = 1` in `tokens.toml`; an unknown version is refused, so later
  formats cannot be misread.
- **Profile check.** `token create` and `serve` check a token's profile against the daemon's profiles
  instead of failing with 502 at `initialize`.
- **Private addresses.** The navigation filter also refuses RFC 1918, `100.64.0.0/10` and
  `fc00::/7` (cluster pod and service ranges fall in these), with an `allow_private` list for sites
  an operator needs on a private network (`tools/raa-gateway/src/navigation.rs`).
- **Sessions per token.** The image and chart default `max_sessions_per_token` to 4, still bounded by
  `max_sessions`, so an agent with subagents is not refused with 429.

## V1-J. Documentation and ADR

- ADR 0015 amended to match V1 (token administration in the gateway, launch through the wrapper,
  Kubernetes deployment, OIDC targeting service-account tokens); accepted at the release gate.
- `docs/raa/security.md`: with the shared UID, a browser escape reaches the daemon's administrative
  socket (it can launch principal sessions with any external principal) and, in compose, can rewrite
  `tokens.toml`; with the token file mounted read-only from a Secret it cannot mint tokens.
- `docs/raa/clients.md`: agents in the same cluster.

## V1-G. Release gate

- ADR 0015 accepted, threat model updated for V1.
- Security review of all V1 changes.
- Full agent E2E matrix, RAA smoke and compose tests pass; the chart installs on kind and passes the
  smoke checks.
- Manual real-client matrix recorded.

## Order

```text
V1-A ─▶ V1-B ─────────────┐
V1-C ─────────────────────┼─▶ V1-F ─┐
V1-D ─▶ V1-E ─────────────┘         ├─▶ V1-J ─▶ V1-G ─▶ release
V1-I ─────────────────────▶ V1-H ───┘
```

## Status

V1-A to V1-F are implemented and merged (#677). V1-H to V1-J are planned. V1-G gate results so far:

| Check | Result |
|---|---|
| Lints, workspace tests | clean; 2940 passed |
| Agent E2E (`make test-agent-e2e`) | PASS=75, incl. E2E-72 (external principal), E2E-75 (chrome-devtools), E2E-76..79 (security regressions) |
| `contrib/raa/smoke.sh`, `smoke-pass.sh`, `smoke-compose.sh` | pass, incl. 120 browser-escape checks (direct and through redirects) |
| Security review | 1 critical (agent reaching the loopback CDP port through the browser), 1 high (Playwright `filename` writes under `/data`), 1 medium, 6 low: all fixed or documented in [RAA security](../raa/security.md) |
| Claude Code | `initialize` and `tools/list` over HTTP verified; tool calls through a real client still manual |

Open before tagging:

- V1-H to V1-J.
- ADR 0015 acceptance.
- First tag run of the image publishing jobs (push by digest, manifest, attestations, signature) and an arm64 smoke run, including the Chromium policy path of the arm64 browser.
- Manual client matrix (Claude Code tool calls, Cursor, opencode), plus an agent in the same cluster
  through the chart's `Service`.

Known V1 limitations: the browser runs as the daemon's UID; a DNS name resolving to loopback is not blocked by URL; `pass` concurrency races documented in `contrib/raa/README.md`.
