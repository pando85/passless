# RAA container

One image that lets a remote MCP client (an agent somewhere else) drive a headless browser that can
use passkeys: `passless --agents-only` (no UHID, no human authenticator), `raa-gateway` on port
8080, Playwright's Chromium, and pinned `@playwright/mcp` and `chrome-devtools-mcp`. Nothing is
downloaded at runtime.

To deploy it with TLS, follow the [RAA guide](../../docs/raa/README.md), which uses
[compose.yaml](compose.yaml) with Caddy. This page is the image's reference.

## Image

Releases publish `ghcr.io/pando85/passless-raa` for linux/amd64 and linux/arm64, tagged
`<version>`, `<major>.<minor>` and `latest`, with SBOM and provenance attestations and a keyless
cosign signature:

```bash
cosign verify ghcr.io/pando85/passless-raa:latest \
  --certificate-identity-regexp '^https://github\.com/pando85/passless/\.github/workflows/rust\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Or build it from the repository root:

```bash
docker build -f contrib/raa/Dockerfile -t passless-raa .
```

The Chromium revision is the one `@playwright/mcp` pins (through `playwright-core`), so it changes
only when Renovate bumps `@playwright/mcp` in `package.json`. Renovate also refreshes the lock file,
the base image digests and the Caddy digest of the compose files; every such PR runs the smoke
tests.

## Run

```bash
docker run -d --name raa --stop-timeout 45 \
  --security-opt seccomp=contrib/raa/seccomp.json \
  --security-opt no-new-privileges --cap-drop ALL \
  --read-only --tmpfs /tmp:size=512m --tmpfs /run/passless:uid=10001,gid=10001,mode=0700 \
  --shm-size 256m \
  -v raa-data:/data \
  -e PASSLESS_ENCRYPTION_KEY \
  -v "$PWD/my-config.toml:/etc/passless/config.toml:ro" \
  -p 127.0.0.1:8080:8080 \
  passless-raa
```

- `PASSLESS_ENCRYPTION_KEY`, here from your shell's environment, encrypts the stored passkeys. Create it
  with `openssl rand -base64 32` and keep a copy apart from the volume.
- `seccomp.json` is Docker's default profile plus `clone`, `unshare` and `chroot`, which Chromium's
  sandbox needs to create its user namespace. Without it the browser does not start ("No usable
  sandbox"). The image never uses `--no-sandbox`. Hosts that restrict unprivileged user namespaces
  need them allowed ([deploy](../../docs/raa/deploy.md#requirements)).
- `--shm-size`: Docker's default `/dev/shm` is 64 MB, which is tight for Chromium.
- `/data` holds the passkeys (`fido2/`, or the `password-store/` clone), gateway tokens, and both
  audit logs. Keep it on a volume.
- The default memlock limit (8 MiB) is enough. If the log warns about mlock, add
  `--ulimit memlock=-1`.
- The gateway speaks plain HTTP, unless it has a [certificate](../../tools/raa-gateway/README.md#https):
  publish it only on loopback, behind a TLS reverse proxy.
- Any command given after the image runs instead of the services, e.g. `passless config check`.

## Configuration

- [config.toml](config.toml), the daemon's (`/etc/passless/config.toml`, or `PASSLESS_CONFIG`):
  the `remote` profile, with no rules as shipped, so no passkey can be used. Check your copy with
  `docker run --rm -v "$PWD/my-config.toml:/etc/passless/config.toml:ro" passless-raa passless config check`.
- [gateway.toml](gateway.toml), the gateway's (`/etc/raa-gateway/config.toml`, or
  `RAA_GATEWAY_CONFIG`): listen address, audit log, default server, idle timeout, sessions per
  token, `allowed_origins`, `trusted_proxies`, `allow_private`, back-off and allowlists. An `RAA_GATEWAY_*` variable
  wins over the file (`docker run -e RAA_GATEWAY_IDLE_TIMEOUT=300 ...`). The entrypoint checks it
  before starting; `raa-gateway serve --print-config` shows the result.

- [chromium-policy.json](chromium-policy.json), a managed Chromium policy
  (`/etc/opt/chrome_for_testing/policies/managed/`, root-owned): the browser cannot open loopback,
  `file://`, `chrome://`, `devtools://` or `view-source:` URLs
  ([why](../../docs/raa/security.md#the-browsers-own-endpoints)).

Tokens: `docker exec raa raa-gateway token create --id laptop --profile remote` (prints it once),
`token list`, `token revoke --id laptop`. They are in `/data/tokens.toml` (`RAA_GATEWAY_TOKENS`).

## Variables

| Variable | Default | |
| --- | --- | --- |
| `RAA_BACKEND` | the daemon configuration's (`local`) | `local` or `pass` |
| `PASSLESS_ENCRYPTION_KEY` | | required except with `RAA_BACKEND=pass`, even if `config.toml` names a key file: 32 bytes, base64 or hexadecimal ([details](../../docs/ENCRYPTED_LOCAL_STORE.md)) |
| `PASSLESS_ENCRYPTION_PREVIOUS_KEY` | | the old key, during a rotation |
| `PASSLESS_FIRECRAWL_API_KEY` | | API key of [Firecrawl](../../docs/raa/firecrawl.md), if it wants one |
| `RAA_PASS_GIT_URL` | | the store's repository: `user@host:path`, `ssh://`, `file://` or a path; HTTPS is refused |
| `RAA_PASS_SSH_KEY_FILE` | `/run/secrets/raa_pass_ssh_key` | SSH deploy key, without a passphrase |
| `RAA_PASS_KNOWN_HOSTS_FILE` | `/run/secrets/raa_pass_known_hosts` | the git server's host keys |
| `RAA_PASS_GPG_KEY_FILE` | `/run/secrets/raa_pass_gpg_key` | the exported passkeys subkey |
| `RAA_PASS_GPG_PASSPHRASE_FILE` | `/run/secrets/raa_pass_gpg_passphrase` if present | its passphrase |
| `RAA_PASS_GIT_USER_NAME`, `_EMAIL` | `passless RAA`, `passless-raa@localhost` | author of the container's commits |
| `PASSLESS_PASS_PATH` | `fido2` | the passkeys' directory in the store |
| `RAA_GATEWAY_CONFIG` | `/etc/raa-gateway/config.toml` | gateway configuration file |
| `PASSLESS_AUDIT_STDOUT`, `RAA_GATEWAY_AUDIT_STDOUT` | `false` | `true` writes the daemon's and the gateway's audit to standard output too, for a log collector ([security](../../docs/raa/security.md#the-audit-on-standard-output)) |
| `POD_NAME` | the host name | the name in those lines |
| `RAA_GATEWAY_METRICS_LISTEN` | | address for [Prometheus metrics](../../docs/raa/metrics.md), e.g. `0.0.0.0:9090`: do not publish the port |
| `RAA_GATEWAY_TOKENS` | `/data/tokens.toml` | token file, for `serve` and `token` |

With `RAA_BACKEND=pass`, each start rebuilds `/data/gnupg` from the key and copies the SSH files to
`/data/ssh`; the first start clones into `/data/password-store`, later ones pull. The files must be
readable by UID 10001. Preparing the key and the store, and the caveats of sharing it with your
machine: [deploy](../../docs/raa/deploy.md#your-password-store-pass-backend) and
[security](../../docs/raa/security.md#pass-backend).

## Smoke tests

```bash
contrib/raa/smoke.sh           # local backend
contrib/raa/smoke-pass.sh      # pass backend: git over SSH, two containers taking turns
contrib/raa/smoke-compose.sh   # compose.yaml behind Caddy, both backends
contrib/raa/smoke-oidc.sh      # users of Kanidm behind agentgateway, passkeys in Vault
contrib/raa/smoke-sync.sh      # users' own passless sends passkeys through Caddy to Vault
contrib/raa/smoke-firecrawl.sh # Firecrawl's renderer keeps cookies on the host of the page
```

They need docker, node and openssl (`smoke-compose.sh`, `smoke-oidc.sh` and `smoke-sync.sh` also curl, `smoke-compose.sh` and
`smoke-firecrawl.sh` docker compose). Each but the last builds
the images, starts a test relying party (`https://rp-a.test`, from `tests/agent-e2e`) and, through
the gateway with allowlisted tools only, creates a passkey and signs in; the relying party confirms
that both ceremonies verified. `smoke.sh` then tries the port at which the MCP server reaches the browser, local files and
`chrome://` pages with Playwright and chrome-devtools, directly and through a redirect from the
relying party, and fails if one loads. `smoke-pass.sh` also checks that the entrypoint refuses bad
inputs.
`smoke-compose.sh` goes through Caddy over HTTPS (`raa.localhost`, Caddy's own CA): redirects, 401,
403 for a foreign `Origin`, the client address in the gateway audit, a chrome-devtools token, and
the token labels in the daemon audit.
`smoke-oidc.sh` logs two users in to Kanidm, checks that neither can use the other's passkeys or session
and that a user who is not listed and one without the scope are refused, then replaces the container and
its volume and signs both in again. It also logs in as a client that knows only the URL of `raa-gateway`.
`smoke-sync.sh` runs passless as on three computers of one user, two with a local store and one with a password store. They log in
to Kanidm and send their passkeys, and an agent signs in with one. Then come renames, deletions, missing files, sites off
the list, a server and a Vault that are away, and a login that ends. The computers are containers without a desktop or a device.
`SMOKE_SKIP_BUILD=1` reuses existing images.

`make chart-e2e` tests the [Helm chart](../../charts/passless-raa/README.md) with these images in kind
clusters: with one user, with the same two users and their agents in the cluster, with pods that connect
with their service account's token, and with several pods that are replaced while an agent works.
`make chart-ha-gate` is for [releases](../../RELEASE.md#several-pods): the pods lose nodes, Vault and more,
and a user's own passless sends to two pods.

More: [agent docs](../../docs/agents/README.md), [raa-gateway](../../tools/raa-gateway/README.md).
