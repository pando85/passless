# RAA container (proof of concept)

One image that lets a remote MCP client (an agent somewhere else) drive a headless browser that can
use passkeys: `passless --agents-only` (no UHID, no human authenticator), `raa-gateway` on port
8080, Playwright's Chromium, and pinned `@playwright/mcp` and `chrome-devtools-mcp`. Nothing is
downloaded at runtime.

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
only when Renovate bumps `@playwright/mcp` in `package.json`. Renovate also refreshes the lock file
and the base image digests; every such PR runs both smoke tests.

## Run

```bash
docker run -d --name raa \
  --security-opt seccomp=contrib/raa/seccomp.json \
  --security-opt no-new-privileges --cap-drop ALL \
  --read-only --tmpfs /tmp --tmpfs /run/passless:uid=10001,gid=10001,mode=0700 \
  --shm-size 256m \
  -v raa-data:/data \
  -v "$PWD/my-config.toml:/etc/passless/config.toml:ro" \
  -p 127.0.0.1:8080:8080 \
  passless-raa
```

- `seccomp.json` is Docker's default profile plus `clone`, `unshare` and `chroot`, which Chromium's
  sandbox needs to create its user namespace. Without it the browser does not start ("No usable
  sandbox"). The image never uses `--no-sandbox`.
- `--shm-size`: Docker's default `/dev/shm` is 64 MB, which is tight for Chromium.
- `/data` holds the passkeys (`fido2/`, or the `password-store/` clone), gateway tokens, and both
  audit logs. Keep it on a volume.
- The default memlock limit (8 MiB) is enough. If the log warns about mlock, add
  `--ulimit memlock=-1`.

Start from [config.toml](config.toml). As shipped it has no rules, so no passkey can be used.
Validate your copy with:

```bash
docker run --rm -v "$PWD/my-config.toml:/etc/passless/config.toml:ro" passless-raa passless config check
```

## Your password store (`pass` backend)

With `RAA_BACKEND=pass` the container uses the passkeys in your password store instead of
`/data/fido2`: passkeys you create with passless on your machine work for the agent, and the
container's writes come back to you through git. Prepare once, on your machine:

```bash
# A dedicated encryption subkey for passkeys; the container gets this subkey only and cannot
# decrypt your other passwords.
gpg --quick-add-key "$KEYFPR" cv25519 encr never
SUBFPR=...                        # the new subkey: gpg -K --with-subkey-fingerprint
pass init -p fido2 "$SUBFPR!"     # fido2/.gpg-id; re-encrypts existing passkeys
gpg --armor --export-secret-subkeys "$SUBFPR!" > raa-gpg-key.asc
# A deploy key with write access to the store's repository, without a passphrase.
ssh-keygen -t ed25519 -N '' -f raa-deploy-key
ssh-keyscan github.com > raa-known-hosts   # check the fingerprints
```

Then add to the run command (the files must be readable by UID 10001; Docker secrets mounted at
these default paths work too):

```bash
  -e RAA_BACKEND=pass -e RAA_PASS_GIT_URL=git@github.com:you/password-store.git \
  -v "$PWD/raa-deploy-key:/run/secrets/raa_pass_ssh_key:ro" \
  -v "$PWD/raa-known-hosts:/run/secrets/raa_pass_known_hosts:ro" \
  -v "$PWD/raa-gpg-key.asc:/run/secrets/raa_pass_gpg_key:ro" \
  -v "$PWD/raa-gpg-passphrase:/run/secrets/raa_pass_gpg_passphrase:ro" \
```

- The passphrase file is needed only if the key has one. It is preset in the container's gpg-agent
  (`gpg-preset-passphrase`, on stdin) and never prompted for. Each start rebuilds
  `/data/gnupg` from the mounted key; SSH material is copied to `/data/ssh` with mode 0600.
- The first start clones into `/data/password-store`, later starts pull. The start fails, with a
  message, on a missing input, a key that cannot encrypt to and decrypt for `fido2/.gpg-id`, an
  unknown host key, a failed clone or pull, or an unfinished merge in the clone.
  `PASSLESS_PASS_PATH` (default `fido2`) selects another directory; a separate one would hide the
  passkeys you already have.
- Other variables: `RAA_PASS_SSH_KEY_FILE`, `RAA_PASS_KNOWN_HOSTS_FILE`, `RAA_PASS_GPG_KEY_FILE`,
  `RAA_PASS_GPG_PASSPHRASE_FILE` (paths), `RAA_PASS_GIT_USER_NAME`/`_EMAIL` (commit author).
  `file://` or a path as `RAA_PASS_GIT_URL` needs no SSH; HTTPS is refused.

**What the container writes.** A registration adds `fido2/<rp>/<id>.gpg`; every sign-in rewrites
that file with the next signature counter (unless `[security] constant_signature_counter = true`).
Each write is one commit and push. Before a write, and before reads at most every 2 seconds,
passless pulls, so each side signs with the other's latest counter. A failed pull or push is logged as a
warning and the commit is pushed with the next write; a store that cannot be reached adds up to
10 s (the SSH connect timeout) to a sign-in.

**Using the store from your machine at the same time.**

- Run a passless with the same pull-before-read behaviour on your machine (this version or later).
  Otherwise its next sign-in after one by the container reuses a counter, and the site refuses it.
- Writes on both sides in the same second race: one push is refused, and that side's next pull
  merges. The container's clone merges with `-X theirs` (the remote's file wins a conflict). Set
  the same on your clone, or git's default stops at "divergent branches" until you merge by hand:
  `git -C ~/.password-store config pull.rebase false` and
  `git -C ~/.password-store config branch.main.mergeOptions "-X theirs"` (with your branch).
- A passkey deleted on one side while the other signs with it comes back: the merge keeps the
  modified file. Delete it again once the container is idle.
- Nothing is lost or corrupted in these cases (each passkey is its own file, written atomically),
  but a racing sign-in can still reuse a counter; signing in again fixes it.

`contrib/raa/smoke-pass.sh` runs all of this against a throwaway key and a git server over SSH.

## Tokens

```bash
docker exec raa raa-gateway token create --id laptop --profile remote   # prints the token once
docker exec raa raa-gateway token list
docker exec raa raa-gateway token revoke --id laptop
```

## MCP client (Claude Code)

```bash
claude mcp add --transport http passless https://raa.example.org/mcp \
  --header "Authorization: Bearer $RAA_TOKEN"
```

The gateway lists only allowlisted Playwright tools. `browser_evaluate`, `browser_run_code` and other
script or file tools are not available.

## TLS

The gateway speaks plain HTTP. Publish it only on loopback and put a TLS reverse proxy in front,
for example Caddy: `reverse_proxy 127.0.0.1:8080`. The bearer token travels in every request.

## Security notes

- **The container is the trust boundary.** The profile is `same-user`, so the browser, Playwright
  MCP and the daemon share one UID. Rules, session limits and the audit log restrict the agent; a
  process boundary does not. Anyone with a token can use every passkey its profile's rules allow.
  Anyone with the `/data` volume has all the keys.
- **No `/dev/uhid` and no D-Bus.** The host sees no security key, and nothing in the container can
  sign for a host browser. Chromium logs harmless D-Bus connection errors.
- **CDP stays inside.** `browser_cdp_expose = "port"` binds the DevTools port to 127.0.0.1 in the
  container's network namespace. Do not publish it.
- **No bubblewrap.** The daemon logs that native-path containment is not required: the container has
  no hidraw devices the browser could open.
- **`npx` is a shim.** It runs the preinstalled `@playwright/mcp` or `chrome-devtools-mcp` (any
  other version or package is refused). There is no `npm`.

## Smoke test

```bash
contrib/raa/smoke.sh
```

This needs docker, node and openssl. The script builds the image and starts it next to a test
relying party (`https://rp-a.test`, from `tests/agent-e2e`), then creates a token. Through the
gateway, using allowlisted tools only, it creates a passkey and signs in, and the relying party
confirms that both ceremonies verified. `SMOKE_SKIP_BUILD=1` reuses existing images.

`contrib/raa/smoke-pass.sh` does the same with `RAA_BACKEND=pass`: a throwaway GPG key (an exported
subkey with a passphrase), a git server over SSH in a sidecar, and two containers with their own
clones taking turns. It also checks that the entrypoint refuses bad inputs.

More: [agent docs](../../docs/agents/README.md), [raa-gateway](../../tools/raa-gateway/README.md).
