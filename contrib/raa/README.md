# RAA container (proof of concept)

One image that lets a remote MCP client (an agent somewhere else) drive a headless browser that can
use passkeys: `passless --agents-only` (no UHID, no human authenticator), `raa-gateway` on port
8080, Playwright's Chromium and a pinned `@playwright/mcp`. Nothing is downloaded at runtime.

## Build and run

From the repository root:

```bash
docker build -f contrib/raa/Dockerfile -t passless-raa .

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
- `/data` holds the passkeys (`fido2/`), gateway tokens, and both audit logs. Keep it on a volume.
- The default memlock limit (8 MiB) is enough. If the log warns about mlock, add
  `--ulimit memlock=-1`.

Start from [config.toml](config.toml). As shipped it has no rules, so no passkey can be used.
Validate your copy with:

```bash
docker run --rm -v "$PWD/my-config.toml:/etc/passless/config.toml:ro" passless-raa passless config check
```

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
- **`npx` is a shim.** It runs the preinstalled `@playwright/mcp` and refuses any other package.
  `npm` is removed.

## Smoke test

```bash
contrib/raa/smoke.sh
```

This needs docker, node and openssl. The script builds the image and starts it next to a test
relying party (`https://rp-a.test`, from `tests/agent-e2e`), then creates a token. Through the
gateway, using allowlisted tools only, it creates a passkey and signs in, and the relying party
confirms that both ceremonies verified. `SMOKE_SKIP_BUILD=1` reuses existing images.

More: [agent docs](../../docs/agents/README.md), [raa-gateway](../../tools/raa-gateway/README.md).
