# Deploying RAA

[contrib/raa/compose.yaml](../../contrib/raa/compose.yaml) runs two services: `raa` (the image, with
the hardening flags of [contrib/raa](../../contrib/raa/README.md#run)) and `caddy`, which gets a
certificate for your domain and is the only one that publishes ports. Passkeys, tokens and audit
logs live in the `raa-data` volume. How this compares with several users
in Kubernetes: [deployment shapes](architecture.md#deployment-shapes).

## Requirements

- Docker Engine with the compose plugin (`docker compose`).
- A DNS name (`A`/`AAAA` record) for this host, and ports 80 and 443 reachable from the internet
  for Let's Encrypt or ZeroSSL. Caddy redirects HTTP to HTTPS.
- Unprivileged user namespaces, which Chromium's sandbox needs. The compose file adds the system
  calls (`seccomp.json`). Hosts that restrict them through AppArmor (Ubuntu 23.10 and later) also
  need the restriction lifted, or the browser fails with "No usable sandbox":

  ```bash
  echo 'kernel.apparmor_restrict_unprivileged_userns = 0' | sudo tee /etc/sysctl.d/60-raa-userns.conf
  sudo sysctl --system
  ```

  That loosens a host-wide hardening; run RAA on a host dedicated to it. The image never uses
  `--no-sandbox`.

## First start

```bash
git clone --depth 1 --branch v<version> https://github.com/pando85/passless
cp -r passless/contrib/raa ~/raa && cd ~/raa
cp env.example .env     # RAA_DOMAIN, PASSLESS_ENCRYPTION_KEY, and RAA_IMAGE pinned to the same <version>
```

`PASSLESS_ENCRYPTION_KEY` (`openssl rand -base64 32`) encrypts the stored passkeys. Keep a copy apart from
the volume: without it they are lost. In Kubernetes, set it from a Secret with `secretKeyRef`.

Edit two files before starting:

- `config.toml`: the daemon's profile and rules. As shipped it has no rules, so no passkey can be
  used. Add one `[[agents.profiles.remote.rules]]` per site, with `allow` (an unattended daemon
  refuses `request` rules, see [security](security.md#headless-means-fail-closed)). See
  [rules](../agents/rules.md).
- `gateway.toml`: the gateway (idle timeout, sessions per token, default browser server,
  `allowed_origins`). Its comments list every option; the
  [raa-gateway reference](../../tools/raa-gateway/README.md#configuration) explains them. Leave
  `trusted_proxies` empty: compose sets it to Caddy's address.

Check both, then start:

```bash
docker compose run --rm --no-deps raa passless config check
docker compose run --rm --no-deps raa raa-gateway serve --print-config
docker compose up -d
docker compose logs -f raa              # "Agents-only daemon is running"
curl -fsS https://raa.example.org/readyz
```

A start fails, with a message in the log, on an invalid configuration or a missing `pass` input. `/readyz`
answers `503` while the daemon does not answer or the keys of every
[identity provider](oidc.md#when-the-provider-is-down) are missing; the log says which. `/healthz` only
says that the gateway runs.

## Tokens

Each client gets its own token, bound to a profile and, optionally, to a browser server:

```bash
docker compose exec raa raa-gateway token create --id laptop --profile remote
docker compose exec raa raa-gateway token create --id ci --profile remote --server chrome-devtools
docker compose exec raa raa-gateway token list
docker compose exec raa raa-gateway token revoke --id laptop
```

`create` prints the token once; the file (`/data/tokens.toml`, from `RAA_GATEWAY_TOKENS`) keeps only
its SHA-256. Changes apply to the next request, without a restart. Connect a client as in
[clients](clients.md).

## DNS and TLS

`RAA_DOMAIN` is the site address of the [Caddyfile](../../contrib/raa/Caddyfile). Caddy obtains and
renews the certificate and keeps it, with its ACME account, in the `caddy-data` volume. Set an
e-mail for expiry notices in the Caddyfile's global block.

- **Other ports.** `RAA_HTTPS_PORT` and `RAA_HTTP_PORT` in `.env` (clients then use
  `https://<name>:<port>/mcp`). ACME needs port 80 (HTTP challenge) or 443 (TLS-ALPN challenge)
  reachable on the standard port; without either, bring your own certificate.
- **A private or test name.** `localhost`, `*.localhost` and `*.internal` names get a certificate
  from Caddy's own CA instead. Clients must trust its root:
  `docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt caddy-root.crt`.
- **Your own certificate.** Replace the site block's automatic HTTPS with `tls cert.pem key.pem`
  and mount the files into the `caddy` service.
- **Subnet.** The compose network is `172.30.80.0/24` with Caddy at `.10`, the only address whose
  `X-Forwarded-For` the gateway believes. If the subnet is taken, set `RAA_SUBNET` and
  `RAA_PROXY_IP` together.

Do not publish the gateway's port 8080 or put another proxy between Caddy and the gateway: the
audit log's client addresses and the authentication back-off depend on Caddy being the only
trusted hop.

## Your password store (`pass` backend)

With [compose.pass.yaml](../../contrib/raa/compose.pass.yaml), the container uses the passkeys in
your password store instead of the volume: it clones the store, and its writes come back to you
through git. Read [the `pass` backend's caveats](security.md#pass-backend) first. Prepare once, on
your machine:

```bash
mkdir -m 700 secrets
# A dedicated encryption subkey for passkeys; the container gets this subkey only and cannot
# decrypt your other passwords.
gpg --quick-add-key "$KEYFPR" cv25519 encr never
SUBFPR=...                         # the new subkey: gpg -K --with-subkey-fingerprint
pass init -p fido2 "$SUBFPR!"      # fido2/.gpg-id; re-encrypts the existing passkeys
gpg --armor --export-secret-subkeys "$SUBFPR!" > secrets/gpg-key.asc
# A deploy key with write access to the store's repository only, without a passphrase.
ssh-keygen -t ed25519 -N '' -C raa -f secrets/ssh-key
ssh-keyscan github.com > secrets/known_hosts   # check the fingerprints
chmod 444 secrets/*
```

Add the deploy key's public half (`secrets/ssh-key.pub`) to the repository with write access. Then,
in `.env`:

```bash
COMPOSE_FILE=compose.yaml:compose.pass.yaml
RAA_PASS_GIT_URL=git@github.com:you/password-store.git
```

- Compose mounts the files as secrets at `/run/secrets/raa_pass_*`, where the entrypoint looks for
  them. They are bind mounts with the host's permissions, so the container's user (UID 10001) must
  be able to read them; the `700` directory keeps other host users out.
- If the GPG key has a passphrase, put it in `secrets/gpg-passphrase` and uncomment the two
  `raa_pass_gpg_passphrase` entries in `compose.pass.yaml`. It is preset in the container's
  gpg-agent and never prompted for.
- The first start clones into `/data/password-store`; later starts pull. The start fails on a key
  that cannot encrypt to and decrypt for `fido2/.gpg-id`, an unknown host key, or a failed clone or
  pull. `RAA_PASS_PATH` selects a directory other than `fido2`.

The other variables are in [contrib/raa](../../contrib/raa/README.md#variables).

## Upgrading

Releases publish `<version>`, `<major>.<minor>` and `latest`. Pin a version in `.env` and change it
to upgrade:

```bash
# .env: RAA_IMAGE=ghcr.io/pando85/passless-raa:<new version>
docker compose pull
docker compose up -d
```

- A volume from before encryption was required holds plaintext passkeys, and the daemon refuses to start
  on it. Set `PASSLESS_ENCRYPTION_KEY`, then encrypt them once:
  `docker compose run --rm --no-deps raa passless crypto encrypt-store`.
- Read the release notes and [agent migration notes](../agents/migration.md) first, and
  [verify the signature](../../contrib/raa/README.md#image) if you want to.
- Compare your copies of the compose files, `Caddyfile`, `seccomp.json`, `config.toml` and
  `gateway.toml` with the new release's: the Caddy digest and the seccomp profile change there.
- **From 0.35.1 or older:** add `browser_profile_mib = 128` to `[agents]` in your `config.toml`. Without it each browser may
  take 512 MiB of `/run/passless`, which is in memory ([the space of a browser](security.md#the-space-of-a-browser)).
- **From 0.36.0 or older:** raa-gateway may not start if an `[[oidc]]` table is for GitHub Actions, gitlab.com, Google, personal
  Microsoft accounts, HCP Terraform or Buildkite. Strangers can get tokens there too, so each rule must now
  [say whose the token is](oidc.md#public-issuers). The error names the claims: for example, add `repository_id` at GitHub or
  `job_project_id` with `pipeline_source = "push"` at gitlab.com. At GitHub, a `sub` must begin with the repository or its owner,
  also in `[[oidc.users]]`.
- **From 0.36.0 or older, with the image's own `config.toml` or a copy of the new one:** the daemon's audit log gets a limit
  of 512 MiB (`audit_max_mib` in `[agents]`). If yours takes more, the oldest records are deleted at the first start. To
  keep them, copy `/data/agent-audit` first, or leave `audit_max_mib` out of your `config.toml`. The first start then takes
  longer, and 0.36.0 does not start with a log that was shortened:
  [going back](../agents/audit.md#deleting-old-records).
- **From 0.37.0 or older, with your own `config.toml`:** add `[agents.quota]` with `audit_mib_per_day = 8`, so that no user
  can [push out the audit records of the others](../agents/audit.md#a-quota-for-each-user). In your own `gateway.toml`, the key
  `audit_mib_per_day = 8` above the first `[table]` does [the same for requests](security.md#the-audit-trail).
- **From 0.37.1 or older:** an agent can no longer create a passkey in a store that has
  [512 or more](../agents/rules.md#at-most-512-passkeys). Sign-ins with all of them still work.
- **From 0.37.1 or older:** [`/tmp` is in memory and has a size](security.md#temporary-files), 512 MiB for eight sessions. In the Helm
  chart it was on the node's disk, so a pod can now take that much more memory: look at its limit. In your own `compose.yaml` or
  `docker run`, write `/tmp:size=512m` in place of `/tmp`.
- **From 0.37.1 or older, with the image's own `config.toml` or the Helm chart:** the MCP servers now reach the browser
  through the daemon, and [the browser opens no port](../agents/browser-tools.md#pipe-mode). Playwright MCP,
  chrome-devtools-mcp and `passless_scrape`, all that the image has, work with it. A few things are smaller or refused:
  - a file that an agent uploads to a site can have about 12 MB at most, and a screenshot or a PDF 64 MB;
  - `passless_scrape` sends at most about 15 KiB of cookies for a page;
  - `newCDPSession` fails in code for `browser_run_code_unsafe`, a tool that is off unless you allow it.

  To go back, set `browser_cdp_expose = "port"` in your own `config.toml`, or `passless.browserCdpExpose: port` in the chart.
  **If you use this chart with an image older than 0.37.0, you must do that:** its MCP servers cannot
  reach the browser without the port.
- Live MCP sessions end on restart. A client's next request on its old session gets 404, and it
  must initialize a new one.

## Backups

The `raa-data` volume holds everything that matters:

| Path | Content |
| --- | --- |
| `fido2/` | passkeys, encrypted (`local` backend); with `pass`, `password-store/` is a clone of your remote |
| `gnupg/`, `ssh/` | rebuilt from the secrets on every start (`pass`) |
| `tokens.toml` | token hashes |
| `gateway-audit.jsonl*`, `agent-audit/` | the gateway's and the daemon's audit logs |
| `agent-state/` | daemon state (granted rules, sessions) |

Stop the service for a consistent copy, then stream the volume through the image:

```bash
docker compose stop raa
docker compose run --rm --no-deps -T raa \
  tar -czf - -C /data --exclude=./gnupg --exclude=./ssh . > raa-data-$(date +%F).tar.gz
docker compose start raa
```

Restore into an empty volume (a new host, or after `docker compose down -v`):

```bash
docker compose run --rm --no-deps -T raa tar -xzf - -C /data < raa-data-2026-01-01.tar.gz
docker compose up -d
docker compose exec raa passless agent-admin audit verify
```

The passkeys in it are encrypted: keep `PASSLESS_ENCRYPTION_KEY` elsewhere, and never lose it. With `pass`, the command leaves
out the GPG key and the deploy key, which every start rebuilds: a backup with them could be opened. `caddy-data` needs no backup; Caddy obtains a new certificate.
