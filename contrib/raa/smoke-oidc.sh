#!/bin/bash
# Smoke test of the RAA container with the users of an identity provider (docs/raa/oidc.md) and their
# passkeys in Vault (docs/raa/vault.md), all real: Kanidm, HashiCorp Vault, and agentgateway in front of
# raa-gateway.
#
#   agents --OAuth--> Kanidm
#   agents --access token--> agentgateway --same token--> raa-gateway --> each user's browser and store
#
# Two users register and sign in with their own passkeys and cannot use each other's; a third, whom the
# gateway does not list, and a fourth, without the scope, are refused. Then the container and its volume
# are replaced, and both sign in again. A client that knows only the URL of raa-gateway finds Kanidm by itself.
#
# Needs docker, node (>= 20), curl and openssl on the host. Run from anywhere:
#   contrib/raa/smoke-oidc.sh
# SMOKE_SKIP_BUILD=1 reuses the images; RAA_IMAGE tests another one, e.g. a published release.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
image=${RAA_IMAGE:-passless-raa:smoke}
rp_image=${RAA_RP_IMAGE:-passless-raa-smoke-rp:smoke}
agentgateway_image=cr.agentgateway.dev/agentgateway:v1.7.0
rp_id=rp-a.test
run_id=raa-oidc-$$
work=$(mktemp -d "${TMPDIR:-/tmp}/raa-oidc.XXXXXX")
# shellcheck source=SCRIPTDIR/smoke/lib.sh
. "$here/smoke/lib.sh"

cleanup() {
	local status=$? name
	if [ "$status" != 0 ]; then
		for name in raa agentgateway vault kanidm; do
			echo "--- $name log ---" >&2
			docker logs "$run_id-$name" 2>&1 | grep -v dbus | tail -n 40 >&2 || true
		done
		docker exec "$run_id-raa" cat /data/gateway-audit.jsonl 2>/dev/null | tail -n 20 >&2 || true
	fi
	docker rm -f -v "$run_id"-{raa,agentgateway,vault,kanidm,rp} >/dev/null 2>&1 || true
	docker volume rm "$run_id-data" >/dev/null 2>&1 || true
	docker network rm "$run_id" >/dev/null 2>&1 || true
	rm -rf "$work"
	exit "$status"
}
trap cleanup EXIT

if [ "${SMOKE_SKIP_BUILD:-0}" != 1 ]; then
	say "build $image and $rp_image"
	docker build -q -f "$repo/contrib/raa/Dockerfile" -t "$image" "$repo" >/dev/null
	docker build -q -f "$repo/contrib/raa/smoke/rp.Dockerfile" -t "$rp_image" "$repo" >/dev/null
fi

make_tls idp.test vault.test
docker network create "$run_id" >/dev/null
start_rp "$rp_id"
start_kanidm

say "Vault: JWT login with Kanidm's access tokens, one folder per user"
# Passless connects over HTTPS, with the certificate of the private CA; plain HTTP is for the setup.
start vault --network-alias raa.test --cap-add IPC_LOCK -e VAULT_DEV_ROOT_TOKEN_ID=root \
	-v "$work/idp:/tls:ro" -e VAULT_LOCAL_CONFIG='{"listener": {"tcp": {"address": "0.0.0.0:8443", "tls_cert_file": "/tls/chain.pem", "tls_key_file": "/tls/key.pem"}}}' \
	-p 127.0.0.1::8200 -p 127.0.0.1::8080 "$vault_image"
RAA_URL=http://127.0.0.1:$(port vault 8080)
VAULT_URL=http://127.0.0.1:$(port vault 8200)
wait_for Vault curl -fsS "$VAULT_URL/v1/sys/health"
VAULT_URL=$VAULT_URL ISSUER=$issuer ISSUER_CA=$work/idp/ca.pem node "$here/smoke/vault.js"

{
	cat <<EOT
backend_type = "local"
agents_only = true

[local]
path = "/data/fido2"

[agents]
enabled = true
audit_path = "/data/agent-audit"
state_dir = "/data/agent-state"
acknowledge_same_user_registration = ["alice", "bob"]

[agents.vault]
address = "https://vault.test:8443"
role = "passless"
EOT
	for user in alice bob; do
		cat <<EOT

[agents.profiles.$user]
mode = "same-user"
principal_user = "passless"
browser_cdp_expose = "pipe"
# The test CA is trusted for this browser only, by key pin.
browser_command = ["/usr/local/bin/chromium", "--headless=new", "--ignore-certificate-errors-spki-list=$spki"]

[agents.profiles.$user.storage.vault]

[[agents.profiles.$user.rules]]
rp_id = "$rp_id"
authenticate = "allow"
register = "allow"
EOT
	done
} >"$work/config.toml"
cat >"$work/gateway.toml" <<EOT
listen = "0.0.0.0:8080"
audit_log = "/data/gateway-audit.jsonl"
allow_private = ["$rp_id"]

[[oidc]]
name = "kanidm"
issuer = "$issuer"
audiences = ["mcp"]
required_scopes = ["mcp_passless"]
sole_audience = true
resource = "$RAA_URL/mcp"
unlock_store = true

[[oidc.users]]
subject = "$(sub alice)"
profile = "alice"

[[oidc.users]]
subject = "$(sub bob)"
profile = "bob"
EOT
cat >"$work/agentgateway.yaml" <<EOT
gateways: {default: {port: 3000}}
routes:
  - name: passless
    gateways: [default]
    matches: [{path: {pathPrefix: /passless/mcp}}]
    policies:
      mcpAuthentication:
        mode: strict
        issuer: $issuer
        audiences: [mcp]
        jwks: {url: "$issuer/public_key.jwk"}
        resourceMetadata: {resource: "http://agentgateway.test:3000/passless/mcp", scopesSupported: [mcp_passless]}
      authorization:
        rules:
          - require: "has(jwt.scope) && jwt.scope.split(' ').exists(s, s == 'mcp_passless')"
      requestHeaderModifier: {remove: [Authorization, Cookie]}
      backendAuth: {passthrough: {}}
    backends:
      - mcp:
          targets: [{name: passless, mcp: {host: raa.test, port: 8080, path: /mcp}}]
          statefulMode: stateful
EOT
chmod 644 "$work"/*.toml "$work"/*.yaml

key=$(openssl rand -base64 32)
start_raa() {
	docker run -d --name "$run_id-raa" --network "container:$run_id-vault" --security-opt seccomp="$here/seccomp.json" --security-opt no-new-privileges --cap-drop ALL \
		--read-only --tmpfs /tmp:size=512m --tmpfs /run/passless:uid=10001,gid=10001,mode=0700 --shm-size 256m \
		-v "$run_id-data:/data" -v "$work/idp/ca.pem:/ca.pem:ro" -e SSL_CERT_FILE=/ca.pem \
		-v "$work/config.toml:/etc/passless/config.toml:ro" \
		-v "$work/gateway.toml:/etc/raa-gateway/config.toml:ro" \
		-e PASSLESS_ENCRYPTION_KEY="$key" "$image" >/dev/null
	wait_for "the RAA container" curl -fsS "$RAA_URL/readyz"
}
drive() {
	MCP_URL=http://127.0.0.1:$(port agentgateway 3000)/passless/mcp RAA_URL=$RAA_URL/mcp ADVERTISED=1 \
		RP_ORIGIN=https://$rp_id DRIVE_STEPS=$1 node "$here/smoke/drive-oidc.js"
}

say "register and sign in"
start_raa
start agentgateway --restart on-failure -p 127.0.0.1::3000 -e SSL_CERT_FILE=/ca.pem \
	-v "$work/idp/ca.pem:/ca.pem:ro" -v "$work/agentgateway.yaml:/config.yaml:ro" "$agentgateway_image" -f /config.yaml
wait_for agentgateway curl -sS -o /dev/null "http://127.0.0.1:$(port agentgateway 3000)/"
drive register,signin
if docker exec "$run_id-raa" find /data -name '*.bin' | grep .; then
	echo "a passkey is on the volume, not in Vault" >&2
	exit 1
fi

say "replace the container and its volume: the passkeys are in Vault"
docker rm -f "$run_id-raa" >/dev/null
docker volume rm "$run_id-data" >/dev/null
start_raa
drive signin

say "PASS"
