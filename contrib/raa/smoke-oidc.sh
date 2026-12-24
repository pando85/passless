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
kanidm_image=docker.io/kanidm/server:1.12.4
vault_image=docker.io/hashicorp/vault:1.15
agentgateway_image=cr.agentgateway.dev/agentgateway:v1.7.0
rp_id=rp-a.test
idp=idp.test:8443
issuer=https://$idp/oauth2/openid/mcp
run_id=raa-oidc-$$
work=$(mktemp -d "${TMPDIR:-/tmp}/raa-oidc.XXXXXX")

say() { printf '\n== %s\n' "$*"; }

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

# start NAME [docker run arguments]: on the test's network, reached as NAME.test.
start() {
	local name=$1
	shift
	docker run -d --name "$run_id-$name" --network "$run_id" --network-alias "$name.test" "$@" >/dev/null
}

port() { docker port "$run_id-$1" "$2/tcp" | head -n1 | sed 's/.*://'; }

# wait_for WHAT COMMAND...
wait_for() {
	local what=$1
	shift
	for _ in $(seq 1 150); do
		if "$@" >/dev/null 2>&1; then return; fi
		sleep 0.2
	done
	echo "$what did not start" >&2
	return 1
}

if [ "${SMOKE_SKIP_BUILD:-0}" != 1 ]; then
	say "build $image and $rp_image"
	docker build -q -f "$repo/contrib/raa/Dockerfile" -t "$image" "$repo" >/dev/null
	docker build -q -f "$repo/contrib/raa/smoke/rp.Dockerfile" -t "$rp_image" "$repo" >/dev/null
fi

say "TLS: a CA for Kanidm and Vault, and the relying party's (tests/agent-e2e/lib/tls.js)"
mkdir -m 755 "$work/idp" "$work/rp"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=RAA smoke CA" \
	-keyout "$work/ca.key" -out "$work/idp/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=idp.test \
	-keyout "$work/idp/key.pem" -out "$work/idp.csr" 2>/dev/null
openssl x509 -req -in "$work/idp.csr" -CA "$work/idp/ca.pem" -CAkey "$work/ca.key" -CAcreateserial -days 2 \
	-out "$work/idp/leaf.pem" -extfile <(printf '%s\n' subjectAltName=DNS:idp.test,DNS:vault.test \
	extendedKeyUsage=serverAuth keyUsage=critical,digitalSignature basicConstraints=critical,CA:FALSE) 2>/dev/null
cat "$work/idp/leaf.pem" "$work/idp/ca.pem" >"$work/idp/chain.pem"
spki=$(AGENT_E2E_TLS_DIR=$work/rp node -p "require('$repo/tests/agent-e2e/lib/tls.js').ensureTestTls().spki.join(',')")
chmod 644 "$work"/idp/* "$work"/rp/*
chmod 755 "$work" "$work/rp"

docker network create "$run_id" >/dev/null
docker run -d --name "$run_id-rp" --network "$run_id" --network-alias "$rp_id" -v "$work/rp:/tls:ro" \
	"$rp_image" "$rp_id" /tls/leaf.key /tls/chain.pem >/dev/null

say "Kanidm: four users, a group with the scope mcp_passless, a public OAuth2 client"
cat >"$work/kanidm.toml" <<EOT
version = "2"
bindaddress = "0.0.0.0:8443"
db_path = "/db/kanidm.db"
tls_chain = "/tls/chain.pem"
tls_key = "/tls/key.pem"
domain = "idp.test"
origin = "https://$idp"
EOT
docker run -d --name "$run_id-kanidm" --network "$run_id" --network-alias idp.test --tmpfs /db \
	-p 127.0.0.1::8443 -v "$work/kanidm.toml:/data/server.toml:ro" -v "$work/idp:/tls:ro" \
	"$kanidm_image" /sbin/kanidmd server -c /data/server.toml >/dev/null
KANIDM_PORT=$(port kanidm 8443)
export KANIDM_PORT KANIDM_HOST=$idp KANIDM_EXEC="docker exec $run_id-kanidm" KANIDM_CA=$work/idp/ca.pem
wait_for Kanidm curl -fsS --cacert "$KANIDM_CA" --connect-to "$idp:127.0.0.1:$KANIDM_PORT" "https://$idp/status"
USERS=$(node "$here/smoke/kanidm.js" setup)
export USERS
sub() { node -p "JSON.parse(process.env.USERS)['$1'].sub"; }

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
browser_cdp_expose = "port"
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
		--read-only --tmpfs /tmp --tmpfs /run/passless:uid=10001,gid=10001,mode=0700 --shm-size 256m \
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
