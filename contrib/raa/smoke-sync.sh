#!/bin/bash
# Smoke test of the sync of passkeys (docs/raa/sync.md) with real programs: users' passless, Kanidm, Caddy,
# the RAA container and HashiCorp Vault, set up as docs/raa/sync-server.md says.
#
#   passless on three computers --login--> Kanidm
#   passless on three computers --/sync/v1--> Caddy --> raa-gateway --> passless daemon --> Vault
#   alice's agent --/mcp--> raa-gateway, signs in with what the computers sent
#
# The computers are containers without a desktop: smoke/pc.py stands in for the user, their desktop and the
# kernel's side of the security key, so nothing appears on the host. `one` and `copy` have a local store,
# `pass` has a password store with a passphrase on its GPG key.
#
# Needs docker, node (>= 20), curl and openssl on the host. Run from anywhere:
#   contrib/raa/smoke-sync.sh
# SMOKE_SKIP_BUILD=1 reuses the images; SMOKE_KEEP=1 keeps the containers.
set -Eeuo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
image=${RAA_IMAGE:-passless-raa:smoke}
rp_image=${RAA_RP_IMAGE:-passless-raa-smoke-rp:smoke}
pc_image=${RAA_PC_IMAGE:-passless-raa-smoke-pc:smoke}
caddy_image=docker.io/library/caddy:2.11.9
site=https://rp-a.test
run_id=raa-sync-$$
work=$(mktemp -d "${TMPDIR:-/tmp}/raa-sync.XXXXXX")
# shellcheck source=SCRIPTDIR/smoke/lib.sh
. "$here/smoke/lib.sh"
containers=(raa caddy vault kanidm rp rp-b one copy pass)

cleanup() {
	local status=$? name
	if [ "$status" != 0 ]; then
		echo "--- raa log ---" >&2
		docker logs "$run_id-raa" 2>&1 | tail -n 30 >&2 || true
		for name in one copy pass; do
			echo "--- $name log ---" >&2
			docker exec "$run_id-$name" sh -c 'grep -a -i sync /tmp/log | tail -n 30; tail -n 5 /tmp/login; tail -n 5 /run/pc/desktop.log' >&2 || true
		done
	fi
	if [ "${SMOKE_KEEP:-0}" != 1 ]; then
		docker rm -f -v "${containers[@]/#/$run_id-}" >/dev/null 2>&1 || true
		docker network rm "$run_id" >/dev/null 2>&1 || true
		rm -rf "$work"
	fi
	exit "$status"
}
trap cleanup EXIT
trap 'echo "failed: line $LINENO: $BASH_COMMAND" >&2' ERR

if [ "${SMOKE_SKIP_BUILD:-0}" != 1 ]; then
	say "build $image, $rp_image and $pc_image"
	docker build -q -f "$repo/contrib/raa/Dockerfile" -t "$image" "$repo" >/dev/null
	docker build -q -f "$repo/contrib/raa/smoke/rp.Dockerfile" -t "$rp_image" "$repo" >/dev/null
	docker build -q -f "$repo/contrib/raa/smoke/pc.Dockerfile" --build-arg RAA_IMAGE="$image" -t "$pc_image" "$repo" >/dev/null
fi

make_tls idp.test vault.test raa.test
docker network create "$run_id" >/dev/null
start_rp rp-a.test
start_rp rp-b.test rp-b
start_kanidm

say "Vault: a login for agents and one for the sync, one folder per user"
start vault --cap-add IPC_LOCK -e VAULT_DEV_ROOT_TOKEN_ID=root -v "$work/idp:/tls:ro" -p 127.0.0.1::8200 \
	-e VAULT_LOCAL_CONFIG='{"listener": {"tcp": {"address": "0.0.0.0:8443", "tls_cert_file": "/tls/chain.pem", "tls_key_file": "/tls/key.pem"}}}' \
	"$vault_image"
VAULT_URL=http://127.0.0.1:$(port vault 8200)
export VAULT_URL
wait_for Vault curl -fsS "$VAULT_URL/v1/sys/health"
ISSUER=$issuer SYNC_ISSUER=$sync_issuer ISSUER_CA=$work/idp/ca.pem node "$here/smoke/vault.js"

say "raa-gateway and its daemon, and Caddy with /sync/v1 alone"
cat >"$work/config.toml" <<EOT
backend_type = "local"
agents_only = true

[local]
path = "/data/fido2"

[agents]
enabled = true
audit_path = "/data/agent-audit"
state_dir = "/data/agent-state"

[agents.vault]
address = "https://vault.test:8443"
role = "passless"

[agents.vault.sync]
role = "passless-sync"
auth_mount = "jwt-sync"

[agents.profiles.alice]
mode = "same-user"
principal_user = "passless"
browser_cdp_expose = "port"
pre_request_actions = ["authenticate"]
# The test CA is trusted for this browser only, by key pin.
browser_command = ["/usr/local/bin/chromium", "--headless=new", "--ignore-certificate-errors-spki-list=$spki"]

[agents.profiles.alice.storage.vault]

[[agents.profiles.alice.rules]]
rp_id = "rp-a.test"
authenticate = "allow"
EOT
cat >"$work/gateway.toml" <<EOT
listen = "0.0.0.0:8080"
audit_log = "/data/gateway-audit.jsonl"
allow_private = ["rp-a.test"]
with_access_tool = true

[allowlist]
playwright = ["browser_navigate", "browser_snapshot", "browser_type", "browser_click", "passless_list_accounts"]

[[oidc]]
name = "kanidm"
issuer = "$issuer"
audiences = ["mcp"]
required_scopes = ["mcp_passless"]
unlock_store = true

[[oidc.users]]
subject = "$(sub alice)"
profile = "alice"

[sync]
issuer = "$sync_issuer"
audiences = ["passless-sync"]
users_of = "kanidm"
EOT
printf '%s\n' 'https://raa.test {' 'tls /tls/chain.pem /tls/key.pem' \
	'reverse_proxy /sync/v1/* gateway.test:8080' '}' >"$work/Caddyfile"
chmod 644 "$work"/*.toml "$work/Caddyfile"
docker run -d --name "$run_id-raa" --network "$run_id" --network-alias gateway.test -p 127.0.0.1::8080 \
	--security-opt seccomp="$here/seccomp.json" --security-opt no-new-privileges --cap-drop ALL \
	--read-only --tmpfs /tmp --tmpfs /data:uid=10001,gid=10001,mode=0700 --tmpfs /run/passless:uid=10001,gid=10001,mode=0700 \
	--shm-size 256m -v "$work/idp/ca.pem:/ca.pem:ro" -e SSL_CERT_FILE=/ca.pem \
	-v "$work/config.toml:/etc/passless/config.toml:ro" -v "$work/gateway.toml:/etc/raa-gateway/config.toml:ro" \
	-e PASSLESS_ENCRYPTION_KEY="$(openssl rand -base64 32)" "$image" >/dev/null
RAA_URL=http://127.0.0.1:$(port raa 8080)
wait_for "the RAA container" curl -fsS "$RAA_URL/readyz"
docker run -d --name "$run_id-caddy" --network "$run_id" --network-alias raa.test -v "$work/idp:/tls:ro" \
	-v "$work/Caddyfile:/etc/caddy/Caddyfile:ro" "$caddy_image" >/dev/null

# --- The user's computers ---------------------------------------------------------------------

on() { docker exec -i "$run_id-$1" "${@:2}"; }
desktop() { on "$1" sh -c 'cat /run/pc/desktop.log 2>/dev/null' | grep -c "$2" || true; }
# state COMPUTER [FIELD]: of `passless sync status`
state() { on "$1" passless sync status -o json | node -p "const s = JSON.parse(require('fs').readFileSync(0))[0]; JSON.stringify(s${2:+.$2}) || ''"; }
is() { [ "$(state "$1" "$2")" = "$3" ]; }
stored() {
	curl -sS -X LIST -H 'X-Vault-Token: root' "$VAULT_URL/v1/secret/metadata/passless/$(sub alice)" \
		| node -p "((JSON.parse(require('fs').readFileSync(0)).data || {}).keys || []).length"
}
has_stored() { [ "$(stored)" = "$1" ]; }
agent() { MCP_URL=$RAA_URL/mcp RP_ORIGIN=$site node "$here/smoke/drive-sync.js" "$1"; }

# check WHAT COMMAND...: within 90 seconds
check() {
	local what=$1 end=$((SECONDS + 90))
	shift
	until "$@" >/dev/null 2>&1; do
		[ $SECONDS -lt $end ] || { echo "FAIL: $what" >&2; exit 1; }
		sleep 0.5
	done
	echo "ok: $what"
}

# run_passless COMPUTER SITES: a new start of its daemon
run_passless() {
	on "$1" sh -c 'pkill -x passless; while pgrep -x passless; do sleep 0.1; done; rm -f /run/pc/uhid.gone' >/dev/null || true
	on "$1" sh -c "sed -i 's/^sites = .*/sites = $2/' ~/config.toml"
	docker exec -d "$run_id-$1" sh -c 'LD_PRELOAD=/usr/local/lib/uhid.so exec passless >>/tmp/log 2>&1'
	check "passless runs on $1" on "$1" pc list
}

start_pc() {
	docker run -d --name "$run_id-$1" --network "$run_id" --security-opt seccomp="$here/seccomp.json" --shm-size 256m \
		-v "$work/idp/ca.pem:/ca.pem:ro" -v "$here/smoke/login.js:/login.js:ro" -e SSL_CERT_FILE=/ca.pem \
		-e PASSLESS_CONFIG=/data/config.toml "${@:2}" "$pc_image" >/dev/null
	on "$1" sh -c 'umask 077 && mkdir -p /data/fido2 && cat >/data/config.toml' <<-EOT
		[sync]
		server = "https://raa.test"
		sites = []
		issuer = "$sync_issuer"
		client_id = "passless-sync"
	EOT
}

# The user logs in at the page that opened last.
use_page() {
	on "$1" node /login.js "$(on "$1" grep '"page"' /run/pc/desktop.log | tail -n1 | node -p 'JSON.parse(require("fs").readFileSync(0)).page')" \
		alice "$(node -p 'JSON.parse(process.env.USERS).alice.password')"
}
pages() { [ "$(desktop "$1" '"page"')" = "$2" ]; }
log_in() {
	local before
	before=$(desktop "$1" '"page"')
	docker exec -d "$run_id-$1" sh -c 'yes | passless sync login >/tmp/login 2>&1'
	check "the login page opens on $1" pages "$1" $((before + 1))
	use_page "$1"
	check "$1 is logged in" is "$1" logged_in true
	on "$1" cat /tmp/login
}

say "a new passkey arrives, and an agent signs in with it"
start_pc one -e PASSLESS_BACKEND_TYPE=local -e PASSLESS_LOCAL_PATH=/data/fido2
run_passless one '["rp-a.test"]'
log_in one
id=$(on one pc register $site alice | node -p 'JSON.parse(require("fs").readFileSync(0)).id')
on one pc register https://rp-b.test alice >/dev/null
check "it is sent" is one passkeys '{"sent":1}'
check "and the one of the site that is not listed is not" has_stored 1
agent signin
on one pc signin $site alice

say "a new name"
on one pc rename "$id" alice-2 >/dev/null
named() { [[ $(agent accounts) == *"$1"* ]]; }
check "the agent sees it" named alice-2

say "a second computer with the same passkeys"
start_pc copy -e PASSLESS_BACKEND_TYPE=local -e PASSLESS_LOCAL_PATH=/data/fido2
on one tar -C /data -c fido2 | docker exec -i "$run_id-copy" tar -C /data -x
run_passless copy '["rp-a.test"]'
log_in copy
check "the server has them already" is copy passkeys '{"sent":1}'
has_stored 1

say "a password store with a locked GPG key: nothing asks for its passphrase"
start_pc pass -e PASSLESS_BACKEND_TYPE=pass -e PASSLESS_PASS_STORE_PATH=/data/password-store \
	-e PASSWORD_STORE_DIR=/data/password-store
on pass sh -c '
	umask 077 && mkdir -p "$GNUPGHOME" && cat >/data/pinentry && chmod +x /data/pinentry
	echo pinentry-program /data/pinentry >"$GNUPGHOME/gpg-agent.conf"
	gpg --batch --quiet --pinentry-mode loopback --passphrase secret --quick-gen-key pc@example.invalid default default never
	pass init pc@example.invalid && gpgconf --kill gpg-agent' >/dev/null 2>&1 <<'PINENTRY'
#!/bin/sh
echo OK
while read -r line; do
	case $line in GETPIN*) echo asked >>/data/asked; echo "D secret" ;; esac
	echo OK
done
PINENTRY
asked() { [ "$(on pass sh -c 'cat /data/asked 2>/dev/null | wc -l')" = "$1" ]; }
run_passless pass '["rp-a.test"]'
on pass pc register $site bob >/dev/null
# The user's own use can have unlocked the key.
on pass sh -c 'gpgconf --kill gpg-agent; rm -f /data/asked'
sleep 31 # so long the passkey stays in memory
log_in pass
sleep 5
check "the passkey waits" is pass passkeys '{"waiting":1}'
asked 0
on pass passless sync now
check "sync now asks once and sends it" is pass passkeys '{"sent":1}'
asked 1
on pass pc register $site carol >/dev/null
check "a new one is sent" is pass passkeys '{"sent":2}'
asked 1
has_stored 3

say "the server is away, then Vault"
docker stop -t 1 "$run_id-caddy" >/dev/null
on one pc rename "$id" alice-3 >/dev/null
sleep 5
docker start "$run_id-caddy" >/dev/null
check "the change arrives later" named alice-3
vault_put() { curl -fsS -X PUT -H 'X-Vault-Token: root' -d "${2:-}" "$VAULT_URL/v1/sys/$1" >/dev/null; }
vault_put seal
on one pc rename "$id" alice-4 >/dev/null
sleep 5
vault_put unseal "{\"key\": \"$(docker logs "$run_id-vault" 2>&1 | sed -n 's/^Unseal Key: //p')\"}"
check "also with a sealed Vault" named alice-4

say "a deletion"
agent signin
on one pc delete "$id" >/dev/null
check "the server deletes its copy" has_stored 2
only_others() { local accounts; accounts=$(agent accounts) && [[ $accounts == *bob* && $accounts != *"$1"* ]]; }
check "the agent does not see it any more" only_others alice-4
[[ $(agent signin) == *"Sign-in failed"* ]] || { echo "FAIL: the site did not refuse a deleted passkey" >&2; exit 1; }
# All that the second computer has sent is missing there, so it asks.
on copy passless sync now
is copy missing_at_server 1
on copy sh -c 'yes | passless sync now --confirm'
check "the second computer keeps it, and does not send it again" is copy passkeys '{"gone":1}'
has_stored 2
on copy passless sync resend rp-a.test
check "unless the user wants it" has_stored 3

say "a file that is only missing"
on copy sh -c 'rm /data/fido2/rp-a.test/*'
on copy passless sync now
check "its copy waits for the user" is copy passkeys '{"held":1}'
has_stored 3
told() { [ "$(desktop "$1" "$2")" = "$3" ]; }
check "the user is told once" told copy 'need your confirmation' 1
on copy sh -c 'yes | passless sync now --confirm'
check "who can confirm it" has_stored 2

say "sites off the list"
run_passless pass '["rp-a.test", "rp-b.test"]'
on pass pc register https://rp-b.test bob >/dev/null
check "one more site" is pass passkeys '{"sent":3}'
run_passless pass '["rp-a.test"]'
check "its copy is deleted" is pass passkeys '{"sent":2,"withdrawn":1}'
check "at the server too" has_stored 2
run_passless pass '[]'
check "more than half waits for the user" is pass passkeys '{"held":2,"withdrawn":1}'
has_stored 2
run_passless pass '["rp-a.test"]'

say "the login ends"
id=$(on one pc register $site dave | node -p 'JSON.parse(require("fs").readFileSync(0)).id')
check "a passkey before that" has_stored 3
end_login() { # with a restart, so that the last access token is gone
	node "$here/smoke/kanidm.js" block alice
	run_passless one '["rp-a.test"]'
}
pages_before=$(desktop one '"page"')
end_login
on one pc rename "$id" dave-2 >/dev/null
check "the login page opens" pages one $((pages_before + 1))
check "with one notification" told one 'the login has ended' 1
check "passless status says why" is one stopped.reason '"login_lost"'
on one pc signin $site dave
node "$here/smoke/kanidm.js" unblock alice
use_page one
check "the change is sent after the login" named dave-2
check "the notification goes away" told one '"closed"' 1
end_login
check "the login ends again" is one stopped.reason '"login_lost"'
check "with another notification" told one 'the login has ended' 2
sleep 5
pages one $((pages_before + 1)) || { echo "FAIL: a second page opened within 12 hours" >&2; exit 1; }

say "logout"
node "$here/smoke/kanidm.js" unblock alice
log_in pass
on pass passless sync status
on pass passless sync logout --delete-copies
check "the copies of this computer are deleted" has_stored 1
is pass logged_in false

say "PASS"
