#!/bin/bash
# End-to-end smoke test of compose.yaml: the RAA container behind Caddy, which serves
# https://raa.localhost with a certificate from its own CA, and the test relying party of smoke.sh
# on the compose network (https://rp-a.test for the container's browser). Through Caddy:
#
#   1. HTTP redirects to HTTPS; /healthz and /readyz answer.
#   2. No token and a wrong token get 401, a foreign Origin gets 403. The gateway audit records an
#      authentication failure with the client's address (from Caddy's X-Forwarded-For, Caddy being
#      the trusted proxy), not Caddy's, and not an X-Forwarded-For the client forged.
#   3. contrib/raa/smoke/drive.js creates a passkey and signs in with a Playwright token.
#   4. A chrome-devtools token: initialize, tools/list, navigate_page and take_snapshot.
#   5. The daemon audit names both tokens (external_principal).
#   6. compose.pass.yaml: the same stack with the `pass` backend, its inputs as compose secrets
#      (smoke/pass-fixtures.sh) and a git server over SSH: a passkey is created and used, and both
#      writes reach the remote.
#
# The client (curl, and drive.js in the relying party's Node image) runs on the host network and
# reaches Caddy through its published port, as a remote client would. Needs docker with compose,
# node (>= 20), curl and openssl on the host. Run from anywhere:
#   contrib/raa/smoke-compose.sh
# SMOKE_SKIP_BUILD=1 reuses the images; SMOKE_KEEP=1 keeps the stacks for inspection;
# SMOKE_BACKENDS="local" skips the pass stage.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
image=${RAA_IMAGE:-passless-raa:smoke}
rp_image=${RAA_RP_IMAGE:-passless-raa-smoke-rp:smoke}
git_image=${RAA_GIT_IMAGE:-passless-raa-smoke-git:smoke}
rp_id="rp-a.test"
domain="raa.localhost"
run_id=raa-smoke-compose-$$
work=$(mktemp -d "${TMPDIR:-/tmp}/raa-smoke-compose.XXXXXX")
PASSLESS_ENCRYPTION_KEY=$(openssl rand -base64 32)
export PASSLESS_ENCRYPTION_KEY
export RAA_IMAGE=$image RAA_DOMAIN=$domain RAA_HTTP_PORT=127.0.0.1: RAA_HTTPS_PORT=127.0.0.1:
projects=()
project=

say() { printf '\n== %s\n' "$*"; }
die() {
	echo "FAIL: $*" >&2
	exit 1
}

# docker compose for the current stage (project and files set by start_stack).
dc() { docker compose -p "$project" --project-directory "$here" "${compose_files[@]}" "$@"; }

cleanup() {
	local status=$?
	local p
	for p in "${projects[@]}"; do
		# compose.yaml alone: the services of the other files are orphans to it, removed too.
		local -a base=(docker compose -p "$p" --project-directory "$here" -f "$here/compose.yaml")
		if [ "$status" != 0 ]; then
			echo "--- logs ($p) ---" >&2
			"${base[@]}" logs --no-color --tail 60 2>&1 | grep -v dbus >&2 || true
			echo "--- gateway audit ($p) ---" >&2
			"${base[@]}" exec -T raa cat /data/gateway-audit.jsonl 2>/dev/null | tail -n 20 >&2 || true
		fi
		if [ "${SMOKE_KEEP:-0}" != 1 ]; then
			"${base[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
		fi
	done
	if [ "${SMOKE_KEEP:-0}" != 1 ]; then
		# The fixtures belong to the image's user.
		docker run --rm --user 0 --entrypoint rm -v "$work:/work" "$image" -rf /work/fixtures >/dev/null 2>&1 || true
		rm -rf "$work"
	else
		echo "kept: projects ${projects[*]}, files $work" >&2
	fi
	exit "$status"
}
trap cleanup EXIT

if [ "${SMOKE_SKIP_BUILD:-0}" != 1 ]; then
	say "build $image, $rp_image and $git_image"
	docker build -q -f "$repo/contrib/raa/Dockerfile" -t "$image" "$repo" >/dev/null
	docker build -q -f "$repo/contrib/raa/smoke/rp.Dockerfile" -t "$rp_image" "$repo" >/dev/null
	docker build -q -t "$git_image" - <"$repo/contrib/raa/smoke/git-ssh.Dockerfile" >/dev/null
fi

say "TLS material for $rp_id (tests/agent-e2e/lib/tls.js)"
tls=$work/tls
mkdir -m 700 "$tls"
tls_json=$(AGENT_E2E_TLS_DIR=$tls node -e '
	const t = require(process.argv[1]).ensureTestTls();
	console.log(JSON.stringify({ spki: t.spki.join(",") }));
' "$repo/tests/agent-e2e/lib/tls.js")
spki=$(node -p 'JSON.parse(process.argv[1]).spki' "$tls_json")
chmod 755 "$tls"
chmod 644 "$tls"/*.pem

# The daemon configuration of smoke.sh: allow the test RP, trust its CA by key pin.
cat >"$work/config.toml" <<EOF
backend_type = "local"
agents_only = true

[local]
path = "/data/fido2"

[agents]
enabled = true
audit_path = "/data/agent-audit"
state_dir = "/data/agent-state"
acknowledge_same_user_registration = ["remote"]

[agents.profiles.remote]
mode = "same-user"
principal_user = "passless"
browser_cdp_expose = "pipe"
max_session_ttl = 600
max_operations = 8
browser_command = ["/usr/local/bin/chromium", "--headless=new", "--ignore-certificate-errors-spki-list=$spki"]

[[agents.profiles.remote.rules]]
rp_id = "$rp_id"
authenticate = "allow"
register = "allow"
EOF
chmod 644 "$work/config.toml"

# The test's additions to compose.yaml: this configuration and the relying party.
cat >"$work/compose.smoke.yaml" <<EOF
services:
  raa:
    environment:
      RAA_GATEWAY_ALLOW_PRIVATE: $rp_id
    volumes:
      - $work/config.toml:/etc/passless/config.toml:ro
  rp:
    image: $rp_image
    command: ["$rp_id", "/tls/leaf.key", "/tls/chain.pem"]
    volumes:
      - $tls:/tls:ro
    ports:
      - 127.0.0.1::443
    networks:
      raa:
        aliases: ["$rp_id"]
EOF

# Start a stack (compose files after the project name) and wait until it serves through Caddy.
# Sets project, compose_files, https_port, rp_port and the CA file of Caddy's certificates.
start_stack() {
	project=$1
	shift
	compose_files=()
	local f
	for f in "$@"; do compose_files+=(-f "$f"); done
	projects+=("$project")
	# A subnet of its own, so that the stack does not collide with a deployment or the other stage.
	local subnet_byte=$((200 + ($$ + ${#projects[@]}) % 50))
	export RAA_SUBNET=172.30.$subnet_byte.0/24 RAA_PROXY_IP=172.30.$subnet_byte.10
	say "$project: start (${*##*/})"
	dc config --quiet
	dc up -d --quiet-pull
	https_port=$(dc port caddy 443 | sed 's/.*://')
	rp_port=$(dc port rp 443 | sed 's/.*://')
	caddy_ca=$work/$project-caddy-root.crt
	for _ in $(seq 1 300); do
		[ "$(docker inspect -f '{{.State.Running}}' "$(dc ps -q raa)")" = true ] || die "the raa container exited"
		if [ ! -s "$caddy_ca" ]; then
			dc cp caddy:/data/caddy/pki/authorities/local/root.crt "$caddy_ca" >/dev/null 2>&1 || true
		fi
		if [ -s "$caddy_ca" ] && curl_raa -fsS "https://$domain:$https_port/readyz" >/dev/null 2>&1 \
			&& dc logs raa 2>&1 | grep -q 'Agents-only daemon is running'; then
			dc logs raa 2>&1 | grep -E 'raa-entrypoint|listening on|WARN|ERROR' | grep -v dbus | head -n 20 || true
			echo "ready: https://$domain:$https_port (Caddy's CA: $caddy_ca)"
			return
		fi
		sleep 0.2
	done
	die "$project did not become ready"
}

# Stop the current stack (unless SMOKE_KEEP=1): the cleanup does it otherwise.
stop_stack() {
	[ "${SMOKE_KEEP:-0}" = 1 ] || dc down -v --remove-orphans >/dev/null 2>&1
}

# curl to Caddy as https://raa.localhost:<port>, trusting Caddy's CA.
curl_raa() { curl --resolve "$domain:$https_port:127.0.0.1" --cacert "$caddy_ca" "$@"; }

token_create() { dc exec -T raa raa-gateway token create --tokens /data/tokens.toml "$@"; }

# drive.js in the relying party's Node image, on the host network like a remote client.
drive() {
	local token=$1 steps=$2
	docker run --rm --network host --add-host "$domain:127.0.0.1" \
		-v "$here/smoke/drive.js:/drive.js:ro" -v "$tls/ca.pem:/rp-ca.pem:ro" -v "$caddy_ca:/caddy-ca.pem:ro" \
		-e NODE_EXTRA_CA_CERTS=/caddy-ca.pem \
		-e RAA_URL="https://$domain:$https_port/mcp" -e RAA_TOKEN="$token" \
		-e RP_ORIGIN="https://$rp_id" -e RP_ID="$rp_id" -e RP_CA=/rp-ca.pem \
		-e RP_STATE_URL="https://127.0.0.1:$rp_port/api/state" -e DRIVE_STEPS="$steps" \
		--entrypoint node "$rp_image" /drive.js
}

audit_last() { dc exec -T raa sh -c "grep '\"event\":\"$1\"' /data/gateway-audit.jsonl | tail -n 1"; }

init_body='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke-compose","version":"0"}}}'

# POST a JSON-RPC message to /mcp; prints the body, the headers go to $work/headers.
mcp_post() {
	local token=$1 session=$2 body=$3
	local -a args=(-sS -D "$work/headers" -H 'content-type: application/json'
		-H 'accept: application/json, text/event-stream' -H 'mcp-protocol-version: 2025-06-18')
	[ -z "$token" ] || args+=(-H "authorization: Bearer $token")
	[ -z "$session" ] || args+=(-H "mcp-session-id: $session")
	curl_raa "${args[@]}" --data "$body" "https://$domain:$https_port/mcp"
}

status_of() { curl_raa -s -o /dev/null -w '%{http_code}' "$@"; }

# --- local backend --------------------------------------------------------------------------

stage_local() {
	start_stack "$run_id-local" "$here/compose.yaml" "$work/compose.smoke.yaml"

	say "HTTP and authentication through Caddy"
	local http_port code
	http_port=$(dc port caddy 80 | sed 's/.*://')
	code=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' --resolve "$domain:$http_port:127.0.0.1" "http://$domain:$http_port/mcp")
	[[ $code == 30[18]\ https://$domain/mcp ]] || die "HTTP: expected a redirect to https://$domain/mcp, got '$code'"
	echo "ok: HTTP redirects to HTTPS ($code)"
	[ "$(status_of "https://$domain:$https_port/healthz")" = 200 ] || die "/healthz through Caddy"
	[ "$(status_of "https://$domain:$https_port/readyz")" = 200 ] || die "/readyz through Caddy"
	echo "ok: /healthz and /readyz through Caddy over HTTPS"
	code=$(status_of -X POST -H 'content-type: application/json' --data "$init_body" "https://$domain:$https_port/mcp")
	[ "$code" = 401 ] || die "no token: expected 401, got $code"
	echo "ok: initialize without a token: 401"
	code=$(status_of -X POST -H 'content-type: application/json' -H 'origin: https://evil.example' \
		-H 'authorization: Bearer not-a-token' --data "$init_body" "https://$domain:$https_port/mcp")
	[ "$code" = 403 ] || die "foreign Origin: expected 403, got $code"
	echo "ok: initialize from Origin https://evil.example: 403"
	code=$(status_of -X POST -H 'content-type: application/json' -H 'x-forwarded-for: 203.0.113.9' \
		-H 'authorization: Bearer not-a-token' --data "$init_body" "https://$domain:$https_port/mcp")
	[ "$code" = 401 ] || die "wrong token: expected 401, got $code"
	echo "ok: initialize with a wrong token (and a forged X-Forwarded-For): 401"

	say "the gateway audit has the client's address"
	local failure client gateway_ip
	failure=$(audit_last auth_failure)
	echo "$failure"
	client=$(node -p 'JSON.parse(process.argv[1]).client' "$failure")
	gateway_ip=$(docker network inspect "${project}_raa" -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}')
	[ "$client" != "$RAA_PROXY_IP" ] || die "the audit names Caddy ($client), not the client: X-Forwarded-For was not believed"
	[ "$client" != 203.0.113.9 ] || die "the audit names the forged X-Forwarded-For address"
	if [ -n "$gateway_ip" ]; then
		[ "$client" = "$gateway_ip" ] || die "the audit names $client, expected the host's address on the network ($gateway_ip)"
	fi
	echo "ok: client $client (the host, as Caddy saw it), not Caddy ($RAA_PROXY_IP) or the forged 203.0.113.9"

	say "Playwright token: create a passkey and sign in (drive.js)"
	local token
	token=$(token_create --id smoke --profile remote)
	drive "$token" register,signin

	say "chrome-devtools token: navigate and snapshot"
	local devtools session out
	devtools=$(token_create --id devtools --profile remote --server chrome-devtools)
	dc exec -T raa raa-gateway token list
	out=$(mcp_post "$devtools" "" "$init_body")
	grep -q '"chrome_devtools"' <<<"$out" || die "initialize: $out"
	session=$(grep -i '^mcp-session-id:' "$work/headers" | awk '{print $2}' | tr -d '\r')
	[ -n "$session" ] || die "initialize returned no session"
	echo "ok: initialize ($(node -p 'const r = JSON.parse(process.argv[1]).result.serverInfo; r.title + " " + r.version' "$out"))"
	mcp_post "$devtools" "$session" '{"jsonrpc":"2.0","method":"notifications/initialized"}' >/dev/null
	out=$(mcp_post "$devtools" "$session" '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}')
	local tools
	tools=$(node -p 'JSON.parse(process.argv[1]).result.tools.map(t => t.name).sort().join(",")' "$out")
	echo "tools/list: $tools"
	[[ ,$tools, == *,navigate_page,* && ,$tools, == *,take_snapshot,* ]] || die "navigate_page or take_snapshot missing"
	[[ ,$tools, != *,evaluate_script,* ]] || die "evaluate_script is listed"
	echo "ok: navigate_page and take_snapshot listed, evaluate_script not"
	out=$(mcp_post "$devtools" "$session" "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"navigate_page\",\"arguments\":{\"pageId\":1,\"url\":\"https://$rp_id/login\"}}}")
	grep -q 'Successfully navigated' <<<"$out" || die "navigate_page: $out"
	out=$(mcp_post "$devtools" "$session" '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"take_snapshot","arguments":{"pageId":1}}}')
	grep -q 'RAA smoke relying party' <<<"$out" || die "take_snapshot: $out"
	echo "ok: navigate_page opened https://$rp_id/login, take_snapshot shows it"
	code=$(status_of -X DELETE -H "authorization: Bearer $devtools" -H "mcp-session-id: $session" "https://$domain:$https_port/mcp")
	[[ $code == 20? ]] || die "DELETE: $code"
	echo "ok: DELETE ends the session ($code)"

	say "audit trail: gateway token to daemon records"
	dc exec -T raa cat /data/gateway-audit.jsonl | grep -E '"session_start"|"refusal"' || true
	# The export prints a JSON envelope with the path of a JSON Lines file, one {sequence, event}
	# per line.
	local export_path daemon_audit id kinds
	export_path=$(dc exec -T raa passless agent-admin --output json audit export --format json)
	export_path=$(node -p 'JSON.parse(process.argv[1]).data.path' "$export_path")
	daemon_audit=$(dc exec -T raa cat "$export_path")
	for id in smoke devtools; do
		kinds=$(node -e '
			const want = process.argv[2];
			const mine = process.argv[1].split("\n").filter(Boolean).map(l => JSON.parse(l).event)
				.filter(e => e.external_principal === want).map(e => e.kind);
			console.log([...new Set(mine)].sort().join(","));
		' "$daemon_audit" "token:$id")
		[[ ,$kinds, == *,principal.launch,* && ,$kinds, == *,principal.exit,* ]] \
			|| die "daemon audit for external_principal token:$id: launch or exit missing (kinds: $kinds)"
		echo "ok: daemon audit records of token:$id carry external_principal token:$id ($kinds)"
	done
	kinds=$(node -e '
		const e = process.argv[1].split("\n").filter(Boolean).map(l => JSON.parse(l).event)
			.filter(e => e.external_principal === "token:smoke" && e.kind === "operation.terminal" && e.result === "success");
		console.log(e.length);
	' "$daemon_audit")
	[ "$kinds" -ge 2 ] || die "expected the successful register and sign-in of token:smoke, found $kinds"
	echo "ok: $kinds successful operations (register, sign-in) attributed to token:smoke"
	dc exec -T raa passless agent-admin audit verify 2>&1 | tail -n 2
	stop_stack
}

# --- pass backend ---------------------------------------------------------------------------

stage_pass() {
	say "pass: throwaway GPG key, SSH keys and password store (smoke/pass-fixtures.sh)"
	local fx=$work/fixtures
	mkdir -m 0777 "$fx"
	docker run --rm -v "$fx:/work" -v "$here/smoke/pass-fixtures.sh:/fixtures.sh:ro" \
		--entrypoint bash "$image" /fixtures.sh >/dev/null
	# The secrets directory of docs/raa/deploy.md: only the owner opens it, the files are readable.
	local secrets=$work/secrets
	mkdir -m 0700 "$secrets"
	cp "$fx/keys/deploy" "$secrets/ssh-key"
	cp "$fx/keys/known_hosts" "$secrets/known_hosts"
	cp "$fx/keys/gpg-passkeys.asc" "$secrets/gpg-key.asc"
	cp "$fx/keys/gpg-passphrase" "$secrets/gpg-passphrase"
	chmod 0444 "$secrets"/*

	# The key has a passphrase (the commented secret of compose.pass.yaml), and the git server.
	cat >"$work/compose.smoke-pass.yaml" <<EOF
services:
  raa:
    secrets:
      - raa_pass_gpg_passphrase
  git:
    image: $git_image
    volumes:
      - $fx/seed.git:/seed:ro
      - $fx/keys/host_ed25519:/keys/host_ed25519:ro
      - $fx/keys/authorized_keys:/keys/authorized_keys:ro
    networks:
      raa:
        aliases: ["git.test"]
secrets:
  raa_pass_gpg_passphrase:
    file: $secrets/gpg-passphrase
EOF
	export RAA_PASS_GIT_URL=ssh://git@git.test/srv/store.git RAA_SECRETS_DIR=$secrets \
		RAA_PASS_GIT_USER_NAME=raa-compose
	export PASSLESS_ENCRYPTION_KEY= # as compose sets it when .env has none
	start_stack "$run_id-pass" "$here/compose.yaml" "$here/compose.pass.yaml" \
		"$work/compose.smoke.yaml" "$work/compose.smoke-pass.yaml"
	dc logs raa 2>&1 | grep -E 'raa-entrypoint' || true

	say "pass: create a passkey and sign in (drive.js)"
	local token
	token=$(token_create --id smoke-pass --profile remote)
	drive "$token" register,signin

	say "pass: both writes reach the remote"
	local count=0
	for _ in $(seq 1 100); do
		count=$(dc exec -T -u git git git -C /srv/store.git log --format=%an main | grep -c '^raa-compose$' || true)
		[ "$count" -ge 2 ] && break
		sleep 0.1
	done
	dc exec -T -u git git git -C /srv/store.git log --format='%h %an: %s' main
	[ "$count" -ge 2 ] || die "expected 2 commits by the container on the remote, found $count"
	echo "ok: $count commits by the container on the remote"
	stop_stack
}

for backend in ${SMOKE_BACKENDS:-local pass}; do
	case $backend in
	local) stage_local ;;
	pass) stage_pass ;;
	*) die "SMOKE_BACKENDS: unknown backend '$backend'" ;;
	esac
done
say "PASS"
