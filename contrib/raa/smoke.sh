#!/bin/bash
# End-to-end smoke test of the RAA container: builds the image, starts it next to a test relying
# party (tests/agent-e2e's RP in a sidecar, reached by the container's browser as https://rp-a.test),
# creates a token, and lets contrib/raa/smoke/drive.js register a passkey and sign in through the
# gateway with allowlisted Playwright MCP tools only. The RP verifies both ceremonies.
#
# Needs docker, node (>= 20) and openssl on the host. Run from anywhere:
#   contrib/raa/smoke.sh
# SMOKE_SKIP_BUILD=1 reuses the images; SMOKE_KEEP=1 keeps containers for inspection.
# SMOKE_CDP_EXPOSE=port runs it with the browser's DevTools port instead of the daemon's CDP relay.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
image=${RAA_IMAGE:-passless-raa:smoke}
rp_image=${RAA_RP_IMAGE:-passless-raa-smoke-rp:smoke}
expose=${SMOKE_CDP_EXPOSE:-pipe}
rp_id="rp-a.test"
run_id=raa-smoke-$$
net=$run_id
raa=$run_id-raa
rp=$run_id-rp
work=$(mktemp -d "${TMPDIR:-/tmp}/raa-smoke.XXXXXX")

say() { printf '\n== %s\n' "$*"; }

cleanup() {
	local status=$?
	if [ "$status" != 0 ]; then
		echo "--- container log ($raa) ---" >&2
		docker logs "$raa" 2>&1 | tail -n 80 >&2 || true
		echo "--- gateway audit ---" >&2
		docker exec "$raa" cat /data/gateway-audit.jsonl 2>/dev/null | tail -n 20 >&2 || true
	fi
	if [ "${SMOKE_KEEP:-0}" != 1 ]; then
		docker rm -f -v "$raa" "$rp" >/dev/null 2>&1 || true
		docker network rm "$net" >/dev/null 2>&1 || true
		rm -rf "$work"
	fi
	exit "$status"
}
trap cleanup EXIT

if [ "${SMOKE_SKIP_BUILD:-0}" != 1 ]; then
	say "build $image"
	start=$(date +%s)
	docker build -q -f "$repo/contrib/raa/Dockerfile" -t "$image" "$repo" >/dev/null
	echo "built in $(($(date +%s) - start)) s"
	say "build $rp_image"
	docker build -q -f "$repo/contrib/raa/smoke/rp.Dockerfile" -t "$rp_image" "$repo" >/dev/null
fi
docker image inspect "$image" --format 'image size: {{.Size}} bytes' | awk '{printf "image size: %.0f MB\n", $3 / 1000000}'

say "TLS material for $rp_id (tests/agent-e2e/lib/tls.js)"
tls=$work/tls
mkdir -m 700 "$tls"
tls_json=$(AGENT_E2E_TLS_DIR=$tls node -e '
	const t = require(process.argv[1]).ensureTestTls();
	console.log(JSON.stringify({ spki: t.spki.join(",") }));
' "$repo/tests/agent-e2e/lib/tls.js")
spki=$(node -p 'JSON.parse(process.argv[1]).spki' "$tls_json")

say "daemon configuration: allow $rp_id (authenticate and register)"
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
browser_cdp_expose = "$expose"
max_session_ttl = 600
max_operations = 8
# The test CA is trusted for this browser only, by key pin.
browser_command = ["/usr/local/bin/chromium", "--headless=new", "--ignore-certificate-errors-spki-list=$spki"]

[[agents.profiles.remote.rules]]
rp_id = "$rp_id"
authenticate = "allow"
register = "allow"
EOF
chmod 644 "$work/config.toml"

say "start the relying party and the RAA container"
docker network create "$net" >/dev/null
docker run -d --name "$rp" --network "$net" --network-alias "$rp_id" \
	-v "$tls:/tls:ro" -p 127.0.0.1::443 \
	"$rp_image" "$rp_id" /tls/leaf.key /tls/chain.pem >/dev/null
start_ms=$(date +%s%3N)
# The run flags of README.md.
docker run -d --name "$raa" --network "$net" \
	--security-opt seccomp="$here/seccomp.json" --security-opt no-new-privileges --cap-drop ALL \
	--read-only --tmpfs /tmp:size=512m --tmpfs /run/passless:uid=10001,gid=10001,mode=0700 --shm-size 256m \
	-p 127.0.0.1::8080 \
	-v "$work/config.toml:/etc/passless/config.toml:ro" \
	-e PASSLESS_ENCRYPTION_KEY="$(openssl rand -base64 32)" -e RAA_GATEWAY_ALLOW_PRIVATE="$rp_id" \
	-e PASSLESS_AUDIT_STDOUT=true -e RAA_GATEWAY_AUDIT_STDOUT=true -e POD_NAME=smoke-pod \
	-e RAA_GATEWAY_METRICS_LISTEN=127.0.0.1:9090 \
	"$image" >/dev/null
gateway_port=$(docker port "$raa" 8080/tcp | head -n1 | sed 's/.*://')
rp_port=$(docker port "$rp" 443/tcp | head -n1 | sed 's/.*://')

for _ in $(seq 1 100); do
	if curl -fsS "http://127.0.0.1:$gateway_port/readyz" >/dev/null 2>&1 \
		&& docker logs "$raa" 2>&1 | grep -q 'Agents-only daemon is running'; then
		break
	fi
	sleep 0.1
done
echo "container ready in $(($(date +%s%3N) - start_ms)) ms"
docker logs "$raa" 2>&1 | grep -E 'Agents-only daemon is running|listening on|WARN|ERROR' || true
if docker exec "$raa" sh -c 'ls /dev/uhid /dev/hidraw* 2>/dev/null'; then
	echo "unexpected: UHID or hidraw device nodes in the container" >&2
	exit 1
fi
echo "no /dev/uhid or /dev/hidraw* in the container"
# shellcheck disable=SC2016 # expanded in the container
docker exec "$raa" sh -c 'test ! -e /run/dbus/system_bus_socket \
	&& echo "no D-Bus: no system bus socket, DBUS_SESSION_BUS_ADDRESS=${DBUS_SESSION_BUS_ADDRESS:-unset}"'

say "create a token"
token=$(docker exec "$raa" raa-gateway token create --id smoke --profile remote)
docker exec "$raa" raa-gateway token list

say "drive the gateway"
RAA_URL="http://127.0.0.1:$gateway_port/mcp" RAA_TOKEN="$token" \
	RP_ORIGIN="https://$rp_id" RP_ID="$rp_id" RP_CA="$tls/ca.pem" \
	RP_STATE_URL="https://127.0.0.1:$rp_port/api/state" \
	node "$here/smoke/drive.js"

# The browser's own endpoints and the container's files stay out of reach (Chromium policy).
say "escape attempts through the gateway (Playwright)"
RAA_URL="http://127.0.0.1:$gateway_port/mcp" RAA_TOKEN="$token" RAA_CONTAINER="$raa" RAA_CDP_EXPOSE="$expose" \
	RP_ORIGIN="https://$rp_id" node "$here/smoke/escape.js"
say "escape attempts through the gateway (chrome-devtools)"
devtools_token=$(docker exec "$raa" raa-gateway token create --id smoke-devtools --profile remote --server chrome-devtools)
RAA_URL="http://127.0.0.1:$gateway_port/mcp" RAA_TOKEN="$devtools_token" RAA_CONTAINER="$raa" RAA_CDP_EXPOSE="$expose" \
	RP_ORIGIN="https://$rp_id" node "$here/smoke/escape.js"

say "audit"
docker exec "$raa" cat /data/gateway-audit.jsonl
docker exec "$raa" passless agent-admin audit verify 2>&1 | tail -n 3 || true

say "metrics"
metrics=$(docker exec "$raa" node -e 'fetch("http://127.0.0.1:9090/metrics").then(r => r.text()).then(t => console.log(t))')
grep -v _bucket <<<"$metrics"
grep -qE '^raa_gateway_session_starts_total\{outcome="ok"\} [1-9]' <<<"$metrics"
grep -qE '^passless_ceremonies_total\{action="authenticate",result="success"\} [1-9]' <<<"$metrics"
grep -qE '^passless_browser_starts_total [1-9]' <<<"$metrics"
if grep -E "smoke|remote|$rp_id" <<<"$metrics"; then
	echo "unexpected: a metric names a token, profile or site" >&2
	exit 1
fi

# Both processes write there, and nothing else does. The last records are out when the
# container stops, within the 10 s that Compose gives it.
say "audit on standard output"
records=$(docker exec "$raa" passless agent-admin --output json audit status | node -p 'JSON.parse(fs.readFileSync(0)).data.entry_count')
docker exec "$raa" cat /data/gateway-audit.jsonl >"$work/gateway-audit.jsonl"
docker stop -t 10 "$raa" >/dev/null
docker logs "$raa" 2>/dev/null >"$work/stdout.log"
if grep -vE '^\{"audit":"(daemon|gateway)","pod":"smoke-pod",' "$work/stdout.log"; then
	echo "unexpected: other lines on standard output" >&2
	exit 1
fi
grep -c '"audit":"gateway"' "$work/stdout.log" | awk -v file="$(wc -l <"$work/gateway-audit.jsonl")" \
	'{ print "gateway lines: " $1 ", in its file before the stop: " file; exit !($1 >= file && file > 0) }'
docker run --rm -i --network none "$image" passless agent-admin --output json audit verify-lines <"$work/stdout.log" \
	| node -e '
		const { chains: [chain], ...report } = JSON.parse(require("fs").readFileSync(0)).data;
		console.log(report, chain);
		process.exit(chain.first_sequence === 1 && chain.ends_with_stop && chain.records > process.argv[1] ? 0 : 1);
	' "$records"
say "PASS"
