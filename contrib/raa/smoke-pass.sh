#!/bin/bash
# End-to-end smoke test of the RAA container with the `pass` backend (README.md, "Your password
# store"): a throwaway GPG key and password store on a git server reached over SSH (a sidecar), two
# RAA containers with their own clones, and the test relying party of smoke.sh.
#
#   1. The entrypoint fails closed: no git URL, a key that cannot decrypt the passkeys, a missing
#      passphrase, an unknown SSH host key.
#   2. "host" (an RAA container standing in for passless on your machine) creates a passkey and
#      signs in; both commit and push.
#   3. "raa" (a fresh container: clones the store) signs in with that passkey through the gateway.
#   4. Both take turns signing in again: each must see the other's counter (the RP rejects a
#      counter that does not grow), and every write must reach the remote.
#   5. "raa" can decrypt the passkeys and nothing else in the store.
#
# Needs docker, node (>= 20) and openssl on the host. Run from anywhere:
#   contrib/raa/smoke-pass.sh
# SMOKE_SKIP_BUILD=1 reuses the images; SMOKE_KEEP=1 keeps containers for inspection.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
image=${RAA_IMAGE:-passless-raa:smoke}
rp_image=${RAA_RP_IMAGE:-passless-raa-smoke-rp:smoke}
git_image=${RAA_GIT_IMAGE:-passless-raa-smoke-git:smoke}
rp_id="rp-a.test"
git_url="ssh://git@git.test/srv/store.git"
run_id=raa-smoke-pass-$$
net=$run_id
rp=$run_id-rp
gitd=$run_id-git
work=$(mktemp -d "${TMPDIR:-/tmp}/raa-smoke-pass.XXXXXX")
containers=("$rp" "$gitd")

say() { printf '\n== %s\n' "$*"; }
die() {
	echo "FAIL: $*" >&2
	exit 1
}

cleanup() {
	local status=$?
	if [ "$status" != 0 ]; then
		for c in "${containers[@]}"; do
			echo "--- container log ($c) ---" >&2
			docker logs "$c" 2>&1 | tail -n 40 >&2 || true
		done
	fi
	if [ "${SMOKE_KEEP:-0}" != 1 ]; then
		docker rm -f -v "${containers[@]}" >/dev/null 2>&1 || true
		docker network rm "$net" >/dev/null 2>&1 || true
		# The fixtures belong to the image's user.
		docker run --rm --user 0 --entrypoint rm -v "$work:/work" "$image" -rf /work/fixtures >/dev/null 2>&1 || true
		rm -rf "$work"
	else
		echo "kept: containers ${containers[*]}, network $net, files $work" >&2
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

say "throwaway GPG key, SSH keys and password store (smoke/pass-fixtures.sh)"
fx=$work/fixtures
mkdir -m 0777 "$fx"
docker run --rm -v "$fx:/work" -v "$here/smoke/pass-fixtures.sh:/fixtures.sh:ro" \
	--entrypoint bash "$image" /fixtures.sh
keys=$fx/keys

say "TLS material for $rp_id (tests/agent-e2e/lib/tls.js)"
tls=$work/tls
mkdir -m 700 "$tls"
tls_json=$(AGENT_E2E_TLS_DIR=$tls node -e '
	const t = require(process.argv[1]).ensureTestTls();
	console.log(JSON.stringify({ spki: t.spki.join(",") }));
' "$repo/tests/agent-e2e/lib/tls.js")
spki=$(node -p 'JSON.parse(process.argv[1]).spki' "$tls_json")

# The configuration of smoke.sh, local backend included: RAA_BACKEND=pass overrides it.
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

say "start the relying party and the git server"
docker network create "$net" >/dev/null
docker run -d --name "$rp" --network "$net" --network-alias "$rp_id" \
	-v "$tls:/tls:ro" -p 127.0.0.1::443 \
	"$rp_image" "$rp_id" /tls/leaf.key /tls/chain.pem >/dev/null
docker run -d --name "$gitd" --network "$net" --network-alias git.test \
	-v "$fx/seed.git:/seed:ro" -v "$keys/host_ed25519:/keys/host_ed25519:ro" \
	-v "$keys/authorized_keys:/keys/authorized_keys:ro" \
	"$git_image" >/dev/null
rp_port=$(docker port "$rp" 443/tcp | head -n1 | sed 's/.*://')
remote_log() { docker exec -u git "$gitd" git -C /srv/store.git log --format='%h %an: %s' --name-status main; }

# The run flags of README.md, with the store's inputs as mounted files at the default secret paths.
raa_run() {
	local name=$1
	shift
	docker run --network "$net" \
		--security-opt seccomp="$here/seccomp.json" --security-opt no-new-privileges --cap-drop ALL \
		--read-only --tmpfs /tmp:size=512m --tmpfs /run/passless:uid=10001,gid=10001,mode=0700 --shm-size 256m \
		-v "$work/config.toml:/etc/passless/config.toml:ro" \
		-v "$keys/deploy:/run/secrets/raa_pass_ssh_key:ro" \
		-v "$keys/gpg-passkeys.asc:/run/secrets/raa_pass_gpg_key:ro" \
		-e RAA_BACKEND=pass -e PASSLESS_SIGNATURE_COUNTER=increment -e RAA_PASS_GIT_URL="$git_url" -e RAA_GATEWAY_ALLOW_PRIVATE="$rp_id" \
		--name "$name" "$@"
}

# A container must fail at start, naming the problem.
expect_refused() {
	local what=$1 expected=$2 out status=0
	shift 2
	out=$(raa_run "$run_id-refused" --rm "$@" "$image" 2>&1) || status=$?
	[ "$status" != 0 ] || die "$what: the container started"
	grep -qF -- "$expected" <<<"$out" || die "$what: no '$expected' in: $out"
	echo "refused ($what): $(grep 'error:' <<<"$out" | head -n1)"
}

say "the entrypoint fails closed"
expect_refused "no git URL" "needs RAA_PASS_GIT_URL" -e RAA_PASS_GIT_URL= \
	-v "$keys/known_hosts:/run/secrets/raa_pass_known_hosts:ro" \
	-v "$keys/gpg-passphrase:/run/secrets/raa_pass_gpg_passphrase:ro"
expect_refused "no known_hosts" "SSH known_hosts (RAA_PASS_KNOWN_HOSTS_FILE)" \
	-v "$keys/gpg-passphrase:/run/secrets/raa_pass_gpg_passphrase:ro"
expect_refused "unknown SSH host key" "cannot clone" \
	-v "$keys/known_hosts-wrong:/run/secrets/raa_pass_known_hosts:ro" \
	-v "$keys/gpg-passphrase:/run/secrets/raa_pass_gpg_passphrase:ro"
expect_refused "another GPG key" "cannot encrypt to and decrypt for the recipients of" \
	-v "$keys/known_hosts:/run/secrets/raa_pass_known_hosts:ro" \
	-v "$keys/gpg-other.asc:/run/secrets/other_gpg_key:ro" -e RAA_PASS_GPG_KEY_FILE=/run/secrets/other_gpg_key
expect_refused "no passphrase" "needs a passphrase" \
	-v "$keys/known_hosts:/run/secrets/raa_pass_known_hosts:ro"

# Start an RAA container (add it to "containers" first); prints its gateway port.
start_raa() {
	local name=$1
	shift
	raa_run "$name" -d -p 127.0.0.1::8080 \
		-v "$keys/known_hosts:/run/secrets/raa_pass_known_hosts:ro" \
		-v "$keys/gpg-passphrase:/run/secrets/raa_pass_gpg_passphrase:ro" \
		"$@" "$image" >/dev/null
	local port
	port=$(docker port "$name" 8080/tcp | head -n1 | sed 's/.*://')
	for _ in $(seq 1 200); do
		[ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ] || die "$name exited"
		if curl -fsS "http://127.0.0.1:$port/readyz" >/dev/null 2>&1 \
			&& docker logs "$name" 2>&1 | grep -q 'Agents-only daemon is running'; then
			docker logs "$name" 2>&1 | grep -E 'raa-entrypoint|WARN|ERROR' | sed "s/^/[$name] /" >&2
			docker exec "$name" raa-gateway token create --id smoke --profile remote >"$work/$name.token"
			echo "$port"
			return
		fi
		sleep 0.1
	done
	die "$name did not become ready"
}

drive() {
	local name=$1 port=$2 steps=$3
	say "$name: $steps"
	RAA_URL="http://127.0.0.1:$port/mcp" RAA_TOKEN="$(cat "$work/$name.token")" \
		RP_ORIGIN="https://$rp_id" RP_ID="$rp_id" RP_CA="$tls/ca.pem" \
		RP_STATE_URL="https://127.0.0.1:$rp_port/api/state" DRIVE_STEPS="$steps" \
		node "$here/smoke/drive.js"
}

# Wait until the remote has the commit count (after the write's commit and push).
await_remote_commits() {
	local count=$1
	for _ in $(seq 1 100); do
		[ "$(docker exec -u git "$gitd" git -C /srv/store.git rev-list --count main)" -ge "$count" ] && return
		sleep 0.1
	done
	remote_log >&2
	die "the remote does not have $count commits"
}

say "host: start (clones the store)"
host=$run_id-host
containers+=("$host")
host_port=$(start_raa "$host" -e RAA_PASS_GIT_USER_NAME=host)
drive "$host" "$host_port" register,signin
await_remote_commits 3

say "raa: start (a fresh clone with the host's passkey)"
raa=$run_id-raa
containers+=("$raa")
raa_port=$(start_raa "$raa" -e RAA_PASS_GIT_USER_NAME=raa)
drive "$raa" "$raa_port" signin
await_remote_commits 4

# The other clone is now behind: each sign-in must pull the counter first (it goes up by one here, not by the clock).
drive "$host" "$host_port" signin
await_remote_commits 5
drive "$raa" "$raa_port" signin
await_remote_commits 6

say "the remote has every write"
remote_log
log=$(docker exec -u git "$gitd" git -C /srv/store.git log --format='%an' main)
[ "$(grep -c '^raa$' <<<"$log")" = 2 ] || die "expected 2 commits by raa on the remote"
[ "$(grep -c '^host$' <<<"$log")" = 3 ] || die "expected 3 commits by host on the remote"
for c in "$host" "$raa"; do
	docker exec "$c" git -C /data/password-store status --short --branch | head -n1 | sed "s/^/[$c] /"
done
[ "$(docker exec "$raa" git -C /data/password-store rev-parse HEAD)" = \
	"$(docker exec -u git "$gitd" git -C /srv/store.git rev-parse main)" ] || die "raa's clone is not the remote's head"

say "raa decrypts the passkeys and nothing else"
docker exec "$raa" sh -c 'for f in /data/password-store/fido2/*/*.gpg; do gpg --batch --quiet --decrypt "$f" >/dev/null || exit 1; done' \
	|| die "raa cannot decrypt a passkey"
echo "ok: the passkey decrypts"
if docker exec "$raa" gpg --batch --quiet --decrypt /data/password-store/email/example.com.gpg >/dev/null 2>&1; then
	die "raa decrypted a password outside fido2/"
fi
echo "ok: email/example.com.gpg (another subkey) does not"
docker exec "$raa" sh -c 'stat -c "%a %n" /data/gnupg /data/ssh /data/ssh/id /data/ssh/known_hosts'
say "PASS"
