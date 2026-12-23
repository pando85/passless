#!/bin/bash
# Smoke test of the page renderer of compose.firecrawl.yaml: a session's cookies go to the host of the
# page only, not to its sibling hosts nor over plain HTTP. Starts that one service, with the command and
# the image of the overlay, and checks it again after a restart.
#
# Needs docker with compose, and openssl. Run from anywhere:
#   contrib/raa/smoke-firecrawl.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
project=raa-smoke-firecrawl-$$
work=$(mktemp -d "${TMPDIR:-/tmp}/raa-smoke-firecrawl.XXXXXX")
# The pages are on a private network.
export FIRECRAWL_ALLOW_PRIVATE=true
export PASSLESS_ENCRYPTION_KEY=unused RAA_DOMAIN=raa.localhost

dc() {
	docker compose -p "$project" --project-directory "$here" \
		-f "$here/compose.yaml" -f "$here/compose.firecrawl.yaml" "$@"
}

cleanup() {
	local status=$?
	[ "$status" = 0 ] || dc logs --no-color --tail 60 firecrawl-playwright >&2 || true
	dc down -v --remove-orphans >/dev/null 2>&1 || true
	rm -rf "$work"
	exit "$status"
}
trap cleanup EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj "/CN=smoke.test" \
	-keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
chmod 755 "$work"
chmod 644 "$work"/*.pem

dc up -d --no-deps --quiet-pull firecrawl-playwright
container=$(dc ps -q firecrawl-playwright)
image=$(docker inspect -f '{{.Config.Image}}' "$container")

check() {
	docker run --rm --init --entrypoint node \
		--network "${project}_firecrawl-egress" \
		--network-alias app.smoke.test --network-alias cdn.smoke.test \
		-v "$work:/tls:ro" -v "$here/smoke/firecrawl-cookies.js:/smoke/firecrawl-cookies.js:ro" \
		"$image" /smoke/firecrawl-cookies.js /tls/key.pem /tls/cert.pem
}

check
dc restart firecrawl-playwright
check

docker logs "$container" >"$work/log" 2>&1
if grep -q 'sid=session' "$work/log"; then
	echo "FAIL: the renderer logged a session cookie" >&2
	exit 1
fi
echo "PASS"
