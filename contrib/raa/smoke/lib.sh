# shellcheck shell=bash
# Shared by contrib/raa/smoke-oidc.sh and smoke-sync.sh, which set here, repo, run_id, work and rp_image:
# an identity provider, a relying party, and certificates for them.

kanidm_image=docker.io/kanidm/server:1.12.4
vault_image=docker.io/hashicorp/vault:1.15
idp=idp.test:8443
issuer=https://$idp/oauth2/openid/mcp
# shellcheck disable=SC2034 # used by smoke-sync.sh
sync_issuer=https://$idp/oauth2/openid/passless-sync

say() { printf '\n== %s\n' "$*"; }

# start NAME [docker run arguments]: on the test's network, reached as NAME.test.
start() {
	local name=$1
	shift
	docker run -d --name "$run_id-$name" --network "$run_id" --network-alias "$name.test" "$@" >/dev/null
}

port() { docker port "$run_id-$1" "$2/tcp" | head -n1 | sed 's/.*://'; }

# wait_for WHAT COMMAND...: for 30 seconds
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

# make_tls NAME...: a CA and a certificate for these servers in $work/idp, and the relying party's
# (tests/agent-e2e/lib/tls.js) in $work/rp with its key pin in $spki.
make_tls() {
	say "TLS: a CA for $*, and the relying party's"
	mkdir -m 755 "$work/idp" "$work/rp"
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=RAA smoke CA" \
		-keyout "$work/ca.key" -out "$work/idp/ca.pem" 2>/dev/null
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" \
		-keyout "$work/idp/key.pem" -out "$work/idp.csr" 2>/dev/null
	openssl x509 -req -in "$work/idp.csr" -CA "$work/idp/ca.pem" -CAkey "$work/ca.key" -CAcreateserial -days 2 \
		-out "$work/idp/leaf.pem" -extfile <(printf '%s\n' "subjectAltName=$(printf ',DNS:%s' "$@" | cut -c2-)" \
		extendedKeyUsage=serverAuth keyUsage=critical,digitalSignature basicConstraints=critical,CA:FALSE) 2>/dev/null
	cat "$work/idp/leaf.pem" "$work/idp/ca.pem" >"$work/idp/chain.pem"
	spki=$(AGENT_E2E_TLS_DIR=$work/rp node -p "require('$repo/tests/agent-e2e/lib/tls.js').ensureTestTls().spki.join(',')")
	chmod 644 "$work"/idp/* "$work"/rp/*
	chmod 755 "$work" "$work/rp"
}

# start_rp HOST [NAME]
start_rp() {
	docker run -d --name "$run_id-${2:-rp}" --network "$run_id" --network-alias "$1" -v "$work/rp:/tls:ro" \
		"$rp_image" "$1" /tls/leaf.key /tls/chain.pem >/dev/null
}

# Sets USERS, and KANIDM_* for kanidm.js.
start_kanidm() {
	say "Kanidm: four users, a group with the scopes, a public OAuth2 client for agents and one for the sync"
	cat >"$work/kanidm.toml" <<-EOT
		version = "2"
		bindaddress = "0.0.0.0:8443"
		db_path = "/db/kanidm.db"
		tls_chain = "/tls/chain.pem"
		tls_key = "/tls/key.pem"
		domain = "idp.test"
		origin = "https://$idp"
	EOT
	start kanidm --network-alias idp.test --tmpfs /db -p 127.0.0.1::8443 -v "$work/kanidm.toml:/data/server.toml:ro" \
		-v "$work/idp:/tls:ro" "$kanidm_image" /sbin/kanidmd server -c /data/server.toml
	KANIDM_PORT=$(port kanidm 8443)
	export KANIDM_PORT KANIDM_HOST=$idp KANIDM_EXEC="docker exec $run_id-kanidm" KANIDM_CA=$work/idp/ca.pem
	wait_for Kanidm curl -fsS --cacert "$KANIDM_CA" --connect-to "$idp:127.0.0.1:$KANIDM_PORT" "https://$idp/status"
	USERS=$(node "$here/smoke/kanidm.js" setup)
	export USERS
}

sub() { node -p "JSON.parse(process.env.USERS)['$1'].sub"; }
