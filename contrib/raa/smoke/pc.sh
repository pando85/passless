# shellcheck shell=bash
# What the tests do on a user's computer, a container of pc.Dockerfile: sourced by contrib/raa/smoke-sync.sh and
# charts/passless-raa/tests/ha-gate.sh. They define `on COMPUTER COMMAND...`, which runs a command there, and USERS as
# kanidm.js prints them.

desktop() { on "$1" sh -c 'cat /run/pc/desktop.log 2>/dev/null' | grep -c "$2" || true; }
# state COMPUTER [FIELD]: of `passless sync status`
state() { on "$1" passless sync status -o json | node -p "const s = JSON.parse(require('fs').readFileSync(0))[0]; JSON.stringify(s${2:+.$2}) || ''"; }
is() { [ "$(state "$1" "$2")" = "$3" ]; }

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

# configure_sync COMPUTER SERVER ISSUER: its config.toml
configure_sync() {
	on "$1" sh -c 'umask 077 && mkdir -p /data/fido2 && cat >/data/config.toml' <<-EOT
		[sync]
		server = "$2"
		sites = []
		issuer = "$3"
		client_id = "passless-sync"
	EOT
}

# run_passless COMPUTER SITES: a new start of its daemon
run_passless() {
	on "$1" sh -c 'pkill -x passless; while pgrep -x passless; do sleep 0.1; done; rm -f /run/pc/uhid.gone' >/dev/null || true
	on "$1" sh -c "sed -i 's/^sites = .*/sites = $2/' ~/config.toml"
	on "$1" sh -c 'LD_PRELOAD=/usr/local/lib/uhid.so passless >>/tmp/log 2>&1 </dev/null &'
	check "passless runs on $1" on "$1" pc list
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
	on "$1" sh -c '{ yes | passless sync login; } >/tmp/login 2>&1 </dev/null &'
	check "the login page opens on $1" pages "$1" $((before + 1))
	use_page "$1"
	check "$1 is logged in" is "$1" logged_in true
	on "$1" cat /tmp/login
}
