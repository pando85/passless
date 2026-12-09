#!/bin/bash
# RAA container entrypoint (run by tini): the agents-only daemon and the gateway. SIGTERM/SIGINT
# stop both; if either exits, the other is stopped and the container exits.
#
# Any arguments are run instead (e.g. `docker run ... passless-raa passless config check`).
set -euo pipefail

if [ $# -gt 0 ]; then
	exec "$@"
fi

umask 077
mkdir -p /data/fido2 /data/agent-audit /data/agent-state

passless --agents-only &
daemon=$!

raa-gateway serve --passless /usr/local/bin/passless &
gateway=$!

stopping=0
stop() {
	stopping=1
	kill -TERM "$gateway" 2>/dev/null || true
}
trap stop TERM INT

status=0
wait -n "$daemon" "$gateway" || status=$?
if [ "$stopping" = 0 ]; then
	echo "raa-entrypoint: a service exited (status $status); stopping the container" >&2
	[ "$status" = 0 ] && status=1
	stop
else
	status=0
fi
# The gateway first, so its sessions end before the daemon goes.
wait "$gateway" 2>/dev/null || true
kill -TERM "$daemon" 2>/dev/null || true
wait "$daemon" 2>/dev/null || true
exit "$status"
