#!/bin/bash
# End-to-end test of the chart with pods that work together (`peers`), in a throwaway kind cluster: an agent goes on
# in the same browser while the pods are replaced. Users of Kanidm, their passkeys in Vault, a real browser and daemon.
#
#   agent --> Service or one pod --> raa-gateway --port 8443--> raa-gateway of the pod that has the session
#
# 1. One pod without peers, then with them.
# 2. A change of the key for the session IDs, in its two steps: one pod in the first, two in the second. The agent
#    works through the Service meanwhile, also through pods that have just become ready, and no call fails. That a pod
#    waits for the others before is for the gateway's own tests: here the network policy may never be late.
# 3. SIGTERM to the pod that has the session, which is used through the other one: the agent notices nothing until the
#    time to drain is over. Then it gets a new session, and signs in again.
# 4. The daemon dies during such a drain: the pod ends at once.
# 5. Back to one pod without peers, without waiting for the drain.
#
# Needs docker, kind, kubectl, helm, node (>= 20) and openssl, and the images of lib.sh.
#   charts/passless-raa/tests/e2e-ha.sh
# shellcheck source=SCRIPTDIR/ha.sh
source "$(dirname "$0")/ha.sh"

# lose_a_pod STEP ARGUMENT...: runs a step of drive-ha.js, and stops the pod that has its session. Sets `lost`, that pod,
# `driving`, the step's process, and `stopped_at`.
lose_a_pod() {
	local addresses address
	mapfile -t addresses < <(pods address)
	agent node /app/drive-ha.js "$@" "${addresses[@]}" >"$work/drive.log" 2>&1 &
	driving=$!
	address=$(wait_for_line "$work/drive.log" "^owner ")
	lost=$(pods | awk -v ip="${address#owner }" '$1 == ip {print $2}')
	follow "$lost"
	stopped_at=$SECONDS
	k delete pod "$lost" --wait=false >/dev/null
}

# until_lost: the step ends well, and the pod is gone. Prints how long the pod took.
until_lost() {
	local result=0
	wait "$driving" || result=$?
	cat "$work/drive.log"
	[ "$result" = 0 ]
	k wait --for=delete "pod/$lost" --timeout=60s >/dev/null
	took=$((SECONDS - stopped_at))
	echo "$lost was gone after $took s at most"
}

say "cluster and images"
create_cluster
create_namespace agents

say "relying party https://$rp"
start_relying_party

say "Kanidm and Vault"
start_services

say "one pod without peers, and with a volume"
base_values alice
helm install passless-raa "$chart" -n "$ns" -f "$work/values.yaml" --wait --timeout 120s >/dev/null
start_agents drive-ha.js drive-oidc.js
wait_for_raa
agent node /app/drive-ha.js register

say "one pod with peers"
peer_values
upgrade
wait_for_old_pods
first=$(pods name)
echo "$first"

say "the first step of a new key for the session IDs, during use: one pod is replaced by another"
first_step() {
	upgrade --set peers.handleKey.previousKey=handle-key-2
	k rollout status deploy/passless-raa --timeout=2m >/dev/null
	second=$(pods name)
	[ "$second" != "$first" ]
	# The old pod has the session, and only the new one gets requests now.
	local deadline=$((SECONDS + 40)) requests=0
	until [ "$requests" -gt 10 ]; do
		[ $SECONDS -lt $deadline ]
		sleep 1
		requests=$(forwarded "$second")
	done
	echo "requests that the new pod sent on: $requests"
}
work_during first_step
wait_for_old_pods
[ "$(k get pods -l "$selector" -o name)" = "pod/$second" ]

say "a second pod, without replacing the first"
upgrade --set peers.handleKey.previousKey=handle-key-2 --set replicaCount=2
k rollout status deploy/passless-raa --timeout=2m >/dev/null
grep -qx "$second" <<<"$(pods name)"
[ "$(pods | wc -l)" = 2 ]

say "the second step, during use: both pods are replaced"
second_step() {
	upgrade --set replicaCount=2 --set peers.handleKey.key=handle-key-2 --set peers.handleKey.previousKey=handle-key
	k rollout status deploy/passless-raa --timeout=2m >/dev/null
	sleep 5
}
work_during second_step
wait_for_old_pods
[ "$(k get pods -l "$selector" -o name | wc -l)" = 2 ]
pods

say "only the pods reach each other's port"
address=$(pods address | sed -n 1p)
# shellcheck disable=SC2016 # JavaScript
connect='
	const [host, port] = process.argv.slice(1);
	const socket = require("net").connect({ host, port, timeout: 3000 });
	const end = result => { console.log(result); process.exit(0); };
	socket.on("connect", () => end("connected")).on("error", err => end(err.code)).on("timeout", () => end("timeout"));'
from_agents=$(agent node -e "$connect" "$address" 8443)
control=$(agent node -e "$connect" "$address" 8080)
from_pod=$(k exec "$(pods name | sed -n 2p)" -c raa -- node -e "$connect" "$address" 8443)
echo "agents: $from_agents (port 8080: $control), the other pod: $from_pod"
[[ $from_agents == timeout || $from_agents == ECONNREFUSED ]]
[ "$control $from_pod" = "connected connected" ]

say "SIGTERM to the pod that has the session, used through the other one"
lose_a_pod drain "$drain_timeout" "$drain_idle"
until_lost
expect_in_log "$lost" "draining: 3 sessions may go on for up to $drain_timeout s"
expect_in_log "$lost" '"outcome":"drained"'
expect_in_log "$lost" "the time to drain is over: ending 2 sessions"
expect_in_log "$lost" '"outcome":"gateway_shutdown"'
[ "$took" -ge "$drain_timeout" ]
# The pod was not killed: the daemon had the time to write the end of its audit.
wait_for_line "$work/$lost.log" 'daemon\.stop' | cut -c1-200
[ "$took" -lt $((drain_timeout + 45)) ]

say "the daemon dies while its pod drains"
k rollout status deploy/passless-raa --timeout=2m >/dev/null
lose_a_pod crash
wait_for_line "$work/drive.log" "^kill it now" >/dev/null
# shellcheck disable=SC2016 # expanded in the pod
stop_container "$lost" '
	for process in /proc/[0-9]*; do
		if tr "\0" " " <"$process/cmdline" | grep -q "^passless --agents-only"; then kill -9 "${process#/proc/}"; fi
	done'
until_lost
expect_in_log "$lost" "the daemon exited; stopping the gateway at once"
# It was killed: a daemon that ends in order writes that in its audit, as above.
[ "$(grep -c 'daemon\.stop' "$work/$lost.log")" = 0 ]
[ "$took" -lt $((drain_timeout - 10)) ]

say "back to one pod without peers"
k rollout status deploy/passless-raa --timeout=2m >/dev/null
address=$(agent node /app/drive-ha.js leave)
left=$(pods | awk -v ip="${address#owner }" '$1 == ip {print $2}')
follow "$left"
upgrade --set replicaCount=1 --set peers.enabled=false --set persistence.enabled=true
sleep 3
# As in docs/raa/high-availability.md: the new pod waits for the old ones, one of which drains now.
stopped_at=$SECONDS
# The other pod may be gone by itself in between.
draining_pods | xargs -r -I{} kubectl -n "$ns" exec {} -c raa -- sh -c 'kill -INT 1' || true
draining_pods | xargs -r kubectl -n "$ns" wait --for=delete --timeout=60s
echo "gone after $((SECONDS - stopped_at)) s"
wait_for_line "$work/$left.log" "not draining any longer: ending 1 sessions"
[ $((SECONDS - stopped_at)) -lt $((drain_idle - 5)) ]
k rollout status deploy/passless-raa --timeout=2m >/dev/null
[ "$(k get pods -l "$selector" -o name | wc -l)" = 1 ]
k get deploy passless-raa -o jsonpath='{.spec.strategy.type}{"\n"}'

say "the same signal to a pod that Kubernetes is not stopping only starts its container again"
left=$(pods name)
stop_container "$left" 'kill -INT 1'
k wait --for=jsonpath='{.status.containerStatuses[0].restartCount}'=1 "pod/$left" --timeout=60s >/dev/null
k wait --for=condition=Ready "pod/$left" --timeout=60s >/dev/null
[ "$(pods name)" = "$left" ]

say "PASS in $SECONDS s"
