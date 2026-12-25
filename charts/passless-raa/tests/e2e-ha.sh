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
# shellcheck source=SCRIPTDIR/lib.sh
source "$(dirname "$0")/lib.sh"

drain_timeout=60
drain_idle=20
selector=app.kubernetes.io/instance=passless-raa,app.kubernetes.io/component=gateway

agent() { kubectl -n agents exec agent -- "$@"; }
upgrade() { helm upgrade passless-raa "$chart" -n "$ns" -f "$work/values.yaml" "$@" >/dev/null; }

# pods [COLUMN]: the pods of the release that are not being stopped, one line for each with its address and its name, or
# only one of them.
pods() {
	k get pods -l "$selector" \
		-o go-template='{{range .items}}{{if not .metadata.deletionTimestamp}}{{.status.podIP}} {{.metadata.name}}{{"\n"}}{{end}}{{end}}' |
		case ${1:-} in address) cut -d " " -f 1 ;; name) cut -d " " -f 2 ;; *) cat ;; esac
}

# draining_pods: those that are being stopped, as pod/NAME.
draining_pods() {
	k get pods -l "$selector" -o jsonpath='{range .items[?(@.metadata.deletionTimestamp)]}pod/{.metadata.name}{"\n"}{end}'
}

# wait_for_old_pods: as in docs/raa/high-availability.md, "Changes in two steps".
wait_for_old_pods() {
	k rollout status deploy/passless-raa --timeout=5m >/dev/null
	draining_pods | xargs -r kubectl -n "$ns" wait --for=delete --timeout=15m
}

# follow POD: its log to $work/POD.log, also after the pod is gone.
follow() { k logs -f "$1" -c raa >"$work/$1.log" 2>&1 & }

# wait_for_line FILE TEXT: until a line has it; prints the line.
wait_for_line() {
	local line
	for _ in $(seq 1 600); do
		if line=$(grep -m 1 "$2" "$1"); then
			echo "$line"
			return
		fi
		sleep 0.1
	done
	echo "no '$2' within 60 s in:" >&2
	cat "$1" >&2
	return 1
}

# expect_in_log POD TEXT
expect_in_log() {
	if ! grep -m 1 -- "$2" "$work/$1.log"; then
		echo "not in the log of $1: $2" >&2
		tail -n 40 "$work/$1.log" >&2
		return 1
	fi
}

# work_during COMMAND...: an agent works through the Service while the command runs.
work_during() {
	local working
	agent rm -f /tmp/done
	agent node /app/drive-ha.js work /tmp/done >"$work/work.log" 2>&1 &
	working=$!
	wait_for_line "$work/work.log" "at work"
	"$@"
	agent touch /tmp/done
	if ! wait "$working"; then
		cat "$work/work.log" >&2
		return 1
	fi
	tail -n +2 "$work/work.log"
}

# forwarded POD: how many requests it sent on to others, with an answer.
forwarded() {
	k exec "$1" -c raa -- node -e 'fetch("http://127.0.0.1:9090/metrics").then(r => r.text()).then(t =>
		console.log(/^raa_gateway_forwards_total\{outcome="answered"\} (\d+)/m.exec(t)[1]))'
}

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
k create secret generic raa-key --from-literal=encryption-key="$(openssl rand -base64 32)" >/dev/null
k create configmap private-ca --from-file="$work/ca.crt" >/dev/null
cat >"$work/values.yaml" <<EOT
image: {repository: "${image%:*}", tag: "${image##*:}", pullPolicy: Never}
encryption: {existingSecret: raa-key}
users: [{name: alice, subject: $(sub alice)}]
rules: [{rpId: $rp, authenticate: allow, register: allow}]
oidc:
  enabled: true
  name: kanidm
  issuer: $issuer
  audiences: [mcp]
  requiredScopes: [mcp_passless]
vault: {enabled: true, address: "https://$vault:8443"}
caBundle: {configMap: private-ca}
audit: {stdout: true}
metrics: {enabled: true}
gateway: {allowPrivate: [$rp]}
# The test certificate is trusted for this browser only, by key pin.
passless:
  browserCommand: [/usr/local/bin/chromium, --headless=new, --ignore-certificate-errors-spki-list=$spki]
resources: {requests: {cpu: 100m, memory: 512Mi}, limits: {memory: 3Gi}}
networkPolicy:
  enabled: true
  from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: agents}}}]
  extraEgress:
    - to: [{podSelector: {matchLabels: {app: rp}}}]
    - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: services}}}]
      ports: [{port: 8443, protocol: TCP}]
EOT
helm install passless-raa "$chart" -n "$ns" -f "$work/values.yaml" --wait --timeout 120s >/dev/null
start_agents drive-ha.js drive-oidc.js
wait_for_service passless-raa agent node -e '
	fetch(process.env.MCP_URL, { signal: AbortSignal.timeout(3000) }).then(() => process.exit(0), () => process.exit(1));'
agent node /app/drive-ha.js register

say "one pod with peers"
# As in docs/raa/high-availability.md, "The certificate of the pods".
peers=passless-raa-peers.$ns.svc
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=raa peers CA" \
	-keyout "$work/peers-ca.key" -out "$work/peers-ca.crt" 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 -subj "/CN=raa peers" \
	-addext "subjectAltName=DNS:$peers" -addext basicConstraints=critical,CA:FALSE \
	-CA "$work/peers-ca.crt" -CAkey "$work/peers-ca.key" -keyout "$work/peers.key" -out "$work/peers.crt" 2>/dev/null
k create secret generic raa-peers --from-file=tls.crt="$work/peers.crt" --from-file=tls.key="$work/peers.key" \
	--from-file=ca.crt="$work/peers-ca.crt" >/dev/null
k create secret generic raa-handles --from-literal=handle-key="$(openssl rand -base64 32)" \
	--from-literal=handle-key-2="$(openssl rand -base64 32)" >/dev/null
cat >>"$work/values.yaml" <<EOT
persistence: {enabled: false}
peers:
  enabled: true
  tls: {existingSecret: raa-peers}
  handleKey: {existingSecret: raa-handles}
  drainTimeout: $drain_timeout
  drainIdle: $drain_idle
EOT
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
wait_for_line "$work/$lost.log" "daemon.stop" | cut -c1-200
[ "$took" -lt $((drain_timeout + 45)) ]

say "the daemon dies while its pod drains"
k rollout status deploy/passless-raa --timeout=2m >/dev/null
lose_a_pod crash
wait_for_line "$work/drive.log" "^kill it now" >/dev/null
# shellcheck disable=SC2016 # expanded in the pod
k exec "$lost" -c raa -- sh -c '
	for process in /proc/[0-9]*; do
		if tr "\0" " " <"$process/cmdline" | grep -q "^passless --agents-only"; then kill -9 "${process#/proc/}"; fi
	done'
until_lost
expect_in_log "$lost" "the daemon exited; stopping the gateway at once"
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

say "PASS in $SECONDS s"
