# shellcheck shell=bash
# What the tests of pods that work together (`peers`) share: sourced by e2e-ha.sh and ha-gate.sh.
# shellcheck source=SCRIPTDIR/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# Seconds, as in the chart. The tests may set others before peer_values.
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

# follow_all: the log of every pod of the release to $work/pods/POD, also after the pod is gone, for a test that fails.
follow_all() {
	mkdir "$work/pods"
	while sleep 1; do
		for pod in $(k get pods -l "$selector" -o name 2>/dev/null); do
			pod=${pod#pod/}
			if [ ! -s "$work/pods/$pod" ]; then k logs -f "$pod" -c raa >"$work/pods/$pod" 2>/dev/null & fi
		done
	done &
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

# stop_container POD COMMAND: runs a shell command in the container that makes it stop. If it stops before the shell has
# ended, the shell is killed with it (137). What follows has to show that the command did its work.
stop_container() {
	local result=0
	k exec "$1" -c raa -- sh -c "$2" || result=$?
	[ "$result" = 0 ] || [ "$result" = 137 ]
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

# base_values USER...: $work/values.yaml for one pod with a volume, and the Secrets that it names.
base_values() {
	local user list=
	for user in "$@"; do list+="{name: $user, subject: $(sub "$user")}, "; done
	k create secret generic raa-key --from-literal=encryption-key="$(openssl rand -base64 32)" >/dev/null
	k create configmap private-ca --from-file="$work/ca.crt" >/dev/null
	cat >"$work/values.yaml" <<EOT
image: {repository: "${image%:*}", tag: "${image##*:}", pullPolicy: Never}
encryption: {existingSecret: raa-key}
users: [${list%, }]
rules: [{rpId: $rp, authenticate: allow, register: allow}]
oidc:
  enabled: true
  name: kanidm
  issuer: $issuer
  audiences: [mcp]
  requiredScopes: [mcp_passless]
vault: {enabled: true, address: "https://$vault:8443", sync: {authMount: jwt-sync}}
sync: {enabled: true, issuer: $sync_issuer, audiences: [passless-sync]}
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
}

# peer_certificate: a new CA and a certificate for the pods, as in docs/raa/high-availability.md, "From one pod to several".
peer_certificate() {
	peers=passless-raa-peers.$ns.svc
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=raa peers CA" \
		-keyout "$work/peers-ca.key" -out "$work/peers-ca.crt" 2>/dev/null
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 -subj "/CN=raa peers" \
		-addext "subjectAltName=DNS:$peers" -addext basicConstraints=critical,CA:FALSE \
		-CA "$work/peers-ca.crt" -CAkey "$work/peers-ca.key" -keyout "$work/peers.key" -out "$work/peers.crt" 2>/dev/null
}

# peer_values: adds `peers` to these, and the Secrets for it: raa-peers, and raa-handles with two keys.
peer_values() {
	peer_certificate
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
}

# wait_for_raa: until the agents reach a pod through the Service.
wait_for_raa() {
	wait_for_service passless-raa agent node -e '
		fetch(process.env.MCP_URL, { signal: AbortSignal.timeout(3000) }).then(() => process.exit(0), () => process.exit(1));'
}
