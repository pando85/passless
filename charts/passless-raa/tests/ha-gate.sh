#!/bin/bash
# The gate for releases with several pods (docs/plans/raa-v2.md, "Release gate"): agents with real browsers work while
# nodes, pods, Vault, the identity provider and the network fail, and while keys and versions change. Every part makes
# its own kind cluster, with a control plane for Kanidm, Vault, the website and the agents, and workers for the RAA pods.
#
#   charts/passless-raa/tests/ha-gate.sh [PART...]     all of them if none is named
#
# Lines that begin with TIME are what docs/raa/high-availability.md says about how long things take.
# Part `sync` also needs the image RAA_PC_IMAGE, of contrib/raa/smoke/pc.Dockerfile.
# Needs jq besides what e2e-ha.sh needs, and 6 GB of memory. RAA_RELEASE is the version that part `release` starts from.
# Part `builds` goes from RAA_IMAGE to RAA_NEXT_IMAGE, by default the same one: RELEASE.md says what to compare. A released
# image starts with the chart of its release.
# shellcheck disable=SC2329 # the parts and what they do meanwhile are called by a name in a variable
# shellcheck source=SCRIPTDIR/ha.sh
source "$(dirname "$0")/ha.sh"
# shellcheck source=SCRIPTDIR/../../../contrib/raa/smoke/pc.sh
source "$smoke/pc.sh"

parts=(sharing sync revisions proxy dns owner bystander builds release network outages keys space)
if [ $# != 1 ]; then
	[ $# != 0 ] || set -- "${parts[@]}"
	for part in "$@"; do "$0" "$part"; done
	exit
fi
part=$1
next_image=${RAA_NEXT_IMAGE:-$image}
release=${RAA_RELEASE:-0.35.1}
users_listed=(alice bob carol)
# The agents use the Service, or the address in `through`.
through=
gate() { agent env ${through:+MCP_URL="$through"} node /app/drive-ha-gate.js "$@"; }

# cluster WORKERS: only RAA pods run on the workers.
cluster() {
	local worker
	kind_config=$work/kind.yaml
	{
		printf 'kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\nnodes:\n  - role: control-plane\n'
		for ((worker = 0; worker < $1; worker++)); do echo '  - role: worker'; done
	} >"$kind_config"
	say "cluster with $1 workers, Kanidm, Vault and the website"
	create_cluster
	kubectl taint nodes -l node-role.kubernetes.io/control-plane node-role.kubernetes.io/control-plane- >/dev/null
	kubectl label nodes -l '!node-role.kubernetes.io/control-plane' only=raa >/dev/null
	kubectl taint nodes -l only=raa only=raa:NoSchedule >/dev/null
	create_namespace agents
	start_relying_party
	start_services
	base_values "${users_listed[@]}"
	cat >>"$work/values.yaml" <<EOT
nodeSelector: {only: raa}
tolerations: [{key: only, value: raa, effect: NoSchedule}]
EOT
	start_agents drive-ha-gate.js drive-ha.js drive-oidc.js stateless.js login.js sync-front.js \
		../../../tests/agent-e2e/lib/sync.js
	follow_all
}

# start REPLICAS [ARGUMENT...]: the release with peers, and a passkey for every user.
start() {
	local replicas=$1
	shift
	peer_values
	echo "replicaCount: $replicas" >>"$work/values.yaml"
	say "$replicas pods"
	helm install passless-raa "$chart" -n "$ns" -f "$work/values.yaml" --wait --timeout 180s "$@" >/dev/null
	wait_for_raa
	k get pods -l "$selector" -o wide | awk '{print $1, $6, $7}'
	gate register "${users_listed[@]}"
}

rolled_out() { k rollout status deploy/passless-raa --timeout=5m >/dev/null; }
# until_true SECONDS COMMAND...: tries again until the command succeeds.
until_true() {
	local deadline=$((SECONDS + $1))
	shift
	until "$@"; do
		if [ $SECONDS -ge $deadline ]; then
			echo "not in time: $*" >&2
			return 1
		fi
		sleep 0.5
	done
}
time_since() { echo "TIME $1: $((SECONDS - $2)) s"; }

# gate_while COMMAND STEP ARGUMENT...: runs a step of drive-ha-gate.js, and the command when that says "break it now".
gate_while() {
	local command=$1 step
	shift
	agent rm -f /tmp/broken /tmp/mended
	: >"$work/step.log"
	gate "$@" >"$work/step.log" 2>&1 &
	step=$!
	wait_for_line "$work/step.log" "^break it now" >/dev/null
	"$command"
	wait "$step"
	grep -v '^break it now' "$work/step.log"
}

# at_work STEP ARGUMENT...: starts a step that works until /tmp/done exists. Sets `working`, its process.
at_work() {
	local step=$1
	shift
	agent rm -f /tmp/done
	: >"$work/step.log"
	gate "$step" /tmp/done "$@" >"$work/step.log" 2>&1 &
	working=$!
	wait_for_line "$work/step.log" "at work"
}

# during COMMAND STEP ARGUMENT...: such a step while the command runs.
during() {
	local command=$1
	shift
	at_work "$@"
	"$command"
	agent touch /tmp/done
	wait "$working"
	tail -n +2 "$work/step.log"
}

# pod_on ADDRESS, node_of POD
pod_on() { pods | awk -v ip="$1" '$1 == ip {print $2}'; }
node_of() { k get pod "$1" -o jsonpath='{.spec.nodeName}'; }

# cut_off NODE, reconnect NODE: the node runs on, but nothing reaches it any more, and it gets no answer from others:
# the worst way to lose one.
on_network() {
	local node=$1 action=$2 rule
	for rule in "INPUT -i" "OUTPUT -o" "FORWARD -i" "FORWARD -o"; do
		# shellcheck disable=SC2086 # two words
		docker exec "$node" iptables $action $rule eth0 -j DROP
	done
}
cut_off() { on_network "$1" -I; }
reconnect() { on_network "$1" -D; }

lost_address() { sed -n 's/^owner //p' "$work/step.log"; }

# until_replaced SINCE: until as many pods as before are ready.
until_replaced() {
	three_available() { [ "$(k get deploy passless-raa -o jsonpath='{.status.availableReplicas}')" = 3 ]; }
	until_true 600 three_available
	time_since "a pod in place of the lost one is ready" "$1"
}

# lose_node: finds the node of the pod that the step names, and breaks it with `how`. Watches it in the background.
lose_node() {
	local pod
	pod=$(pod_on "$(lost_address)")
	lost_node=$(node_of "$pod")
	echo "$pod on $lost_node"
	"$how" "$lost_node" >/dev/null
	lost_at=$SECONDS
	agent touch /tmp/broken
	kubectl wait --for=condition=Ready=Unknown "node/$lost_node" --timeout=180s >/dev/null
	time_since "Kubernetes takes the node for lost" "$lost_at"
}

# Two pods. One passkey is used in both at once, a new one is seen by the other pod, and what must be refused is.
part_sharing() {
	cluster 2
	start 2 --set gateway.maxSessions=1
	say "one passkey in two pods at once, and a new one"
	mapfile -t addresses < <(pods address)
	gate counters "${addresses[@]}"
	say "a passkey from alice's own passless, sent to one pod and deleted at the other"
	gate sync "${addresses[@]}"
	say "what a pod refuses that does not have the session"
	gate refused "${addresses[@]}"
	say "what a pod refuses on the port of the others"
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=other \
		-addext "subjectAltName=DNS:$peers" -keyout "$work/other.key" -out "$work/other.crt" 2>/dev/null
	jq -n --rawfile cert "$work/other.crt" --rawfile key "$work/other.key" '{$cert, $key}' |
		k exec -i "$(pod_on "${addresses[0]}")" -c raa -- \
			node -e "$(cat "$chart/tests/peer-refused.js")" "${addresses[1]}" "$peers"
}

# The real passless of a user sends to two pods through a proxy that picks the pod and breaks connections. What is sent to
# one pod is deleted at the other; an answer gets lost; a sending arrives after its deletion; and all pods are replaced.
pc_image=${RAA_PC_IMAGE:-passless-raa-smoke-pc:smoke}
front=front.agents.svc.cluster.local
on() { kubectl -n agents exec -i "$1" -- "${@:2}"; }
front() { on front node /app/sync-front.js "$@"; }
# front_saw REGEX: within 30 seconds, a request of the user's passless; prints it.
front_saw() {
	front_has() { kubectl -n agents logs front | grep -E "$1"; }
	until_true 30 front_has "$1"
}
new_passkey() { on pc pc register "https://$rp" "$1" | jq -r .id; }

start_pc() {
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=front \
		-addext "subjectAltName=DNS:$front" -addext basicConstraints=critical,CA:FALSE -addext extendedKeyUsage=serverAuth \
		-CA "$work/ca.crt" -CAkey "$work/ca.key" -keyout "$work/front.key" -out "$work/front.crt" 2>/dev/null
	kubectl -n agents create secret tls front --cert "$work/front.crt" --key "$work/front.key" >/dev/null
	kubectl -n agents apply -f - >/dev/null <<EOT
apiVersion: v1
kind: Pod
metadata: {name: front, labels: {app: front}}
spec:
  containers:
    - name: front
      image: $rp_image
      command: [node, /app/sync-front.js]
      resources: {requests: {cpu: 10m, memory: 64Mi}, limits: {memory: 256Mi}}
      volumeMounts: [{name: app, mountPath: /app}, {name: tls, mountPath: /tls}]
      readinessProbe: {tcpSocket: {port: 8443}, periodSeconds: 1}
  terminationGracePeriodSeconds: 0
  volumes: [{name: app, configMap: {name: agent}}, {name: tls, secret: {secretName: front}}]
---
apiVersion: v1
kind: Service
metadata: {name: front}
spec: {selector: {app: front}, ports: [{port: 443, targetPort: 8443}]}
---
apiVersion: v1
kind: Pod
metadata: {name: pc}
spec:
  containers:
    - name: pc
      image: $pc_image
      imagePullPolicy: Never
      env:
        - {name: SSL_CERT_FILE, value: /app/ca.crt}
        - {name: PASSLESS_CONFIG, value: /data/config.toml}
        - {name: PASSLESS_BACKEND_TYPE, value: local}
        - {name: PASSLESS_LOCAL_PATH, value: /data/fido2}
      resources: {requests: {cpu: 10m, memory: 128Mi}, limits: {memory: 1Gi}}
      volumeMounts: [{name: app, mountPath: /app}, {name: app, mountPath: /login.js, subPath: login.js}]
  terminationGracePeriodSeconds: 0
  volumes: [{name: app, configMap: {name: agent}}]
EOT
	kubectl -n agents wait --for=condition=Ready pod/front pod/pc --timeout=60s >/dev/null
	kubectl -n agents logs -f front >"$work/step-front.log" 2>&1 &
	configure_sync pc "https://$front" "$sync_issuer"
	export USERS=$users
}

part_sync() {
	local one two id begun account="alice at home"
	drain_timeout=20
	cluster 2
	kind load docker-image --name "$cluster" "$pc_image" >>"$work/step-kind.log" 2>&1
	start 2 --set gateway.maxSessions=1
	mapfile -t addresses < <(pods address)
	one=${addresses[0]} two=${addresses[1]}
	start_pc
	front to "$one"
	run_passless pc "[\"$rp\"]"
	log_in pc

	say "sent to one pod, deleted at the other"
	agent rm -f /tmp/broken /tmp/mended
	gate follows "$account" "$one" "$two" >"$work/step.log" 2>&1 &
	working=$!
	wait_for_line "$work/step.log" "^send it now" >/dev/null
	id=$(new_passkey "$account")
	front_saw "^PUT .*/$id $one 200$"
	agent touch /tmp/broken
	until_true 160 grep -q "^delete it now" "$work/step.log"
	front to "$two"
	on pc pc delete "$id" >/dev/null
	front_saw "^DELETE .*/$id $two 200$"
	agent touch /tmp/mended
	wait "$working"
	grep -v "it now" "$work/step.log"

	say "the answer gets lost, and the next try goes to the other pod"
	front lose "$one"
	id=$(new_passkey "$account 2")
	front_saw "^PUT .*/$id $one 200 lost$"
	front_saw "^PUT .*/$id $two 200$"
	check "it is sent" is pc passkeys '{"sent":1}'
	gate sent "$id" "$one" "$two"
	gate use "$account 2" "$one" "$two"
	kept=$id

	say "a sending arrives at one pod after it was deleted at the other"
	front hold
	id=$(new_passkey "$account 3")
	front_saw "^PUT .*/$id - - held$"
	on pc pc delete "$id" >/dev/null
	front_saw "^DELETE .*/$id $two 200$"
	begun=$SECONDS
	gate sent "$kept" "$one" "$two"
	front release "$one"
	front_saw "^PUT .*/$id $one 200 late$"
	gate sent "$kept,$id" "$one" "$two"
	deleted_again() { [ "$(kubectl -n agents logs front | grep -c "^DELETE .*/$id $two 200$")" = 2 ]; }
	until_true 120 deleted_again
	time_since "it is deleted once more" "$begun"
	gate sent "$kept" "$one" "$two"
	check "passless has the other one" is pc passkeys '{"sent":1}'

	say "all pods are replaced while the user changes passkeys"
	front to "passless-raa.$ns.svc.cluster.local"
	upgrade --set gateway.maxSessions=1 --set podAnnotations.again=yes
	rolled_out &
	working=$!
	local round=0
	while kill -0 "$working" 2>/dev/null; do
		round=$((round + 1))
		on pc pc rename "$kept" "$account $((round + 3))" >/dev/null
		sleep 3
	done
	wait "$working"
	id=$(new_passkey "$account new")
	on pc pc delete "$kept" >/dev/null
	check "$round new names, a new passkey and a deletion" is pc passkeys '{"sent":1}'
	wait_for_old_pods
	mapfile -t addresses < <(pods address)
	gate sent "$id" "${addresses[@]}"
	gate use "$account new" "${addresses[@]}"
	say "what passless asked"
	cut -d " " -f 1,4- "$work/step-front.log" | sort | uniq -c
}

# Clients of the older MCP revisions, which have a session, and of 2026-07-28, which have none, at the same time.
part_revisions() {
	both_kinds_start
	say "what belongs to whom, through the pod that does not have it"
	mapfile -t addresses < <(pods address)
	gate kinds "${addresses[@]}"
	both_kinds_replaced
}

# The same through an MCP gateway, which checks the users' tokens and passes them on.
agentgateway_image=cr.agentgateway.dev/agentgateway:v1.8.1@sha256:d6298255637ec9712b02287d7eb097dc419dd2093b0946567714b51838b9b695
part_proxy() {
	both_kinds_start
	say "agentgateway in front"
	start_agentgateway
	through=http://agentgateway.agents.svc.cluster.local:3000/passless/mcp
	say "what belongs to whom"
	gate kinds
	both_kinds_replaced
}

both_kinds_start() {
	drain_timeout=300 drain_idle=20
	cluster 2
	# Up to 9 browsers may be on one pod.
	start 2 --set gateway.maxSessions=12 --set resources.limits.memory=6Gi
}

both_kinds_replaced() {
	say "all pods are replaced while two agents of each user work"
	replaced() {
		upgrade --set gateway.maxSessions=12 --set resources.limits.memory=6Gi --set podAnnotations.again=yes
		rolled_out
		k get pods -l "$selector"
		sleep 10
	}
	during replaced bothWork "$drain_idle" alice carol
	wait_for_old_pods
}

# start_agentgateway: as in docs/raa/oidc.md, "agentgateway".
start_agentgateway() {
	cat >"$work/agentgateway.yaml" <<EOT
gateways: {default: {port: 3000}}
routes:
  - name: passless
    gateways: [default]
    matches: [{path: {pathPrefix: /passless/mcp}}]
    policies:
      mcpAuthentication:
        mode: strict
        issuer: $issuer
        audiences: [mcp]
        jwks: {url: "$issuer/public_key.jwk"}
        resourceMetadata: {resource: "http://agentgateway.agents.svc.cluster.local:3000/passless/mcp", scopesSupported: [mcp_passless]}
      authorization:
        rules:
          - require: "has(jwt.scope) && jwt.scope.split(' ').exists(s, s == 'mcp_passless')"
      requestHeaderModifier: {remove: [Authorization, Cookie]}
      backendAuth: {passthrough: {}}
    backends:
      - mcp:
          targets: [{name: passless, mcp: {host: passless-raa.$ns.svc.cluster.local, port: 8080, path: /mcp}}]
          statefulMode: stateful
EOT
	kubectl -n agents create configmap agentgateway --from-file=config.yaml="$work/agentgateway.yaml" \
		--from-file="$work/ca.crt" >/dev/null
	kubectl -n agents apply -f - >/dev/null <<EOT
apiVersion: v1
kind: Pod
metadata: {name: agentgateway, labels: {app: agentgateway}}
spec:
  containers:
    - name: agentgateway
      image: $agentgateway_image
      args: [-f, /etc/agentgateway/config.yaml]
      env: [{name: SSL_CERT_FILE, value: /etc/agentgateway/ca.crt}]
      resources: {requests: {cpu: 10m, memory: 64Mi}, limits: {memory: 512Mi}}
      volumeMounts: [{name: config, mountPath: /etc/agentgateway}]
      readinessProbe: {tcpSocket: {port: 3000}, periodSeconds: 1}
  volumes: [{name: config, configMap: {name: agentgateway}}]
---
apiVersion: v1
kind: Service
metadata: {name: agentgateway}
spec: {selector: {app: agentgateway}, ports: [{port: 3000}]}
EOT
	kubectl -n agents wait --for=condition=Ready pod/agentgateway --timeout=120s >/dev/null
	kubectl -n agents logs -f agentgateway >"$work/step-agentgateway.log" 2>&1 &
	wait_for_service agentgateway agent node -e '
		fetch("http://agentgateway.agents.svc.cluster.local:3000/").then(() => process.exit(0), () => process.exit(1));'
}

# lose_questions, lost_questions: on the workers, every 50th DNS question of a pod is lost; how many were.
workers() { kubectl get nodes -l only=raa -o name | cut -d / -f 2; }
lose_questions() {
	local node
	for node in $(workers); do
		docker exec "$node" iptables -t raw -F PREROUTING
		docker exec "$node" iptables -t raw -A PREROUTING -p udp --dport 53 -m statistic --mode nth --every 50 --packet 49 -j DROP
	done
}
lost_questions() {
	local node
	for node in $(workers); do docker exec "$node" iptables -t raw -L PREROUTING -v -n -x; done | awk '/DROP/ {n += $1} END {print n + 0}'
}

# One pod that loses DNS questions, as a busy network does. Every 50th and not a random one: with one user at a time, a
# question that is repeated is never lost again, so no failure is bad luck. First without the chart's DNS settings, where
# the system's resolver waits 5 seconds and the programs must ask again themselves.
part_dns() {
	local options lost resolver settings
	cluster 1
	start 1
	for options in 'dnsConfig.options=[]' ''; do
		say "every 50th DNS question is lost, with ${options:-the settings of the chart}"
		upgrade ${options:+--set-json "$options"}
		wait_for_old_pods
		resolver=$(k exec deploy/passless-raa -c raa -- grep '^options' /etc/resolv.conf)
		echo "$resolver"
		# The sign-ins alone do not tell whether the pod has the chart's settings: they must work without them too.
		# Each of the three exactly once. The kubelet writes them in any order.
		settings=$(tr ' ' '\n' <<<"$resolver" | grep -E '^(attempts|ndots|timeout):' | sort | xargs)
		if [ "$settings" = "attempts:4 ndots:4 timeout:1" ]; then [ -z "$options" ]; else [ -n "$options" ]; fi
		lose_questions
		gate lossy alice bob
		lost=$(lost_questions)
		echo "$lost questions were lost"
		[ "$lost" -gt 0 ]
	done
}

# Three pods on three nodes. The one with alice's sessions is cut off while a call and a sign-in are under way. The node
# comes back later, with the browsers that it had.
part_owner() {
	cluster 3
	start 3 --set gateway.maxSessions=3
	say "the node with the sessions of a user is cut off"
	mapfile -t addresses < <(pods address)
	how=cut_off
	gate_while lose_node ownerLost "${addresses[@]}"
	until_replaced "$lost_at"
	say "the node is back"
	reconnect "$lost_node"
	kubectl wait --for=condition=Ready "node/$lost_node" --timeout=180s >/dev/null
	draining_pods | xargs -r kubectl -n "$ns" wait --for=delete --timeout=5m
	gate sameCount
	gate signin "${users_listed[@]}"
	say "the pod with a user's session is killed"
	mapfile -t addresses < <(pods address)
	gate_while kill_pod killed "${addresses[@]}"
}

# kill_pod: kills the gateway's container of the pod that the step names, without a signal that it could answer.
kill_pod() {
	local pod node id
	pod=$(pod_on "$(lost_address)")
	node=$(node_of "$pod")
	id=$(k get pod "$pod" -o jsonpath='{.status.containerStatuses[?(@.name=="raa")].containerID}')
	docker exec "$node" sh -c 'kill -9 "$(crictl inspect --output go-template --template "{{.info.pid}}" "$1")"' - "${id#containerd://}"
	agent touch /tmp/broken
}

# Three pods on three nodes. One without sessions goes with its node, as in a power failure.
part_bystander() {
	cluster 3
	start 3
	say "a node without sessions is switched off"
	mapfile -t addresses < <(pods address)
	kill_node() { docker kill "$1"; }
	how=kill_node
	gate_while lose_node bystanderLost "${addresses[@]}"
}

# Three pods, two agents in one session each. All pods are replaced twice within one drain, the first time by another
# image. A user comes, and another goes.
part_builds() {
	local new_chart=$chart
	users_listed=(alice bob)
	drain_timeout=300 drain_idle=60
	if [ "$next_image" = "$image" ]; then
		echo "WARNING: from $image to the same image. Set RAA_IMAGE and RAA_NEXT_IMAGE to test an update." >&2
	else
		extra_image=$next_image
	fi
	cluster 3
	[ -z "${extra_image:-}" ] || kind load docker-image --name "$cluster" "$extra_image" >>"$work/step-kind.log" 2>&1
	# A daemon refuses settings that it does not know, so an older one needs the chart that belongs to it.
	if [[ $image == ghcr.io/pando85/passless-raa:* ]]; then
		helm pull oci://ghcr.io/pando85/helm-charts/passless-raa --version "${image##*:}" --untar --untardir "$work/released" >/dev/null 2>&1
		chart=$work/released/passless-raa
	fi
	start 3
	chart=$new_chart
	gate known carol 403
	twice() {
		local first
		first=$(pods name)
		say "another build, with carol"
		sed -i "s|^image: .*|image: {repository: \"${next_image%:*}\", tag: \"${next_image##*:}\", pullPolicy: Never}|
			s|^users: \[|&{name: carol, subject: $(sub carol)}, |" "$work/values.yaml"
		started=$SECONDS
		upgrade
		rolled_out
		time_since "3 pods are replaced" "$started"
		mapfile -t addresses < <(pods address)
		gate fresh "${addresses[@]}"
		gate register carol
		gate known carol 200
		say "again, without carol, while the first pods still drain"
		sed -i "s|^users: \[.*carol[^}]*}, |users: [|" "$work/values.yaml"
		upgrade --set podAnnotations.again=yes
		rolled_out
		[ -n "$(comm -12 <(sort <<<"$first") <(draining_pods | cut -d/ -f2 | sort))" ]
		k get pods -l "$selector"
		sleep 5
	}
	during twice work alice bob
	wait_for_old_pods
	gate known carol 403
	k get pods -l "$selector" -o jsonpath='{.items[*].spec.containers[0].image}{"\n"}'
}

# The last release with one pod and a volume, then one pod with `peers`, and then three, as in
# docs/raa/high-availability.md, "From one pod to several".
part_release() {
	cluster 3
	say "release $release, one pod"
	grep -v '^image: ' "$work/values.yaml" >"$work/before.yaml"
	helm install passless-raa oci://ghcr.io/pando85/helm-charts/passless-raa --version "$release" -n "$ns" \
		-f "$work/before.yaml" --wait --timeout 180s >/dev/null 2>&1
	wait_for_raa
	gate register "${users_listed[@]}"
	say "one pod with peers"
	peer_values
	helm upgrade passless-raa "$chart" -n "$ns" -f "$work/values.yaml" --set replicaCount=3 --dry-run=server |
		grep "^WARNING: this changes from one pod without peers to 3 pods"
	gate_while upgrade interrupted
	wait_for_old_pods
	gate signin "${users_listed[@]}"
	say "three pods, while the users work"
	three() {
		upgrade --set replicaCount=3
		rolled_out
		sleep 3
	}
	during three work "${users_listed[@]}"
	[ "$(pods | wc -l)" = 3 ]
	k get pvc passless-raa -o jsonpath='the volume is still there: {.status.phase}{"\n"}'
}

# hold_back ADDRESS...: on all workers, only these pods reach port 8443 of the others, as if the network policy had not
# let the rest through yet. Kanidm and Vault use the same port, but on the control plane.
hold_back() {
	local node services
	services=$(kubectl get nodes -l node-role.kubernetes.io/control-plane -o jsonpath='{.items[0].spec.podCIDR}')
	for node in $(kubectl get nodes -l only=raa -o name | cut -d/ -f2); do
		docker exec "$node" sh -c 'iptables -N LATE 2>/dev/null || iptables -F LATE
			iptables -C FORWARD -p tcp --dport 8443 -j LATE 2>/dev/null || iptables -I FORWARD -p tcp --dport 8443 -j LATE
			iptables -A LATE -d "$1" -j RETURN; shift
			for address; do iptables -A LATE -s "$address" -j RETURN; done
			iptables -A LATE -s 10.244.0.0/16 -d 10.244.0.0/16 -j DROP' - "$services" "$@"
	done
}
let_through() {
	local node
	for node in $(kubectl get nodes -l only=raa -o name | cut -d/ -f2); do
		docker exec "$node" iptables -I LATE -s "$1" -j RETURN
	done
}

# late_update SECONDS [ARGUMENT...]: replaces the pods; each new one reaches the others only after some seconds.
late_update() {
	local seconds=$1 address known new=() started
	shift
	new_address() {
		address=$(k get pods -l "$selector" -o jsonpath='{range .items[*]}{.status.podIP}{"\n"}{end}' |
			grep . | grep -vxF "$(printf '%s\n' "${known[@]}" "${new[@]}")" | sed -n 1p)
		[ -n "$address" ]
	}
	is_ready() {
		[ "$(k get pods -l "$selector" -o jsonpath="{.items[?(@.status.podIP=='$address')].status.conditions[?(@.type=='Ready')].status}")" = True ]
	}
	mapfile -t known < <(pods address)
	hold_back "${known[@]}"
	upgrade "$@"
	for _ in 1 2; do
		until_true 120 new_address
		new+=("$address")
		started=$SECONDS
		(sleep "$seconds"; let_through "$address") &
		until_true 120 is_ready
		time_since "a pod that reaches the others after $seconds s is ready" "$started"
	done
	rolled_out
	sleep 3
}

# Two pods. The network policy lets new pods reach the others only after some seconds: within the 15 that a pod waits,
# later than that, and later with a longer delay of the readiness probe.
part_network() {
	drain_timeout=120
	cluster 2
	start 2
	say "8 s late"
	late8() { late_update 8 --set-string podAnnotations.late=8; }
	during late8 work alice bob
	wait_for_old_pods
	say "25 s late, and pods that wait for 30"
	late25() { late_update 25 --set-string podAnnotations.late=25 --set readinessProbe.initialDelaySeconds=30; }
	during late25 work alice bob
	wait_for_old_pods
	say "25 s late: the pods do not wait that long, and the sessions seem lost"
	at_work work alice bob
	late_update 25 --set-string podAnnotations.late=26
	agent touch /tmp/done
	if wait "$working"; then
		echo "no call failed: is the test's network late at all?" >&2
		return 1
	fi
	grep "FAIL.*404 unknown session" "$work/step.log"
	pods name | xargs -I{} kubectl -n "$ns" logs {} -c raa | grep "could not reach every gateway"
}

all_ready() {
	[ "$(k get deploy passless-raa -o jsonpath='{.status.readyReplicas}')" = 2 ]
	[[ "$(k get pods -l "$selector" -o jsonpath='{.items[*].status.containerStatuses[0].restartCount}')" != *[1-9]* ]]
}

# Two pods. Vault is sealed for a minute, then the identity provider is gone for one, both while the pods are to be replaced.
part_outages() {
	drain_timeout=300 drain_idle=20
	cluster 2
	start 2
	say "Vault is sealed for a minute, and an update meanwhile"
	unseal=$(services logs vault | sed -n 's/^Unseal Key: //p')
	vault_cli() { services exec vault -- env VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=root vault "$@" >/dev/null; }
	sealed() {
		vault_cli operator seal
		agent touch /tmp/broken
		started=$SECONDS
		upgrade --set podAnnotations.sealed=yes
		rolled_out
		time_since "the pods are replaced without Vault" "$started"
		while [ $((SECONDS - started)) -lt 60 ]; do sleep 1; done
		all_ready
		vault_cli operator unseal "$unseal"
		agent touch /tmp/mended
	}
	gate_while sealed withoutVault
	wait_for_old_pods
	all_ready
	say "no identity provider for a minute, and an update meanwhile"
	provider_gone() {
		services patch service idp --type merge -p '{"spec":{"selector":{"app":"nobody"}}}' >/dev/null
		agent touch /tmp/broken
		upgrade --set podAnnotations.meanwhile=yes
		sleep 60
		all_ready
		k get pods -l "$selector"
		services patch service idp --type merge -p '{"spec":{"selector":{"app":"kanidm"}}}' >/dev/null
		started=$SECONDS
		agent touch /tmp/mended
		rolled_out
		time_since "the update goes on and is complete" "$started"
	}
	gate_while provider_gone withoutProvider
	wait_for_old_pods
	gate signin "${users_listed[@]}"
}

# keys_of_passkeys: the command of docs/raa/vault.md, "Changing the encryption key", with Vault's CLI in its pod.
keys_of_passkeys() {
	vault() { services exec vault -- env VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=root vault "$@"; }
	sed -n '/^vault kv list -format=json secret/,/^done | sort/p' "$chart/../../docs/raa/vault.md" >"$work/keys.sh"
	[ -s "$work/keys.sh" ]
	# shellcheck source=/dev/null
	source "$work/keys.sh"
}

# Two pods, two agents who sign in all the time. The encryption key, and then the CA of the pods.
# alice and bob each have a passkey that they do not use, which needs the old key: one that cannot be read must not keep
# them from the other, whichever comes first.
part_keys() {
	cluster 2
	start 2
	gate second
	k patch secret raa-key --type merge -p "{\"stringData\":{\"encryption-key-2\":\"$(openssl rand -base64 32)\"}}" >/dev/null
	say "another encryption key, in two steps"
	new_key() {
		upgrade --set encryption.previousKey=encryption-key-2
		wait_for_old_pods
		upgrade --set encryption.key=encryption-key-2 --set encryption.previousKey=encryption-key
		wait_for_old_pods
		sleep 5
	}
	during new_key busy alice bob
	say "the passkeys that still need the old one: carol's, and those that alice and bob have not used since"
	left=$(keys_of_passkeys)
	echo "$left"
	old_key=$(awk -v user="$(sub carol)/" 'index($2, user) == 1 {print $1}' <<<"$left")
	[ "$(wc -l <<<"$left")" = 5 ]
	[ "$(grep -c "^$old_key " <<<"$left")" = 3 ]
	say "without the old key"
	upgrade --set encryption.key=encryption-key-2
	wait_for_old_pods
	gate signin alice bob
	gate notWithout
	pods name | xargs -I{} kubectl -n "$ns" logs {} -c raa | grep -o "Vault store: a passkey of .*" | sort | uniq -c
	say "with the old key again"
	upgrade --set encryption.key=encryption-key-2 --set encryption.previousKey=encryption-key
	wait_for_old_pods
	gate signin carol
	gate withBoth
	[ "$(keys_of_passkeys | cut -d ' ' -f 1 | uniq | wc -l)" = 1 ]

	say "another CA for the pods, in three steps"
	cat "$work/peers-ca.crt" >"$work/both.crt"
	cp "$work/peers.crt" "$work/old.crt"
	cp "$work/peers.key" "$work/old.key"
	peer_certificate
	cat "$work/peers-ca.crt" >>"$work/both.crt"
	has_read() { [ "$(k logs "$1" -c raa | grep -c 'peers: read the changed certificate files')" -ge "$2" ]; }
	put_peers() {
		k create secret generic raa-peers --from-file=tls.crt="$1" --from-file=tls.key="$2" --from-file=ca.crt="$3" \
			--dry-run=client -o yaml | k apply -f - >/dev/null 2>&1
		# As in docs/raa/high-availability.md: 2 minutes.
		local started=$SECONDS pod
		for pod in $(pods name); do
			until_true 120 has_read "$pod" "$4"
			time_since "$pod uses the changed files" "$started"
		done
		while [ $((SECONDS - started)) -lt 120 ]; do sleep 1; done
	}
	new_ca() {
		put_peers "$work/old.crt" "$work/old.key" "$work/both.crt" 1
		put_peers "$work/peers.crt" "$work/peers.key" "$work/both.crt" 2
		put_peers "$work/peers.crt" "$work/peers.key" "$work/peers-ca.crt" 3
	}
	before=$(pods name)
	during new_ca busy alice bob
	[ "$(pods name)" = "$before" ]
	for pod in $before; do echo "$pod sent on $(forwarded "$pod") requests"; done
	mapfile -t addresses < <(pods address)
	jq -n --rawfile cert "$work/old.crt" --rawfile key "$work/old.key" '{$cert, $key}' |
		k exec -i "$(pod_on "${addresses[0]}")" -c raa -- \
			node -e "$(cat "$chart/tests/peer-refused.js")" "${addresses[1]}" "$peers"
}

# One pod. A page that alice's agent opens stores as much as it can, for several sites. Only her browser is ended, and the
# volume that all browsers share does not get full.
part_space() {
	local site sites=() most size ended
	cluster 1
	for site in site{1..6}; do
		k expose pod rp --name "$site" --port 443 >/dev/null
		sites+=("$site.$ns.svc.cluster.local")
	done
	sed -i "s|allowPrivate: \[$rp|&$(printf ', %s' "${sites[@]}")|" "$work/values.yaml"
	start 1
	say "a page fills the browser of alice, while bob and carol work"
	pod=$(pods name)
	# shellcheck disable=SC2016 # for the shell in the pod
	k exec "$pod" -c raa -- sh -c 'most=0
		while [ ! -e /tmp/enough ]; do
			used=$(df -m --output=used /run/passless | tail -n 1)
			[ "$used" -le "$most" ] || most=$used
			sleep 0.05
		done
		echo $most $(df -m --output=size /run/passless | tail -n 1)' >"$work/volume" &
	watched=$!
	gate fills "${sites[@]/#/https://}"
	k exec "$pod" -c raa -- touch /tmp/enough
	wait "$watched"
	read -r most size <"$work/volume"
	echo "the volume of the profiles had $most of $size MiB in use at most"
	[ "$most" -gt 64 ] && [ "$most" -lt $((size * 3 / 4)) ]
	ended=$(jq -rR 'fromjson? | .payload? // empty | fromjson | select(.kind == "browser_lease.revoke" or .kind == "browser_lease.crash") |
		select(.reason != "principal_exit") | "\(.kind) \(.reason) \(.external_principal)"' "$work/pods/$pod" | sort | uniq -c)
	echo "browsers that did not end with their session: $ended"
	[ "$(awk '{$1 = $1; print}' <<<"$ended")" = "3 browser_lease.revoke profile_over_limit oidc:kanidm:$(sub alice)" ]
}

"part_$part"
say "PASS: $part in $SECONDS s"
