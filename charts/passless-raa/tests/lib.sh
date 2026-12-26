# shellcheck shell=bash
# What the end-to-end tests of the chart share: a throwaway kind cluster with its own kubeconfig, never
# yours, and the smoke tests' relying party. Sourced by the e2e*.sh beside it.
#
# RAA_IMAGE and RAA_RP_IMAGE name the images (contrib/raa/smoke.sh builds them), KIND_CLUSTER the cluster.
# RAA_LOGS is a directory for the full logs of all RAA pods if ha-gate.sh fails. Ports on this machine are free ones,
# chosen by the system.
set -euo pipefail

chart=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck disable=SC2034 # used by the tests
smoke=$(cd "$chart/../../contrib/raa/smoke" && pwd)
image=${RAA_IMAGE:-passless-raa:smoke}
rp_image=${RAA_RP_IMAGE:-passless-raa-smoke-rp:smoke}
cluster=${KIND_CLUSTER:-passless-raa-$$}
work=$(mktemp -d "${TMPDIR:-/tmp}/raa-chart.XXXXXX")
export KUBECONFIG=$work/kubeconfig
ns=raa
rp=rp.$ns.svc.cluster.local
namespaces=()

say() { printf '\n== %s\n' "$*"; }
k() { kubectl -n "$ns" "$@"; }

cleanup() {
	local status=$? namespace pod
	if [ "$status" != 0 ]; then
		# What a test runs in the background
		cat "$work"/step*.log >&2 2>/dev/null || true
		# Of pods that are gone too
		if [ -d "$work/pods" ]; then
			(cd "$work/pods" && grep -E " (WARN|ERROR) |not draining|draining:" -- * | cut -c 1-400 | tail -n 200) >&2 || true
			if [ -n "${RAA_LOGS:-}" ]; then mkdir -p "$RAA_LOGS" && cp -R "$work"/pods "$work"/step*.log "$RAA_LOGS" || true; fi
		fi
		if kubectl -n agents get pod agent >/dev/null 2>&1; then
			echo "--- sign-ins that the website refused, and the last ones ---" >&2
			# shellcheck disable=SC2016 # JavaScript
			kubectl -n agents exec agent -- env NODE_TLS_REJECT_UNAUTHORIZED=0 NODE_NO_WARNINGS=1 node -e '
				fetch(`${process.env.RP_ORIGIN}/api/state`).then(res => res.json()).then(({ authentications: all }) =>
					console.log(JSON.stringify([all.filter(event => !event.ok), all.slice(-5)], null, 1)));' >&2 || true
		fi
		for namespace in "${namespaces[@]}"; do
			echo "--- namespace $namespace ---" >&2
			kubectl -n "$namespace" get pods,events >&2 || true
			for pod in $(kubectl -n "$namespace" get pods -o name); do
				kubectl -n "$namespace" logs "$pod" --all-containers --prefix --tail=60 >&2 || true
			done
		done
	fi
	jobs -p | xargs -r kill 2>/dev/null || true
	if [ -n "${created:-}" ]; then kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; fi
	rm -rf "$work"
	exit "$status"
}
trap cleanup EXIT

# create_cluster: with the images on its nodes. With the nodes of the file `kind_config`, if that is set.
create_cluster() {
	if grep -qx "$cluster" <<<"$(kind get clusters 2>/dev/null)"; then
		echo "the kind cluster $cluster exists already" >&2
		return 1
	fi
	created=1
	# With --quiet it would say nothing about an error either; `cleanup` prints this file after one.
	kind create cluster --name "$cluster" --wait 90s ${kind_config:+--config "$kind_config"} >"$work/step-kind.log" 2>&1
	kind load docker-image --name "$cluster" "$image" "$rp_image" >>"$work/step-kind.log" 2>&1
	create_namespace "$ns"
}

create_namespace() {
	kubectl create namespace "$1" >/dev/null
	namespaces+=("$1")
	# A moment later, and until then no pod can be created.
	kubectl -n "$1" wait --for=create serviceaccount/default --timeout=30s >/dev/null
}

# forward NAMESPACE RESOURCE PORT: port-forward in the background; sets `port`, the local one, and
# `forwarded`, the process.
forward() {
	local log
	log=$(mktemp "$work/forward.XXXXXX")
	kubectl -n "$1" port-forward --address 127.0.0.1 "$2" ":$3" >"$log" 2>&1 &
	forwarded=$!
	for _ in $(seq 1 100); do
		port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) .*/\1/p' "$log")
		if [ -n "$port" ]; then return; fi
		sleep 0.1
	done
	cat "$log" >&2
	return 1
}

stop_forward() {
	kill "$forwarded" 2>/dev/null || true
	wait "$forwarded" 2>/dev/null || true
}

# start_relying_party: https://$rp, with a certificate that a browser trusts by its key pin, `spki`.
start_relying_party() {
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=rp \
		-addext "subjectAltName=DNS:$rp" -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
	# shellcheck disable=SC2034 # used by the tests
	spki=$(openssl x509 -in "$work/cert.pem" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)
	k create secret tls rp --cert "$work/cert.pem" --key "$work/key.pem" >/dev/null
	k apply -f - >/dev/null <<EOT
apiVersion: v1
kind: Pod
metadata: {name: rp, labels: {app: rp}}
spec:
  containers:
    - name: rp
      image: $rp_image
      args: ["$rp", /tls/tls.key, /tls/tls.crt]
      resources: {requests: {cpu: 10m, memory: 64Mi}, limits: {memory: 256Mi}}
      volumeMounts: [{name: tls, mountPath: /tls}]
      readinessProbe: {tcpSocket: {port: 443}, periodSeconds: 1}
  volumes: [{name: tls, secret: {secretName: rp}}]
---
apiVersion: v1
kind: Service
metadata: {name: rp}
spec: {selector: {app: rp}, ports: [{port: 443}]}
EOT
	k wait --for=condition=Ready pod/rp --timeout=60s >/dev/null
}

# Kanidm and Vault, both with certificates of a private CA, $work/ca.crt.
kanidm_image=docker.io/kanidm/server:1.12.4
vault_image=docker.io/hashicorp/vault:1.15
idp=idp.services.svc.cluster.local
vault=vault.services.svc.cluster.local
issuer=https://$idp:8443/oauth2/openid/mcp
sync_issuer=https://$idp:8443/oauth2/openid/passless-sync

services() { kubectl -n services "$@"; }

# wait_for_service NAME COMMAND...: until COMMAND, one attempt to connect from a client's pod, succeeds. A
# Service leads to a pod only a moment after that is ready.
wait_for_service() {
	local name=$1 deadline=$((SECONDS + 30)) output
	shift
	until output=$("$@" 2>&1); do
		if [ $SECONDS -ge $deadline ]; then
			echo "the Service $name does not answer after 30 s, although its pod is ready: $output" >&2
			return 1
		fi
		sleep 0.2
	done
}

# start_services: the namespace `services` with both. Users alice, bob, carol and mallory (`users`, as kanidm.js prints
# them), who log in to Vault with Kanidm's access tokens.
start_services() {
	create_namespace services
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=RAA test CA" \
		-keyout "$work/ca.key" -out "$work/ca.crt" 2>/dev/null
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=services \
		-keyout "$work/services.key" -out "$work/services.csr" 2>/dev/null
	openssl x509 -req -in "$work/services.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -days 2 \
		-out "$work/services.pem" -extfile <(printf '%s\n' "subjectAltName=DNS:$idp,DNS:$vault" \
		extendedKeyUsage=serverAuth keyUsage=critical,digitalSignature basicConstraints=critical,CA:FALSE) 2>/dev/null
	cat "$work/services.pem" "$work/ca.crt" >"$work/chain.pem"
	cat >"$work/server.toml" <<EOT
version = "2"
bindaddress = "0.0.0.0:8443"
db_path = "/db/kanidm.db"
tls_chain = "/tls/tls.crt"
tls_key = "/tls/tls.key"
domain = "$idp"
origin = "https://$idp:8443"
EOT
	services create secret tls services --cert "$work/chain.pem" --key "$work/services.key" >/dev/null
	services create configmap kanidm --from-file="$work/server.toml" >/dev/null
	services apply -f - >/dev/null <<EOT
apiVersion: v1
kind: Pod
metadata: {name: kanidm, labels: {app: kanidm}}
spec:
  containers:
    - name: kanidm
      image: $kanidm_image
      command: [/sbin/kanidmd, server, -c, /data/server.toml]
      resources: {requests: {cpu: 10m, memory: 64Mi}, limits: {memory: 512Mi}}
      volumeMounts: [{name: config, mountPath: /data/server.toml, subPath: server.toml}, {name: tls, mountPath: /tls}, {name: db, mountPath: /db}]
      readinessProbe: {httpGet: {path: /status, port: 8443, scheme: HTTPS}, periodSeconds: 1}
  volumes:
    - {name: config, configMap: {name: kanidm}}
    - {name: tls, secret: {secretName: services}}
    - {name: db, emptyDir: {}}
---
apiVersion: v1
kind: Service
metadata: {name: idp}
spec: {selector: {app: kanidm}, ports: [{port: 8443}]}
---
apiVersion: v1
kind: Pod
metadata: {name: vault, labels: {app: vault}}
spec:
  containers:
    - name: vault
      image: $vault_image
      # A dev server: plain HTTP on 8200 is for this script only.
      env:
        - {name: VAULT_DEV_ROOT_TOKEN_ID, value: root}
        - name: VAULT_LOCAL_CONFIG
          value: '{"listener": {"tcp": {"address": "0.0.0.0:8443", "tls_cert_file": "/tls/tls.crt", "tls_key_file": "/tls/tls.key"}}}'
      securityContext: {capabilities: {add: [IPC_LOCK]}}
      resources: {requests: {cpu: 10m, memory: 64Mi}, limits: {memory: 512Mi}}
      volumeMounts: [{name: tls, mountPath: /tls}]
      readinessProbe: {httpGet: {path: /v1/sys/health, port: 8200}, periodSeconds: 1}
  volumes: [{name: tls, secret: {secretName: services}}]
---
apiVersion: v1
kind: Service
metadata: {name: vault}
spec: {selector: {app: vault}, ports: [{port: 8443}]}
EOT
	services wait --for=condition=Ready pod/kanidm pod/vault --timeout=180s >/dev/null

	forward services pod/kanidm 8443
	users=$(KANIDM_PORT=$port KANIDM_HOST=$idp:8443 KANIDM_EXEC="kubectl -n services exec kanidm --" \
		KANIDM_CA=$work/ca.crt node "$smoke/kanidm.js" setup)
	stop_forward
	wait_for_service idp services exec vault -- nc -z -w 3 "$idp" 8443
	forward services pod/vault 8200
	VAULT_URL=http://127.0.0.1:$port ISSUER=$issuer SYNC_ISSUER=$sync_issuer SYNC_CIDR=10.244.0.0/16 \
		ISSUER_CA=$work/ca.crt node "$smoke/vault.js"
	stop_forward
}

# sub USER: the subject in the user's tokens.
sub() { node -p "JSON.parse(process.argv[1])['$1'].sub" "$users"; }

# start_agents SCRIPT...: the pod `agent` in the namespace `agents`, with scripts of $smoke for the users of Kanidm.
start_agents() {
	local script files=()
	for script in "$@" kanidm.js; do files+=(--from-file="$smoke/$script"); done
	kubectl -n agents create configmap agent "${files[@]}" --from-file="$work/ca.crt" >/dev/null
	kubectl -n agents create secret generic agent --from-literal=users="$users" >/dev/null
	kubectl -n agents apply -f - >/dev/null <<EOT
apiVersion: v1
kind: Pod
metadata: {name: agent}
spec:
  containers:
    - name: agent
      image: $rp_image
      command: [sleep, infinity]
      env:
        - {name: MCP_URL, value: "http://passless-raa.$ns.svc.cluster.local:8080/mcp"}
        - {name: RP_ORIGIN, value: "https://$rp"}
        - {name: KANIDM_ADDRESS, value: $idp}
        - {name: KANIDM_PORT, value: "8443"}
        - {name: KANIDM_HOST, value: "$idp:8443"}
        - {name: KANIDM_CA, value: /app/ca.crt}
        - {name: USERS, valueFrom: {secretKeyRef: {name: agent, key: users}}}
      resources: {requests: {cpu: 10m, memory: 64Mi}, limits: {memory: 256Mi}}
      volumeMounts: [{name: app, mountPath: /app}]
  terminationGracePeriodSeconds: 0
  volumes: [{name: app, configMap: {name: agent}}]
EOT
	kubectl -n agents wait --for=condition=Ready pod/agent --timeout=60s >/dev/null
}
