# shellcheck shell=bash
# What the end-to-end tests of the chart share: a throwaway kind cluster with its own kubeconfig, never
# yours, and the smoke tests' relying party. Sourced by e2e.sh and e2e-multi-user.sh.
#
# RAA_IMAGE and RAA_RP_IMAGE name the images (contrib/raa/smoke.sh builds them), KIND_CLUSTER the cluster.
# Ports on this machine are free ones, chosen by the system.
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

# create_cluster: with the images on its nodes.
create_cluster() {
	if grep -qx "$cluster" <<<"$(kind get clusters 2>/dev/null)"; then
		echo "the kind cluster $cluster exists already" >&2
		return 1
	fi
	created=1
	kind create cluster --name "$cluster" --wait 90s --quiet
	kind load docker-image --name "$cluster" --quiet "$image" "$rp_image"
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
