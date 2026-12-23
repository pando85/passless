#!/bin/bash
# End-to-end test of the chart in a throwaway kind cluster: installs it beside the smoke tests' relying
# party and a stand-in for Firecrawl, creates a passkey, signs in and reads a signed-in page through the
# gateway, then replaces the pod and signs in again.
#
# Needs docker, kind, kubectl, helm, node (>= 20) and openssl, and the images passless-raa:smoke and
# passless-raa-smoke-rp:smoke (contrib/raa/smoke.sh builds them). Uses its own kubeconfig, never yours.
#   charts/passless-raa/tests/e2e.sh
set -euo pipefail

chart=$(cd "$(dirname "$0")/.." && pwd)
smoke=$(cd "$chart/../../contrib/raa/smoke" && pwd)
cluster=passless-raa-$$
work=$(mktemp -d "${TMPDIR:-/tmp}/raa-chart.XXXXXX")
export KUBECONFIG=$work/kubeconfig
ns=raa
rp=rp.$ns.svc.cluster.local

say() { printf '\n== %s\n' "$*"; }
k() { kubectl -n "$ns" "$@"; }

cleanup() {
	local status=$?
	if [ "$status" != 0 ]; then
		k get pods,events >&2 || true
		k logs deploy/passless-raa --all-containers --tail=60 >&2 || true
	fi
	jobs -p | xargs -r kill 2>/dev/null || true
	kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
	rm -rf "$work"
	exit "$status"
}
trap cleanup EXIT

# forward RESOURCE LOCAL:REMOTE: port-forward in the background, once it listens.
forward() {
	kubectl -n "$ns" port-forward "$1" "$2" >"$work/forward.log" 2>&1 &
	forwarded=$!
	for _ in $(seq 1 50); do
		if grep -q Forwarding "$work/forward.log"; then return; fi
		sleep 0.1
	done
	cat "$work/forward.log" >&2
	return 1
}

drive() {
	forward deploy/passless-raa 18080:8080
	RAA_URL=http://127.0.0.1:18080/mcp RAA_TOKEN=$token RP_ORIGIN=https://$rp RP_ID=$rp RP_CA=$work/cert.pem \
		RP_STATE_URL=https://127.0.0.1:18443/api/state DRIVE_STEPS=$1 node "$smoke/drive.js"
	kill "$forwarded"
	wait "$forwarded" 2>/dev/null || true
}

say "cluster and images"
kind create cluster --name "$cluster" --wait 90s >/dev/null 2>&1
kind load docker-image --name "$cluster" passless-raa:smoke passless-raa-smoke-rp:smoke >/dev/null 2>&1
kubectl create namespace "$ns" >/dev/null

say "relying party https://$rp"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=rp \
	-addext "subjectAltName=DNS:$rp" -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
spki=$(openssl x509 -in "$work/cert.pem" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)
k create secret tls rp --cert "$work/cert.pem" --key "$work/key.pem" >/dev/null
k apply -f - >/dev/null <<EOT
apiVersion: v1
kind: Pod
metadata: {name: rp, labels: {app: rp}}
spec:
  containers:
    - name: rp
      image: passless-raa-smoke-rp:smoke
      args: ["$rp", /tls/tls.key, /tls/tls.crt]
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

say "Firecrawl stand-in, in its own namespace"
kubectl create namespace firecrawl >/dev/null
api_key=$(openssl rand -hex 16)
kubectl -n firecrawl create configmap firecrawl --from-file="$smoke/firecrawl.js" --from-file="$work/cert.pem" >/dev/null
kubectl -n firecrawl create secret generic firecrawl --from-literal=api-key="$api_key" >/dev/null
k create secret generic firecrawl --from-literal=api-key="$api_key" >/dev/null
kubectl -n firecrawl apply -f - >/dev/null <<EOT
apiVersion: v1
kind: Pod
metadata: {name: firecrawl, labels: {app: firecrawl-api}}
spec:
  containers:
    - name: firecrawl
      image: passless-raa-smoke-rp:smoke
      command: [node, /app/firecrawl.js]
      env:
        - {name: NODE_EXTRA_CA_CERTS, value: /app/cert.pem}
        - {name: FIRECRAWL_API_KEY, valueFrom: {secretKeyRef: {name: firecrawl, key: api-key}}}
      volumeMounts: [{name: app, mountPath: /app}]
      readinessProbe: {tcpSocket: {port: 3002}, periodSeconds: 1}
  volumes: [{name: app, configMap: {name: firecrawl}}]
---
apiVersion: v1
kind: Service
metadata: {name: firecrawl-api}
spec: {selector: {app: firecrawl-api}, ports: [{port: 80, targetPort: 3002}]}
EOT
kubectl -n firecrawl wait --for=condition=Ready pod/firecrawl --timeout=60s >/dev/null

say "install, with the seccomp profile on the nodes and the network policy"
k create secret generic raa-key --from-literal=encryption-key="$(openssl rand -base64 32)" >/dev/null
cat >"$work/values.yaml" <<EOT
image: {repository: passless-raa, tag: smoke, pullPolicy: Never}
encryption: {existingSecret: raa-key}
users: [{name: alice}]
rules: [{rpId: $rp, authenticate: allow, register: allow}]
gateway: {allowPrivate: [$rp]}
audit: {stdout: true}
# The test certificate is trusted for this browser only, by key pin.
passless:
  browserCommand: [/usr/local/bin/chromium, --headless=new, --ignore-certificate-errors-spki-list=$spki]
seccomp: {type: Localhost, installer: {enabled: true}}
firecrawl:
  enabled: true
  url: http://firecrawl-api.firecrawl.svc
  sites: [$rp]
  existingSecret: firecrawl
networkPolicy:
  enabled: true
  extraEgress:
    - to: [{podSelector: {matchLabels: {app: rp}}}]
    - to:
        - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: firecrawl}}
          podSelector: {matchLabels: {app: firecrawl-api}}
      ports: [{port: 3002, protocol: TCP}]
EOT
helm install passless-raa "$chart" -n "$ns" -f "$work/values.yaml" --wait --timeout 120s >/dev/null
helm test passless-raa -n "$ns" --logs | tee "$work/test.log"
grep -q Succeeded "$work/test.log"

say "create a passkey, sign in and read a signed-in page through Firecrawl"
token=$(k exec deploy/passless-raa -c raa -- raa-gateway token create --id e2e --profile alice)
forward pod/rp 18443:443
drive register,signin,scrape

say "the audit on standard output verifies and names the pod"
pod=$(k get pods -l app.kubernetes.io/name=passless-raa --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')
k logs "$pod" -c raa >"$work/pod.log"
k exec -i "$pod" -c raa -- passless agent-admin audit verify-lines <"$work/pod.log" | tee "$work/verify.log"
grep -q "pods: $pod)" "$work/verify.log"
grep "\"audit\":\"gateway\",\"pod\":\"$pod\"" "$work/pod.log" | grep -q '"token_id":"e2e"'

say "the browser's network cannot reach the cluster's API"
# shellcheck disable=SC2016 # JavaScript
k exec deploy/passless-raa -c raa -- node -e '
	const connect = (host, port) => new Promise(resolve => {
		const socket = require("net").connect({ host, port, timeout: 3000 });
		socket.on("connect", () => resolve(true)).on("error", () => resolve(false)).on("timeout", () => resolve(false));
	});
	(async () => {
		const [site, api] = [await connect(process.argv[1], 443), await connect("kubernetes.default.svc", 443)];
		console.log(`relying party: ${site}, cluster API: ${api}`);
		process.exit(site && !api ? 0 : 1);
	})();' "$rp"

say "without rules, on a new pod and a volume whose files fsGroup has opened to the group"
k exec deploy/passless-raa -c raa -- sh -c 'chmod -R g+rwX /data/users /data/tokens.toml'
helm upgrade passless-raa "$chart" -n "$ns" -f "$work/values.yaml" --set-json 'rules=[]' >/dev/null
k rollout status deploy/passless-raa --timeout=90s >/dev/null
sleep 1
drive signin

say "the pod meets the restricted Pod Security Standard"
helm upgrade passless-raa "$chart" -n "$ns" -f "$work/values.yaml" --set seccomp.installer.enabled=false --wait --timeout 90s >/dev/null
k delete pod rp >/dev/null
violations=$(kubectl label --dry-run=server --overwrite namespace "$ns" pod-security.kubernetes.io/enforce=restricted 2>&1 | grep -i warning || true)
if [ -n "$violations" ]; then
	echo "$violations" >&2
	exit 1
fi

say "uninstalling keeps the volume"
helm uninstall passless-raa -n "$ns" >/dev/null 2>&1
k get pvc passless-raa -o jsonpath='{.metadata.name}{"\n"}'

say "PASS"
