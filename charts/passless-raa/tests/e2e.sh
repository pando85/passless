#!/bin/bash
# End-to-end test of the chart in a throwaway kind cluster: installs it beside the smoke tests' relying
# party and a stand-in for Firecrawl, creates a passkey, signs in and reads a signed-in page through the
# gateway, then replaces the pod and signs in again.
#
# Needs docker, kind, kubectl, helm, node (>= 20) and openssl, and the images of lib.sh.
#   charts/passless-raa/tests/e2e.sh
# shellcheck source=SCRIPTDIR/lib.sh
source "$(dirname "$0")/lib.sh"

drive() {
	forward "$ns" deploy/passless-raa 8080
	RAA_URL=http://127.0.0.1:$port/mcp RAA_TOKEN=$token RP_ORIGIN=https://$rp RP_ID=$rp RP_CA=$work/cert.pem \
		RP_STATE_URL=https://127.0.0.1:$rp_port/api/state DRIVE_STEPS=$1 node "$smoke/drive.js"
	stop_forward
}

say "cluster and images"
create_cluster

say "relying party https://$rp"
start_relying_party

say "Firecrawl stand-in, in its own namespace"
create_namespace firecrawl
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
      image: $rp_image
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
image: {repository: "${image%:*}", tag: "${image##*:}", pullPolicy: Never}
encryption: {existingSecret: raa-key}
users: [{name: alice}]
rules: [{rpId: $rp, authenticate: allow, register: allow}]
gateway: {allowPrivate: [$rp]}
audit: {stdout: true}
metrics: {enabled: true}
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
forward "$ns" pod/rp 443
rp_port=$port
drive register,signin,scrape

say "the audit on standard output verifies and names the pod"
pod=$(k get pods -l app.kubernetes.io/component=gateway -o jsonpath='{.items[0].metadata.name}')
k logs "$pod" -c raa >"$work/pod.log"
k exec -i "$pod" -c raa -- passless agent-admin audit verify-lines <"$work/pod.log" | tee "$work/verify.log"
grep -q "\"pods\":\[\"$pod\"\]" "$work/verify.log"
grep -q "\"audit\":\"gateway\",\"pod\":\"$pod\".*\"token_id\":\"e2e\"" "$work/pod.log"

say "the metrics count the sessions, in a Service of their own"
k run metrics --image="$rp_image" --image-pull-policy=Never --restart=Never --attach --rm --quiet --command -- \
	node -e 'fetch("http://passless-raa-metrics:9090/metrics").then(r => r.text()).then(t => console.log(t))' | tee "$work/metrics.log" | grep -v '_bucket'
grep -q '^raa_gateway_session_starts_total{outcome="ok"} [1-9]' "$work/metrics.log"
grep -q '^passless_up 1' "$work/metrics.log"
grep -q '^passless_audit_works 1' "$work/metrics.log"
grep -q '^passless_config_applied 1' "$work/metrics.log"
grep -q '^passless_profile_volume_size_bytes [1-9]' "$work/metrics.log"
grep -q '^raa_gateway_temp_volume_size_bytes 536870912$' "$work/metrics.log"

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

say "a changed rule reaches the running pod, and ends the browser of the user whom it concerns"
uid=$(k get pod "$pod" -o jsonpath='{.metadata.uid}')
drive signin,replaced,denied >"$work/step-replaced.log" 2>&1 &
driving=$!
until grep -q "waiting for the end" "$work/step-replaced.log"; do
	kill -0 "$driving"
	sleep 1
done
helm upgrade passless-raa "$chart" -n "$ns" -f "$work/values.yaml" \
	--set-json "rules=[{\"rpId\":\"$rp\",\"authenticate\":\"deny\"}]" >/dev/null
changed=$SECONDS
wait "$driving" || {
	k logs "$pod" -c raa | grep -v '"audit":' | tail -n 20 >&2
	exit 1
}
echo "after $((SECONDS - changed)) s"
sed -n '/waiting for the end/,$p' "$work/step-replaced.log"
k logs "$pod" -c raa | grep "policy reloaded: .* 1 of 1 profile"
test "$(k get pods -l app.kubernetes.io/component=gateway -o jsonpath='{.items[*].metadata.uid}')" = "$uid"

say "without rules, on a new pod and a volume whose files fsGroup has opened to the group"
k exec deploy/passless-raa -c raa -- sh -c 'chmod -R g+rwX /data/users /data/tokens.toml'
helm upgrade passless-raa "$chart" -n "$ns" -f "$work/values.yaml" --set-json 'rules=[]' \
	--set podAnnotations.test=new-pod >/dev/null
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
