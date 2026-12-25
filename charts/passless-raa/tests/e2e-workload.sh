#!/bin/bash
# End-to-end test of the chart with workload identity, in a throwaway kind cluster: pods connect with the
# service account token that their cluster gives them, and no user, secret or identity provider besides.
#
#   agent's pod --HTTPS, projected token--> Service --> raa-gateway --> the profile of its namespace
#
# A pod registers and signs in with the passkey of its namespace's profile, another service account gets the
# profile of its own, and the audit names both. Refused are: a service account of another namespace, one
# that is blocked, the token for the cluster's API, one for another service, one for both, an expired one, and those of
# another issuer or key. The gateway speaks HTTPS, and uses a renewed certificate without a restart.
#
# Needs docker, kind, kubectl, helm, node (>= 20) and openssl, and the images of lib.sh.
#   charts/passless-raa/tests/e2e-workload.sh
# shellcheck source=SCRIPTDIR/lib.sh
source "$(dirname "$0")/lib.sh"

# The issuer of kind and kubeadm.
issuer=https://kubernetes.default.svc.cluster.local
host=passless-raa.$ns.svc.cluster.local
url=https://$host:8080/mcp

say "cluster and images"
create_cluster
create_namespace agents
create_namespace strangers

say "relying party https://$rp"
start_relying_party

say "anyone may read the public keys of the cluster's tokens"
kubectl create clusterrolebinding raa-issuer-discovery --clusterrole=system:service-account-issuer-discovery \
	--group=system:unauthenticated >/dev/null
api=$(kubectl get endpointslices kubernetes -o jsonpath='{.endpoints[0].addresses[0]}')

# certificate FILE: a new one for the gateway, FILE.pem and FILE.key.
certificate() {
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=raa \
		-addext "subjectAltName=DNS:$host" -keyout "$1.key" -out "$1.pem" 2>/dev/null
}

say "install for the namespace agents, and its service account release"
certificate "$work/raa"
k create secret tls raa-tls --cert "$work/raa.pem" --key "$work/raa.key" >/dev/null
k create secret generic raa-key --from-literal=encryption-key="$(openssl rand -base64 32)" >/dev/null
cat >"$work/values.yaml" <<EOT
image: {repository: "${image%:*}", tag: "${image##*:}", pullPolicy: Never}
encryption: {existingSecret: raa-key}
users: []
workloadIdentity:
  - name: cluster
    issuer: $issuer
    audience: $url
    blocked: ["system:serviceaccount:agents:old"]
    rules:
      - name: release
        claims: {sub: "system:serviceaccount:agents:release"}
        shared: true
      - name: agents
        claims: {/kubernetes.io/namespace: agents}
        shared: true
        rules: [{rpId: $rp, authenticate: allow, register: allow}]
caBundle: {configMap: kube-root-ca.crt}
audit: {stdout: true}
gateway: {allowPrivate: [$rp], tls: {existingSecret: raa-tls}}
# The test certificate is trusted for this browser only, by key pin.
passless:
  browserCommand: [/usr/local/bin/chromium, --headless=new, --ignore-certificate-errors-spki-list=$spki]
resources: {requests: {cpu: 100m, memory: 512Mi}, limits: {memory: 2Gi}}
networkPolicy:
  enabled: true
  from:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: agents}}
    - podSelector: {}    # helm test
  extraEgress:
    - to: [{podSelector: {matchLabels: {app: rp}}}]
    - to: [{ipBlock: {cidr: $api/32}}]
      ports: [{port: 6443, protocol: TCP}]
EOT
helm install passless-raa "$chart" -n "$ns" -f "$work/values.yaml" --wait --timeout 120s >/dev/null

say "the agent's pod"
kubectl -n agents create serviceaccount claude >/dev/null
kubectl -n agents create serviceaccount release >/dev/null
kubectl -n agents create serviceaccount old >/dev/null
kubectl -n strangers create serviceaccount claude >/dev/null
kubectl -n agents create configmap agent --from-file="$smoke/drive.js" --from-file="$work/cert.pem" \
	--from-file="$work/raa.pem" >/dev/null
kubectl -n agents apply -f - >/dev/null <<EOT
apiVersion: v1
kind: Pod
metadata: {name: agent}
spec:
  serviceAccountName: claude
  containers:
    - name: agent
      image: $rp_image
      command: [sleep, infinity]
      env:
        - {name: RAA_URL, value: "$url"}
        - {name: NODE_EXTRA_CA_CERTS, value: /app/raa.pem}
        - {name: RP_ORIGIN, value: "https://$rp"}
        - {name: RP_STATE_URL, value: "https://$rp/api/state"}
        - {name: RP_CA, value: /app/cert.pem}
        - {name: RP_ID, value: $rp}
      resources: {requests: {cpu: 10m, memory: 64Mi}, limits: {memory: 256Mi}}
      volumeMounts: [{name: app, mountPath: /app}, {name: raa-token, mountPath: /var/run/secrets/raa}]
  terminationGracePeriodSeconds: 0
  volumes:
    - {name: app, configMap: {name: agent}}
    - name: raa-token
      projected: {sources: [{serviceAccountToken: {path: token, audience: "$url", expirationSeconds: 600}}]}
EOT
kubectl -n agents wait --for=condition=Ready pod/agent --timeout=60s >/dev/null

say "it creates a passkey and signs in with the token of its volume"
# shellcheck disable=SC2016 # expanded in the pod
kubectl -n agents exec agent -- sh -c 'RAA_TOKEN=$(cat /var/run/secrets/raa/token) node /app/drive.js'

say "other tokens"
real=$(kubectl -n agents create token claude --audience "$url")
# As from the cluster, with its key and `claims` changed; or with a key of another, named like the cluster's.
docker exec "$cluster-control-plane" cat /etc/kubernetes/pki/sa.key >"$work/sa.key"
openssl genrsa -out "$work/other.key" 2048 2>/dev/null
# mint KEY CLAIMS
mint() {
	# shellcheck disable=SC2016 # JavaScript
	REAL=$real node -e '
		const [key, claims] = process.argv.slice(1);
		const [header, payload] = process.env.REAL.split(".");
		const changed = { ...JSON.parse(Buffer.from(payload, "base64url")), ...JSON.parse(claims) };
		const signed = `${header}.${Buffer.from(JSON.stringify(changed)).toString("base64url")}`;
		console.log(`${signed}.${crypto.sign("sha256", signed, fs.readFileSync(key)).toString("base64url")}`);
		' "$1" "$2"
}
# initialize TOKEN: the HTTP status, for a session that ends at once.
initialize() {
	# shellcheck disable=SC2016 # JavaScript
	kubectl -n agents exec -i agent -- node -e '
		const headers = { authorization: `Bearer ${fs.readFileSync(0, "utf8").trim()}`,
			"content-type": "application/json", accept: "application/json, text/event-stream" };
		const params = { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "e2e", version: "0" } };
		const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params });
		(async () => {
			const res = await fetch(process.env.RAA_URL, { method: "POST", headers, body });
			await res.text();
			const session = res.headers.get("mcp-session-id");
			if (session) await fetch(process.env.RAA_URL, { method: "DELETE", headers: { ...headers, "mcp-session-id": session } });
			console.log(res.status);
		})();' <<<"$1"
}
# audited PROCESS: its records on the pod's standard output, one JSON object per line.
audited() { k logs deploy/passless-raa -c raa | grep "^{\"audit\":\"$1\""; }
# expect WHAT STATUS OUTCOME TOKEN
expect() {
	local status outcome
	status=$(initialize "$4")
	outcome=$(audited gateway | tail -1 | node -p 'JSON.parse(fs.readFileSync(0)).outcome')
	echo "$1: $status $outcome"
	[ "$status $outcome" = "$2 $3" ]
}
now=$(date +%s)
expect "for the cluster's API" 401 wrong_audience "$(kubectl -n agents exec agent -- cat /var/run/secrets/kubernetes.io/serviceaccount/token)"
expect "for another service" 401 wrong_audience "$(kubectl -n agents create token claude --audience https://other.example)"
expect "for both" 401 other_audience "$(kubectl -n agents create token claude --audience "$url" --audience https://other.example)"
expect "of another namespace" 403 unassigned_subject "$(kubectl -n strangers create token claude --audience "$url")"
expect "of a blocked service account" 403 blocked_subject "$(kubectl -n agents create token old --audience "$url")"
expect "expired" 401 expired_token "$(mint "$work/sa.key" "{\"iat\": $((now - 7200)), \"nbf\": $((now - 7200)), \"exp\": $((now - 3600))}")"
expect "of another issuer" 401 unknown_issuer "$(mint "$work/sa.key" '{"iss": "https://other.example"}')"
expect "of another key" 401 bad_signature "$(mint "$work/other.key" '{}')"
# The same way of making them, unchanged, is accepted: what was refused is what was changed.
status=$(initialize "$(mint "$work/sa.key" '{}')")
echo "unchanged: $status"
[ "$status" = 200 ]

say "another service account has the profile of its own"
status=$(initialize "$(kubectl -n agents create token release --audience "$url")")
echo "release: $status"
[ "$status" = 200 ]

say "the daemon's audit names the service account on every record of a session"
# shellcheck disable=SC2016 # JavaScript
audited daemon | node -e '
	const assert = require("assert");
	const records = fs.readFileSync(0, "utf8").trim().split("\n").map(line => JSON.parse(JSON.parse(line).payload));
	// Those of the start belong to no session.
	const events = records.filter(e => e.profile_id && e.kind !== "profile.create");
	const names = profile => [...new Set(events.filter(e => e.profile_id === profile).map(e => e.external_principal))];
	const account = name => `oidc:cluster:system:serviceaccount:agents:${name}`;
	console.log(`agents: ${names("agents")}, release: ${names("release")}, ${events.length} records`);
	assert.deepEqual(names("agents"), [account("claude")]);
	assert.deepEqual(names("release"), [account("release")]);
	const signed = events.filter(e => e.kind === "operation.terminal" && e.result === "success").map(e => e.action);
	assert.deepEqual(signed, ["register", "authenticate"]);'

say "a renewed certificate is used without a restart"
certificate "$work/renewed"
k create secret tls raa-tls --cert "$work/renewed.pem" --key "$work/renewed.key" --dry-run=client -o yaml |
	k replace -f - >/dev/null
# The kubelet looks at a pod's Secrets once a minute, or when the pod changes.
k annotate pod -l app.kubernetes.io/name=passless-raa e2e=renewed >/dev/null
expected=$(openssl x509 -in "$work/renewed.pem" -noout -fingerprint -sha256 | cut -d= -f2)
for _ in $(seq 1 60); do
	shown=$(kubectl -n agents exec agent -- node -e '
		const socket = require("tls").connect({ host: process.argv[1], port: 8080, rejectUnauthorized: false }, () => {
			console.log(socket.getPeerCertificate().fingerprint256);
			socket.destroy();
		});' "$host")
	if [ "$shown" = "$expected" ]; then break; fi
	sleep 2
done
[ "$shown" = "$expected" ]
restarts=$(k get pods -l app.kubernetes.io/name=passless-raa -o jsonpath='{.items[*].status.containerStatuses[0].restartCount}')
echo "restarts: $restarts"
[ "$restarts" = 0 ]

say "helm test"
helm test passless-raa -n "$ns" --timeout 60s >/dev/null

say "PASS"
