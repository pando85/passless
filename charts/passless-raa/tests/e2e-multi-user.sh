#!/bin/bash
# End-to-end test of the chart with several users, in a throwaway kind cluster: users of Kanidm, their
# passkeys in Vault, both behind a private CA (`caBundle`), and their agents in a pod of another namespace,
# which reaches the gateway through its Service, as the network policy allows.
#
#   agents --OAuth--> Kanidm
#   agents --access token--> Service --> raa-gateway --> each user's browser and store in Vault
#
# Two users register and sign in with their own passkeys, and can use neither the other's passkey nor their
# session; a user who is not listed and one without the scope are refused. Then the pod is replaced, without
# a volume, and both sign in again. A token for the sync of a user's own passkeys (docs/raa/sync-server.md) opens
# /sync/v1 and Vault, and nothing else.
#
# Needs docker, kind, kubectl, helm, node (>= 20) and openssl, and the images of lib.sh.
#   charts/passless-raa/tests/e2e-multi-user.sh
# shellcheck source=SCRIPTDIR/lib.sh
source "$(dirname "$0")/lib.sh"

say "cluster and images"
create_cluster
create_namespace agents

say "relying party https://$rp"
start_relying_party

say "Kanidm with the users alice, bob, carol and mallory, and Vault"
start_services

say "install for alice and bob, without a volume"
k create secret generic raa-key --from-literal=encryption-key="$(openssl rand -base64 32)" >/dev/null
k create configmap private-ca --from-file="$work/ca.crt" >/dev/null
cat >"$work/values.yaml" <<EOT
image: {repository: "${image%:*}", tag: "${image##*:}", pullPolicy: Never}
encryption: {existingSecret: raa-key}
users:
  - {name: alice, subject: $(sub alice)}
  - {name: bob, subject: $(sub bob)}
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
persistence: {enabled: false}
gateway: {allowPrivate: [$rp]}
# The test certificate is trusted for this browser only, by key pin.
passless:
  browserCommand: [/usr/local/bin/chromium, --headless=new, --ignore-certificate-errors-spki-list=$spki]
resources: {requests: {cpu: 100m, memory: 512Mi}, limits: {memory: 2Gi}}
networkPolicy:
  enabled: true
  from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: agents}}}]
  extraEgress:
    - to: [{podSelector: {matchLabels: {app: rp}}}]
    - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: services}}}]
      ports: [{port: 8443, protocol: TCP}]
EOT
helm install passless-raa "$chart" -n "$ns" -f "$work/values.yaml" --wait --timeout 120s >/dev/null

say "the agents' pod"
start_agents drive-oidc.js
drive() {
	# Any HTTP answer will do: the gateway is for the sign-in to check.
	wait_for_service passless-raa kubectl -n agents exec agent -- node -e '
		fetch(process.env.MCP_URL, { signal: AbortSignal.timeout(3000) }).then(
			() => process.exit(0), err => { console.error(err.cause?.code || err.message); process.exit(1); });'
	kubectl -n agents exec agent -- env DRIVE_STEPS="$1" node /app/drive-oidc.js
}

say "each user creates a passkey and signs in, through the Service"
drive register,signin

say "each user's folder in Vault has one passkey"
for user in alice bob; do
	passkeys=$(services exec vault -- env VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=root \
		vault kv list -format=json "secret/passless/$(sub "$user")" | node -p 'JSON.parse(fs.readFileSync(0)).length')
	echo "$user: $passkeys"
	[ "$passkeys" = 1 ]
done

say "the sync: its token and the agents' token open different paths"
# shellcheck disable=SC2016 # JavaScript
kubectl -n agents exec agent -- node -e '
	const { accessToken, syncToken } = require("/app/kanidm.js");
	const { password } = JSON.parse(process.env.USERS).alice;
	const base = new URL(process.env.MCP_URL).origin;
	const ask = async (path, token, method = "GET") => {
		const res = await fetch(base + path, { method, headers: { authorization: `Bearer ${token}` } });
		const text = await res.text();
		console.log(method, path, res.status, text.slice(0, 300));
		return { status: res.status, text };
	};
	(async () => {
		const sync = (await syncToken("alice", password)).access_token;
		const agent = (await accessToken("alice", password)).access_token;
		const info = await ask("/sync/v1/info", sync);
		const list = await ask("/sync/v1/passkeys", sync);
		if (info.status !== 200 || JSON.parse(list.text).items.length !== 1) throw new Error("the sync does not work");
		for (const { status } of [await ask("/sync/v1/info", agent), await ask("/mcp", sync, "DELETE")]) {
			if (![401, 403].includes(status)) throw new Error("a token opens the other path");
		}
	})().catch(err => { console.error(err.message); process.exit(1); });'

say "only the agents' namespace reaches the gateway"
# reach NAMESPACE POD: what a connection from there to the gateway's Service ends in.
reach() {
	# shellcheck disable=SC2016 # JavaScript
	kubectl -n "$1" exec "$2" -- node -e '
		const socket = require("net").connect({ host: process.argv[1], port: 8080, timeout: 3000 });
		const end = result => { console.log(result); process.exit(0); };
		socket.on("connect", () => end("connected")).on("error", err => end(err.code)).on("timeout", () => end("timeout"));
		' "passless-raa.$ns.svc.cluster.local"
}
from_agents=$(reach agents agent)
from_rp=$(reach "$ns" rp)
echo "agents: $from_agents, relying party: $from_rp"
# Not just any failure: a wrong name would be ENOTFOUND.
[ "$from_agents" = connected ]
[[ $from_rp == timeout || $from_rp == ECONNREFUSED ]]

say "replace the pod, which has no volume: the passkeys are in Vault"
k delete pod -l app.kubernetes.io/instance=passless-raa >/dev/null
k rollout status deploy/passless-raa --timeout=90s >/dev/null
drive signin

say "PASS"
