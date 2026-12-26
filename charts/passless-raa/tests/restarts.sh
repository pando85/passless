#!/bin/bash
# Which changes of the values replace the pods, and which ones the running pods apply. Needs helm.
set -euo pipefail

chart=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/raa-restarts.XXXXXX")
trap 'rm -rf "$work"' EXIT
cat >"$work/values.yaml" <<'EOT'
encryption: {existingSecret: raa-key}
rules: [{rpId: a.example, authenticate: allow}]
users: [{name: carol, subject: c}, {name: alice, subject: a, rules: [{rpId: b.example, authenticate: allow}]}]
oidc:
  enabled: true
  issuer: https://idp.example
  audiences: [mcp]
  requiredScopes: [s]
  rules: [{name: team, claims: {role: staff}, shared: true, rules: [{rpId: a.example, authenticate: allow}]}]
workloadIdentity:
  - name: cluster
    issuer: https://cluster.example
    audience: raa
    rules: [{name: agents, claims: {ns: agents}, shared: true, rules: [{rpId: a.example, authenticate: allow}]}]
EOT
template() { helm template raa "$chart" -f "$work/values.yaml" --show-only "templates/$1.yaml" "${@:2}"; }
restart_id() { template configmap "$@" | grep '^ *restart_id = '; }

# changes yes|no VALUE...: whether these values replace the pods. If so, the old ones have to know it from their
# configuration, so that they apply nothing of it.
changes() {
	local expected=$1 changed=yes
	shift
	template deployment "${always[@]}" >"$work/before"
	template deployment "${always[@]}" "$@" >"$work/after"
	if cmp -s "$work/before" "$work/after"; then changed=no; fi
	echo "new pods: $changed: ${always[*]} $*"
	[ "$changed" = "$expected" ]
	[ -z "$follow" ] || {
		changed=yes
		if [ "$(restart_id "${always[@]}")" = "$(restart_id "${always[@]}" "$@" || true)" ]; then changed=no; fi
		[ "$changed" = "$expected" ]
	}
}

always=() follow=1
changes no --set-json 'rules=[]'
changes no --set-json 'rules=[{"rpId":"*","authenticate":"allow"},{"rpId":"a.example","register":"allow"}]'
changes no --set-json 'users[1].rules=[]'
changes no --set-json 'oidc.rules[0].rules=[{"rpId":"c.example","register":"allow"}]'
changes no --set-json 'workloadIdentity[0].rules[0].rules=[]'
changes no --set 'users[1].blocked=true'
changes no --set 'users[1].subject=other'
changes no --set-json 'oidc.blocked=["m"]'
changes no --set-json 'workloadIdentity[0].blocked=["m"]'
changes no --set 'oidc.rules[0].claims.role=ops'
changes no --set 'workloadIdentity[0].rules[0].claims.ns=other'
changes yes --set-json 'users[2]={"name":"bob","subject":"b"}'
changes yes --set-json 'users=[{"name":"carol","subject":"c"}]'
changes yes --set 'oidc.rules[0].name=other'
changes yes --set 'oidc.audiences[0]=other'
changes yes --set passless.maxOperations=5
changes yes --set gateway.maxSessions=9
changes yes --set passless.reloadRules=false

always=(--set passless.reloadRules=false) follow=
changes yes --set-json 'rules=[]'
changes yes --set 'users[1].blocked=true'
