{{- define "passless-raa.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/* Truncated at 63 characters, which some name fields are limited to (DNS). */}}
{{- define "passless-raa.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end }}
{{- end }}
{{- end }}

{{- define "passless-raa.version" -}}
{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end }}

{{- define "passless-raa.image" -}}
{{ .Values.image.repository }}:{{ include "passless-raa.version" . }}
{{- end }}

{{- define "passless-raa.selectorLabels" -}}
app.kubernetes.io/name: {{ include "passless-raa.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: gateway
{{- end }}

{{- define "passless-raa.commonLabels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: passless
app.kubernetes.io/version: {{ include "passless-raa.version" . | splitList "@" | first | trunc 63 | quote }}
{{- with .Values.additionalLabels }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{- define "passless-raa.labels" -}}
{{ include "passless-raa.commonLabels" . }}
{{ include "passless-raa.selectorLabels" . }}
{{- end }}

{{- define "passless-raa.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "passless-raa.fullname" .) .Values.serviceAccount.name }}
{{- else -}}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "passless-raa.configMapName" -}}
{{- default (include "passless-raa.fullname" .) .Values.existingConfigMap }}
{{- end }}

{{/* A user's rules as JSON: the shared ones and their own or, without any, sign-in at every site. */}}
{{- define "passless-raa.rules" -}}
{{- $rules := concat .shared (.user.rules | default list) -}}
{{- $rules | default (list (dict "rpId" "*" "authenticate" "allow")) | toJson -}}
{{- end }}

{{/* The claim rules of every issuer as JSON. */}}
{{- define "passless-raa.claimRules" -}}
{{- $rules := .Values.oidc.rules | default list -}}
{{- range .Values.workloadIdentity -}}
{{- $rules = concat $rules .rules -}}
{{- end -}}
{{- $rules | toJson -}}
{{- end }}

{{/* Issuers that give tokens to everyone with an account there, and the claims that say whose a token is. The same as in
raa-gateway's src/public_issuer.rs. */}}
{{- define "passless-raa.publicIssuers" -}}
https://token.actions.githubusercontent.com: [repository_id, repository_owner_id, repository, repository_owner, sub]
https://gitlab.com: [job_project_id, job_namespace_id, project_id, namespace_id, job_project_path, job_namespace_path, project_path, namespace_path, sub]
https://accounts.google.com: [sub, hd, /google/compute_engine/project_id]
https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0: [sub, oid]
https://app.terraform.io: [terraform_organization_id, terraform_project_id, terraform_workspace_id, terraform_organization_name, terraform_full_workspace, sub]
https://app.eu.terraform.io: [terraform_organization_id, terraform_project_id, terraform_workspace_id, terraform_organization_name, terraform_full_workspace, sub]
https://agent.buildkite.com: [pipeline_id, organization_id, organization_slug, sub]
{{- end -}}

{{/* What a `sub` begins with, up to its first colon, where its format can be configured. */}}
{{- define "passless-raa.publicSubjects" -}}
https://token.actions.githubusercontent.com: [repo, repository, repository_id, repository_owner, repository_owner_id]
{{- end -}}

{{/* A pattern for the `sub` of tokens of the issuer `.` that say whose they are. */}}
{{- define "passless-raa.ownedSubject" -}}
{{- with get (include "passless-raa.publicSubjects" . | fromYaml) (regexReplaceAll "/+$" . "") -}}
^({{ join "|" . }}):
{{- end -}}
{{- end -}}

{{/* A list of claim rules as [[oidc.rules]] of the issuer before it. */}}
{{- define "passless-raa.claimRulesConfig" -}}
{{- range . }}
{{- $claims := list }}
{{- range $claim, $values := .claims }}
{{- $claims = append $claims (printf "%s = %s" (toJson $claim) (toJson $values)) }}
{{- end }}

[[oidc.rules]]
claims = { {{ join ", " $claims }} }
profile = {{ toJson .name }}
shared = {{ .shared }}
{{- with .server }}
server = {{ toJson . }}
{{- end }}
{{- with .maxSessions }}
max_sessions = {{ int . }}
{{- end }}
{{- end }}
{{- end }}

{{/*
The profiles as JSON, each with a name and rules: one for each user, and one for each name in the claim rules, where
several entries may lead to the same profile and one of them may have its rules.
*/}}
{{- define "passless-raa.profiles" -}}
{{- $profiles := .Values.users | default list -}}
{{- $shared := list -}}
{{- $claimRules := include "passless-raa.claimRules" . | fromJsonArray -}}
{{- range $entry := $claimRules -}}
{{- if gt (int (.maxSessions | default 0)) (int $.Values.gateway.maxSessionsPerUser) -}}
{{- fail (printf "the claim rule for %q: maxSessions is over gateway.maxSessionsPerUser, which is the most" .name) -}}
{{- end -}}
{{- if not (has $entry.name $shared) -}}
{{- $shared = append $shared $entry.name -}}
{{- $rules := list -}}
{{- range $claimRules -}}
{{- if and (eq .name $entry.name) .rules -}}
{{- $rules = .rules -}}
{{- end -}}
{{- end -}}
{{- $profiles = append $profiles (dict "name" $entry.name "rules" $rules) -}}
{{- end -}}
{{- end -}}
{{- $profiles | toJson -}}
{{- end }}

{{/* Not empty if the pods work together. Older releases have no such values. */}}
{{- define "passless-raa.peers" -}}
{{- if (.Values.peers).enabled -}}true{{- end -}}
{{- end }}

{{- define "passless-raa.replicas" -}}
{{- .Values.replicaCount | default 1 | int -}}
{{- end }}

{{/* The headless Service of the pods. */}}
{{- define "passless-raa.peersName" -}}
{{- printf "%s-peers" (include "passless-raa.fullname" . | trunc 57 | trimSuffix "-") -}}
{{- end }}

{{/* What the pods look each other up by, and the name in their certificate. Without the cluster's domain, which differs. */}}
{{- define "passless-raa.peersHost" -}}
{{- printf "%s.%s.svc" (include "passless-raa.peersName" .) .Release.Namespace -}}
{{- end }}

{{/* The defaults also for a release that is upgraded with --reuse-values from a chart without them. */}}
{{- define "passless-raa.drainTimeout" -}}
{{- $seconds := .Values.peers.drainTimeout -}}
{{- if kindIs "invalid" $seconds }}600{{ else }}{{ int $seconds }}{{ end -}}
{{- end }}

{{- define "passless-raa.handleKey" -}}
{{- (.Values.peers.handleKey).key | default "handle-key" -}}
{{- end }}

{{/*
Seconds until the pod is killed. With peers: the time to drain, and then at least what the gateway takes to stop, which is
45, and 2 more for each second of its shutdown_grace above 5 (tools/raa-gateway/README.md, "Stopping").
*/}}
{{- define "passless-raa.gracePeriod" -}}
{{- $seconds := int .Values.terminationGracePeriodSeconds -}}
{{- if include "passless-raa.peers" . -}}
{{- $needed := 45 -}}
{{- range .Values.env -}}
{{- if and (eq .name "RAA_GATEWAY_SHUTDOWN_GRACE") .value -}}
{{- $needed = add 45 (mul 2 (max 0 (sub (int .value) 5))) -}}
{{- end -}}
{{- end -}}
{{- $seconds = add (max $seconds $needed) (include "passless-raa.drainTimeout" . | int) -}}
{{- end -}}
{{- $seconds -}}
{{- end }}

{{/* Combinations that cannot work, or would not do what they seem to. */}}
{{- define "passless-raa.validate" -}}
{{- $v := .Values -}}
{{- if and (not $v.pass.enabled) (not $v.encryption.existingSecret) -}}
{{- fail "encryption.existingSecret is required: a Secret with the key that encrypts the passkeys. Create one with: kubectl create secret generic passless-raa --from-literal=encryption-key=\"$(openssl rand -base64 32)\" and keep a copy, without it the passkeys are lost" -}}
{{- end -}}
{{- if and $v.pass.enabled (or (not $v.pass.gitUrl) (not $v.pass.existingSecret)) -}}
{{- fail "pass.enabled needs pass.gitUrl and pass.existingSecret" -}}
{{- end -}}
{{- if and $v.pass.enabled $v.vault.enabled -}}
{{- fail "pass.enabled and vault.enabled exclude each other" -}}
{{- end -}}
{{- if and (gt (include "passless-raa.replicas" . | int) 1) (not (include "passless-raa.peers" .)) -}}
{{- fail "replicaCount: more than one replica needs peers.enabled, or a request for a session would often reach a pod that does not have it" -}}
{{- end -}}
{{- if include "passless-raa.peers" . -}}
{{- if $v.existingConfigMap -}}
{{- fail "peers.enabled cannot be used with existingConfigMap: the chart cannot see there whether all passkeys are in Vault" -}}
{{- end -}}
{{- if not $v.vault.enabled -}}
{{- fail "peers.enabled needs vault.enabled: only passkeys in Vault are the same in every pod. With passkeys on a volume or in a password store (pass.enabled), run one pod without peers" -}}
{{- end -}}
{{- if $v.persistence.enabled -}}
{{- fail "peers.enabled needs persistence.enabled=false: every pod has its own /data. What is left there with Vault is the audit, which goes with the pod: collect it with audit.stdout" -}}
{{- end -}}
{{- if not ($v.peers.tls).existingSecret -}}
{{- fail (printf "peers.tls.existingSecret is required: a Secret with tls.crt, tls.key and ca.crt. The certificate needs the DNS name %s, from a CA that signs nothing else" (include "passless-raa.peersHost" .)) -}}
{{- end -}}
{{- if eq $v.peers.tls.existingSecret ($v.gateway.tls).existingSecret -}}
{{- fail "peers.tls.existingSecret is gateway.tls.existingSecret: the pods need a certificate from a CA of their own, since whoever has one of the same CA is taken for a pod" -}}
{{- end -}}
{{- if not ($v.peers.handleKey).existingSecret -}}
{{- fail "peers.handleKey.existingSecret is required: a Secret with the key that signs the session IDs. Create one with: kubectl create secret generic raa-handles --from-literal=handle-key=\"$(openssl rand -base64 32)\"" -}}
{{- end -}}
{{- if eq (include "passless-raa.handleKey" .) ($v.peers.handleKey.previousKey | default "") -}}
{{- fail "peers.handleKey.previousKey is peers.handleKey.key: it names the other key while you change it" -}}
{{- end -}}
{{- range $v.env -}}
{{- if regexMatch "^RAA_GATEWAY_(PEER|DRAIN|HANDLE)_" .name -}}
{{- fail (printf "env: with peers.enabled the chart sets %s itself, from the values of peers" .name) -}}
{{- end -}}
{{- if and (eq .name "RAA_GATEWAY_SHUTDOWN_GRACE") (not .value) -}}
{{- fail "env: with peers.enabled, RAA_GATEWAY_SHUTDOWN_GRACE needs a value here and not valueFrom: the grace period of the pod follows it" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if and $v.metrics.serviceMonitor.enabled (not $v.metrics.enabled) -}}
{{- fail "metrics.serviceMonitor.enabled needs metrics.enabled" -}}
{{- end -}}
{{- $labels := include "passless-raa.labels" . | fromYaml -}}
{{- range $label, $_ := $v.metrics.serviceMonitor.labels -}}
{{- if hasKey $labels $label -}}
{{- fail (printf "metrics.serviceMonitor.labels: the chart sets %q itself" $label) -}}
{{- end -}}
{{- end -}}
{{- if and $v.persistence.keep (not $v.persistence.enabled) (not $v.vault.enabled) (not $v.pass.enabled) -}}
{{- fail "persistence.enabled=false loses the passkeys with the pod. Keep them in Vault (vault.enabled), or set persistence.keep=false to accept it" -}}
{{- end -}}
{{- if not $v.existingConfigMap -}}
{{- $profiles := include "passless-raa.profiles" . | fromJsonArray -}}
{{- if not $profiles -}}
{{- fail "users is empty: name at least one, e.g. users[0].name=alice" -}}
{{- end -}}
{{- if and $v.oidc.rules (not $v.oidc.enabled) -}}
{{- fail "oidc.rules needs oidc.enabled" -}}
{{- end -}}
{{- if and $v.oidc.blocked (not $v.oidc.enabled) -}}
{{- fail "oidc.blocked needs oidc.enabled" -}}
{{- end -}}
{{- if and $v.oidc.rules $v.vault.enabled -}}
{{- fail "oidc.rules cannot be used with vault.enabled: a store in Vault belongs to one user, and the profile of a rule is shared" -}}
{{- end -}}
{{- if and $v.workloadIdentity $v.vault.enabled -}}
{{- fail "workloadIdentity cannot be used with vault.enabled: a store in Vault belongs to one user, and the profile of a rule is shared" -}}
{{- end -}}
{{- $issuers := ternary (list $v.oidc) list $v.oidc.enabled -}}
{{- $issuerNames := list -}}
{{- $issuerUrls := list -}}
{{- range concat $issuers $v.workloadIdentity -}}
{{- if or (has .name $issuerNames) (has .issuer $issuerUrls) -}}
{{- fail (printf "oidc and workloadIdentity: the name or the issuer of %q is listed twice" .name) -}}
{{- end -}}
{{- $issuerNames = append $issuerNames .name -}}
{{- $issuerUrls = append $issuerUrls .issuer -}}
{{- $name := .name -}}
{{- $issuer := regexReplaceAll "/+$" .issuer "" -}}
{{- $ownedSubject := include "passless-raa.ownedSubject" .issuer -}}
{{- $owner := get (include "passless-raa.publicIssuers" $ | fromYaml) $issuer -}}
{{- if $owner -}}
{{- range $rule := .rules -}}
{{- $owned := false -}}
{{- range $claim, $values := $rule.claims -}}
{{- if or (has $claim $owner) (and (regexMatch "^/[^/]" $claim) (has (trimPrefix "/" $claim) $owner)) -}}
{{- $strangers := false -}}
{{- if has $claim (list "sub" "/sub") -}}
{{- range ternary $values (list $values) (kindIs "slice" $values) -}}
{{- if not (regexMatch $ownedSubject .) -}}{{- $strangers = true -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- if not $strangers -}}{{- $owned = true -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- if not $owned -}}
{{- fail (printf "%s: everyone can get tokens of %s, so a rule must say whose they are: it needs one of the claims %s%s" $name $issuer (join ", " $owner) (ternary (printf " (that matches %s)" $ownedSubject) "" (ne $ownedSubject ""))) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- range $v.workloadIdentity -}}
{{- if eq .audience .issuer -}}
{{- fail (printf "workloadIdentity: the audience of %q is its issuer, not this server" .name) -}}
{{- end -}}
{{- if has .audience (list "https://kubernetes.default.svc" "https://kubernetes.default.svc.cluster.local") -}}
{{- fail (printf "workloadIdentity: the audience of %q is the Kubernetes API, not this server" .name) -}}
{{- end -}}
{{- end -}}
{{- /* TOML gives such a table to the last [[oidc]] before it, whichever that is: it could block nobody. */ -}}
{{- if and $v.workloadIdentity (hasSuffix "." (regexFind `(?m)^\s*\[\[\s*["']?oidc["']?\s*[.\]]` $v.gateway.extraConfig)) -}}
{{- fail "gateway.extraConfig: with workloadIdentity it is not clear whose the [[oidc.users]] and [[oidc.rules]] there are: use the values `blocked` and `rules` of oidc and of each workloadIdentity" -}}
{{- end -}}
{{- $withRules := list -}}
{{- range include "passless-raa.claimRules" . | fromJsonArray -}}
{{- if .rules -}}
{{- if has .name $withRules -}}
{{- fail (printf "claim rules: more than one entry sets the rules of the profile %q. They belong to the profile: put them all in one entry" .name) -}}
{{- end -}}
{{- $withRules = append $withRules .name -}}
{{- end -}}
{{- end -}}
{{- if and $v.pass.enabled (gt (len $profiles) 1) -}}
{{- fail "pass.enabled serves one user: a password store cannot be shared" -}}
{{- end -}}
{{- if and $v.oidc.enabled (or (not $v.oidc.issuer) (not $v.oidc.audiences) (not $v.oidc.requiredScopes)) -}}
{{- fail "oidc.enabled needs oidc.issuer, oidc.audiences and oidc.requiredScopes" -}}
{{- end -}}
{{- if and $v.oidc.soleAudience (ne (len $v.oidc.audiences) 1) -}}
{{- fail "oidc.soleAudience needs exactly one of oidc.audiences, the name of this server" -}}
{{- end -}}
{{- if and $v.oidc.enabled $v.oidc.advertisedScopes (not $v.oidc.resource) -}}
{{- fail "oidc.advertisedScopes needs oidc.resource: nothing is advertised without it" -}}
{{- end -}}
{{- if and $v.vault.enabled (or (not $v.oidc.enabled) (not $v.vault.address)) -}}
{{- fail "vault.enabled needs vault.address and oidc.enabled: a user's access token opens their store" -}}
{{- end -}}
{{- if $v.sync.enabled -}}
{{- if or (not $v.oidc.enabled) (not $v.sync.issuer) (not $v.sync.audiences) (not $v.sync.requiredScopes) -}}
{{- fail "sync.enabled needs oidc.enabled, sync.issuer, sync.audiences and sync.requiredScopes" -}}
{{- end -}}
{{- if $v.pass.enabled -}}
{{- fail "sync.enabled cannot be used with pass.enabled: git already brings the passkeys of a password store" -}}
{{- end -}}
{{- if and $v.vault.enabled (eq $v.vault.sync.role $v.vault.role) (eq ($v.vault.sync.authMount | default $v.vault.authMount) $v.vault.authMount) -}}
{{- fail "vault.sync.role is vault.role: the sync needs a role of its own, which refuses the tokens of agents" -}}
{{- end -}}
{{- end -}}
{{- if and $v.firecrawl.enabled (or (not $v.firecrawl.url) (not $v.firecrawl.sites)) -}}
{{- fail "firecrawl.enabled needs firecrawl.url and firecrawl.sites" -}}
{{- end -}}
{{- $names := list -}}
{{- $subjects := list -}}
{{- range $profiles -}}
{{- if has .name $names -}}{{- fail (printf "users and claim rules: %q is listed twice" .name) -}}{{- end -}}
{{- $names = append $names .name -}}
{{- range concat $v.rules (.rules | default list) -}}
{{- if and (eq .rpId "*") (eq (.register | default "deny") "allow") -}}
{{- fail "rules: rpId \"*\" cannot have register=allow. Passless creates passkeys only at sites with their own rule" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- range $v.users -}}
{{- if .subject -}}
{{- if not $v.oidc.enabled -}}{{- fail (printf "users: %q has a subject, which needs oidc.enabled" .name) -}}{{- end -}}
{{- if has .subject $subjects -}}{{- fail (printf "users: the subject of %q is listed twice" .name) -}}{{- end -}}
{{- if has .subject ($v.oidc.blocked | default list) -}}{{- fail (printf "users: %q is also in oidc.blocked: write blocked=true in users instead" .name) -}}{{- end -}}
{{- $subjects = append $subjects .subject -}}
{{- $ownedSubject := include "passless-raa.ownedSubject" $v.oidc.issuer -}}
{{- if not (regexMatch $ownedSubject .subject) -}}
{{- fail (printf "users: the subject of %q does not say whose the token is, and everyone can get tokens of %s: it must match %s, or use oidc.rules" .name $v.oidc.issuer $ownedSubject) -}}
{{- end -}}
{{- else if $v.vault.enabled -}}
{{- fail (printf "users: %q needs a subject: with vault.enabled, their access token opens their store" .name) -}}
{{- end -}}
{{- if and .blocked (not .subject) -}}
{{- fail (printf "users: %q cannot be blocked without a subject: revoke the token instead (raa-gateway token revoke)" .name) -}}
{{- end -}}
{{- end -}}
{{- if and $v.sync.enabled (not $subjects) -}}
{{- fail "sync.enabled needs users with a subject: others have no store of their own" -}}
{{- end -}}
{{- if and $v.oidc.enabled (not $subjects) (not $v.oidc.rules) -}}
{{- fail "oidc.enabled needs users with a subject, or oidc.rules" -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
Limit of the daemon's audit log in MiB; 0: none. Not `default`, which takes 0 for no value.
*/}}
{{- define "passless-raa.auditMaxMib" -}}
{{- $max := .Values.audit.daemonMaxMib -}}
{{- if kindIs "invalid" $max -}}512{{- else -}}{{ int $max }}{{- end -}}
{{- end -}}

{{/*
What each user may write into it in a day, in MiB; 0: any amount.
*/}}
{{- define "passless-raa.userMibPerDay" -}}
{{- $max := .Values.audit.userMibPerDay -}}
{{- if kindIs "invalid" $max -}}8{{- else -}}{{ int $max }}{{- end -}}
{{- end -}}

{{/*
What the pod must start again for: both files, but without what the daemon and the gateway apply while they run. That is the
rules for sites, and who gets which of the profiles.
*/}}
{{- define "passless-raa.restartConfig" -}}
{{- $v := .Values -}}
{{- if .Values.passless.reloadRules -}}
{{- $v = deepCopy .Values -}}
{{- $_ := set $v "rules" list -}}
{{- $entries := concat ($v.users | default list) ($v.oidc.rules | default list) -}}
{{- range $v.workloadIdentity -}}{{- $entries = concat $entries (.rules | default list) -}}{{- end -}}
{{- range $entries -}}{{- $_ := unset . "rules" -}}{{- end -}}
{{- end -}}
{{- $context := dict "Values" $v "Chart" .Chart "Release" .Release "Template" .Template "withoutPeople" .Values.passless.reloadRules -}}
{{- include "passless-raa.config" $context }}
{{ include "passless-raa.gatewayConfig" $context }}
{{- end }}
{{- define "passless-raa.restartId" -}}
{{ include "passless-raa.restartConfig" . | sha256sum }}
{{- end }}

{{/*
config.toml. A JSON string or array of strings is valid TOML. `toToml` is not used: it writes the
integers of the values as floats, which Passless refuses. With `restartId`, a pod that a change replaces
applies nothing of it while it still runs.
*/}}
{{- define "passless-raa.config" -}}
{{- $v := .Values -}}
{{- $profiles := include "passless-raa.profiles" . | fromJsonArray -}}
{{- $registering := list -}}
{{- $everywhere := list -}}
{{- range $user := $profiles -}}
{{- range include "passless-raa.rules" (dict "shared" $v.rules "user" $user) | fromJsonArray -}}
{{- if and (eq (.register | default "deny") "allow") (not (has $user.name $registering)) -}}
{{- $registering = append $registering $user.name -}}
{{- end -}}
{{- if and (eq .rpId "*") (eq (.authenticate | default "deny") "allow") (not (has $user.name $everywhere)) -}}
{{- $everywhere = append $everywhere $user.name -}}
{{- end -}}
{{- end -}}
{{- end -}}
backend_type = {{ ternary "pass" "local" $v.pass.enabled | toJson }}
agents_only = true

[local]
path = "/data/fido2"

[agents]
enabled = true
audit_path = "/data/agent-audit"
audit_max_mib = {{ include "passless-raa.auditMaxMib" . }}
{{- if $v.passless.reloadRules }}
reload_on_change = true
{{- with .restartId }}
restart_id = {{ toJson . }}
{{- end }}
{{- end }}
state_dir = "/data/agent-state"
browser_path = "/usr/local/bin/chromium"
browser_profile_mib = {{ int ($v.passless.browserProfileMib | default 128) }}
{{- with $registering }}
acknowledge_same_user_registration = {{ toJson . }}
{{- end }}
{{- with $everywhere }}
acknowledge_global_same_user = {{ toJson . }}
{{- end }}

{{- /* TOML allows a table only once, so one in `extraConfig` replaces it. */ -}}
{{- if not (regexMatch `(?m)^\s*\[\s*["']?agents["']?\s*\.\s*["']?limits["']?\s*\]` ($v.passless.extraConfig | default "")) }}

[agents.limits]
max_requests_per_session = 2
{{- end }}
{{- if not (regexMatch `(?m)^\s*\[\s*["']?agents["']?\s*\.\s*["']?quota["']?\s*\]` ($v.passless.extraConfig | default "")) }}

[agents.quota]
audit_mib_per_day = {{ include "passless-raa.userMibPerDay" . }}
{{- end }}
{{- if $v.vault.enabled }}

[agents.vault]
address = {{ toJson $v.vault.address }}
role = {{ toJson $v.vault.role }}
auth_mount = {{ toJson $v.vault.authMount }}
kv_mount = {{ toJson $v.vault.kvMount }}
prefix = {{ toJson $v.vault.prefix }}
user_claim = {{ toJson $v.vault.userClaim }}
{{- with $v.vault.namespace }}
namespace = {{ toJson . }}
{{- end }}
{{- if $v.sync.enabled }}

[agents.vault.sync]
role = {{ toJson $v.vault.sync.role }}
{{- with $v.vault.sync.authMount }}
auth_mount = {{ toJson . }}
{{- end }}
{{- end }}
{{- end }}
{{- if $v.firecrawl.enabled }}

[agents.firecrawl]
url = {{ toJson $v.firecrawl.url }}
sites = {{ toJson $v.firecrawl.sites }}
timeout = {{ int $v.firecrawl.timeout }}
{{- end }}
{{- range $user := $profiles }}
{{- $profile := printf "agents.profiles.%s" (toJson $user.name) }}

[{{ $profile }}]
mode = "same-user"
principal_user = "passless"
browser_cdp_expose = {{ $v.passless.browserCdpExpose | default "pipe" | toJson }}
max_session_ttl = {{ int $v.passless.maxSessionTtl }}
max_operations = {{ int $v.passless.maxOperations }}
{{- with $v.passless.browserCommand }}
browser_command = {{ toJson . }}
{{- end }}
{{- if $v.vault.enabled }}

[{{ $profile }}.storage.vault]
{{- else if not $v.pass.enabled }}

[{{ $profile }}.storage.local]
path = {{ printf "/data/users/%s/fido2" $user.name | toJson }}
pin_path = {{ printf "/data/users/%s/pin" $user.name | toJson }}
{{- end }}
{{- range include "passless-raa.rules" (dict "shared" $v.rules "user" $user) | fromJsonArray }}

[[{{ $profile }}.rules]]
rp_id = {{ toJson .rpId }}
authenticate = {{ .authenticate | default "deny" | toJson }}
register = {{ .register | default "deny" | toJson }}
{{- end }}
{{- end }}
{{- with $v.passless.extraConfig }}

{{ . | trim }}
{{- end }}
{{- end }}

{{/* What the gateway's port speaks, which is also the port's name: some proxies go by that. */}}
{{- define "passless-raa.scheme" -}}
{{ ternary "https" "http" (not (empty (.Values.gateway.tls).existingSecret)) }}
{{- end }}

{{/* gateway.toml. The top-level keys come before the tables. */}}
{{- define "passless-raa.gatewayConfig" -}}
{{- $v := .Values -}}
listen = "0.0.0.0:8080"
audit_log = "/data/gateway-audit.jsonl"
audit_max_bytes = {{ int64 $v.audit.gatewayMaxBytes }}
audit_mib_per_day = {{ include "passless-raa.userMibPerDay" . }}
server = {{ toJson $v.gateway.server }}
idle_timeout = {{ int $v.gateway.idleTimeout }}
max_sessions_per_token = {{ int $v.gateway.maxSessionsPerUser }}
max_session_starts_per_hour = {{ int $v.gateway.maxSessionStartsPerHour }}
max_sessions = {{ int $v.gateway.maxSessions }}
allowed_origins = {{ toJson $v.gateway.allowedOrigins }}
trusted_proxies = {{ toJson $v.gateway.trustedProxies }}
reload_on_change = {{ $v.passless.reloadRules }}
{{- if and .restartId $v.passless.reloadRules }}
restart_id = {{ toJson .restartId }}
{{- end }}
allow_private = {{ toJson $v.gateway.allowPrivate }}
{{- range $v.workloadIdentity }}

[[oidc]]
name = {{ toJson .name }}
issuer = {{ toJson .issuer }}
audiences = [{{ toJson .audience }}]
sole_audience = true
{{- with .jwksUrl }}
jwks_url = {{ toJson . }}
{{- end }}
{{- if not $.withoutPeople }}
{{- range .blocked }}

[[oidc.users]]
subject = {{ toJson . }}
blocked = true
{{- end }}
{{- include "passless-raa.claimRulesConfig" .rules }}
{{- end }}
{{- end }}
{{- if $v.oidc.enabled }}

[[oidc]]
name = {{ toJson $v.oidc.name }}
issuer = {{ toJson $v.oidc.issuer }}
audiences = {{ toJson $v.oidc.audiences }}
{{- if $v.oidc.soleAudience }}
sole_audience = true
{{- end }}
{{- with $v.oidc.resource }}
resource = {{ toJson . }}
{{- end }}
{{- with $v.oidc.advertisedScopes }}
advertised_scopes = {{ toJson . }}
{{- end }}
required_scopes = {{ toJson $v.oidc.requiredScopes }}
{{- with $v.oidc.jwksUrl }}
jwks_url = {{ toJson . }}
{{- end }}
unlock_store = {{ $v.vault.enabled }}
{{- if not .withoutPeople }}
{{- range $v.users }}
{{- if .subject }}

[[oidc.users]]
subject = {{ toJson .subject }}
profile = {{ toJson .name }}
{{- if .blocked }}
blocked = true
{{- end }}
{{- end }}
{{- end }}
{{- range $v.oidc.blocked }}

[[oidc.users]]
subject = {{ toJson . }}
blocked = true
{{- end }}
{{- include "passless-raa.claimRulesConfig" $v.oidc.rules }}
{{- end }}
{{- end }}
{{- if $v.sync.enabled }}

[sync]
issuer = {{ toJson $v.sync.issuer }}
audiences = {{ toJson $v.sync.audiences }}
required_scopes = {{ toJson $v.sync.requiredScopes }}
{{- with $v.sync.jwksUrl }}
jwks_url = {{ toJson . }}
{{- end }}
users_of = {{ toJson $v.oidc.name }}
{{- end }}
{{- with $v.gateway.extraConfig }}

{{ . | trim }}
{{- end }}
{{- end }}

{{/* The Service with the metrics, which is also Prometheus' name for the job. */}}
{{- define "passless-raa.metricsName" -}}
{{- printf "%s-metrics" (include "passless-raa.fullname" . | trunc 55 | trimSuffix "-") -}}
{{- end -}}
