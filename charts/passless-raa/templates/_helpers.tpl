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
{{- if eq (trimSuffix "/" .issuer) "https://token.actions.githubusercontent.com" -}}
{{- $name := .name -}}
{{- range $rule := .rules -}}
{{- $owned := false -}}
{{- range list "sub" "repository_id" "repository_owner_id" "repository" "repository_owner" -}}
{{- if or (hasKey $rule.claims .) (hasKey $rule.claims (printf "/%s" .)) -}}{{- $owned = true -}}{{- end -}}
{{- end -}}
{{- if not $owned -}}
{{- fail (printf "%s: a rule lets in the workflows of everyone on GitHub: it needs repository_id, or another claim that names the owner" $name) -}}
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
{{- if has .subject ($v.oidc.blocked | default list) -}}{{- fail (printf "users: %q is also in oidc.blocked: remove one of the two" .name) -}}{{- end -}}
{{- $subjects = append $subjects .subject -}}
{{- else if $v.vault.enabled -}}
{{- fail (printf "users: %q needs a subject: with vault.enabled, their access token opens their store" .name) -}}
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
config.toml. A JSON string or array of strings is valid TOML. `toToml` is not used: it writes the
integers of the values as floats, which Passless refuses.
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
state_dir = "/data/agent-state"
browser_path = "/usr/local/bin/chromium"
browser_profile_mib = {{ int ($v.passless.browserProfileMib | default 128) }}
{{- with $registering }}
acknowledge_same_user_registration = {{ toJson . }}
{{- end }}
{{- with $everywhere }}
acknowledge_global_same_user = {{ toJson . }}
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
browser_cdp_expose = "port"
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
server = {{ toJson $v.gateway.server }}
idle_timeout = {{ int $v.gateway.idleTimeout }}
max_sessions_per_token = {{ int $v.gateway.maxSessionsPerUser }}
max_sessions = {{ int $v.gateway.maxSessions }}
allowed_origins = {{ toJson $v.gateway.allowedOrigins }}
trusted_proxies = {{ toJson $v.gateway.trustedProxies }}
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
{{- range .blocked }}

[[oidc.users]]
subject = {{ toJson . }}
blocked = true
{{- end }}
{{- include "passless-raa.claimRulesConfig" .rules }}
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
{{- range $v.users }}
{{- if .subject }}

[[oidc.users]]
subject = {{ toJson .subject }}
profile = {{ toJson .name }}
{{- end }}
{{- end }}
{{- range $v.oidc.blocked }}

[[oidc.users]]
subject = {{ toJson . }}
blocked = true
{{- end }}
{{- include "passless-raa.claimRulesConfig" $v.oidc.rules }}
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
