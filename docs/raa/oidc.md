# Users from an identity provider (OIDC)

Instead of a static token, a client can send an access token of your identity provider (Kanidm,
Keycloak, Entra ID, a Kubernetes cluster...). `raa-gateway` verifies it and gives each user their own
Passless profile. This is how RAA works behind an MCP gateway such as
[agentgateway](https://agentgateway.dev/):

```text
MCP client --OAuth--> identity provider
MCP client --user's access token--> MCP gateway --same token--> raa-gateway --> the user's profile
```

The MCP gateway handles the OAuth login. `raa-gateway` does not trust it for identity: it checks every
token again (signature, issuer, audience, lifetime, scope) and ignores headers such as
`X-Forwarded-User`. Static tokens keep working beside it. Step by step, as a diagram:
[a login, and the way of the token](architecture.md#a-login-and-the-way-of-the-token).

## Set up

1. In the identity provider, create a scope for this MCP server alone, for example `mcp_passless`, and
   grant it to the users who may use it.
2. In `gateway.toml`:

   ```toml
   max_sessions_per_token = 4       # per user: one for each agent they run at once

   [[oidc]]
   name = "idp"                     # shown in the audit logs
   issuer = "https://idp.example/oauth2/openid/mcp"
   audiences = ["mcp"]
   required_scopes = ["mcp_passless"]
   # jwks_url = "https://..."       # found through OIDC discovery when absent
   # sole_audience = true           # see "Which audiences are accepted"
   # resource = "https://..."       # see "Clients that sign in by themselves"

   [[oidc.users]]
   subject = "5f0c1a2e-..."         # the token's `sub`
   profile = "alice"                # a profile of Passless's config.toml

   [[oidc.users]]
   subject = "9b7d3c44-..."
   profile = "bob"
   ```

3. In `config.toml`, give each person's profile its own passkeys. Profiles without `storage` share the
   daemon's, so one user could sign in with another's:

   ```toml
   [agents.profiles.alice.storage.local]
   path = "/data/alice/fido2"
   pin_path = "/data/alice/pin"
   ```

   To keep each user's passkeys in HashiCorp Vault instead, see [Passkeys in Vault](vault.md).

4. Restart the container.

To find a user's subject, let them connect once: the refusal they see and the gateway's log name it.
Being known to the identity provider gives no access until the subject is listed, or a rule matches.

To let users send their own passkeys from their computers, add a second client with another scope: [sync](sync-server.md). One client
with both scopes is refused.

### One profile for a group

A rule gives a profile to everyone whose token has certain claims, without listing them. They all use the same
passkeys, for example those of a team's account or of a CI job, which `shared = true` confirms:

```toml
[[oidc.rules]]                     # after the users of the same [[oidc]]
claims = { "/realm_access/roles" = ["raa-staff", "raa-admins"] }
profile = "team"
shared = true
# server = "chrome-devtools"       # optional, as for a user

[[oidc.users]]
subject = "c81e728d-..."
blocked = true                     # refused, whatever the rules say
```

- `[[oidc.users]]` comes first, then the rules in order: the first that matches decides, also if others match too. **Put the
  narrowest rule first,** such as the one for administrators before the one for all staff. raa-gateway does not start if a
  rule can never decide, because one before it matches the same tokens.
- The log says which rule decided, counted from the top of the table:
  `session 5f0c1a2e started for token 'oidc:idp:c81e728d' (profile 'team' by rule 1, ...)`.
- A rule matches when the token has all its claims, each with one of the values. A claim is a text or a list of
  texts, and is compared exactly: no patterns, no numbers. `scope` and `scp` may also be one text with spaces.
- A name that begins with `/` is a JSON Pointer: `/realm_access/roles` is `roles` inside `realm_access`. Any other
  is the claim of exactly that name.
- A missing claim never matches. Entra ID leaves out `groups` for people in more than 200: use `roles` there.
- **Use only claims that users cannot change themselves:** groups, roles or scopes, not `email`, `name` or
  `preferred_username`. Otherwise a user can make a rule match that was meant for somebody else. The log warns at start of the
  names that are known to be such. It cannot know others: at Keycloak, for example, a mapper can put any attribute of an
  account into a claim, also one that its user may edit.
- With an issuer that anyone can use, such as GitHub's, [the rule itself must name the owner](#public-issuers).
- Each user keeps their own sessions, and the audit names each. The limits of the profile, such as
  `max_concurrent_sessions`, are for all of them together. With `browser_scope = "profile"` they also share one
  browser and its sign-ins, which the audit then records under the name of the user who started it.
- Give the profile its own `storage`, as in step 3. It cannot be the profile of a listed user, nor
  be used with `unlock_store`: a store in Vault belongs to one user.

In the Helm chart the rules are `oidc.rules`, and the blocked subjects `oidc.blocked`.

### agentgateway

Forward the caller's token, and keep sessions, since each one is a browser:

```yaml
policies:
  mcpAuthentication:
    mode: strict
    issuer: https://idp.example/oauth2/openid/mcp
    audiences: [mcp]
    jwks: {url: "https://idp.example/oauth2/openid/mcp/keys"}
    resourceMetadata:
      resource: https://mcp.example/passless/mcp
      scopesSupported: [mcp_passless]
  authorization:
    rules:
      - require: "has(jwt.scope) && jwt.scope.split(' ').exists(s, s == 'mcp_passless')"
  requestHeaderModifier: {remove: [Authorization, Cookie]}
  backendAuth: {passthrough: {}}    # after the removal: the verified token, once
backends:
  - mcp:
      targets: [{name: passless, mcp: {host: raa, port: 8080, path: /mcp}}]
      statefulMode: stateful
```

`contrib/raa/smoke-oidc.sh` tests this setup with agentgateway 1.7.0 and Kanidm 1.12.4, and the
[gate for several pods](../../RELEASE.md#several-pods) with agentgateway 1.8.1.

### Clients that sign in by themselves

Without an MCP gateway in front, a client can find the identity provider and run the OAuth login itself. Give
the provider's table the URL at which clients reach this server:

```toml
[[oidc]]
# ...
resource = "https://raa.example.org/mcp"
```

A request without a valid token then gets a 401 whose `WWW-Authenticate` names the
[protected resource metadata](https://www.rfc-editor.org/rfc/rfc9728) and `required_scopes`, as the
[MCP specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) says. The metadata
names the provider. Then configure the client with the URL alone, for example
`claude mcp add --transport http passless https://raa.example.org/mcp`.

- It is off by default. Leave it off behind an MCP gateway, which advertises its own URL. Some clients, such as
  Cursor, stop sending a configured static token once a server advertises OAuth.
- `resource` must be the exact URL that clients use, or they refuse the metadata. A reverse proxy must also pass
  `/.well-known/oauth-protected-resource/mcp` on: that prefix, then the path of `resource`.
- Only one `[[oidc]]` table can have it. Tokens of the others, such as a cluster's or a CI's, work all the same.
- Clients ask the provider for `required_scopes`. If they must ask for them by another name than the token then has,
  say which: `advertised_scopes = ["api://<application ID>/mcp_passless"]` for Entra ID, whose tokens hold only the last
  part, `mcp_passless`.
- The provider must know the client. Without client ID metadata documents or dynamic registration, create a
  client there and give its ID to the MCP client (Claude Code: `--client-id`).
- `audiences` must name what the provider puts into `aud`: the URL of `resource`, which MCP clients ask for, or a name
  of its own, often the client ID.

## Which audiences are accepted

A token's `aud` says which services it is for. One of them must be in `audiences`, compared exactly; a token without
`aud`, or for others only, gets a 401.

By default a token may name other services too. Each of them receives it, and could send it here. Behind an MCP
gateway with one audience for all its servers, that is every one of these servers, and only the scope stops them. It
is better if the gateway exchanges the caller's token ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)) for one
that is for this server alone. Then accept nothing else:

```toml
[[oidc]]
# ...
audiences = ["raa"]                # the name of this server at the provider, and of nothing else
sole_audience = true
```

A token that also names another audience is then refused (`other_audience`). `audiences` must have one entry, and not the
issuer, which is what tokens for the provider itself have. The gateway cannot tell whether other services use that
name too: do not take the one of the MCP gateway.

Keep `required_scopes` if the exchanged tokens have scopes. Without them, every client that the provider gives a token
for this server is accepted for the listed users.

With [passkeys in Vault](vault.md), the exchanged token is also what logs in there: set `bound_audiences` of the role to
the same name. Vault needs only one match, so it still accepts a token that names other audiences too.

In agentgateway, `oauthTokenExchange` with `audiences: [raa]` takes the place of `passthrough` in `backendAuth`. Keycloak
exchanges tokens since 26.2. Both by their documentation; this combination was not tested.

## Workloads

A pod or a CI job needs no user and no secret: it connects with the short-lived token that its platform gives it.
The platform is one more `[[oidc]]` table, beside the one of your users if you have both:

```toml
[[oidc]]
name = "cluster"
issuer = "https://kubernetes.default.svc.cluster.local"   # `iss` of the cluster's tokens
audiences = ["https://raa.example.org/mcp"]               # what the workload asks its token for
sole_audience = true

[[oidc.rules]]
claims = { "/kubernetes.io/namespace" = "agents" }
profile = "agents"
shared = true
```

These tokens have no scopes, so the audience is what makes them tokens for this server. Set `sole_audience`, and take
a name that nothing else uses. With an issuer that serves more than you, such as GitHub, the rule must
[name what is yours](#public-issuers).

- **Renew the token in time.** Every request is verified, also within a session. Once the token has expired, the next
  request gets a 401, though the pod or the job still runs. A session belongs to the workload and not to one token, so
  a client that sends a new one goes on with it.
- **Names are limited.** The audit names the workload, for example `oidc:cluster:system:serviceaccount:agents:claude`. Such a
  name may have 128 characters and no space; a workload with another is refused (`unusable_subject`). Keep the table's
  `name` short, since a GitHub `sub` holds the names of the repository and of the branch or environment.
- **To block one workload** that a rule matches, list its `sub` as `blocked` in the table of its issuer, as
  [above](#one-profile-for-a-group).

### Kubernetes

Give the pod a token for this server. The one it has by default is for the cluster's API, and is refused:

```yaml
spec:
  serviceAccountName: claude
  containers:
    - name: agent
      volumeMounts: [{name: raa-token, mountPath: /var/run/secrets/raa}]
  volumes:
    - name: raa-token
      projected:
        sources:
          - serviceAccountToken: {path: token, audience: "https://raa.example.org/mcp", expirationSeconds: 3600}
```

The kubelet replaces the token in the file before it expires, and the client must read it again. Claude Code does so when
it connects, and after a 401, when it connects anew: that is a new session, with a new browser. So let
`expirationSeconds` be longer than the usual task. In `.mcp.json`:

```json
{
  "mcpServers": {
    "passless": {
      "type": "http",
      "url": "https://raa.example.org/mcp",
      "headersHelper": "printf '{\"Authorization\": \"Bearer %s\"}' \"$(cat /var/run/secrets/raa/token)\""
    }
  }
}
```

- **One service account:** match `sub = "system:serviceaccount:agents:claude"` instead of the namespace. Never match its name
  alone (`/kubernetes.io/serviceaccount/name`): everyone who may create one in any namespace can take that name.
- **A deleted pod's token works until it expires:** the API is not asked about each token.
- **The issuer** is what `kubectl get --raw /.well-known/openid-configuration` shows. Managed
  clusters usually have a public URL, which needs none of the next three.
- **The cluster's API as the issuer:** `raa-gateway` reads the public keys there, without a token of its own. By
  default the API refuses that. This lets everyone who reaches the API read the keys, and nothing else:
  `kubectl create clusterrolebinding raa-issuer-discovery --clusterrole=system:service-account-issuer-discovery
  --group=system:unauthenticated`.
- **Its certificate** is signed by the cluster's CA: in the Helm chart, `caBundle: {configMap: kube-root-ca.crt}`, which
  every namespace has. The bundle replaces the system's CAs, so beside a public provider make one with both.
- **With `networkPolicy.enabled`,** allow the API server's address and port in `networkPolicy.extraEgress`, as `kubectl
  get endpointslices kubernetes` shows them. The browser can then connect to the API too, without credentials.

### GitHub Actions

```toml
[[oidc]]
name = "github"
issuer = "https://token.actions.githubusercontent.com"
audiences = ["https://raa.example.org/mcp"]
sole_audience = true

[[oidc.rules]]
claims = { repository_id = "123456789", ref = "refs/heads/main", event_name = "push" }
profile = "ci"
shared = true
```

The job needs `permissions: {id-token: write}`, and asks for the token with the audience:

```bash
curl -sSf -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://raa.example.org/mcp" | jq -r .value
```

Such a token lasts a few minutes: ask for a new one each time the client connects, and before it expires.
`gh api repos/OWNER/REPO --jq .id` prints the `repository_id`.

- **The rule must [name the owner](#public-issuers).** Use the ID: a name can be taken by somebody else once it is free.
- **Without `ref`,** a workflow on any branch gets the passkeys.
- **`ref` alone does not say who started the workflow.** `pull_request_target`, `issue_comment` and `workflow_run` run with
  the `ref` of the default branch, and strangers can cause them. If such a workflow runs their code or follows their text,
  they reach the passkeys. So match `event_name` too, or an `environment` whose protection rules ask for a review.

### GitLab CI/CD

```toml
[[oidc]]
name = "gitlab"
issuer = "https://gitlab.com"                             # or your own GitLab
audiences = ["https://raa.example.org/mcp"]
sole_audience = true

[[oidc.rules]]
claims = { job_project_id = "12345678", ref_type = "branch", ref = "main", pipeline_source = "push" }
profile = "ci"
shared = true
```

The job gets its token with `id_tokens: {RAA_TOKEN: {aud: "https://raa.example.org/mcp"}}`, in the variable `RAA_TOKEN`.

- **On gitlab.com the rule must [name the owner](#public-issuers).** `job_project_id` stays with the project for as long as it
  exists. `job_namespace_id` lets in all projects of a group, also those that somebody adds later.
- **Always match `pipeline_source` too,** as above. In a pipeline for a merge request, `ref` is the branch that the changes come
  from. If a member runs one for a fork in your project, `job_project_id` is yours, but the code and the `ref` are the fork's.
- **Prefer the claims with `job_`** (GitLab 18.4 or later): they always name the project that runs the job. Those without it, such
  as `project_id`, name the project that the changes come from.
- **Not `user_login` or `user_email`,** which users can change, and not `user_id` alone: a user's pipelines also run in the
  projects of others.
- **Without `ref`,** a pipeline of any branch gets the passkeys. `ref_protected = "true"` takes all protected branches and tags.

### Public issuers

Some issuers give a token to everyone who has an account there, often for any audience. A valid token then says nothing yet: a
rule on `ref = "main"` alone would let in the main branches of all strangers. So `raa-gateway` does not start with
a rule for one of these issuers that has none of the claims which say whose the token is:

| Issuer | A rule needs one of |
| --- | --- |
| GitHub Actions, `https://token.actions.githubusercontent.com` | **`repository_id`**, **`repository_owner_id`**, `repository`, `repository_owner`, or a `sub` that begins with `repo:`, `repository:`, `repository_id:`, `repository_owner:` or `repository_owner_id:` |
| GitLab, `https://gitlab.com` | **`job_project_id`**, **`job_namespace_id`**, `project_id`, `namespace_id`, `job_project_path`, `job_namespace_path`, `project_path`, `namespace_path`, `sub` |
| Google, `https://accounts.google.com` | **`sub`**, `hd` (the domain of an organization), `/google/compute_engine/project_id`. Not `email`, which can change |
| Personal Microsoft accounts, `https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0` | **`sub`**, **`oid`** |
| HCP Terraform, `https://app.terraform.io` and `https://app.eu.terraform.io` | **`terraform_organization_id`**, **`terraform_project_id`**, **`terraform_workspace_id`**, `terraform_organization_name`, `terraform_full_workspace`, `sub` |
| Buildkite, `https://agent.buildkite.com` | **`pipeline_id`**, **`organization_id`**, `organization_slug`, `sub` |

- **Prefer those in bold.** They are IDs, which the provider gives to nobody else. A name can change, and at some providers
  somebody else can take it once it is free.
- **The value is yours to check.** `raa-gateway` sees that the claim is there, not that the ID in it is the one you mean.
- **Other issuers of this kind are not in the list.** Ask yourself who can get a token there: if it is not only your
  organization, name yours in every rule.
- **No such trap:** an organization at Microsoft Entra ID, a workspace at Bitbucket and an organization at CircleCI have an
  issuer of their own, with their ID or name in its URL. A GitLab or GitHub Enterprise Server that you run yourself is yours too.
- **`https://login.microsoftonline.com/common/v2.0`** and `organizations` are not issuers. No token names them, so nobody would
  get in: use the URL with your tenant ID.
- **A `sub` at GitHub must begin with the repository or its owner,** also in `[[oidc.users]]`. GitHub's default does. If you
  configured another format, add `repository_id` or `repository_owner_id` to the rule, or put `repo` first in the format.

In the Helm chart, each of these issuers is an entry of `workloadIdentity`, with its own `rules` and `blocked`.
The chart's `tests/e2e-workload.sh` tests pods in a kind cluster; GitHub's tokens are tested only with claims made like
its own.

## Refusals

| Status | Audit outcome | Meaning |
| --- | --- | --- |
| 401 | `expired_token`, `bad_signature`, `wrong_audience`, `unknown_issuer`, ... | not a valid token for this server; the client should get a new one |
| 401 | `other_audience` | the token is also for another service, with `sole_audience` |
| 403 | `insufficient_scope` | the user or the client did not get the required scope |
| 403 | `unassigned_subject` | the subject is not in `[[oidc.users]]`, and no rule matches |
| 403 | `unusable_subject` | the `sub` has a space or a character outside ASCII, or is longer than 128 characters together with `oidc:<name>:`; it can be neither listed nor matched by a rule, so configure another `sub` at the provider |
| 403 | `blocked_subject` | the subject is `blocked` in `[[oidc.users]]` |
| 403 | `sync_token` | the token is for the [sync](sync-server.md), and opens only `/sync/v1` |
| 403 | `profile_of_oidc_user` | a static token has the profile of a user who can sync |
| 503 | `issuer_unavailable` | the provider's keys cannot be fetched, or not in time |
| 502 | `unlock_failed` | the user's [Vault store](vault.md) did not open; the gateway's log has the reason |

## When the provider is down

- **At start:** the gateway fetches the keys of every provider, and retries until it has them, at most 30 seconds
  apart. Without static tokens nobody could connect yet, so `/readyz` answers 503, and in Kubernetes the pod gets no
  traffic. The keys of one provider are enough. The log names each of the others, whose users get a 503 until it answers.
  With static tokens the gateway is ready at once.
- **Later:** nothing changes for up to an hour, and `/readyz` stays at 200. Only a token with a new key gets 503.
- **The [sync](sync-server.md)** has a provider of its own, `oidc 'sync'` in the log. Without its keys, users' computers get 503 and try
  again later. `/readyz` does not mention it, since agents can work without it.

## Removing a user

`raa-gateway` never asks the provider about a user. It accepts an access token until it expires, and a new one
from each refresh.

- **Disabled at the provider:** access ends when the last access token expires.
- **Removed from the group that gives the scope:** some providers check the group only at login, and keep
  the scope in every refreshed token. Access then lasts until the login session ends, which can take a day or more.
  Kanidm 1.12 does so. End the user's sessions at the provider, or disable the account.
- **Without the claim of their [rule](#one-profile-for-a-group):** the same. Every request is checked again: from the first
  token without the claim, none reaches the user's sessions, and these end after `idle_timeout` (15 minutes). The
  same happens when the new token matches a rule with another profile.

To end access at once, do not wait for the provider:

```bash
docker compose exec raa passless agent-admin profile disable alice    # ends their sessions; until a restart
```

This stops their agents, not their [sync](sync-server.md#when-a-user-leaves): their computers can still send passkeys, which nobody
can use then. The next step ends both.

To make it last, remove the subject from `[[oidc.users]]` and restart, which ends everyone's sessions. With
passkeys in Vault, [disabling the user there](vault.md#how-it-behaves) does it without a restart. If a rule may match
the user, set `blocked = true` instead of removing the subject (in the Helm chart: `blocked`). Disabling the profile of a rule stops everyone who uses it.

With [several gateways](../../tools/raa-gateway/README.md#several-gateways) a subject that was removed or `blocked` keeps
access until **the last gateway with the old configuration is gone**: a request that reaches it is served. The new ones
refuse a blocked user, but send one whom they do not know on to it. The user can even open a session on another one of
the old ones. A rolling update may leave them running for `drain_timeout`, 10 minutes, or longer. To end access at once,
change the configuration and wait until Kubernetes stops the old pods. Then tell these to stop without draining any
longer: `kubectl exec POD -c raa -- sh -c 'kill -INT 1'` ([for all of them](high-availability.md#removing-a-user-at-once)).
That ends the sessions of all their users. A pod that is not being stopped yet would only start its container again, and
`kubectl delete pod --now` does not shorten a drain that has begun.

## Security

- **Set `required_scopes`.** MCP servers behind one gateway often share an audience, and each receives
  its callers' tokens. The scope is what stops another server from replaying them here. A token that
  holds the scopes of every server defeats that: give agents only those they use, or
  [exchange the tokens](#which-audiences-are-accepted) for ones that are for this server alone.
- A session belongs to the user, not to one access token, so a client keeps its browser when it
  refreshes. Another user gets 404 for it.
- Access tokens do not count towards the authentication back-off: behind a gateway all users share one
  address, and one stale token must not lock out the rest.
- Keys are refreshed every 10 minutes and when a token names an unknown one; if the provider does not
  answer, the last ones are used for up to an hour.
- Users of one container are separated by profile, not by process
  ([RAA security](security.md#the-trust-boundary-is-the-container)). Share a container only
  between users who trust each other.
