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
# max_sessions = 2                 # optional: sessions of each person at a time, up to max_sessions_per_token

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

In the Helm chart the rules are `oidc.rules`. To block somebody whom a rule matches, list the subject in `oidc.blocked`; a user in
`users` gets `blocked: true` there. As a diagram: [from a token to a profile](architecture.md#from-a-token-to-a-profile). Complete
examples for [Keycloak](#example-keycloak) and [Kanidm](#example-kanidm) are below.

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

agentgateway can do the exchange, and Keycloak offers it since 26.2: [an example](#keycloak-with-token-exchange).

## Example: Keycloak

Two groups of people share one profile each: administrators get `admins`, all other staff `staff`. Tried with Keycloak 26.7.5
and real logins. In the realm `company`, with Keycloak's `kcadm.sh` and `jq`:

```bash
kcadm.sh config credentials --server https://idp.example --realm master --user admin
kc() { kcadm.sh "$@" -r company; }

# The two roles. Give them to people or groups.
kc create roles -s name=raa-staff
kc create roles -s name=raa-admins
roles=$(kc get roles | jq -c '[.[] | select(.name == "raa-staff" or .name == "raa-admins")]')

# The scope of this server, only for people with one of the roles. It puts `mcp` into the token's `aud`.
scope=$(kc create client-scopes -i -s name=mcp_passless -s protocol=openid-connect \
  -s 'attributes={"include.in.token.scope":"true"}')
kc create "client-scopes/$scope/protocol-mappers/models" -s name=audience -s protocol=openid-connect \
  -s protocolMapper=oidc-audience-mapper \
  -s 'config={"included.custom.audience":"mcp","access.token.claim":"true"}'
kc create "client-scopes/$scope/scope-mappings/realm" -b "$roles"

# The client of the agents, which log in with PKCE and ask for the scope.
client=$(kc create clients -i -s clientId=mcp -s publicClient=true \
  -s 'redirectUris=["http://127.0.0.1/callback"]' -s 'attributes={"pkce.code.challenge.method":"S256"}')
kc update "clients/$client/optional-client-scopes/$scope"
```

```toml
[[oidc]]
name = "keycloak"
issuer = "https://idp.example/realms/company"
audiences = ["mcp"]
required_scopes = ["mcp_passless"]

[[oidc.rules]]                     # the narrowest first: administrators are staff too
claims = { "/realm_access/roles" = "raa-admins" }
profile = "admins"
shared = true

[[oidc.rules]]
claims = { "/realm_access/roles" = "raa-staff" }
profile = "staff"
shared = true
```

- **Someone without a role** can log in, but their token has neither the scope nor the audience. raa-gateway answers 401,
  `wrong_audience`.
- **Taking a role away** works from the next refresh, at most one lifetime of an access token later (5 minutes by default):
  Keycloak looks at the roles again each time.
- **Not `sole_audience`:** Keycloak also puts `account` into `aud`, for its own account pages, so every token would be refused
  (`other_audience`). For that, exchange the tokens, as below.
- **Groups instead of roles:** add a *Group Membership* mapper to the scope, with the claim name `groups`. With *Full group path*
  the values begin with a slash: `claims = { groups = "/raa-team" }`.

### Keycloak with token exchange

Agents get a token for the MCP gateway only. For each server behind it, agentgateway asks Keycloak for another one, with the
same user and roles. raa-gateway then accepts only tokens that are for it and for nothing else.

```mermaid
sequenceDiagram
    participant A as Agent
    participant M as agentgateway
    participant K as Keycloak
    participant G as raa-gateway

    A->>M: initialize, token with aud agentgateway
    M->>M: check the token
    M->>K: exchange it for one with aud raa
    K->>K: look at the user's roles again
    K-->>M: token with the same sub, aud raa
    M->>G: initialize, with the new token
    G->>G: check it, sole_audience, rules
    G-->>A: Mcp-Session-Id, through agentgateway
```

Tried with Keycloak 26.7.5 and agentgateway 1.8.1. After the roles and the client of the example above:

```bash
# What agents ask for now, instead of mcp_passless: a token for agentgateway.
gateway=$(kc create clients -i -s clientId=agentgateway -s standardFlowEnabled=false \
  -s 'attributes={"standard.token.exchange.enabled":"true"}')
kc get "clients/$gateway/client-secret"
kc create clients -s clientId=raa -s standardFlowEnabled=false      # only a name for the audience
incoming=$(kc create client-scopes -i -s name=mcp_gateway -s protocol=openid-connect \
  -s 'attributes={"include.in.token.scope":"true"}')
kc create "client-scopes/$incoming/protocol-mappers/models" -s name=audience -s protocol=openid-connect \
  -s protocolMapper=oidc-audience-mapper \
  -s 'config={"included.client.audience":"agentgateway","access.token.claim":"true"}'
kc update "clients/$client/optional-client-scopes/$incoming"

# What agentgateway gets for it, again only for people with one of the roles.
outgoing=$(kc create client-scopes -i -s name=raa_passless -s protocol=openid-connect \
  -s 'attributes={"include.in.token.scope":"true"}')
kc create "client-scopes/$outgoing/protocol-mappers/models" -s name=audience -s protocol=openid-connect \
  -s protocolMapper=oidc-audience-mapper \
  -s 'config={"included.client.audience":"raa","access.token.claim":"true"}'
kc create "client-scopes/$outgoing/scope-mappings/realm" -b "$roles"
kc update "clients/$gateway/default-client-scopes/$outgoing"
```

```yaml
policies:
  mcpAuthentication:
    mode: strict
    issuer: https://idp.example/realms/company
    audiences: [agentgateway]
    jwks: {url: "https://idp.example/realms/company/protocol/openid-connect/certs"}
    resourceMetadata:
      resource: https://mcp.example/passless/mcp
      scopesSupported: [mcp_gateway]
  authorization:
    rules:
      - require: "has(jwt.scope) && jwt.scope.split(' ').exists(s, s == 'mcp_gateway')"
  requestHeaderModifier: {remove: [Authorization, Cookie]}
  backendAuth:
    oauthTokenExchange:
      host: idp.example:443
      policies: {backendTLS: {}}
      path: /realms/company/protocol/openid-connect/token
      clientAuth: {clientId: agentgateway, clientSecret: "...", method: clientSecretBasic}
      audiences: [raa]
      subjectToken: {source: {expression: jwt.rawToken.unredacted()}}    # the token that was checked above
```

```toml
[[oidc]]
name = "keycloak"
issuer = "https://idp.example/realms/company"
audiences = ["raa"]
sole_audience = true
required_scopes = ["raa_passless"]
# the rules as above
```

- **`subjectToken` is needed.** agentgateway takes the token out of the request when it has checked it, and the exchange
  then finds none. Without this line every request ends with a 400, `invalid request`, and only its debug log says why.
- **Someone without a role** gets the same 400 from agentgateway, since Keycloak refuses the exchange
  (`Requested audience not available`). raa-gateway does not see the request.
- **The user stays the same:** the new token has the same `sub`, so `[[oidc.users]]`, sessions and audits work as before.
- The secret lets its holder turn every token for agentgateway into one for this server. Keep it like a password.

## Example: Kanidm

The same two profiles. Kanidm's access tokens name no groups, but a scope can stand for one. Tried with Kanidm 1.12.4 and real
logins:

```bash
kanidm group create raa_staff
kanidm group create raa_admins
kanidm group add-members raa_staff alice bob
kanidm group add-members raa_admins alice

kanidm system oauth2 create-public raa "RAA" https://raa.example.org
kanidm system oauth2 enable-localhost-redirects raa
kanidm system oauth2 update-scope-map raa raa_staff openid mcp_passless
kanidm system oauth2 update-sup-scope-map raa raa_admins mcp_passless_admin
```

```toml
[[oidc]]
name = "kanidm"
issuer = "https://idp.example/oauth2/openid/raa"
audiences = ["raa"]
sole_audience = true
required_scopes = ["mcp_passless"]

[[oidc.rules]]
claims = { scope = "mcp_passless_admin" }
profile = "admins"
shared = true

[[oidc.rules]]
claims = { scope = "mcp_passless" }
profile = "staff"
shared = true
```

- **Agents ask for `openid mcp_passless` only.** The scope of the second map, a *supplementary* one, comes by itself for
  administrators, who must also be in `raa_staff`.
- **Someone outside `raa_staff`** does not get a token: Kanidm refuses the login.
- **Taking somebody out of a group** changes nothing until their login ends: [removing a user](#removing-a-user).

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
  Kanidm 1.12 does so. End the user's sessions at the provider, or disable the account. Keycloak 26.7 looks at the roles
  again at each refresh and each token exchange, so there access ends with the last access token.
- **Without the claim of their [rule](#one-profile-for-a-group):** the same. Every request is checked again: from the first
  token without the claim, none reaches the user's sessions, and these end after `idle_timeout` (15 minutes). The
  same happens when the new token matches a rule with another profile.

In short, from when on somebody has no access, and gets no new browser either:

| What you do | From when on |
| --- | --- |
| `profile disable`, below | At once. Until a restart |
| Remove the profile from `config.toml`, then `passless agent-admin policy reload PROFILE` | At once, and it stays so ([policy reload](../agents/configuration.md#policy-reload)) |
| Set `blocked` for the user, or remove a rule, **with `reload_on_change`** | About 10 seconds after the file changed, in the Helm chart within two minutes. It stays so |
| The same without `reload_on_change` | When `raa-gateway` was restarted. With several gateways, when the last old one is gone |
| Delete the user from `[[oidc.users]]` | The same, **but only if no rule matches their token** |
| Remove the scope, group or claim at the provider | With the first token that does not have it any more |
| Only make the rules for sites tighter | They still get a browser, with the new rules |

To end access at once, do not wait for the provider:

```bash
docker compose exec raa passless agent-admin profile disable alice    # ends their sessions; until a restart
```

This stops their agents and their [sync](sync-server.md#when-a-user-leaves), and so does removing the profile. Their
computers try to sync again later. A sync that had begun before may still finish and store its passkey, also with `blocked`.

To make it last, block them:

```toml
[[oidc.users]]
subject = "9b7d3c44-..."
profile = "bob"
blocked = true
```

With [`reload_on_change = true`](../../tools/raa-gateway/README.md#changing-users-without-a-restart) this ends their sessions, their
sync and nothing else. Without it, restart, which ends everyone's sessions.

**Do not just delete a user.** Whoever is not listed is a case for the rules, and one may match them. In the diagram, look at
the difference between the two ways:

```mermaid
flowchart LR
    del["entry deleted"] --> rule{"does a rule<br/>match the token?"}
    rule -- yes --> in["still has access, with<br/>the profile of the rule"]
    rule -- no --> out["refused"]
    block["blocked = true"] --> out
```

The gateway's log says when that may have happened: `user 'bob-id' of 'idp' is no longer listed, but still allowed by rule 1
(profile 'team'); to block them: blocked = true`. It knows the token only of somebody with an open session; of others it says that a
rule may match.

- With passkeys in Vault, [disabling the user there](vault.md#how-it-behaves) also works without a restart.
- Disabling the profile of a rule stops everyone who uses it.
- **In the Helm chart** the running pods apply `blocked`. Block in an upgrade of its own: one that also changes
  something else replaces the pods, and the old ones then apply nothing. Deleting an entry replaces them too.
- **Block first, add others later.** A file applies as a whole or not at all. If it also gives somebody a profile that the daemon
  does not have yet, it blocks nobody until the daemon has it. The log says so, and names who still has access.

With [several gateways](../../tools/raa-gateway/README.md#several-gateways) whose configuration changes by a restart, a
subject that was removed or `blocked` keeps access until **the last gateway with the old configuration is gone**: a
request that reaches it is served. The new ones refuse a blocked user, but send one whom they do not know on to it. The
user can even open a session on another one of the old ones. A rolling update may leave them running for
`drain_timeout`, 10 minutes, or longer. To end access at once, change the configuration and wait until Kubernetes stops
the old pods. Then tell these to stop without draining any longer: `kubectl exec POD -c raa -- sh -c 'kill -INT 1'`
([for all of them](high-availability.md#removing-a-user-at-once)). That ends the sessions of all their users. A pod that
is not being stopped yet would only start its container again, and `kubectl delete pod --now` does not shorten a drain
that has begun.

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
