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

- `[[oidc.users]]` comes first, then the rules in order: the first that matches decides.
- A rule matches when the token has all its claims, each with one of the values. A claim is a text or a list of
  texts, and is compared exactly: no patterns, no numbers. `scope` and `scp` may also be one text with spaces.
- A name that begins with `/` is a JSON Pointer: `/realm_access/roles` is `roles` inside `realm_access`. Any other
  is the claim of exactly that name.
- A missing claim never matches. Entra ID leaves out `groups` for people in more than 200: use `roles` there.
- Use only claims that users cannot change themselves: groups, roles or scopes, not `email` or
  `preferred_username`. With an issuer that anyone can use, such as GitHub's, the rule itself must name the owner.
- For GitHub Actions, match `repository_id` and `ref`: without `ref`, a workflow on any branch gets the passkeys, and
  `repository` is a name that somebody else can take once it is free.
- Each user keeps their own sessions, and the audit names each. The limits of the profile, such as
  `max_concurrent_sessions`, are for all of them together. With `browser_scope = "profile"` they also share one
  browser and its sign-ins, which the audit then records under the name of the user who started it.
- Give the profile its own `storage`, as in step 3. It cannot be the profile of a listed user, nor
  be used with `unlock_store`: a store in Vault belongs to one user.

In the Helm chart the rules are `oidc.rules`, and blocked users go into `gateway.extraConfig`, as above.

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

`contrib/raa/smoke-oidc.sh` tests this setup with agentgateway 1.7.0 and Kanidm 1.12.4.

## Refusals

| Status | Audit outcome | Meaning |
| --- | --- | --- |
| 401 | `expired_token`, `bad_signature`, `wrong_audience`, `unknown_issuer`, ... | not a valid token for this server; the client should get a new one |
| 403 | `insufficient_scope` | the user or the client did not get the required scope |
| 403 | `unassigned_subject` | the subject is not in `[[oidc.users]]`, and no rule matches |
| 403 | `unusable_subject` | the `sub` has a space or a character outside ASCII, or is longer than 128 characters together with `oidc:<name>:`; it can be neither listed nor matched by a rule, so configure another `sub` at the provider |
| 403 | `blocked_subject` | the subject is `blocked` in `[[oidc.users]]` |
| 503 | `issuer_unavailable` | the provider's keys cannot be fetched, or not in time |
| 502 | `unlock_failed` | the user's [Vault store](vault.md) did not open; the gateway's log has the reason |

## When the provider is down

- **At start:** the gateway fetches the keys of every provider, and retries until it has them, at most 30 seconds
  apart. Without static tokens nobody could connect yet, so `/readyz` answers 503, and in Kubernetes the pod gets no
  traffic. All providers count, so remove one that is gone from `gateway.toml`. With static tokens the gateway is ready at once.
- **Later:** nothing changes for up to an hour, and `/readyz` stays at 200. Only a token with a new key gets 503.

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

To make it last, remove the subject from `[[oidc.users]]` and restart, which ends everyone's sessions. With
passkeys in Vault, [disabling the user there](vault.md#how-it-behaves) does it without a restart. If a rule may match
the user, set `blocked = true` instead of removing the subject. Disabling the profile of a rule stops everyone who uses it.

With [several gateways](../../tools/raa-gateway/README.md#several-gateways) a subject that was removed or `blocked` keeps
access until **the last gateway with the old configuration is gone**: a request that reaches it is served. The new ones
refuse a blocked user, but send one whom they do not know on to it. The user can even open a session there. A rolling
update may leave it running for long. To end access at once, change the configuration, and then delete all old pods with
`kubectl delete pod --now POD...`, which returns when they are gone. That ends the sessions of all their users.

## Security

- **Set `required_scopes`.** MCP servers behind one gateway often share an audience, and each receives
  its callers' tokens. The scope is what stops another server from replaying them here. A token that
  holds the scopes of every server defeats that: give agents only those they use.
- A session belongs to the user, not to one access token, so a client keeps its browser when it
  refreshes. Another user gets 404 for it.
- Access tokens do not count towards the authentication back-off: behind a gateway all users share one
  address, and one stale token must not lock out the rest.
- Keys are refreshed every 10 minutes and when a token names an unknown one; if the provider does not
  answer, the last ones are used for up to an hour.
- Users of one container are separated by profile, not by process
  ([RAA security](security.md#the-trust-boundary-is-the-container)). Share a container only
  between users who trust each other.
