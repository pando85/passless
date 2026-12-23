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
`X-Forwarded-User`. Static tokens keep working beside it.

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
Being known to the identity provider gives no access until the subject is listed.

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
| 403 | `unassigned_subject` | add the subject to `[[oidc.users]]` |
| 503 | `issuer_unavailable` | the provider's keys cannot be fetched |
| 502 | `unlock_failed` | the user's [Vault store](vault.md) did not open; the gateway's log has the reason |

## When the provider is down

- **At start:** the gateway fetches the keys of every provider, and retries until it has them, at most 30 seconds
  apart. Without static tokens nobody could connect yet, so `/readyz` answers 503, and in Kubernetes the pod gets no
  traffic. All providers count, so remove one that is gone from `gateway.toml`. With static tokens the gateway is ready at once.
- **Later:** nothing changes for up to an hour, and `/readyz` stays at 200.

## Security

- **Set `required_scopes`.** MCP servers behind one gateway often share an audience, and each receives
  its callers' tokens. The scope is what stops another server from replaying them here. A token that
  holds the scopes of every server defeats that: give agents only those they use.
- A session belongs to the user, not to one access token, so a client keeps its browser when it
  refreshes. Another user gets 404 for it.
- Access tokens do not count towards the authentication back-off: behind a gateway all users share one
  address, and one stale token must not lock out the rest.
- Disabling a user at the provider takes effect when their access token expires. To cut access at
  once, remove the subject and restart.
- With [several gateways](../../tools/raa-gateway/README.md#several-gateways) a removed subject keeps access until **the
  last gateway with the old configuration is gone**: the new ones send a user whom they do not know on to it, where the user
  can even open a session. A rolling update may leave it running for long. To cut access at once, change the configuration
  and then delete all old pods with `kubectl delete pod --now POD...`, which returns when they are gone. This ends the
  sessions of all their users.
- Keys are refreshed every 10 minutes and when a token names an unknown one; if the provider does not
  answer, the last ones are used for up to an hour.
- Users of one container are separated by profile, not by process
  ([RAA security](security.md#the-trust-boundary-is-the-container)). Share a container only
  between users who trust each other.
