# Setting up the sync at the server

[Sync](sync.md) lets users send passkeys from their own computers to their stores at the server. This page is for the operator:
what the server, the identity provider and Vault need. Users then follow [their page](sync.md#set-up-your-computer).

You need RAA with [users from an identity provider](oidc.md), and a store for each user: [Vault](vault.md), or an encrypted `local`
store of their own. A profile that several people share gets no personal passkeys, and is refused.

**Two things to do before you turn it on:**

- **Static tokens.** One whose profile belongs to a user who may sync is refused at `/mcp` from then on (403). Whoever uses one for
  their agents has to [log in](oidc.md) instead. This also counts for users who are `blocked`.
- **A `local` store that had another user** must be empty. The gateway does not know what is in it, and the new user's agents could
  sign in with the passkeys of the one before. With `storage.vault`, each user has a folder of their own.

1. [The identity provider](#1-the-identity-provider): a second client
2. [Vault](#2-vault): a second role, and who may reach it
3. [raa-gateway and the daemon](#3-raa-gateway-and-the-daemon)
4. [The route](#4-the-route): one public path
5. [What users need from you](#5-what-users-need-from-you)

When something does not work: [what the refusals mean](#what-the-refusals-mean). Later: [ending a login](#ending-a-login), and
[when a user leaves](#when-a-user-leaves).

The examples use Kubernetes. With compose, Caddy forwards `/sync/v1` like every other path: skip step 4, and put the settings of
step 3 into the two files themselves.

## How it fits together

There are two ways into raa-gateway, for two kinds of clients. In the diagram, look at the two paths and their two tokens:
agents come through the MCP gateway to `/mcp`, users' computers come through an ordinary proxy to `/sync/v1`.

```mermaid
%%{init: {"flowchart": {"rankSpacing": 35, "nodeSpacing": 40}}}%%
flowchart TB
    agent["Agent"]
    pc["User's computer: passless"]
    subgraph cluster["Server"]
        mcpgw["MCP gateway"]
        proxy["Ingress, only /sync/v1"]
        gw["raa-gateway :8080"]
        daemon["passless daemon"]
        store[("Vault, or local store")]
    end

    agent -->|"token for agents"| mcpgw
    pc -->|"token for sync"| proxy
    mcpgw -->|"/mcp"| gw
    proxy -->|"/sync/v1"| gw
    gw --> daemon
    daemon --> store
```

**Why this is no MCP tool:**

- What an MCP tool sends passes through a model. Passkeys must not.
- An agent that could call it could put its own passkeys in the place of the user's.
- An MCP gateway is made for MCP. The passless of a user speaks plain HTTPS with one server.

So the two are kept apart by their tokens too. A sync token has a scope of its own, `passless_sync`, which no agent gets.
`/mcp` refuses it, and `/sync/v1` refuses a token that also works at `/mcp`.

## 1. The identity provider

Create a **client of its own** for the sync, here `passless-sync`:

- public, without a secret, for the authorization code flow with PKCE;
- allowed to redirect to `http://127.0.0.1`, any port, path `/callback`;
- with the scope `passless_sync`, for the users who may send passkeys;
- with refresh tokens. Without one, `passless sync login` refuses the login.

Do not give the client the scope of the agents, nor the agents' client this one. Both clients must give the **same `sub`** for the
same person, since that is how the server finds the store.

**Kanidm 1.12.4 and Keycloak 26.7 were tried with real logins,** with everything on this page and Vault. What the table says
about **authentik and Entra ID comes only from their documentation**: test with one user first.

| | Redirect | Scopes to ask for | A login lasts | Same `sub` for both clients |
| --- | --- | --- | --- | --- |
| Kanidm (tried) | `enable-localhost-redirects` | `passless_sync` | 16 hours, see below | Yes, the user's UUID |
| Keycloak (tried) | `http://127.0.0.1/callback`, without a port | `passless_sync`, `offline_access` | 30 days without use | Yes, unless a client has a pairwise subject mapper |
| authentik (from its docs) | As a regular expression: `http://127\.0\.0\.1:\d+/callback` | `passless_sync`, `offline_access` | 30 days without use | Yes, with the same subject mode in both providers |
| Entra ID (from its docs) | `http://127.0.0.1/callback`, through the app manifest. Microsoft promises any port only for `localhost` | `api://<application ID>/passless_sync`, `offline_access` | 90 days | Expected with one API and two clients. Look at the tokens of both |

At their first login, users are asked whether the account is theirs. They see their name if the token or the provider's user
information has one, as with Kanidm and Keycloak. Otherwise they see the name of their store, which contains the `sub`.

**Kanidm:**

```sh
kanidm system oauth2 create-public passless-sync "Passless sync" https://raa.example.com
kanidm system oauth2 enable-localhost-redirects passless-sync
kanidm system oauth2 update-scope-map passless-sync passless_users passless_sync
```

The defaults end a login after 16 hours without use, and in any case with the web session that it came from, after a day. Then the
login page opens about daily. For 30 days, raise both:

```sh
kanidm system oauth2 set-refresh-token-expiry passless-sync 2592000
kanidm group account-policy enable passless_users
kanidm group account-policy auth-expiry passless_users 2592000    # all logins of this group, not only this one
```

Kanidm refuses a login that asks for a scope outside the scope map, so do not add `offline_access`.

**Keycloak:** make a client scope `passless_sync` that is included in the token's scope, with an *Audience* mapper that adds
`passless-sync`. Without the mapper, the token does not have the audience that raa-gateway asks for.

**authentik:** add a scope mapping `passless_sync`, and the one for `offline_access`. Each provider has its own issuer by default, as
with Kanidm.

**Entra ID:** add `passless_sync` to the API that has the scope of the agents, and register a second client for it. One client
with both scopes gets both in every token, and is refused. In the steps below, the audience is then the API's ID, not
`passless-sync`.

## 2. Vault

Skip this with `local` stores. The sync gets a role of its own, so that an agent's token cannot be used for it.

If both clients have the **same issuer** (Keycloak, Entra ID), add a role to the login that you [already have](vault.md#vault), with
the same policy:

```sh
vault write auth/jwt/role/passless-sync - <<'ROLE'
{
  "role_type": "jwt",
  "user_claim": "sub",
  "bound_audiences": ["passless-sync"],
  "bound_claims_type": "glob",
  "bound_claims": {"scope": ["passless_sync", "passless_sync *", "* passless_sync", "* passless_sync *"]},
  "token_policies": ["passless"],
  "token_ttl": "5m",
  "token_max_ttl": "5m",
  "token_bound_cidrs": ["10.42.0.0/16"]
}
ROLE
```

- `token_bound_cidrs` are the addresses that RAA has when it reaches Vault, here those of all pods in the cluster. With it, a
  stolen sync token is of no use at Vault from outside. It works only if Vault sees these addresses, and not a proxy's.
- Entra ID has the scopes in `scp`, not in `scope`.

If each client has an **issuer of its own** (Kanidm, authentik), Vault needs a second login, and a second policy that names it. The
folder stays the same, since it is named after `sub`:

```sh
vault auth enable -path=jwt-sync jwt
vault write auth/jwt-sync/config \
  oidc_discovery_url="https://idp.example/oauth2/openid/passless-sync" \
  bound_issuer="https://idp.example/oauth2/openid/passless-sync"

accessor=$(vault auth list -format=json | jq -r '."jwt-sync/".accessor')
vault policy write passless-sync - <<POLICY
path "secret/data/passless/{{identity.entity.aliases.$accessor.name}}/*" {
  capabilities = ["create", "read", "patch"]
}
path "secret/metadata/passless/{{identity.entity.aliases.$accessor.name}}/*" {
  capabilities = ["list", "delete"]
}
POLICY
```

Then write the role above to `auth/jwt-sync/role/passless-sync`, with `"token_policies": ["passless-sync"]`.

**Also let only RAA's pods reach Vault,** with a network policy. `token_bound_cidrs` still lets in every other pod, and with a stolen
token one of them could read the encrypted copies, delete them or damage them. If Vault runs in the same cluster:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: vault
  namespace: vault
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: vault
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: passless-raa
          podSelector:
            matchLabels:
              app.kubernetes.io/name: passless-raa
      ports:
        - port: 8200
          protocol: TCP
```

From then on nobody else reaches these pods. Add everyone who also needs Vault, and Vault's own pods among each other (port 8201). A
Vault outside the cluster needs the same in its firewall.

**To cut somebody off**, with a login for each issuer, you need the
[command that disables their entity](vault.md#how-it-behaves) twice, once with the accessor of each login: Vault takes them
for two people.

## 3. raa-gateway and the daemon

In the values of the [chart](../../charts/passless-raa/README.md), next to the `oidc` and `vault` that you have:

```yaml
sync:
  enabled: true
  issuer: https://idp.example/oauth2/openid/passless-sync
  audiences: [passless-sync]
  # requiredScopes: [passless_sync]
vault:
  sync:
    role: passless-sync
    authMount: jwt-sync      # only if the sync has a login of its own in Vault
```

The users of `oidc` are then the ones who may sync. Without the chart, it is this in `gateway.toml`:

```toml
[sync]
issuer = "https://idp.example/oauth2/openid/passless-sync"
audiences = ["passless-sync"]
users_of = "idp"             # whose users may sync: the name of an [[oidc]] entry
```

and with Vault this in `config.toml`:

```toml
[agents.vault.sync]
role = "passless-sync"
auth_mount = "jwt-sync"      # only if it has a login of its own
```

What raa-gateway checks, answers and limits is in [its README](../../tools/raa-gateway/README.md#passkeys-from-the-users-own-passless).
If the two issuers are on different hosts, it warns at start: nobody may be able to choose their own `sub` at the one for the sync, or
they could sync as somebody else.

Only users who are listed one by one can sync. Those who come in through a [rule for a group](oidc.md#one-profile-for-a-group) share a
profile, and are refused.

**Write rules before users send passkeys.** In the chart, a user without any rule may sign in at every site where they have a
passkey. With the sync, that is every site they send. To restrict it, list the sites in `rules`, for all users or for one: from
the first rule on, a site that none matches is denied ([values](../../charts/passless-raa/README.md#values)).

## 4. The route

Users' computers must reach `/sync/v1`, and nothing else. `/mcp` stays behind the MCP gateway.

```yaml
ingress:
  enabled: true
  className: nginx
  hosts:
    - host: raa.example.com
      paths:
        - path: /sync/v1
          pathType: Prefix
  tls:
    - secretName: raa-tls
      hosts: [raa.example.com]
networkPolicy:
  enabled: true
  from:
    - namespaceSelector:     # the MCP gateway
        matchLabels:
          kubernetes.io/metadata.name: agentgateway-system
    - namespaceSelector:     # the ingress controller
        matchLabels:
          kubernetes.io/metadata.name: ingress-nginx
```

With the Gateway API, use `httpRoute` and its `matches` instead: `path: {type: PathPrefix, value: /sync/v1}`.

A network policy knows no paths. The ingress controller can reach all of port 8080, and it is the route that limits it to
`/sync/v1`. Look after it: a second route to this Service would open `/mcp`, where a token is still needed.

**Behind the ingress** the requests go to the pod in plain HTTP, unless you change that. The passkeys in them are sealed, the tokens
are not, and whoever records them and later gets the server's encryption key can open the passkeys. If nothing else
encrypts this hop, give raa-gateway a certificate with `gateway.tls`. Its port then speaks only HTTPS, so tell both the ingress and
the MCP gateway to use that and to check the certificate: [how](../../charts/passless-raa/README.md#tls-inside-the-cluster).

**Check it from outside:**

```bash
curl -i https://raa.example.com/sync/v1/info   # 401 and {"error":"unauthorized"}: it works, and wants a token
curl -i https://raa.example.com/mcp            # 404 or another answer of the ingress controller, but not raa-gateway's 401
```

A 404 for the first one means that the sync is off, or that the route does not lead there. A 401 for the second one means that agents'
path is public.

## 5. What users need from you

- The address of the server, the issuer, the client ID and the scopes, for their [`[sync]`](sync.md#set-up-your-computer).
- Which sites agents may use.
- The fingerprint of the server's key, for their first login, over a way that they trust:

  ```bash
  kubectl -n passless-raa exec deploy/passless-raa -- passless agent-admin --output plain sync key
  ```

  It stays the same until you change the encryption key. Then every user has to log in again.

Tell them [what a compromised server means](sync.md#what-a-compromised-server-means).

## What the refusals mean

Users see these reasons in `passless sync status`. The first column is what raa-gateway or the daemon answers:

| Reason | Cause |
| --- | --- |
| `not_listed` | The account is not among the server's users. Add the subject to [`[[oidc.users]]`](oidc.md#set-up). Is the `sub` of both clients the same? |
| `blocked` | The user has `blocked = true` |
| `shared_profile` | Another entry in `[[oidc.users]]` has the same profile, also if it is blocked or the same person at another provider. The sync needs a profile for each user. raa-gateway warns about it at start |
| `unauthorized`: "the server does not accept the login" | raa-gateway refuses the token: issuer, audience or signature. Its [log and audit](security.md#the-audit-trail) say which. Or Vault does: audience, scope or addresses of [the role](#2-vault) do not fit, or its policy lacks one of `create`, `read` and `patch` for the data, or `list` and `delete` for the metadata |
| `insufficient_scope` | The token lacks `passless_sync`. The user is not in the scope map, or the client scope is not included in the token |
| `mixed_scopes` | The token also has the audience and the scopes of agents. Give the sync client [only its own scope](#1-the-identity-provider) |
| `no_own_store` | The profile has no encrypted store of its own: `storage.vault`, or `storage.local` with `PASSLESS_ENCRYPTION_KEY` |
| `off`, or 404: "too old, or its sync is off" | No `[sync]` in `gateway.toml`, or the store is in Vault and `[agents.vault.sync]` is missing. Or the route does not lead to `/sync/v1` |
| `unknown_key`: "the server's key changed" | The server has another encryption key. Users run `passless sync login` after they compared the fingerprint |
| `counter_mode` | The server does not use [`signature_counter = "clock"`](../SIGNATURE_COUNTER.md) |
| `clock` | The clocks of the server and the user's computer are more than 10 minutes apart |
| `different_key` | The store has another passkey under this ID. Passkeys are never replaced by others |
| `not_synced` | The user wants to delete a passkey that did not come through the sync. If it should go, delete it yourself, in Vault with `vault kv metadata delete` |
| `deleted_in_vault` | Somebody deleted the content in Vault, but not the entry. Delete the entry too (`vault kv metadata delete`), or restore the content (`vault kv undelete`) |
| `cannot_open` | The daemon cannot open what the user sent, or what it has under this ID. Were the passkeys in the store encrypted with another key? |
| `too_many` | 512 passkeys of one user, the limit |
| `busy`, `too_many_requests`, `unavailable` | Nobody sees these: passless tries again by itself. If changes stay `waiting`, look at the daemon, Vault and the identity provider |

The daemon's [audit](../agents/audit.md) has `sync.put`, `sync.delete` and `sync.refused`, with the profile and the site. The
gateway's has a line for each request, with the user and the outcome. Some outcomes have another name there than the reason that the
user sees:

| The user sees | The gateway's audit says |
| --- | --- |
| `unauthorized`, or "answered 401" | What is wrong with the token, such as `other_audience`, `unknown_issuer` or `unknown_key`: here the key with which the identity provider signed it, not the server's |
| `not_listed` | `unassigned_subject`, or `unusable_subject` if the `sub` cannot be used as a name |
| `blocked` | `blocked_subject` |
| Nothing, or "answered 503" at `sync login` | `issuer_unavailable`: the identity provider's keys cannot be loaded |

## Ending a login

The login of a computer lives at the identity provider, as a refresh token. When somebody loses a computer, or the login got out,
end it there. The user's other computers may have to log in again too.

| | This ends it | This does not |
| --- | --- | --- |
| Kanidm (tried) | The user destroys their own sessions: `kanidm person session status NAME`, then `kanidm person session destroy NAME SESSION`. Or the operator sets a new password, or lets the account expire: `kanidm person validity expire-at NAME now` | Taking the user out of `passless_users`: the login keeps its scope. As `idm_admin`, the list of sessions is empty |
| Keycloak (tried) | In the user's *Consents*, revoke `passless-sync` | *Sign out* in the user's *Sessions*: a login with `offline_access` outlives it |
| authentik (from its docs) | On the user's page, delete the entry in *OAuth Refresh Tokens* | Deleting the user's *Sessions* |
| Entra ID (from its docs) | [Revoke the user's sessions](https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions), which ends all their refresh tokens | |

raa-gateway and Vault take an access token that was issued before until it expires, usually for some minutes. To stop it
before that, set `blocked = true` for the user and restart raa-gateway.

## When a user leaves

1. Block them with `blocked = true`, or disable their account at the identity provider. Then neither their computer nor their agents
   get in. Taking away the scope or the group is not enough with every provider: see [above](#ending-a-login).
2. The copies stay. Delete their folder in Vault, or their `local` store, before the profile gets somebody else.
3. The passkeys are still at the sites. If the server was compromised, [they have to be replaced
there](sync.md#what-a-compromised-server-means).
