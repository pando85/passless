# Passkeys in Vault

With [OIDC users](oidc.md), RAA can keep each user's passkeys in HashiCorp Vault (KV version 2). The
gateway passes the user's own access token to the daemon, which logs in to Vault with it. Vault itself
then decides whose passkeys can be opened, and RAA holds no Vault credential of its own.

```text
user's access token --> raa-gateway --> passless daemon --login with the same token--> Vault
                        checks it       decrypts with                                  opens this user's
                                        PASSLESS_ENCRYPTION_KEY                        folder only
```

A sign-in needs both parts. Vault, its operators and its backups see only ciphertext; the container
without a user's token has only a key and no passkeys. Step by step, as a diagram:
[unlocking the passkeys](architecture.md#unlocking-the-passkeys-in-vault).

## Vault

```sh
vault secrets enable -path=secret -version=2 kv      # unless you have one
vault auth enable jwt
vault write auth/jwt/config \
  oidc_discovery_url="https://idp.example/oauth2/openid/mcp" \
  bound_issuer="https://idp.example/oauth2/openid/mcp"

accessor=$(vault auth list -format=json | jq -r '."jwt/".accessor')
vault policy write passless - <<POLICY
path "secret/data/passless/{{identity.entity.aliases.$accessor.name}}/*" {
  capabilities = ["create", "read", "patch"]
}
path "secret/metadata/passless/{{identity.entity.aliases.$accessor.name}}/*" {
  capabilities = ["list", "delete"]
}
POLICY

vault write auth/jwt/role/passless - <<'ROLE'
{
  "role_type": "jwt",
  "user_claim": "sub",
  "bound_audiences": ["mcp"],
  "bound_claims_type": "glob",
  "bound_claims": {"scope": ["mcp_passless", "mcp_passless *", "* mcp_passless", "* mcp_passless *"]},
  "token_policies": ["passless"],
  "token_ttl": "15m",
  "token_max_ttl": "15m"
}
ROLE
```

One policy serves everyone, so a new user needs nothing in Vault. The scope matters as much here as in the
gateway: without `bound_claims`, any MCP server that receives a user's token could log in with it. If the MCP gateway
[exchanges its callers' tokens](oidc.md#which-audiences-are-accepted), `bound_audiences` must be the new audience, without
the old one.

**Keep `user_claim` at `sub`.** This claim chooses the folder. If it is one that users can change, such as a user
name or an email address, they can choose someone else's folder. Check what your provider puts in `sub`:

- Vault ignores case in it: `Alice` and `alice` are one user there, and either can read the folder of whoever
  logged in first. Random IDs are safe.
- A person who is given the subject of someone who left gets their passkeys. Delete the old folder first.

## RAA

`config.toml`, with one profile for each person:

```toml
[agents.vault]
address = "https://vault.example:8200"
role = "passless"
# auth_mount = "jwt"
# kv_mount = "secret"
# prefix = "passless"
# user_claim = "sub"              # the same as in the role
# namespace = "team"              # Vault Enterprise

[agents.profiles.alice.storage.vault]

[agents.profiles.bob.storage.vault]
```

`gateway.toml`:

```toml
[[oidc]]
# issuer, audiences, required_scopes and users as in oidc.md
unlock_store = true
```

Set `PASSLESS_ENCRYPTION_KEY`: the daemon refuses to start without it. The address must be `https`, except on
loopback. For a private CA, set `SSL_CERT_FILE` to its certificate. That file
replaces the system's certificates for every service that passless calls: it must hold the CA of Vault, of the
identity provider and of Firecrawl, if you use it.

For a Vault in the same Kubernetes cluster, use its full name, such as `https://vault.vault.svc.cluster.local:8200`, and
have that name in its certificate. RAA looks the name up for every request, and
[a shorter one costs more DNS questions](../../charts/passless-raa/README.md#names-inside-the-cluster).

Keep the Vault role's `token_ttl` at 10 minutes or more: an active user's store is opened again about every
five. Each profile belongs to one user: the gateway refuses to start if two share one, and
refuses static tokens for them.

## How it behaves

- A store opens when its user starts a session, and locks when their last session ends, or 10 to 15
  minutes after they were last active. Locking revokes the Vault token, which its `default` policy must allow.
  If locking fails, the gateway logs it and tries again, after 5 seconds and then less and less often, until it
  works or the user starts a session. It does not if the daemon does not know the profile any more.
- A changed `gateway.toml` can give a profile to another user, also while the gateway runs. A user who gets a profile
  waits until the sessions of the one before have ended. Then their own store opens.
- While a store is open, the daemon keeps the list of passkeys and the encrypted passkeys for a minute.
  Within it, a sign-in reads nothing from Vault and only writes the signature counter. Private keys are
  decrypted for each use only.
- A passkey deleted in Vault, or a Vault token revoked there, stops working at once: that write fails, and so
  does the sign-in. With `constant_signature_counter` nothing is written, and it can take a minute.
- Several RAA containers can use the same Vault at the same time. If another one signed in with a passkey meanwhile, the
  sign-in reads the signature counter again and takes the next one, so no counter is used twice. It fails if
  that takes more than 8 seconds, if Vault's answer to the write is lost, or if it finds that the passkey itself
  was replaced. A new passkey shows up in the others' open stores within a minute.
- Vault numbers the versions of a passkey from 1 again if it was deleted with its metadata and stored once
  more. So a store that was open meanwhile in another RAA container, or while you did that by hand, can take
  the new one for the one it read before. For a minute at most, a sign-in there can then use the old copy and
  write it over the new one. Deleting the passkey and sending it again repairs that. The container that syncs
  a passkey reads Vault again at once.
- To delete a passkey, use `vault kv metadata delete`. After `vault kv delete` no agent can sign in with it,
  but Vault still lists it, and sync refuses to store it again (`deleted_in_vault`) until you delete its
  metadata or run `vault kv undelete`.
- Sync deletes only passkeys that came through it. Each says so inside what is encrypted, so Vault's operators
  cannot see or change it. An older passless that signs in with a passkey removes that mark; the user's
  passless sees that and sends the passkey again.
- A user disabled at the identity provider loses their passkeys at most 15 minutes after their last access token expires.
- If Vault does not answer, new sessions are refused (502, audit outcome `unlock_failed`; the reason is in the
  gateway's log).
- Each passkey is one secret, `<prefix>/<user>/<site>:<credential ID>`. Vault's operators can see which sites a
  user has passkeys for, but not account names or keys. Deleting a passkey removes every version.
- Renaming a profile changes nothing: the passkeys belong to the user's subject.

To cut someone off from their passkeys at once, disable their entity in Vault:

```sh
id=$(vault write -field=id identity/lookup/entity alias_name="$subject" alias_mount_accessor="$accessor")
vault write "identity/entity/id/$id" disabled=true
```

Vault then refuses their logins, and the tokens it already gave them like revoked ones (above). Do not delete the entity: the next login
makes a new one, with the same folder. The sites that their browser is already signed in to stay open:
[end the sessions](oidc.md#removing-a-user) too. If [sync](sync-server.md#2-vault) has a login of its own, disable the user's entity there as well.

## Changing the encryption key

Set the new key in `PASSLESS_ENCRYPTION_KEY` and keep the old one in `PASSLESS_ENCRYPTION_PREVIOUS_KEY`. With several
pods this takes [two steps](high-availability.md#changes-in-two-steps). The old passkeys stay readable.

**Keep the old key until every passkey has been encrypted again.** That happens to each passkey on its own, when an
agent signs in with it. It is not enough that a user has signed in somewhere: their passkeys for other sites still need
the old key. A sync that finds the passkey unchanged does not encrypt it again.

**With a [constant signature counter](../SIGNATURE_COUNTER.md) no sign-in writes anything,** so no passkey ever gets the
new key. Then keep the old key for good, or register the passkeys again.

**Which ones are left?** Each stored passkey begins with an ID of its key, which tells nothing about the key itself. As
somebody who may read all of `secret/passless` in Vault, but without the encryption key:

```sh
vault kv list -format=json secret/passless | jq -r '.[]' | while read -r user; do
  vault kv list -format=json "secret/passless/$user" | jq -r '.[]' | while read -r passkey; do
    id=$(vault kv get -field=envelope "secret/passless/$user$passkey" | base64 -d | od -An -tx1 -j6 -N8 | tr -d ' ')
    echo "$id $user$passkey"
  done
done | sort
```

Each line has the ID of the key, the user's subject, the site and the credential ID. The new key's ID is the one of a
passkey that an agent has just signed in with. Remove the old key when all lines have that ID.

- **A line without an ID** is a passkey that was deleted with `vault kv delete`, whose name stays, or one that could not be
  read: Vault's error is above the list. A deleted one does not need the old key, unless you want it back.
- **A passkey that nobody uses any more** can be deleted with [`vault kv metadata delete`](#how-it-behaves), if its user
  agrees.

**If you removed it too early,** agents cannot sign in with the passkeys that are left, and are told that these
cannot be opened. The user's other passkeys work, also those for the same site. The website reports a failed sign-in,
usually `NotAllowedError`, and the log of RAA says

```text
Vault store: a passkey of shop.example: the record is encrypted with a key that is not configured
```

Set `PASSLESS_ENCRYPTION_PREVIOUS_KEY` to the old key again: the passkeys work as before, and nothing is lost. Without a
copy of the old key they are lost, so keep one, also after the change.
