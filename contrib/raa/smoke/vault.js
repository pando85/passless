'use strict';
// Vault for contrib/raa/smoke-oidc.sh and the chart's multi-user test: the configuration of
// docs/raa/vault.md, with the root token of a dev server.
//
//   node vault.js   VAULT_URL, ISSUER, ISSUER_CA (PEM file) in the environment. SYNC_ISSUER: also the
//                   login for the sync of docs/raa/sync-server.md, only from SYNC_CIDR if that is set

const fs = require('node:fs');

const { VAULT_URL, ISSUER, ISSUER_CA, SYNC_ISSUER, SYNC_CIDR } = process.env;

async function vault(method, path, body) {
  const res = await fetch(`${VAULT_URL}/v1/${path}`, {
    method, headers: { 'x-vault-token': 'root' }, body: body && JSON.stringify(body),
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`Vault: ${method} ${path}: ${res.status} ${text}`);
  return text ? JSON.parse(text) : {};
}

/** A login with one client's tokens, for the user's own folder. */
async function login({ mount, issuer, name, audience, scope, ttl, cidrs }) {
  await vault('POST', `sys/auth/${mount}`, { type: 'jwt' });
  await vault('POST', `auth/${mount}/config`, {
    oidc_discovery_url: issuer, oidc_discovery_ca_pem: fs.readFileSync(ISSUER_CA, 'utf8'), bound_issuer: issuer,
  });
  const { accessor } = (await vault('GET', 'sys/auth')).data[`${mount}/`];
  const user = `{{identity.entity.aliases.${accessor}.name}}`;
  await vault('PUT', `sys/policies/acl/${name}`, { policy: `
    path "secret/data/passless/${user}/*" { capabilities = ["create", "read", "patch"] }
    path "secret/metadata/passless/${user}/*" { capabilities = ["list", "delete"] }` });
  await vault('POST', `auth/${mount}/role/${name}`, {
    role_type: 'jwt', user_claim: 'sub', bound_audiences: [audience],
    bound_claims_type: 'glob',
    bound_claims: { scope: [scope, `${scope} *`, `* ${scope}`, `* ${scope} *`] },
    token_policies: [name], token_ttl: ttl, token_max_ttl: ttl, token_bound_cidrs: cidrs,
  });
}

async function main() {
  await login({ mount: 'jwt', issuer: ISSUER, name: 'passless', audience: 'mcp', scope: 'mcp_passless', ttl: '15m' });
  if (SYNC_ISSUER) {
    const audience = 'passless-sync';
    await login({
      mount: 'jwt-sync', issuer: SYNC_ISSUER, name: audience, audience, scope: 'passless_sync', ttl: '5m',
      cidrs: SYNC_CIDR && [SYNC_CIDR],
    });
  }
}

main().catch(err => { console.error(err.message); process.exit(1); });
