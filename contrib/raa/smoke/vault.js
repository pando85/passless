'use strict';
// Vault for contrib/raa/smoke-oidc.sh and the chart's multi-user test: the configuration of
// docs/raa/vault.md, with the root token of a dev server.
//
//   node vault.js   VAULT_URL, ISSUER, ISSUER_CA (PEM file) in the environment

const fs = require('node:fs');

const { VAULT_URL, ISSUER, ISSUER_CA } = process.env;

async function vault(method, path, body) {
  const res = await fetch(`${VAULT_URL}/v1/${path}`, {
    method, headers: { 'x-vault-token': 'root' }, body: body && JSON.stringify(body),
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`Vault: ${method} ${path}: ${res.status} ${text}`);
  return text ? JSON.parse(text) : {};
}

async function main() {
  await vault('POST', 'sys/auth/jwt', { type: 'jwt' });
  await vault('POST', 'auth/jwt/config', {
    oidc_discovery_url: ISSUER, oidc_discovery_ca_pem: fs.readFileSync(ISSUER_CA, 'utf8'), bound_issuer: ISSUER,
  });
  const { accessor } = (await vault('GET', 'sys/auth')).data['jwt/'];
  const user = `{{identity.entity.aliases.${accessor}.name}}`;
  await vault('PUT', 'sys/policies/acl/passless', { policy: `
    path "secret/data/passless/${user}/*" { capabilities = ["create", "read", "patch"] }
    path "secret/metadata/passless/${user}/*" { capabilities = ["list", "delete"] }` });
  await vault('POST', 'auth/jwt/role/passless', {
    role_type: 'jwt', user_claim: 'sub', bound_audiences: ['mcp'],
    bound_claims_type: 'glob',
    bound_claims: { scope: ['mcp_passless', 'mcp_passless *', '* mcp_passless', '* mcp_passless *'] },
    token_policies: ['passless'], token_ttl: '15m', token_max_ttl: '15m',
  });
}

main().catch(err => { console.error(err.message); process.exit(1); });
