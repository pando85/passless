'use strict';
// A real Vault (dev server, in memory) set up as docs/raa/vault.md says, and a stand-in identity provider whose tokens
// both `raa-gateway` and Vault accept (E2E-84).

const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');

const { waitFor } = require('./helpers');

const vaultInstalled = () => spawnSync('vault', ['version']).status === 0;

const freePort = () => new Promise((resolve, reject) => {
  const s = net.createServer().once('error', reject).listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

/** An OIDC provider: discovery, keys, and `token(sub, claims)` for access tokens. */
async function startIdp() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'ES256', use: 'sig' };
  let issuer;
  const server = http.createServer((req, res) => {
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(req.url === '/keys' ? { keys: [jwk] }
      : { issuer, jwks_uri: `${issuer}/keys`, authorization_endpoint: `${issuer}/a`, token_endpoint: `${issuer}/t`, response_types_supported: ['code'], id_token_signing_alg_values_supported: ['ES256'], subject_types_supported: ['public'] }));
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  server.unref();
  issuer = `http://127.0.0.1:${server.address().port}`;
  const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
  return {
    issuer,
    token(sub, claims = {}) {
      const now = Math.floor(Date.now() / 1000);
      const head = `${b64({ alg: 'ES256', kid: 'k1' })}.${b64({ iss: issuer, sub, aud: 'mcp-gateway', iat: now, nbf: now, exp: now + 900, jti: crypto.randomUUID(), scope: 'openid mcp_passless', ...claims })}`;
      return `${head}.${crypto.sign('sha256', Buffer.from(head), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`;
    },
    close: () => server.close(),
  };
}

/** Vault with the policy, role and mount of the documentation. `config` is the `[agents.vault]` table. */
async function startVault(env, idp) {
  const address = `http://127.0.0.1:${await freePort()}`;
  const log = fs.openSync(path.join(env.dirs.logs, 'vault.log'), 'a');
  const auditLog = path.join(env.dirs.logs, 'vault-audit.jsonl');
  env.spawnTracked(spawn, 'vault', ['server', '-dev', '-dev-no-store-token', '-dev-root-token-id=root', `-dev-listen-address=${address.slice(7)}`], { env: env.env, stdio: ['ignore', log, log] });
  fs.closeSync(log);
  const call = async (method, p, body, token = 'root') => {
    const res = await fetch(`${address}/v1/${p}`, { method, headers: { 'x-vault-token': token }, body: body && JSON.stringify(body) });
    const text = await res.text();
    return { status: res.status, body: text ? JSON.parse(text) : null };
  };
  const root = async (...args) => {
    const r = await call(...args);
    if (r.status >= 300) throw new Error(`vault ${args[0]} ${args[1]}: ${r.status} ${JSON.stringify(r.body)}`);
    return r.body;
  };
  await waitFor('vault to start', async () => (await call('GET', 'sys/health').catch(() => ({}))).status === 200, { timeoutMs: 20000, intervalMs: 200 });
  await root('PUT', 'sys/audit/file', { type: 'file', options: { file_path: auditLog } });
  await root('POST', 'sys/auth/jwt', { type: 'jwt' });
  await root('POST', 'auth/jwt/config', { oidc_discovery_url: idp.issuer, bound_issuer: idp.issuer });
  const user = `{{identity.entity.aliases.${(await root('GET', 'sys/auth')).data['jwt/'].accessor}.name}}`;
  await root('PUT', 'sys/policies/acl/passless', { policy: `
    path "secret/data/passless/${user}/*" { capabilities = ["create", "read", "patch"] }
    path "secret/metadata/passless/${user}/*" { capabilities = ["list", "delete"] }` });
  await root('POST', 'auth/jwt/role/passless', {
    role_type: 'jwt', user_claim: 'sub', bound_audiences: ['mcp-gateway'], bound_claims_type: 'glob',
    bound_claims: { scope: ['mcp_passless', 'mcp_passless *', '* mcp_passless', '* mcp_passless *'] },
    token_policies: ['passless'], token_ttl: '15m', token_max_ttl: '15m',
  });
  // For the sync of users' own passkeys (E2E-89): agents' tokens cannot use it.
  await root('POST', 'auth/jwt/role/passless-sync', {
    role_type: 'jwt', user_claim: 'sub', bound_audiences: ['passless-sync'], bound_claims_type: 'glob',
    bound_claims: { scope: ['passless_sync', 'passless_sync *', '* passless_sync', '* passless_sync *'] },
    token_policies: ['passless'], token_ttl: '5m', token_max_ttl: '5m',
  });
  return {
    config: { address, role: 'passless', sync: { role: 'passless-sync' } },
    root, call,
    /** `METHOD path` of every request with a user's token (or a login) since the last call. */
    requests: (() => {
      let seen = 0;
      return () => {
        const lines = fs.readFileSync(auditLog, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l)).filter(e => e.type === 'request' && !(e.auth?.policies || []).includes('root') && !e.request.path.startsWith('sys/'));
        const fresh = lines.slice(seen).map(e => `${e.request.operation} ${e.request.path}`);
        seen = lines.length;
        return fresh;
      };
    })(),
  };
}

module.exports = { startIdp, startVault, vaultInstalled };
