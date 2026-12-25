'use strict';
const crypto = require('node:crypto');
const { scenario, skipOptional, assert } = require('../lib/scenario');
const { assertVerifiedAssertion, auditEvents, policyEvents } = require('../lib/helpers');
const { pressLogin } = require('../lib/gateway');
const { registerPasskey, sealPasskey, syncRequest } = require('../lib/sync');
const { vaultInstalled } = require('../lib/vault');

const profile = store => ({ mode: 'same-user', [store]: true, rules: [{ rp: 'rp-a.test', authenticate: 'allow', register: 'allow' }] });

const gatewayConfig = (idp, vault) => `
[[oidc]]
name = "idp"
issuer = "${idp.issuer}"
audiences = ["mcp-gateway"]
required_scopes = ["mcp_passless"]
unlock_store = ${vault}
${['alice', 'bob'].map(u => `[[oidc.users]]\nsubject = "${u}-id"\nprofile = "${u}"`).join('\n')}

[sync]
issuer = "${idp.issuer}"
audiences = ["passless-sync"]
users_of = "idp"
`;

// The server side of the sync (`/sync/v1`, tools/raa-gateway/README.md) with the real gateway and daemon: a passkey that alice registered
// on her own computer reaches her store, sealed, and her agent signs in with it. A stand-in for her passless sends it.
const sync = store => async ctx => {
  const vault = store === 'vaultStore';
  if (vault && !vaultInstalled()) skipOptional('vault');
  const daemonEnv = { PASSLESS_ENCRYPTION_KEY: crypto.randomBytes(32).toString('base64') };
  const profiles = { alice: profile(store), bob: profile(store) };
  const stack = await ctx.stack({ rps: { a: { host: 'rp-a.test' } }, profiles, agentsOnly: true, notify: false, idp: true, vault, browserScope: 'session', daemonEnv });
  const rp = stack.rp.a;
  const gw = await stack.gateway({ config: gatewayConfig(stack.idp, vault) });
  const token = user => stack.idp.token(`${user}-id`, { aud: 'passless-sync', scope: 'openid passless_sync' });
  const [alice, bob] = [token('alice'), token('bob')];
  const agent = async user => {
    const client = gw.client(stack.idp.token(`${user}-id`));
    await client.initialize();
    return client;
  };

  const info = await syncRequest(gw, alice, 'GET', 'info');
  assert.equal(info.status, 200, JSON.stringify(info.json));
  assert.equal(info.json.store, vault ? 'vault:alice-id' : 'profile:alice');
  assert.equal(info.json.counter, 'clock');

  // ---- her passkey, twice, as after an answer that was lost.
  const passkey = await registerPasskey(rp, 'alice');
  const path = `passkeys/${passkey.id.toString('base64url')}`;
  const put = (bearer, sealedAt) => syncRequest(gw, bearer, 'PUT', path, { v: 1, rp: passkey.rp, key: info.json.key.id, sealed: sealPasskey(info.json, passkey, sealedAt) });
  assert.deepEqual(await put(alice), { status: 200, json: { result: 'created' } });
  assert.deepEqual(await put(alice), { status: 200, json: { result: 'unchanged' } });
  const list = async bearer => (await syncRequest(gw, bearer, 'GET', 'passkeys')).json;
  assert.deepEqual(await list(alice), { items: [{ id: passkey.id.toString('base64url'), rp: 'rp-a.test', synced: true }], next: null });

  // ---- it is sealed for her store: with bob's token it does not open. A recording is of no use later.
  assert.deepEqual(await put(bob), { status: 422, json: { error: 'cannot_open' } });
  assert.deepEqual(await list(bob), { items: [], next: null });
  const now = Math.floor(Date.now() / 1000);
  const late = await put(alice, now - 700);
  assert.deepEqual([late.status, late.json.error], [409, 'clock']);
  assert.ok(Math.abs(late.json.time - now) < 60, `the server's time: ${late.json.time}`);

  // ---- her agent signs in with it, and the site sees a higher counter.
  const agents = await Promise.all([agent('alice'), agent('bob')]);
  assert.equal((await pressLogin(agents[0], rp, 'alice', 'Sign in with passkey')).status, 'Signed in as alice');
  assertVerifiedAssertion(rp, rp.authentications.at(-1), { username: 'alice' });
  assert.ok(rp.authentications.at(-1).counterIncreased);

  // ---- the two kinds of token are good for nothing else.
  assert.equal((await syncRequest(gw, stack.idp.token('alice-id'), 'GET', 'info')).status, 401);
  await assert.rejects(gw.client(alice).initialize(), e => e.status === 401);

  // ---- a deletion takes only what came through the sync.
  assert.equal((await pressLogin(agents[1], rp, 'bob', 'Create passkey')).status, 'Passkey created for bob');
  const [own] = (await list(bob)).items;
  assert.equal(own.synced, false);
  assert.deepEqual(await syncRequest(gw, bob, 'DELETE', `passkeys/${own.id}`, { v: 1, rp: 'rp-a.test' }), { status: 409, json: { error: 'not_synced' } });
  for (let i = 0; i < 2; i++) {
    assert.deepEqual(await syncRequest(gw, alice, 'DELETE', path, { v: 1, rp: 'rp-a.test' }), { status: 200, json: { result: 'deleted' } });
  }
  assert.deepEqual(await list(alice), { items: [], next: null });

  // ---- both audits name her, and no log has a token or the ID.
  const recorded = policyEvents(auditEvents(await stack.daemon.audit()), 'sync.put');
  assert.deepEqual(recorded.map(e => `${e.external_principal} ${e.result}`), ['oidc:idp:alice-id created', 'oidc:idp:alice-id unchanged']);
  const outcomes = gw.audit().filter(line => line.event === 'sync' && line.method === 'sync/put').map(line => `${line.token_id} ${line.outcome}`);
  assert.deepEqual(outcomes, ['oidc:idp:alice-id created', 'oidc:idp:alice-id unchanged', 'oidc:idp:bob-id cannot_open', 'oidc:idp:alice-id clock']);
  for (const secret of [alice, bob, passkey.id.toString('base64url')]) assert.ok(!(gw.auditText() + gw.log()).includes(secret));
};

scenario({ id: 'E2E-89', exposeModes: ['port'], title: 'raa-gateway: a passkey from the user\'s own passless reaches their store, and their agent signs in with it', ci: true, timeoutMs: 240000 }, sync('ownStore'));
scenario({ id: 'E2E-89/vault', exposeModes: ['port'], title: 'raa-gateway: the same with the store in Vault, opened by the sync token alone', ci: true, timeoutMs: 240000 }, sync('vaultStore'));
