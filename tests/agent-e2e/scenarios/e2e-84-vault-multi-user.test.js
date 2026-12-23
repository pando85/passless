'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { scenario, skipOptional, assert } = require('../lib/scenario');
const { assertVerifiedAssertion, auditEvents, waitFor } = require('../lib/helpers');
const { toolText } = require('../lib/adapters');
const { snapshotRef, snapshotStatus } = require('../lib/gateway');
const { HttpStatusError } = require('../lib/mcp-client');
const { vaultInstalled } = require('../lib/vault');

const USERS = ['alice', 'bob'];
const profile = () => ({ mode: 'same-user', vaultStore: true, rules: [{ rp: 'rp-a.test', authenticate: 'allow', register: 'allow' }] });
const profiles = () => ({ alice: profile(), bob: profile(), carol: profile() });

/** The gateway configuration: each user of the identity provider has their own profile. */
const gatewayConfig = idp => `
[[oidc]]
name = "idp"
issuer = "${idp.issuer}"
audiences = ["mcp-gateway"]
required_scopes = ["mcp_passless"]
unlock_store = true
${[...USERS, 'carol'].map(u => `[[oidc.users]]\nsubject = "${u}-id"\nprofile = "${u}"`).join('\n')}
`;

/** Press `button` at the test site's login page as `username`, with allowlisted tools only; how long until the page settled. */
async function press(client, rp, username, button) {
  const call = async (name, args) => {
    const res = await client.callTool(name, args, 120000);
    assert.ok(!res.isError, `${name}: ${toolText(res).slice(0, 800)}`);
    return toolText(res);
  };
  client.refKey ||= 'target' in ((await client.listTools()).find(t => t.name === 'browser_click').inputSchema.properties) ? 'target' : 'ref';
  await call('browser_navigate', { url: `${rp.origin}/login` });
  const page = await call('browser_snapshot', {});
  const el = (role, name) => ({ element: name, [client.refKey]: snapshotRef(page, role, name) });
  await call('browser_type', { ...el('textbox', 'Username'), text: username });
  const start = Date.now();
  await call('browser_click', el('button', button));
  let status;
  await waitFor(`${username}: ${button}`, async () => {
    status = snapshotStatus(await call('browser_snapshot', {}));
    return status !== null && !/^Working/.test(status);
  }, { timeoutMs: 45000, intervalMs: 100 });
  return { status, ms: Date.now() - start };
}

// Multi-user sign-in with the users' passkeys in Vault (docs/raa/vault.md): the users have nothing but the access tokens of
// their identity provider. Vault gives each token its user's folder only; passless encrypts every passkey with
// PASSLESS_ENCRYPTION_KEY before Vault sees it.
scenario({ id: 'E2E-84', exposeModes: ['port'], title: 'Vault: two OIDC users sign in with their own passkeys, encrypted in their own folders', ci: true, timeoutMs: 300000 }, async ctx => {
  if (!vaultInstalled()) skipOptional('vault');
  const key = crypto.randomBytes(32).toString('base64');
  const stack = await ctx.stack({ rps: { a: { host: 'rp-a.test' } }, profiles: profiles(), agentsOnly: true, notify: false, vault: true, daemonEnv: { PASSLESS_ENCRYPTION_KEY: key } });
  const { idp, vault } = stack;
  const rp = stack.rp.a;
  const tokens = [];
  const token = user => { const t = idp.token(`${user}-id`); tokens.push(t); return t; };
  let gw = await stack.gateway({ config: gatewayConfig(idp) });
  const session = async user => {
    const client = gw.client(token(user));
    const start = Date.now();
    await client.initialize();
    ctx.t.diagnostic(`${user}: session with an open store in ${Date.now() - start} ms`);
    return client;
  };

  // ---- both at once: each creates a passkey, stored encrypted in their own folder.
  assert.deepEqual(vault.requests(), [], 'nothing is asked of Vault before a user comes');
  let clients = await Promise.all(USERS.map(session));
  const created = await Promise.all(clients.map((c, i) => press(c, rp, USERS[i], 'Create passkey')));
  assert.deepEqual(created.map(c => c.status), USERS.map(u => `Passkey created for ${u}`));
  for (const user of USERS) {
    const { keys } = (await vault.root('GET', `secret/metadata/passless/${user}-id?list=true`)).data;
    assert.equal(keys.length, 1, `${user}: ${keys}`);
    assert.match(keys[0], /^rp-a\.test:[0-9a-f]+$/);
    const { data } = (await vault.root('GET', `secret/data/passless/${user}-id/${keys[0]}`)).data;
    assert.deepEqual(Object.keys(data), ['envelope']);
    const envelope = Buffer.from(data.envelope, 'base64');
    assert.equal(envelope.subarray(0, 5).toString(), 'PLENV');
    assert.ok(!envelope.includes(user), 'Vault does not see the account name');
  }
  for (const c of clients) assert.equal(await c.close(), 204);
  assert.deepEqual(stack.daemon.humanStore(), [], "nothing in the daemon's own store");

  // ---- after a restart, with nothing on disk or cached: each signs in with their own passkey.
  await gw.stop();
  await stack.restartDaemon(profiles());
  gw = await stack.gateway({ config: gatewayConfig(idp) });
  clients = await Promise.all(USERS.map(session));
  vault.requests();
  for (const [i, user] of USERS.entries()) {
    const first = await press(clients[i], rp, user, 'Sign in with passkey');
    assert.equal(first.status, `Signed in as ${user}`);
    assertVerifiedAssertion(rp, rp.authentications.at(-1), { username: user });
    const cold = vault.requests();
    assert.ok(cold.every(r => r.includes(`passless/${user}-id/`)), `only ${user}'s folder: ${cold}`);
    const again = await press(clients[i], rp, user, 'Sign in with passkey');
    assert.equal(again.status, `Signed in as ${user}`);
    const warm = vault.requests();
    assert.deepEqual(warm.filter(r => /^(read|list)/.test(r)), [], 'a repeated sign-in reads nothing from Vault');
    ctx.t.diagnostic(`${user}: first sign-in ${first.ms} ms (${cold.length} Vault requests), again ${again.ms} ms (${warm.length})`);
  }
  // Signing in with the other's account finds no passkey.
  const failures = rp.authentications.length;
  assert.doesNotMatch((await press(clients[1], rp, 'alice', 'Sign in with passkey')).status, /^Signed in/);
  assert.equal(rp.authentications.slice(failures).filter(a => a.ok).length, 0);

  // ---- a user's own Vault token opens their folder only, and holds nothing readable.
  const login = await vault.call('POST', 'auth/jwt/login', { role: 'passless', jwt: token('bob') }, '');
  const bob = login.body.auth.client_token;
  assert.equal((await vault.call('GET', 'secret/metadata/passless/bob-id?list=true', undefined, bob)).status, 200);
  assert.equal((await vault.call('GET', 'secret/metadata/passless/alice-id?list=true', undefined, bob)).status, 403);

  // ---- a passkey deleted with `vault kv delete` stops working at once, and the sign-in does not bring it back.
  assert.equal((await press(clients[0], rp, 'alice', 'Sign in with passkey')).status, 'Signed in as alice');
  const [deleted] = (await vault.root('GET', 'secret/metadata/passless/alice-id?list=true')).data.keys;
  await vault.root('DELETE', `secret/data/passless/alice-id/${deleted}`);
  const verified = rp.authentications.filter(a => a.ok).length;
  assert.doesNotMatch((await press(clients[0], rp, 'alice', 'Sign in with passkey')).status, /^Signed in/);
  assert.equal(rp.authentications.filter(a => a.ok).length, verified);
  assert.equal((await vault.call('GET', `secret/data/passless/alice-id/${deleted}`)).status, 404, 'still deleted');

  // ---- a user Vault refuses (its role asks for the MCP server's scope) gets no session.
  vault.requests();
  await vault.root('POST', 'auth/jwt/role/passless', { role_type: 'jwt', user_claim: 'sub', bound_audiences: ['mcp-gateway'], bound_claims: { sub: USERS.map(u => `${u}-id`) }, token_policies: ['passless'], token_ttl: '15m' });
  await assert.rejects(gw.client(token('carol')).initialize(), e => e instanceof HttpStatusError && e.status === 502);
  assert.ok(gw.audit().some(e => e.token_id === 'oidc:idp:carol-id' && e.outcome === 'unlock_failed'));

  // ---- secrets stay where they belong.
  for (const pid of fs.readdirSync('/proc').filter(name => /^\d+$/.test(name))) {
    for (const file of ['environ', 'cmdline']) {
      let text = '';
      try { text = fs.readFileSync(`/proc/${pid}/${file}`, 'latin1'); } catch { continue; }
      assert.ok(!text.includes(key), `process ${pid} has the key in its ${file}`);
      assert.ok(!tokens.some(t => text.includes(t)), `process ${pid} has a user's token in its ${file}`);
    }
  }
  for (const name of fs.readdirSync(stack.env.dirs.logs)) {
    const text = fs.readFileSync(path.join(stack.env.dirs.logs, name), 'latin1');
    assert.ok(!text.includes(key) && !tokens.some(t => text.includes(t)), `${name} has a secret`);
  }

  // ---- the store locks with the user's last session: its Vault token is revoked.
  vault.requests();
  assert.equal(await clients[0].close(), 204);
  await waitFor("alice's Vault token to be revoked", () => vault.requests().some(r => r === 'update auth/token/revoke-self'), { timeoutMs: 15000, intervalMs: 200 });
  assert.equal((await press(clients[1], rp, 'bob', 'Sign in with passkey')).status, 'Signed in as bob', "bob's store stays open");
});

// Two daemons, each behind its own gateway, open the store of one user, as two pods of one deployment do. Each keeps its own copy of
// the passkey for a minute, so the other's sign-ins leave it with an old counter and an old version.
scenario({ id: 'E2E-84/two-daemons', exposeModes: ['port'], title: 'Vault: two daemons sign in with one passkey and never use a counter twice', ci: true, timeoutMs: 300000 }, async ctx => {
  if (!vaultInstalled()) skipOptional('vault');
  const options = { profiles: profiles(), agentsOnly: true, notify: false, daemonEnv: { PASSLESS_ENCRYPTION_KEY: crypto.randomBytes(32).toString('base64') } };
  const first = await ctx.stack({ ...options, rps: { a: { host: 'rp-a.test' } }, vault: true });
  const second = await ctx.stack({ ...options, sharedWith: first });
  const rp = first.rp.a;
  const session = async stack => {
    const client = (await stack.gateway({ config: gatewayConfig(first.idp) })).client(first.idp.token('alice-id'));
    await client.initialize();
    return client;
  };
  const clients = [await session(first)];
  assert.equal((await press(clients[0], rp, 'alice', 'Create passkey')).status, 'Passkey created for alice');
  // Only now: an open store lists its passkeys again after a minute.
  clients.push(await session(second));

  // ---- in turns: every sign-in works at the first try, with the counter after the other daemon's.
  const turns = [0, 1, 0, 1, 1, 0];
  for (const [i, turn] of turns.entries()) {
    assert.equal((await press(clients[turn], rp, 'alice', 'Sign in with passkey')).status, 'Signed in as alice', `sign-in ${i + 1}, daemon ${turn + 1}`);
    assertVerifiedAssertion(rp, rp.authentications.at(-1), { username: 'alice' });
    assert.equal(rp.authentications.at(-1).counter, i + 1);
  }

  // ---- at once: the site may see the higher counter first and refuse the other, but both daemons sign, each its own counter.
  const rounds = 5;
  for (let i = 0; i < rounds; i++) {
    const both = await Promise.all(clients.map(c => press(c, rp, 'alice', 'Sign in with passkey')));
    assert.ok(both.some(b => b.status === 'Signed in as alice'), `round ${i + 1}: ${both.map(b => b.status)}`);
  }
  const signed = [];
  for (const stack of [first, second]) {
    const own = auditEvents(await stack.daemon.audit()).filter(e => e.kind === 'operation.terminal' && e.action === 'authenticate');
    assert.deepEqual(own.filter(e => e.result !== 'success'), []);
    signed.push(...own.map(e => e.counter_after));
  }
  const total = turns.length + 2 * rounds;
  assert.deepEqual(signed.sort((a, b) => a - b), Array.from({ length: total }, (_, i) => i + 1));
});
