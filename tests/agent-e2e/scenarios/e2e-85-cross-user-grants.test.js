'use strict';
const { scenario, assert } = require('../lib/scenario');
const { escalationEvents, grantedRuleEvents, grantsStore, policyEvents, waitFor } = require('../lib/helpers');
const { toolText } = require('../lib/adapters');
const { pressLogin } = require('../lib/gateway');
const { HttpStatusError } = require('../lib/mcp-client');

// Two people behind one gateway and daemon: tokens `alice` and `bob`, each bound to a profile with the same `request`
// rules. What the human approves for alice, or is still being asked for her, is of no use to bob, and nothing bob can do
// takes it from her.
//
//   tools      besides the browser, bob's session offers the access tool and the two about sign-ins: nothing revokes grants
//   pending    at rp-a both ask: two prompts, each naming its own profile. bob's is denied while alice's is pending; hers is
//              then approved
//   granted    the grant is in alice's store and in her list of sites only. bob, asking again, is told of his cooldown and not that
//              he may sign in; his sign-in is refused and does not reach the site. alice signs in without a prompt
//   hijacked   bob's token with alice's session ID cannot ask in her name
//   withdrawn  at rp-b both ask; bob's session ends, and only his request is withdrawn: alice's is approved
//   one-use    alice holds an approved registration at rp-c. bob's registration there does not use it: the human is asked,
//              and denies. alice's own registration uses it
//   cooldown   bob is denied at rp-d; alice, asking after that, is not refused by his cooldown
// The daemon has a human authenticator beside it, because an agents-only daemon asks nobody (E2E-67). So both profiles use
// the human's store, and bob's own passkey is in reach of bob: only the missing grant stops him.
const ACCESS = 'passless_request_access';
const LIST_SITES = 'passless_list_sites';
const HOSTS = ['rp-a.test', 'rp-b.test', 'rp-c.test', 'rp-d.test'];
const person = () => ({
  mode: 'same-user',
  extra: { pre_request_actions: ['authenticate', 'register'] },
  rules: HOSTS.map(rp => ({ rp, authenticate: 'request', register: rp === 'rp-c.test' ? 'request' : 'deny' })),
});

scenario({ id: 'E2E-85', title: 'raa-gateway: a user cannot use, see or withdraw another user\'s grants and pending requests', ci: true, timeoutMs: 300000 }, async ctx => {
  const stack = await ctx.stack({
    rps: { a: { host: HOSTS[0] }, c: { host: HOSTS[2] } },
    profiles: { alice: person(), bob: person() },
    notify: {
      script: [
        'approve:8000', 'deny:1500', // rp-a: alice, bob
        'approve:8000', 'ignore', // rp-b: alice, bob
        'approve:1500', 'deny:1500', // rp-c, registrations: alice, bob
        'deny:1500', 'approve:1500', // rp-d: bob, alice
      ],
    },
  });
  const { a, c } = stack.rp;
  await stack.seedHuman(a, 'alice');
  await stack.seedHuman(a, 'bob');
  const gw = await stack.gateway({ tokens: ['alice', 'bob'].map(id => ({ id, profile: id })), withAccessTool: true });
  const open = async id => {
    const client = gw.client(gw.tokens[id]);
    await client.initialize();
    return client;
  };
  const alice = await open('alice');
  let bob = await open('bob');
  const told = [];
  const ask = async (client, rp_id, o = {}) => {
    const res = await client.callTool(ACCESS, { rp_id, wait_seconds: 0, ...o }, 60000);
    assert.ok(!res.isError, toolText(res));
    if (client !== alice) told.push(toolText(res));
    return JSON.parse(toolText(res)).state;
  };
  const prompts = () => stack.notify.notifications();
  /** Wait for prompt `n` and check that it is about `profile` and `site`. */
  const prompted = async (n, profile, site) => {
    await waitFor(`prompt ${n}`, () => prompts().length >= n, { timeoutMs: 15000 });
    assert.equal(prompts().length, n);
    const { body } = prompts()[n - 1];
    assert.match(body, new RegExp(`profile[: "]+${profile}\\b`, 'i'), body);
    assert.match(body, new RegExp(`^Site: ${site} `, 'm'), body);
  };
  const granted = profile => grantsStore(stack, profile).grants.map(g => g.rp_id).sort();

  // ---- tools
  const tools = (await bob.listTools()).map(t => t.name);
  assert.deepEqual(tools.filter(t => !t.startsWith('browser_')), [ACCESS, LIST_SITES, 'passless_sign_in'], tools.join(', '));

  // ---- pending
  assert.equal(await ask(alice, 'rp-a.test'), 'pending');
  await prompted(1, 'alice', 'rp-a.test');
  assert.equal(await ask(bob, 'rp-a.test'), 'pending');
  await prompted(2, 'bob', 'rp-a.test');
  assert.equal(await ask(bob, 'rp-a.test', { wait_seconds: 30 }), 'denied');
  assert.equal(await ask(alice, 'rp-a.test'), 'pending', 'the deny was bob\'s only');
  assert.equal(await ask(alice, 'rp-a.test', { wait_seconds: 30 }), 'approved');

  // ---- granted
  assert.deepEqual(granted('alice'), ['rp-a.test']);
  assert.deepEqual(granted('bob'), []);
  for (const [client, access] of [[alice, 'allowed'], [bob, 'asks_a_person']]) {
    const { sites } = JSON.parse(toolText(await client.callTool(LIST_SITES, {})));
    assert.deepEqual(sites.map(s => s.sign_in), [access, ...Array(3).fill('asks_a_person')], JSON.stringify(sites));
  }
  assert.equal(await ask(alice, 'rp-a.test'), 'already_allowed');
  assert.equal(await ask(bob, 'rp-a.test'), 'cooldown');
  const refused = await pressLogin(bob, a, 'bob', 'Sign in with passkey');
  assert.match(refused.status, /^Sign-in failed: NotAllowedError/);
  assert.equal(a.authentications.length, 0, 'no assertion of bob\'s reached the site');
  assert.equal((await pressLogin(alice, a, 'alice', 'Sign in with passkey')).status, 'Signed in as alice');
  assert.equal(a.authentications.filter(x => x.ok && x.username === 'alice').length, 1);
  assert.equal(prompts().length, 2, 'alice\'s sign-in used her grant');

  // ---- hijacked
  const hijack = gw.client(gw.tokens.bob);
  hijack.sessionId = alice.sessionId;
  const raised = escalationEvents(await stack.daemon.audit()).length;
  await assert.rejects(hijack.callTool(ACCESS, { rp_id: 'rp-b.test', wait_seconds: 0 }), e => e instanceof HttpStatusError && e.status === 404);
  assert.equal(escalationEvents(await stack.daemon.audit()).length, raised, 'the daemon was not asked');
  assert.equal(prompts().length, 2);

  // ---- withdrawn
  assert.equal(await ask(alice, 'rp-b.test'), 'pending');
  await prompted(3, 'alice', 'rp-b.test');
  assert.equal(await ask(bob, 'rp-b.test'), 'pending');
  await prompted(4, 'bob', 'rp-b.test');
  assert.equal(await bob.close(), 204);
  await waitFor('bob\'s request to be withdrawn', async () =>
    escalationEvents(await stack.daemon.audit(), 'expired').some(e => e.profile_id === 'bob' && e.rp_id === 'rp-b.test'), { timeoutMs: 15000 });
  assert.equal(await ask(alice, 'rp-b.test'), 'pending', 'the end of bob\'s session withdrew his request only');
  assert.equal(await ask(alice, 'rp-b.test', { wait_seconds: 30 }), 'approved');
  assert.deepEqual(granted('alice'), ['rp-a.test', 'rp-b.test']);

  // ---- one-use
  bob = await open('bob');
  assert.equal(await ask(alice, 'rp-c.test', { action: 'register', wait_seconds: 30 }), 'approved');
  await prompted(5, 'alice', 'rp-c.test');
  assert.match((await pressLogin(bob, c, 'bob', 'Create passkey')).status, /^Registration failed: NotAllowedError/);
  await prompted(6, 'bob', 'rp-c.test');
  assert.equal((await pressLogin(alice, c, 'alice', 'Create passkey')).status, 'Passkey created for alice');
  assert.equal(prompts().length, 6, 'alice\'s registration used the approval');
  assert.deepEqual(c.registrations.filter(r => r.ok).map(r => r.username), ['alice']);

  // ---- cooldown
  assert.equal(await ask(bob, 'rp-d.test', { wait_seconds: 30 }), 'denied');
  await prompted(7, 'bob', 'rp-d.test');
  assert.equal(await ask(alice, 'rp-d.test', { wait_seconds: 30 }), 'approved');
  await prompted(8, 'alice', 'rp-d.test');

  // ---- nothing was ever granted to bob, and nothing of alice's was told to him.
  assert.deepEqual(granted('bob'), []);
  const audit = await stack.daemon.audit();
  assert.deepEqual([...new Set(grantedRuleEvents(audit, 'add').map(e => e.profile_id))], ['alice']);
  assert.deepEqual(policyEvents(audit, 'policy.allow').filter(e => e.profile_id === 'bob'), []);
  for (const text of told) assert.doesNotMatch(text, /alice/, text);
});

// `agent-admin grants revoke` for one of them, while both hold a grant for the same site. Every revocation ends the running
// sessions of all profiles, so each checks in a new session: the other's grant still signs in without a prompt, and the
// revoked one is asked about again.
scenario({ id: 'E2E-85/revoke', title: 'raa-gateway: revoking a user\'s grant leaves another user\'s grant for the same site working', ci: true, timeoutMs: 240000 }, async ctx => {
  const stack = await ctx.stack({
    rps: { a: { host: HOSTS[0] } },
    profiles: { alice: person(), bob: person() },
    notify: { script: Array(4).fill('approve:1500') },
  });
  const rp = stack.rp.a;
  const USERS = ['alice', 'bob'];
  for (const user of USERS) await stack.seedHuman(rp, user);
  const gw = await stack.gateway({ tokens: USERS.map(id => ({ id, profile: id })), withAccessTool: true });
  const prompts = () => stack.notify.notifications().length;
  const holders = () => USERS.filter(user => grantsStore(stack, user).grants.some(g => g.rp_id === rp.host));
  const approve = async user => {
    const client = gw.client(gw.tokens[user]);
    await client.initialize();
    const res = await client.callTool(ACCESS, { rp_id: rp.host, wait_seconds: 30 }, 60000);
    assert.equal(JSON.parse(toolText(res)).state, 'approved', toolText(res));
  };
  for (const user of USERS) await approve(user);
  assert.deepEqual(holders(), USERS);
  assert.equal(prompts(), 2);

  for (const [revoked, kept] of [['alice', 'bob'], ['bob', 'alice']]) {
    const before = prompts();
    assert.equal((await stack.daemon.adminJson('grants', 'revoke', '--profile', revoked, '--rp', rp.host, '--confirm')).revoked, 1);
    assert.deepEqual(holders(), [kept], `only ${revoked}'s grant is gone`);
    const client = gw.client(gw.tokens[kept]);
    await client.initialize();
    assert.equal((await pressLogin(client, rp, kept, 'Sign in with passkey')).status, `Signed in as ${kept}`);
    assert.equal(rp.authentications.filter(x => x.ok).at(-1).username, kept);
    assert.equal(prompts(), before, `${kept}'s grant still signs in without a prompt`);
    await approve(revoked);
    assert.equal(prompts(), before + 1, `${revoked} is asked about again`);
  }
});
