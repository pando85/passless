'use strict';
const { scenario, assert } = require('../lib/scenario');
const { authenticate, auditEvents, policyEvents, denyReasons, assertVerifiedAssertion, assertInterceptionActive } = require('../lib/helpers');
const { toolText } = require('../lib/adapters');
const { DaemonStartError } = require('../lib/daemon');

// Two people in one agents-only daemon: same-user profiles `alice` and `bob`, each with its own `storage`, register and
// sign in at the same RP (rp-a.test). Neither can sign with, or list, the other's passkey, and the daemon's own backend
// stays empty.
//
//   register     each profile's passkey lands in its own store only
//   sign in      a discoverable sign-in with `single` selection is unambiguous: only one candidate exists per profile
//   cross        naming the other person's credential (allowCredentials) is NotAllowedError and an audited
//                deny of the asking profile; nothing reaches the RP
//   list         `passless_list_accounts` returns the profile's own account only (port mode)
const LIST = 'passless_list_accounts';
const person = () => ({
  mode: 'same-user',
  ownStore: true,
  credential_selection: 'single',
  extra: { pre_request_actions: ['authenticate'] },
  rules: [{ rp: 'rp-a.test', authenticate: 'allow', register: 'allow' }],
});
const PEOPLE = ['alice', 'bob'];

scenario({ id: 'E2E-82', exposeModes: ['port', 'pipe'], title: 'agents-only: two same-user profiles with their own stores neither use nor list each other\'s passkeys', ci: true, timeoutMs: 300000 }, async ctx => {
  const stack = await ctx.stack({
    rps: { a: { host: 'rp-a.test' } },
    profiles: { alice: person(), bob: person() },
    agentsOnly: true,
    notify: false,
  });
  const rp = stack.rp.a;
  const pages = {};
  const ids = {};

  for (const name of PEOPLE) {
    const b = await stack.open(name, `${rp.origin}/sw`);
    assertInterceptionActive(b);
    await b.page.waitForFunction(() => window.e2e);
    const reg = await b.page.evaluate(username => window.e2e.register({ username, userVerification: 'preferred', timeout: 20000 }), name);
    assert.equal(reg.ok, true, `${name}: registration failed: ${JSON.stringify(reg)}`);
    pages[name] = b.page;
    ids[name] = reg.credentialId;
    assert.equal(stack.daemon.profileStore(name).length, 1, `${name}'s passkey is in ${name}'s store`);
  }
  assert.notEqual(ids.alice, ids.bob);
  assert.equal(stack.daemon.profileStore('alice').length, 1, 'bob\'s registration did not touch alice\'s store');
  assert.equal(stack.daemon.humanStore().length, 0, 'nothing is written to the daemon\'s own backend');

  for (const [name, other] of [['alice', 'bob'], ['bob', 'alice']]) {
    // Discoverable: no allowCredentials, so a second visible credential would be ambiguous under `single`.
    const own = await authenticate(pages[name], {});
    assertVerifiedAssertion(rp, own, { username: name });
    assert.equal(own.credentialId, ids[name]);

    const before = rp.authentications.length;
    const cross = await authenticate(pages[name], { username: other });
    assert.equal(cross.ok, false, `${name} must not sign in as ${other}: ${JSON.stringify(cross)}`);
    assert.equal(cross.name, 'NotAllowedError');
    assert.equal(rp.authentications.length, before, 'no assertion reaches the RP');
  }

  const audit = await stack.daemon.audit();
  for (const name of PEOPLE) {
    const allows = policyEvents(audit, 'policy.allow').filter(e => e.profile_id === name);
    assert.deepEqual(allows.map(e => e.action).sort(), ['authenticate', 'register'], `${name}: ${JSON.stringify(allows)}`);
    assert.equal(denyReasons(audit, { profile: name, rpId: 'rp-a.test' }).length, 1, `${name}: the cross sign-in is an audited deny`);
  }
  const refs = PEOPLE.map(name => policyEvents(audit, 'policy.allow').find(e => e.profile_id === name && e.action === 'authenticate').credential_ref);
  assert.notEqual(refs[0], refs[1]);
  assert.ok(auditEvents(audit).length > 0);

  if (stack.exposeOf('alice') !== 'port') return; // Playwright MCP needs a CDP endpoint
  for (const [name, other] of [['alice', 'bob'], ['bob', 'alice']]) {
    const mcp = stack.adapter('playwright', { profile: name, flags: ['--with-access-tool'] });
    await mcp.client.initialize();
    const listed = await mcp.client.callTool(LIST, { rp_id: 'rp-a.test' });
    assert.ok(!listed.isError, toolText(listed));
    assert.deepEqual(JSON.parse(toolText(listed)).accounts.map(a => a.user_name), [name], toolText(listed));
    const chosen = await mcp.client.callTool('passless_request_access', { rp_id: 'rp-a.test', account: refs[PEOPLE.indexOf(other)] });
    assert.equal(chosen.isError, true, `${name} must not choose ${other}'s passkey by reference: ${toolText(chosen)}`);
    assert.equal(JSON.parse(toolText(chosen)).code, 'bad_request', toolText(chosen));
    mcp.client.close();
  }
});

// Next to a human authenticator a same-user profile is the human, whose store is the daemon's backend.
scenario({ id: 'E2E-82/refused', exposeModes: ['port'], title: 'a same-user profile with its own storage is refused unless the daemon runs agents-only', ci: true }, async ctx => {
  let error = null;
  try {
    await ctx.stack({ rps: {}, profiles: { alice: person() }, notify: false });
  } catch (e) {
    error = e;
  }
  assert.ok(error instanceof DaemonStartError, `the daemon must refuse to start${error ? `: ${error.message}` : ''}`);
  assert.match(String(error.message), /profile 'alice'.*unless the daemon runs agents-only/s);
});
