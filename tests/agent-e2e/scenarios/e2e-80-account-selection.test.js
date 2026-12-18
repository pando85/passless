'use strict';
const { scenario, assert } = require('../lib/scenario');
const { policyEvents, denyReasons, escalationEvents, grantedRuleEvents, assertVerifiedAssertion } = require('../lib/helpers');
const { toolText, evalJson } = require('../lib/adapters');
const { SIGN_IN_SUMMARY } = require('../lib/escalation');

// Session account selection: an RP where several of the human's passkeys match (two accounts, `credential_selection =
// "single"`) refuses a discoverable sign-in as ambiguous. Through `passless agent mcp playwright --with-access-tool` the
// agent lists the accounts it may use there (`passless_list_accounts`) and names one in `passless_request_access`
// (`account`); the daemon keeps that choice in memory for the session's browser, and its sign-ins there use it.
//
//   agent (rp-a.test exact `allow`, rp-d.test `deny`)
//     list      rp-a.test lists alice and bob; rp-d.test (deny) and rp-z.test (no rule) are refused
//     none      without a choice the sign-in is ambiguous: NotAllowedError, nothing reaches the RP
//     unknown   an account that is not one of the site's permitted passkeys is an error, and chooses nothing
//     bob       `account: "bob"` answers already_allowed with no prompt; the sign-in is bob's
//     alice     a second choice (by credential_ref) replaces the first: the sign-in is alice's
//   wild (only `*` `allow`, max_granted_rules = 1)
//     bob       the same choice through `*` always asks the human, and the prompt names the account; it only confirms the
//               account ("Allow this session", nothing saved); once approved the sign-in is bob's and no grant exists
//     alice     a second confirmation is not limited by max_granted_rules (no grant was written); the sign-in is alice's
//   noopt (`*` `allow`, no pre_request_actions)
//     list      refused (`forbidden`) everywhere: listing needs the same opt-in as choosing
// Port-only: Playwright MCP needs a CDP endpoint.
const LIST = 'passless_list_accounts';
const ACCESS = 'passless_request_access';
const rule = (rp, authenticate) => ({ rp, authenticate, register: 'deny' });
const profiles = {
  agent: {
    mode: 'same-user',
    credential_selection: 'single',
    extra: { pre_request_actions: ['authenticate'] },
    rules: [rule('rp-a.test', 'allow'), rule('rp-d.test', 'deny')],
  },
  wild: {
    mode: 'same-user',
    credential_selection: 'single',
    extra: { pre_request_actions: ['authenticate'], max_granted_rules: 1 },
    rules: [rule('*', 'allow')],
  },
  noopt: {
    mode: 'same-user',
    credential_selection: 'single',
    rules: [rule('*', 'allow')],
  },
};
const parse = res => JSON.parse(toolText(res));
// A discoverable sign-in: no user name, so no allowCredentials; the daemon's selection decides.
const discoverableFn = `async () => { await new Promise(r => { const t = setInterval(() => { if (window.e2e) { clearInterval(t); r(); } }, 50); }); return JSON.stringify(await window.e2e.authenticate({ userVerification: 'preferred', timeout: 20000 })); }`;

scenario({ id: 'E2E-80', title: 'session account selection: list the accounts, choose one per session, sign in as it; none stays ambiguous; `*` asks the human naming the account', ci: true, timeoutMs: 360000 }, async ctx => {
  const stack = await ctx.stack({
    rps: { a: { host: 'rp-a.test' } },
    profiles,
    notify: { script: ['approve:1500'] },
  });
  const rp = stack.rp.a;
  await stack.seedHuman(rp, 'alice');
  await stack.seedHuman(rp, 'bob');
  const prompts = () => stack.notify.notifications();
  const { credentials } = await stack.daemon.adminJson('credential', 'list', '--domain', 'rp-a.test');
  const refOf = name => (credentials.find(c => c.user_name === name) || {}).credential_ref;
  const [aliceRef, bobRef] = ['alice', 'bob'].map(refOf);
  assert.ok(aliceRef && bobRef, `credential refs: ${JSON.stringify(credentials)}`);

  const signIn = async mcp => evalJson(await mcp.client.callTool('browser_evaluate', { function: discoverableFn }));

  // ---- agent: an exact `allow` rule.
  const mcp = stack.adapter('playwright', { profile: 'agent', flags: ['--with-access-tool'] });
  await mcp.client.initialize();
  const names = (await mcp.client.listTools()).map(t => t.name);
  assert.deepEqual(names.slice(-2), [ACCESS, LIST], `both tools are appended: ${names.join(', ')}`);

  // list: the site's accounts, with their references; only for sites the policy lets the profile sign in at.
  const listed = await mcp.client.callTool(LIST, { rp_id: 'rp-a.test' });
  assert.ok(!listed.isError, toolText(listed));
  const accounts = parse(listed);
  assert.equal(accounts.rp_id, 'rp-a.test');
  assert.deepEqual(accounts.accounts.map(a => a.user_name).sort(), ['alice', 'bob'], JSON.stringify(accounts));
  assert.deepEqual(accounts.accounts.map(a => a.credential_ref).sort(), [aliceRef, bobRef].sort());
  for (const site of ['rp-d.test', 'rp-z.test']) {
    const refused = await mcp.client.callTool(LIST, { rp_id: site });
    assert.equal(refused.isError, true, `${site}: ${toolText(refused)}`);
    assert.equal(parse(refused).code, 'forbidden', toolText(refused));
    assert.ok(!/alice|bob/.test(toolText(refused)), 'a refusal names no account');
  }

  // none: two candidates, `single`: ambiguous, and the page sees the uniform NotAllowedError.
  const nav = await mcp.client.callTool('browser_navigate', { url: `${rp.origin}/raw` }, 120000);
  assert.ok(!nav.isError, toolText(nav));
  const before = rp.authentications.length;
  const ambiguous = await signIn(mcp);
  assert.equal(ambiguous.ok, false, JSON.stringify(ambiguous));
  assert.equal(ambiguous.name, 'NotAllowedError');
  assert.equal(rp.authentications.length, before, 'no assertion reaches the RP');

  // unknown: an error that chooses nothing.
  const unknown = await mcp.client.callTool(ACCESS, { rp_id: 'rp-a.test', account: 'mallory' });
  assert.equal(unknown.isError, true, toolText(unknown));
  assert.equal(parse(unknown).code, 'bad_request', toolText(unknown));
  assert.match(parse(unknown).message, /passless_list_accounts/);
  assert.ok(!/alice|bob|mallory/.test(parse(unknown).message), 'the error names no account');
  const stillAmbiguous = await signIn(mcp);
  assert.equal(stillAmbiguous.name, 'NotAllowedError', JSON.stringify(stillAmbiguous));

  // bob: already allowed, so no prompt; the browser's sign-ins at rp-a.test are bob's.
  const bob = parse(await mcp.client.callTool(ACCESS, { rp_id: 'rp-a.test', account: 'bob' }));
  assert.equal(bob.state, 'already_allowed', JSON.stringify(bob));
  assert.match(bob.message, /account bob/, bob.message);
  assertVerifiedAssertion(rp, await signIn(mcp), { username: 'bob' });
  assertVerifiedAssertion(rp, await signIn(mcp), { username: 'bob' });

  // alice, by reference: the last choice wins.
  const alice = parse(await mcp.client.callTool(ACCESS, { rp_id: 'rp-a.test', account: aliceRef }));
  assert.equal(alice.state, 'already_allowed', JSON.stringify(alice));
  assertVerifiedAssertion(rp, await signIn(mcp), { username: 'alice' });
  assert.equal(prompts().length, 0, 'an exact allow rule never prompts');

  let audit = await stack.daemon.audit();
  const allows = policyEvents(audit, 'policy.allow').filter(e => e.profile_id === 'agent' && e.rp_id === 'rp-a.test');
  assert.equal(allows.length, 3, JSON.stringify(allows));
  assert.ok(allows.every(e => e.selection_rule === 'session-account'), JSON.stringify(allows.map(e => e.selection_rule)));
  assert.deepEqual(allows.map(e => e.credential_ref), [bobRef, bobRef, aliceRef]);
  assert.ok(denyReasons(audit, { profile: 'agent', rpId: 'rp-a.test' }).includes('credential_not_match'), 'the unknown account is an audited deny');
  mcp.client.close();

  // ---- wild: only `*`. Naming an account there always asks the human, and the prompt names it.
  const wild = stack.adapter('playwright', { profile: 'wild', flags: ['--with-access-tool'] });
  await wild.client.initialize();
  const wildList = parse(await wild.client.callTool(LIST, { rp_id: 'rp-a.test' }));
  assert.deepEqual(wildList.accounts.map(a => a.user_name).sort(), ['alice', 'bob'], JSON.stringify(wildList));
  const approved = parse(await wild.client.callTool(ACCESS, { rp_id: 'rp-a.test', account: 'bob', wait_seconds: 30 }, 120000));
  assert.equal(approved.state, 'approved', JSON.stringify(approved));
  assert.match(approved.message, /as bob/, approved.message);
  assert.equal(prompts().length, 1);
  assert.equal(prompts()[0].summary, SIGN_IN_SUMMARY);
  assert.ok(prompts()[0].body.split('\n').includes('Action: sign in with a passkey as bob'), prompts()[0].body);
  // The site is allowed already: the prompt only confirms the account, and promises nothing permanent.
  assert.deepEqual(prompts()[0].actions.filter((_, j) => j % 2 === 1), ['Allow this session', 'Deny'], JSON.stringify(prompts()[0].actions));
  assert.match(prompts()[0].actions[0], /^allow_session:[0-9a-f]{32}$/);
  assert.ok(!/Allow always|permanent/.test(prompts()[0].body), prompts()[0].body);
  const wildNav = await wild.client.callTool('browser_navigate', { url: `${rp.origin}/raw` }, 120000);
  assert.ok(!wildNav.isError, toolText(wildNav));
  assertVerifiedAssertion(rp, await signIn(wild), { username: 'bob' });
  // A second choice is another confirmation: max_granted_rules = 1 would refuse it had the first written a grant.
  const wildAlice = parse(await wild.client.callTool(ACCESS, { rp_id: 'rp-a.test', account: 'alice', wait_seconds: 30 }, 120000));
  assert.equal(wildAlice.state, 'approved', JSON.stringify(wildAlice));
  assert.equal(prompts().length, 2);
  assertVerifiedAssertion(rp, await signIn(wild), { username: 'alice' });
  const wildGrants = (await stack.daemon.adminJson('grants', 'list', '--profile', 'wild')).profiles;
  assert.deepEqual(wildGrants.flatMap(p => p.rules), [], `no granted rule: ${JSON.stringify(wildGrants)}`);
  audit = await stack.daemon.audit();
  assert.deepEqual(escalationEvents(audit, 'requested').map(e => [e.profile_id, e.rp_id, e.source]), [['wild', 'rp-a.test', 'pre_request'], ['wild', 'rp-a.test', 'pre_request']]);
  assert.equal(escalationEvents(audit, 'approved').length, 2);
  assert.deepEqual(grantedRuleEvents(audit, 'add'), [], 'an account confirmation audits no grant');
  wild.client.close();

  // ---- noopt: `*` allows the sign-in, but without `authenticate` in pre_request_actions nothing is listed.
  const noopt = stack.adapter('playwright', { profile: 'noopt', flags: ['--with-access-tool'] });
  await noopt.client.initialize();
  const notListed = await noopt.client.callTool(LIST, { rp_id: 'rp-a.test' });
  assert.equal(notListed.isError, true, toolText(notListed));
  assert.equal(parse(notListed).code, 'forbidden', toolText(notListed));
  assert.match(parse(notListed).message, /pre_request_actions/, toolText(notListed));
  assert.ok(!/alice|bob/.test(toolText(notListed)), 'a refusal names no account');
  noopt.client.close();
});
