'use strict';
const { scenario, assert } = require('../lib/scenario');
const { policyEvents } = require('../lib/helpers');
const { toolText, evalJson, authenticateFn } = require('../lib/adapters');

// `--with-site-tools` of both MCP servers: the tools are there only with the flag.
//
//   list     says what the rules of the caller's own profile mean in this daemon, which is agents-only: a `request` rule
//            has nobody to ask
//   sign in  opens the page and reports the daemon's result: of a page that asks by itself, and after the agent pressed the
//            button. A denied site is not opened, and a page of another site cannot make a result
const LIST_SITES = 'passless_list_sites';
const SIGN_IN = 'passless_sign_in';
const profiles = {
  agent: {
    mode: 'same-user',
    rules: [
      { rp: 'rp-a.test', authenticate: 'allow', register: 'allow' },
      { rp: 'rp-b.test', authenticate: 'deny', register: 'deny' },
      { rp: 'rp-c.test', authenticate: 'request', register: 'deny' },
    ],
  },
  other: { mode: 'same-user', rules: [{ rp: 'rp-other.test', authenticate: 'allow', register: 'deny' }] },
};

for (const kind of ['playwright', 'chrome-devtools']) {
  scenario({ id: `E2E-95/${kind}`, exposeModes: ['port', 'pipe'], relay: true, title: `agent mcp ${kind} --with-site-tools: the agent learns where it may sign in, and what became of a sign-in`, ci: true, timeoutMs: 360000 }, async ctx => {
    const stack = await ctx.stack({ rps: { a: { host: 'rp-a.test' }, b: { host: 'rp-b.test' } }, profiles, agentsOnly: true, notify: false, browserScope: 'session' });
    const off = stack.adapter(kind, { profile: 'agent' });
    await off.client.initialize();
    const plain = (await off.client.listTools()).map(t => t.name);
    assert.ok(!plain.includes(LIST_SITES) && !plain.includes(SIGN_IN), `the tools are opt-in: ${plain.join(', ')}`);
    off.client.close();

    const mcp = stack.adapter(kind, { profile: 'agent', flags: ['--with-site-tools'] });
    await mcp.client.initialize();
    const names = (await mcp.client.listTools()).map(t => t.name);
    assert.deepEqual(names, [...plain, LIST_SITES, SIGN_IN], 'the server\'s own tools are unchanged');

    const listed = await mcp.client.callTool(LIST_SITES, {});
    assert.ok(!listed.isError, toolText(listed));
    const { note, ...sites } = JSON.parse(toolText(listed));
    assert.deepEqual(sites, {
      sites: [{ site: 'rp-a.test', sign_in: 'allowed' }],
      not_allowed: ['rp-b.test', 'rp-c.test'],
      other_sites: 'not_allowed',
      more_exist: false,
    });
    assert.match(note, /only at the sites listed/);
    assert.ok(!toolText(listed).includes('rp-other.test'), 'nothing about another profile');
    const refused = await mcp.client.callTool(LIST_SITES, { profile: 'other' });
    assert.equal(refused.isError, true, 'nobody can ask for another profile');

    // ---- sign in
    const rp = stack.rp.a;
    const evaluate = async fn => {
      if (kind === 'playwright') return evalJson(await mcp.client.callTool('browser_evaluate', { function: fn }, 60000));
      const selected = toolText(await mcp.client.callTool('list_pages', {})).match(/^(\d+): .*\[selected\]/m);
      return evalJson(await mcp.client.callTool('evaluate_script', { pageId: Number(selected[1]), function: fn }, 60000));
    };
    const signIn = async args => {
      const res = await mcp.client.callTool(SIGN_IN, args, 120000);
      assert.ok(!res.isError, toolText(res));
      assert.ok(!/Passkey sign-in|E2E RP/.test(toolText(res)), `no text of the page: ${toolText(res)}`);
      return JSON.parse(toolText(res));
    };
    const verified = () => rp.authentications.filter(a => a.ok).length;
    const early = await mcp.client.callTool(SIGN_IN, { site: 'rp-a.test', open: false });
    assert.equal(early.isError, true, 'without an earlier call there is nothing to wait for');

    // The page waits for a click: the tool says so. There is no passkey yet.
    const waits = await signIn({ site: 'rp-a.test', url: `${rp.origin}/login` });
    assert.equal(waits.state, 'no_passkey_request', JSON.stringify(waits));
    const registered = await evaluate(authenticateFn('mona').replace('e2e.authenticate(', 'e2e.register('));
    assert.equal(registered.ok, true, JSON.stringify(registered));
    assert.equal((await signIn({ site: 'rp-a.test', open: false })).state, 'no_passkey_request', 'a registration is no sign-in');
    assert.equal((await evaluate(authenticateFn('mona'))).ok, true);
    const pressed = await signIn({ site: 'rp-a.test', open: false });
    assert.equal(pressed.state, 'passkey_used', JSON.stringify(pressed));
    assert.equal(verified(), 1);
    assert.equal((await signIn({ site: 'rp-a.test', open: false })).state, 'no_passkey_request', 'each result is given once');

    // The page asks by itself.
    const auto = await signIn({ site: 'rp-a.test', url: `${rp.origin}/login?auto=mona` });
    assert.equal(auto.state, 'passkey_used', JSON.stringify(auto));

    // A denied site is not opened, and the audit has the reason.
    const denied = await signIn({ site: 'rp-b.test', url: `${stack.rp.b.origin}/login` });
    assert.deepEqual([denied.state, denied.reason], ['policy_denied', 'action_not_allowed']);
    assert.equal(stack.rp.b.requests.length, 0, 'the page was not opened');
    const denials = policyEvents(await stack.daemon.audit(), 'policy.deny').filter(e => e.rp_id === 'rp-b.test');
    assert.deepEqual(denials.map(e => [e.action, e.reason]), [['authenticate', 'action_not_allowed']]);

    // A page of another site asks for this site's passkey: that is no result of this site.
    await signIn({ site: 'rp-a.test', url: `${rp.origin}/login` });
    const open = { playwright: ['browser_navigate', { url: `${stack.rp.b.origin}/raw` }], 'chrome-devtools': ['new_page', { url: `${stack.rp.b.origin}/raw` }] }[kind];
    assert.ok(!(await mcp.client.callTool(...open, 60000)).isError);
    const foreign = await evaluate(`async () => JSON.stringify(await navigator.credentials.get({ publicKey: { challenge: new Uint8Array(32), rpId: 'rp-a.test', timeout: 5000 } }).then(() => ({ ok: true }), e => ({ ok: false, name: e.name })))`);
    assert.equal(foreign.ok, false, JSON.stringify(foreign));
    assert.equal((await signIn({ site: 'rp-a.test', open: false })).state, 'no_passkey_request');

    // It asks for its own: the agent learns that, but no result and no name.
    const own = await evaluate(`async () => JSON.stringify(await navigator.credentials.get({ publicKey: { challenge: new Uint8Array(32), rpId: 'rp-b.test', timeout: 5000 } }).then(() => ({ ok: true }), e => ({ ok: false, name: e.name })))`);
    assert.equal(own.ok, false, JSON.stringify(own));
    const other = await signIn({ site: 'rp-a.test', open: false });
    assert.deepEqual([other.state, other.reason, other.asked_site], ['other_site', undefined, undefined], JSON.stringify(other));
  });
}
