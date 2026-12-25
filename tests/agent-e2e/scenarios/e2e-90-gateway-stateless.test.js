'use strict';
const { scenario, assert } = require('../lib/scenario');
const { assertAgentAllowed, assertNoNotification, waitFor } = require('../lib/helpers');
const { toolText } = require('../lib/adapters');
const { snapshotRef, snapshotStatus } = require('../lib/gateway');

const profiles = { remote: { mode: 'same-user', rules: [{ rp: 'rp-a.test', authenticate: 'allow', register: 'allow' }] } };
const OPEN = 'passless_open_browser';

// E2E-90: a client of the MCP revision 2026-07-28, which has no sessions, in front of the real MCP servers. The agent opens
// its browsers itself and names one in each call; the servers get neither that argument, which chrome-devtools-mcp would refuse,
// nor the revision. Two browsers of one user share nothing, and a call for one that has ended gets a result that says so.
// Judged by the RP server's verified record and the daemon's audit, not by the page text alone.
// Port-only: the MCP servers need a CDP endpoint, which a pipe-mode profile refuses (ADR 0014 §4.3; the refusal is E2E-53).
scenario({ id: 'E2E-90', title: 'raa-gateway: a client without sessions opens browsers, names them, and signs in', ci: true, timeoutMs: 240000 }, async ctx => {
  const stack = await ctx.stack({ rps: { a: { host: 'rp-a.test' } }, profiles, browserScope: 'session' });
  const rp = stack.rp.a;
  const gw = await stack.gateway({ idleTimeout: 20, tokens: [{ id: 'agent1', profile: 'remote' }, { id: 'agent2', profile: 'remote', server: 'chrome-devtools' }] });
  const client = gw.statelessClient(gw.tokens.agent1);

  const discovered = await client.request('server/discover', {});
  assert.equal(discovered.supportedVersions[0], '2026-07-28');
  const listed = await client.listTools();
  assert.equal(listed[0].name, OPEN);
  for (const tool of listed.slice(1)) assert.ok(tool.inputSchema.required.includes('browser'), `${tool.name} needs a browser`);
  const refKey = 'target' in listed.find(t => t.name === 'browser_click').inputSchema.properties ? 'target' : 'ref';
  await waitFor('the MCP server that listed the tools to exit', () => gw.wrappers().length === 0, { timeoutMs: 30000, intervalMs: 200 });

  const using = c => async (name, args, timeoutMs) => {
    const res = await c.callTool(name, args, timeoutMs);
    assert.ok(!res.isError, `${name}: ${toolText(res).slice(0, 800)}`);
    return toolText(res);
  };
  const call = using(client);
  const browser = await call(OPEN, {}, 120000);
  assert.match(browser, /^[A-Za-z0-9_-]{22}$/, 'the handle and nothing else');
  const press = async (button, status) => {
    await call('browser_navigate', { browser, url: `${rp.origin}/login` }, 120000);
    let page = await call('browser_snapshot', { browser });
    const el = (role, name) => ({ browser, element: name, [refKey]: snapshotRef(page, role, name) });
    await call('browser_type', { ...el('textbox', 'Username'), text: 'alice' });
    await call('browser_click', el('button', button));
    await waitFor(`the page to say "${status}"`, async () => {
      page = await call('browser_snapshot', { browser });
      return snapshotStatus(page) === status;
    }, { timeoutMs: 45000, intervalMs: 500 });
  };
  await press('Create passkey', 'Passkey created for alice');
  await press('Sign in with passkey', 'Signed in as alice');
  assert.deepEqual(rp.authentications.map(e => [e.ok, e.username]), [[true, 'alice']]);
  await assertAgentAllowed(stack, { profile: 'remote', rpId: 'rp-a.test', action: 'authenticate', n: 1 });
  assertNoNotification(stack);

  // ---- a second browser of the same user has its own page.
  const second = await call(OPEN, {}, 120000);
  assert.notEqual(second, browser);
  const empty = await call('browser_snapshot', { browser: second }, 120000);
  assert.ok(!empty.includes('alice'), empty.slice(0, 600));

  // ---- chrome-devtools-mcp, which refuses arguments that it does not know.
  const devtools = gw.statelessClient(gw.tokens.agent2);
  const its = using(devtools);
  assert.deepEqual((await devtools.listTools()).slice(0, 1).map(t => t.name), [OPEN]);
  const third = await its(OPEN, {}, 120000);
  assert.match(await its('list_pages', { browser: third }, 120000), /about:blank|\[selected\]/);

  // ---- the browsers end when nobody uses them.
  await waitFor('all browsers to end', () => gw.wrappers().length === 0, { timeoutMs: 60000, intervalMs: 500 });
  const gone = await client.callTool('browser_snapshot', { browser });
  assert.equal(gone.isError, true);
  assert.match(toolText(gone), new RegExp(OPEN));

  const audit = gw.audit();
  const starts = audit.filter(e => e.event === 'session_start').map(e => [e.token_id, e.tool ?? e.method, e.outcome]);
  assert.deepEqual(starts, [['agent1', 'tools/list', 'ok'], ['agent1', OPEN, 'ok'], ['agent1', OPEN, 'ok'], ['agent2', 'tools/list', 'ok'], ['agent2', OPEN, 'ok']]);
  assert.ok(!/alice/.test(gw.auditText()), 'tool arguments are not in the gateway audit');
});
