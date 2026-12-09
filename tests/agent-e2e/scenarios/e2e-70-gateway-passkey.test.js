'use strict';
const { scenario, assert } = require('../lib/scenario');
const { assertAgentAllowed, assertNoNotification, waitFor } = require('../lib/helpers');
const { toolText } = require('../lib/adapters');
const { snapshotRef, snapshotStatus, DEFAULT_TOOLS } = require('../lib/gateway');

const profiles = { remote: { mode: 'same-user', rules: [{ rp: 'rp-a.test', authenticate: 'allow', register: 'allow' }] } };

/** Poll the page's status line through `browser_snapshot` (allowlisted) until it leaves "Working"; returns it. */
async function settledStatus(client, what) {
  let last = null;
  await waitFor(`${what}: the page's status line to settle`, async () => {
    const snap = await client.callTool('browser_snapshot', {});
    assert.ok(!snap.isError, `${what}: browser_snapshot: ${toolText(snap).slice(0, 600)}`);
    last = snapshotStatus(toolText(snap));
    return last !== null && !/^Working/.test(last);
  }, { timeoutMs: 45000, intervalMs: 500 });
  return last;
}

// Catalogue E2E-70 (RAA POC R5): the happy path entirely through `raa-gateway` over HTTP. A remote MCP client with a bearer
// token for the `remote` profile drives the managed browser only with allowlisted Playwright MCP tools (navigate, type, click,
// snapshot): it creates a passkey at the test RP (the registration seed: the rule allows `register`; a same-user profile's
// credential lands in the human store) and then signs in with it. Judged by the RP server's verified records, the human
// store and the daemon's audit (agent-path allows), never by the page text the agent reads; and the gateway's audit records
// every call with its tool and outcome, never the token or the arguments.
// Port-only: Playwright MCP needs a CDP endpoint, which a pipe-mode profile refuses (ADR 0014 §4.3; the refusal is E2E-53).
scenario({ id: 'E2E-70', title: 'raa-gateway: register and sign in with a passkey over HTTP, allowlisted tools only', ci: true, timeoutMs: 240000 }, async ctx => {
  const stack = await ctx.stack({ rps: { a: { host: 'rp-a.test' } }, profiles });
  const rp = stack.rp.a;
  const gw = await stack.gateway({ tokens: [{ id: 'agent1', profile: 'remote' }] });
  const client = gw.client(gw.tokens.agent1);
  const used = new Set();
  const call = async (name, args, timeoutMs) => {
    assert.ok(DEFAULT_TOOLS.includes(name), `${name} is in the gateway's default allowlist`);
    used.add(name);
    const res = await client.callTool(name, args, timeoutMs);
    assert.ok(!res.isError, `${name}: ${toolText(res).slice(0, 800)}`);
    return toolText(res);
  };

  const init = await client.initialize();
  assert.ok(init.serverInfo, 'the wrapper answered initialize through the gateway');
  assert.match(client.sessionId, /^[A-Za-z0-9_-]{22,}$/, `a random session ID: ${client.sessionId}`);
  const listed = await client.listTools();
  const tools = listed.map(t => t.name);
  for (const tool of ['browser_navigate', 'browser_type', 'browser_click', 'browser_snapshot']) assert.ok(tools.includes(tool), `${tool} listed: ${tools.join(', ')}`);
  // The element argument is `target` in current Playwright MCP (`ref` before); read it from the advertised schema.
  const clickProps = listed.find(t => t.name === 'browser_click').inputSchema?.properties || {};
  const refKey = 'target' in clickProps ? 'target' : 'ref';
  assert.ok(refKey in clickProps, `browser_click takes an element reference: ${JSON.stringify(clickProps)}`);
  const el = (page, role, name) => ({ element: name, [refKey]: snapshotRef(page, role, name) });
  const storeBefore = stack.daemon.humanStore().length;

  // ---- the registration seed: type the username, click "Create passkey".
  // Action tools write their page snapshot to a file in the wrapper's working directory; `browser_snapshot` returns it
  // inline, which is where the agent reads the element refs from.
  await call('browser_navigate', { url: `${rp.origin}/login` }, 120000);
  let page = await call('browser_snapshot', {});
  assert.equal(snapshotStatus(page), 'Signed out', page.slice(0, 1200));
  await call('browser_type', { ...el(page, 'textbox', 'Username'), text: 'alice' });
  await call('browser_click', el(page, 'button', 'Create passkey'));
  const registered = await settledStatus(client, 'registration');
  const reg = rp.registrations.filter(r => r.username === 'alice');
  assert.equal(reg.length, 1, `one registration reached the RP: ${JSON.stringify(rp.registrations)} (page: ${registered})`);
  assert.equal(reg[0].ok, true, `the RP verified the registration: ${JSON.stringify(reg[0])}`);
  assert.equal(reg[0].origin, rp.origin);
  assert.equal(reg[0].flags.uv, true, 'UV on the registration');
  assert.equal(registered, 'Passkey created for alice');
  assert.equal(stack.daemon.humanStore().length, storeBefore + 1, 'the same-user registration is in the human store');
  await assertAgentAllowed(stack, { profile: 'remote', rpId: 'rp-a.test', action: 'register', n: 1 });

  // ---- sign in with it, in a fresh page load.
  await call('browser_navigate', { url: `${rp.origin}/login` }, 60000);
  page = await call('browser_snapshot', {});
  assert.equal(snapshotStatus(page), 'Signed out', page.slice(0, 1200));
  await call('browser_type', { ...el(page, 'textbox', 'Username'), text: 'alice' });
  await call('browser_click', el(page, 'button', 'Sign in with passkey'));
  const signedIn = await settledStatus(client, 'sign-in');
  const auth = rp.authentications;
  assert.equal(auth.length, 1, `one assertion reached the RP: ${JSON.stringify(auth)} (page: ${signedIn})`);
  const ev = auth[0];
  assert.equal(ev.ok, true, `RP verification failed: ${ev.error}`);
  assert.equal(ev.username, 'alice');
  assert.equal(ev.credentialId, reg[0].credentialId, 'signed with the passkey created through the gateway');
  assert.equal(ev.flags.up, true, 'UP flag');
  assert.equal(ev.flags.uv, true, 'UV flag');
  assert.equal(ev.rpIdHashOk, true, 'RP ID hash');
  assert.equal(ev.origin, rp.origin, 'origin seen by the RP');
  assert.equal(ev.counterIncreased, true, `counter ${ev.previousCounter} -> ${ev.counter}`);
  assert.equal(signedIn, 'Signed in as alice');
  await assertAgentAllowed(stack, { profile: 'remote', rpId: 'rp-a.test', action: 'authenticate', n: 1 });
  assertNoNotification(stack);

  // ---- the gateway's audit: one session for the token, every call allowlisted and ok, nothing refused; no secrets.
  const audit = gw.audit();
  const mine = audit.filter(e => e.session_id === client.sessionId);
  assert.deepEqual(audit.filter(e => e.event === 'session_start').map(e => [e.token_id, e.outcome]), [['agent1', 'ok']]);
  const calls = mine.filter(e => e.event === 'request' && e.method === 'tools/call');
  assert.deepEqual([...new Set(calls.map(e => e.tool))].sort(), [...used].sort(), JSON.stringify(calls));
  assert.ok(calls.every(e => e.token_id === 'agent1' && e.outcome === 'ok'), JSON.stringify(calls));
  assert.deepEqual(audit.filter(e => e.event === 'refusal' || e.event === 'auth_failure'), []);
  const text = gw.auditText();
  assert.ok(!text.includes(gw.tokens.agent1), 'the token is not in the gateway audit');
  assert.ok(!/alice|rp-a\.test/.test(text), 'tool arguments (the username, the URL) are not in the gateway audit');

  // DELETE ends the session (E2E-71 covers what that tears down).
  assert.equal(await client.close(), 204);
});
