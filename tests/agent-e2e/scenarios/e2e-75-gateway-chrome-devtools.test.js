'use strict';
const fs = require('node:fs');
const { scenario, assert } = require('../lib/scenario');
const { assertAgentAllowed, assertNoNotification, waitFor } = require('../lib/helpers');
const { toolText } = require('../lib/adapters');
const { CHROME_DEVTOOLS_TOOLS } = require('../lib/gateway');

const profiles = { remote: { mode: 'same-user', rules: [{ rp: 'rp-a.test', authenticate: 'allow', register: 'deny' }] } };

const reEscape = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** The `uid` of an element in a chrome-devtools-mcp snapshot (`uid=1_4 button "Sign in with passkey"`). */
function snapshotUid(text, role, name) {
  const m = new RegExp(`uid=(\\S+) ${role} "${reEscape(name)}"`).exec(text);
  if (!m) throw new Error(`no ${role} "${name}" in the snapshot:\n${text.slice(0, 2000)}`);
  return m[1];
}

/** The environment of a process, as a map (`/proc/<pid>/environ`). */
const environOf = pid => Object.fromEntries(fs.readFileSync(`/proc/${pid}/environ`, 'utf8').split('\0').filter(Boolean)
  .map(kv => [kv.slice(0, kv.indexOf('=')), kv.slice(kv.indexOf('=') + 1)]));

// Catalogue E2E-75 (RAA V1-C): `raa-gateway --server chrome-devtools` in front of the real `passless agent mcp chrome-devtools`.
// A remote MCP client with a bearer token sees only the gateway's chrome-devtools allowlist (no evaluate_script, no network or
// console inspection; navigate_page without initScript, take_snapshot without filePath), is refused script evaluation by
// either route before it reaches the server, and signs in with a seeded passkey using navigation, snapshots, fill and click
// only. The wrapper gets the external principal (`PASSLESS_AGENT_EXTERNAL_PRINCIPAL=token:<id>`) in its environment.
// Judged by the RP server's verified record and the daemon's audit, never by the page text the agent reads.
// Port-only: chrome-devtools-mcp needs a CDP endpoint, which a pipe-mode profile refuses (ADR 0014 §4.3; the refusal is E2E-53).
scenario({ id: 'E2E-75', title: 'raa-gateway --server chrome-devtools: filtered tools, no script evaluation, passkey sign-in', ci: false, timeoutMs: 240000 }, async ctx => {
  const stack = await ctx.stack({ rps: { a: { host: 'rp-a.test' } }, profiles });
  const rp = stack.rp.a;
  await stack.seedHuman(rp, 'alice');
  const gw = await stack.gateway({ server: 'chrome-devtools', tokens: [{ id: 'agent1', profile: 'remote' }] });
  assert.deepEqual(gw.list().map(t => [t.id, t.server]), [['agent1', null]], 'the token names no server: the gateway default applies');
  const client = gw.client(gw.tokens.agent1);

  const init = await client.initialize();
  assert.ok(init.serverInfo, 'the wrapper answered initialize through the gateway');
  const [wrapper, ...others] = gw.wrappers('chrome-devtools');
  assert.ok(wrapper && others.length === 0, `one chrome-devtools wrapper: ${gw.wrappers()}`);
  assert.equal(environOf(wrapper).PASSLESS_AGENT_EXTERNAL_PRINCIPAL, 'token:agent1', 'the wrapper is told the external principal');

  // ---- tools/list: the chrome-devtools allowlist only, refused arguments hidden from the schemas.
  const listed = await client.listTools();
  const names = listed.map(t => t.name);
  assert.deepEqual(names.filter(n => !CHROME_DEVTOOLS_TOOLS.includes(n)), [], `only allowlisted tools: ${names.join(', ')}`);
  for (const t of ['list_pages', 'navigate_page', 'take_snapshot', 'fill', 'click', 'wait_for']) assert.ok(names.includes(t), `${t} listed: ${names.join(', ')}`);
  for (const t of ['evaluate_script', 'list_network_requests', 'list_console_messages', 'upload_file']) assert.ok(!names.includes(t), `${t} is not listed`);
  const schema = name => listed.find(t => t.name === name).inputSchema || {};
  assert.ok('url' in (schema('navigate_page').properties || {}), JSON.stringify(schema('navigate_page')));
  assert.ok(!('initScript' in (schema('navigate_page').properties || {})), 'navigate_page.initScript is hidden');
  assert.ok(!('filePath' in (schema('take_snapshot').properties || {})), 'take_snapshot.filePath is hidden');
  // `pageId` is there when chrome-devtools-mcp routes by page; otherwise the tools act on the selected page.
  const pageIdArg = 'pageId' in (schema('navigate_page').properties || {});

  const call = async (name, args, timeoutMs) => {
    const res = await client.callTool(name, args, timeoutMs);
    assert.ok(!res.isError, `${name}: ${toolText(res).slice(0, 800)}`);
    return toolText(res);
  };
  const refused = async (name, args) => {
    const err = await client.callTool(name, args).then(r => assert.fail(`${name} was not refused: ${toolText(r).slice(0, 300)}`), e => e);
    assert.equal(err.rpc?.code, -32602, `${name}: ${err.message}`);
    return err.rpc.message;
  };

  const pages = await call('list_pages', {});
  const selected = /^(\d+): .*\[selected\]/m.exec(pages);
  assert.ok(selected, `a selected page: ${pages}`);
  const page = pageIdArg ? { pageId: Number(selected[1]) } : {};

  // ---- script evaluation is refused by name and as navigate_page's initScript, before it reaches the server.
  await refused('evaluate_script', { ...page, function: '() => document.cookie' });
  assert.match(await refused('navigate_page', { ...page, type: 'url', url: `${rp.origin}/login`, initScript: 'window.pwned = 1' }), /initScript/);
  assert.equal(rp.authentications.length, 0);

  // ---- sign in: navigate, snapshot, fill, click, wait for the status line.
  await call('navigate_page', { ...page, type: 'url', url: `${rp.origin}/login` }, 120000);
  const snap = await call('take_snapshot', page);
  assert.match(snap, /Signed out/, snap.slice(0, 1500));
  await call('fill', { ...page, uid: snapshotUid(snap, 'textbox', 'Username'), value: 'alice' });
  await call('click', { ...page, uid: snapshotUid(snap, 'button', 'Sign in with passkey') });
  await waitFor('the RP to record the sign-in', () => rp.authentications.length > 0, { timeoutMs: 45000, intervalMs: 250 });
  const waited = await call('wait_for', { ...page, text: ['Signed in as alice', 'Sign-in failed'] }, 60000);
  const ev = rp.authentications;
  assert.equal(ev.length, 1, `one assertion reached the RP: ${JSON.stringify(ev)}`);
  assert.equal(ev[0].ok, true, `RP verification failed: ${ev[0].error}`);
  assert.equal(ev[0].username, 'alice');
  assert.equal(ev[0].origin, rp.origin, 'origin seen by the RP');
  assert.equal(ev[0].flags.uv, true, 'UV flag');
  assert.match(waited, /Signed in as alice/, waited.slice(0, 800));
  await assertAgentAllowed(stack, { profile: 'remote', rpId: 'rp-a.test', action: 'authenticate', n: 1 });
  assertNoNotification(stack);

  // ---- the gateway's audit: the session ran chrome-devtools; both refusals are recorded, without their arguments.
  const audit = gw.audit();
  assert.deepEqual(audit.filter(e => e.event === 'session_start').map(e => [e.token_id, e.server, e.outcome]), [['agent1', 'chrome-devtools', 'ok']]);
  assert.deepEqual(audit.filter(e => e.event === 'refusal').map(e => e.tool), ['evaluate_script', 'navigate_page']);
  const text = gw.auditText();
  assert.ok(!text.includes(gw.tokens.agent1), 'the token is not in the gateway audit');
  assert.ok(!/pwned|document\.cookie|alice/.test(text), 'tool arguments are not in the gateway audit');

  assert.equal(await client.close(), 204);
  await waitFor('the wrapper to exit', () => gw.wrappers().length === 0, { timeoutMs: 30000, intervalMs: 200 });
});
