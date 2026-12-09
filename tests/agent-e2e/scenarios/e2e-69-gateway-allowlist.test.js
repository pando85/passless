'use strict';
const { scenario, assert } = require('../lib/scenario');
const { auditEvents } = require('../lib/helpers');
const { processesMentioning } = require('../lib/env');
const { toolText, browserProcesses } = require('../lib/adapters');
const { DEFAULT_TOOLS } = require('../lib/gateway');

const profiles = { remote: { mode: 'same-user', rules: [{ rp: 'rp-a.test', authenticate: 'allow', register: 'deny' }] } };
/** JSON-RPC error code of the gateway's refusal (`REFUSED_CODE` in tools/raa-gateway/src/server.rs). */
const REFUSED = -32602;
/** Tools Playwright MCP offers that run arbitrary page or Playwright code: never through the gateway by default. */
const CODE_TOOLS = ['browser_evaluate', 'browser_run_code_unsafe'];

/** A refused tools/call: a JSON-RPC error (HTTP 200), naming the tool, never a tool result. */
async function assertRefused(client, tool, args) {
  await assert.rejects(client.callTool(tool, args), e => {
    assert.ok(e.rpc, `${tool}: a JSON-RPC error, not ${e.message}`);
    assert.equal(e.rpc.code, REFUSED, `${tool}: ${JSON.stringify(e.rpc)}`);
    assert.match(e.rpc.message, new RegExp(`Tool '${tool}' is not available through this gateway`));
    return true;
  });
}

// Catalogue E2E-69 (RAA POC R4): the gateway's tool allowlist in front of the real Playwright MCP server.
// - `tools/list` through the gateway is the server's list filtered by the default allowlist: the browsing tools are there,
//   the code-running tools (`browser_evaluate`, `browser_run_code_unsafe`) are not, nor is the access tool (no
//   `--with-access-tool`);
// - calling a filtered tool anyway is a JSON-RPC error, never forwarded: Playwright MCP never sees it, so no browser starts
//   and the daemon issues no lease; the gateway audits a `refusal` (tool, `refused`) and never the arguments;
// - the session stays usable for allowlisted tools;
// - `--allow-tool` replaces the default list: a second gateway allowing two tools lists exactly those and refuses the rest.
// Port-only: Playwright MCP needs a CDP endpoint, which a pipe-mode profile refuses (ADR 0014 §4.3; the refusal is E2E-53).
scenario({ id: 'E2E-69', title: 'raa-gateway: tools outside the allowlist are hidden and refused, never forwarded', ci: true, timeoutMs: 180000 }, async ctx => {
  const stack = await ctx.stack({ rps: { a: { host: 'rp-a.test' } }, profiles });
  const gw = await stack.gateway({ tokens: [{ id: 'agent1', profile: 'remote' }] });
  const client = gw.client(gw.tokens.agent1);
  await client.initialize();

  const names = (await client.listTools()).map(t => t.name);
  ctx.t.diagnostic(`tools through the gateway: ${names.join(', ')}`);
  assert.deepEqual(names.filter(n => !DEFAULT_TOOLS.includes(n)), [], 'only allowlisted tools are listed');
  for (const tool of ['browser_navigate', 'browser_snapshot', 'browser_click', 'browser_type']) assert.ok(names.includes(tool), `${tool} is listed`);
  for (const tool of [...CODE_TOOLS, 'passless_request_access']) assert.ok(!names.includes(tool), `${tool} is not listed`);

  const secret = 'document.cookie + "e2e-69-argument-marker"';
  for (const tool of CODE_TOOLS) await assertRefused(client, tool, { function: `() => ${secret}`, code: secret });
  assert.deepEqual(browserProcesses(stack, processesMentioning), [], 'no browser was started for a refused call');
  const leases = auditEvents(await stack.daemon.audit()).filter(e => e.kind === 'browser_lease.launch');
  assert.deepEqual(leases, [], 'the daemon issued no browser lease for a refused call');

  const refusals = gw.audit().filter(e => e.event === 'refusal');
  assert.deepEqual(refusals.map(e => [e.token_id, e.session_id, e.method, e.tool, e.outcome]),
    CODE_TOOLS.map(tool => ['agent1', client.sessionId, 'tools/call', tool, 'refused']), JSON.stringify(gw.audit()));
  assert.ok(!gw.auditText().includes('e2e-69-argument-marker'), 'the arguments are not in the gateway audit');
  assert.ok(!gw.auditText().includes(gw.tokens.agent1), 'the token is not in the gateway audit');

  // The session goes on with allowlisted tools.
  const nav = await client.callTool('browser_navigate', { url: `${stack.rp.a.origin}/sw` }, 120000);
  assert.ok(!nav.isError, `browser_navigate after the refusals: ${toolText(nav).slice(0, 600)}`);
  await assertRefused(client, 'browser_evaluate', { function: '() => 1' });
  assert.equal(await client.close(), 204);

  // `--allow-tool` replaces the default allowlist.
  const narrow = await stack.gateway({ allowTools: ['browser_navigate', 'browser_snapshot'], tokens: [{ id: 'narrow', profile: 'remote' }] });
  const c2 = narrow.client(narrow.tokens.narrow);
  await c2.initialize();
  assert.deepEqual((await c2.listTools()).map(t => t.name).sort(), ['browser_navigate', 'browser_snapshot']);
  await assertRefused(c2, 'browser_click', { element: 'x', target: 'e1' });
  assert.equal(await c2.close(), 204);
});
