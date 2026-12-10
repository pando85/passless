'use strict';
const { scenario, assert } = require('../lib/scenario');
const { toolText } = require('../lib/adapters');

const profiles = { remote: { mode: 'same-user', rules: [{ rp: 'rp-a.test', authenticate: 'allow', register: 'deny' }] } };
const PROTOCOL_VERSION = '2025-06-18';

// Catalogue E2E-79 (RAA V1 security review M1, L1): only what a tool-using client needs crosses the gateway to the real
// Playwright MCP server. `initialize` advertising roots, sampling and elicitation still opens a working session (the
// gateway removes those capabilities); requests other than ping, tools/list and tools/call get -32601 (a second
// `initialize` -32600) with HTTP 200; notifications other than `notifications/initialized` are accepted (202) and dropped;
// a message without a method (a response to a server request) gets HTTP 400 / -32600. Each is audited as a `refusal`
// (method_not_allowed, already_initialized, notification_dropped, no_method), never with its parameters, and the session
// still answers ping, lists tools and navigates afterwards. Port-only: Playwright MCP needs a CDP endpoint (ADR 0014 §4.3).
scenario({ id: 'E2E-79', title: 'raa-gateway: only initialize, ping, tools/list, tools/call and notifications/initialized are forwarded', ci: true, timeoutMs: 180000 }, async ctx => {
  const stack = await ctx.stack({ rps: { a: { host: 'rp-a.test' } }, profiles });
  const gw = await stack.gateway({ tokens: [{ id: 'agent1', profile: 'remote' }] });
  const client = gw.client(gw.tokens.agent1);
  const marker = 'e2e-79-param-marker';

  const init = await client.raw('POST', { body: { jsonrpc: '2.0', id: 1, method: 'initialize', params: {
    protocolVersion: PROTOCOL_VERSION,
    capabilities: { roots: { listChanged: true }, sampling: {}, elicitation: {} },
    clientInfo: { name: 'passless-agent-e2e', version: '0.0.0' },
  } }, timeoutMs: 120000 });
  assert.equal(init.status, 200, init.text);
  assert.ok(init.json.result, init.text);
  client.sessionId = init.headers.get('mcp-session-id');
  assert.ok(client.sessionId, 'initialize returned a session');
  await client.notify('notifications/initialized', {});

  const refusedRequests = [
    'resources/list', 'resources/templates/list', 'resources/read', 'resources/subscribe', 'prompts/list', 'prompts/get',
    'completion/complete', 'logging/setLevel', 'roots/list', 'sampling/createMessage', 'elicitation/create', 'tools/unknown',
  ];
  let id = 100;
  for (const method of refusedRequests) {
    const res = await client.raw('POST', { body: { jsonrpc: '2.0', id: ++id, method, params: { uri: `file:///${marker}`, level: 'debug' } } });
    assert.equal(res.status, 200, `${method}: ${res.text}`);
    assert.equal(res.json.id, id, `${method}: ${res.text}`);
    assert.equal(res.json.error && res.json.error.code, -32601, `${method}: ${res.text}`);
    assert.ok(!res.text.includes(marker), `${method}: parameters are not echoed`);
  }
  const again = await client.raw('POST', { body: { jsonrpc: '2.0', id: ++id, method: 'initialize', params: { protocolVersion: PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: marker, version: '0' } } } });
  assert.equal(again.status, 200, again.text);
  assert.equal(again.json.error && again.json.error.code, -32600, `a second initialize: ${again.text}`);

  const droppedNotifications = ['notifications/cancelled', 'notifications/roots/list_changed', 'notifications/progress', 'notifications/message'];
  for (const method of droppedNotifications) {
    const res = await client.raw('POST', { body: { jsonrpc: '2.0', method, params: { requestId: 1, reason: marker } } });
    assert.equal(res.status, 202, `${method}: ${res.text}`);
  }
  const responses = [
    { jsonrpc: '2.0', id: 'srv-1', result: { roots: [{ uri: `file:///${marker}` }] } },
    { jsonrpc: '2.0', id: 'srv-2', error: { code: -1, message: marker } },
  ];
  for (const body of responses) {
    const res = await client.raw('POST', { body });
    assert.equal(res.status, 400, `a client response: ${res.text}`);
    assert.equal(res.json && res.json.error && res.json.error.code, -32600, res.text);
  }

  // The session goes on.
  const pong = await client.request('ping', {});
  assert.deepEqual(pong, {}, 'ping reaches Playwright MCP');
  const tools = await client.listTools();
  assert.ok(tools.some(t => t.name === 'browser_navigate'), 'tools/list reaches Playwright MCP');
  const nav = await client.callTool('browser_navigate', { url: `${stack.rp.a.origin}/sw` }, 120000);
  assert.ok(!nav.isError, `browser_navigate to the RP: ${toolText(nav).slice(0, 600)}`);

  const refusals = gw.audit().filter(e => e.event === 'refusal');
  assert.deepEqual(refusals.map(e => [e.token_id, e.method, e.outcome]), [
    ...refusedRequests.map(m => ['agent1', m, 'method_not_allowed']),
    ['agent1', 'initialize', 'already_initialized'],
    ...droppedNotifications.map(m => ['agent1', m, 'notification_dropped']),
    ...responses.map(() => ['agent1', null, 'no_method']),
  ], JSON.stringify(refusals));
  assert.ok(!gw.auditText().includes(marker), 'no parameter reaches the gateway audit');
  const forwarded = gw.audit().filter(e => e.event === 'request').map(e => e.method);
  assert.deepEqual([...new Set(forwarded)].sort(), ['ping', 'tools/call', 'tools/list'], JSON.stringify(forwarded));
  assert.equal(await client.close(), 204);
});
