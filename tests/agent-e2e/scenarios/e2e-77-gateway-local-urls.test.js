'use strict';
const http = require('node:http');

const { scenario, assert } = require('../lib/scenario');
const { auditEvents } = require('../lib/helpers');
const { processesMentioning } = require('../lib/env');
const { toolText, browserProcesses } = require('../lib/adapters');

const profiles = { remote: { mode: 'same-user', rules: [{ rp: 'rp-a.test', authenticate: 'allow', register: 'deny' }] } };
/** JSON-RPC error code of the gateway's refusals (`REFUSED_CODE` in tools/raa-gateway/src/allowlist.rs). */
const REFUSED = -32602;

// Catalogue E2E-77 (RAA V1 security review C1): navigation URLs through the gateway must be http(s) and must not name the
// gateway host. A loopback service (here a listener that records every request) is the target: each spelling of its
// address, `localhost`, link-local and non-http schemes is refused with -32602 before the call reaches Playwright MCP, so
// no browser starts, the listener sees nothing, and the gateway audits a `refusal` with outcome `url_refused` (never the
// URL). `browser_tabs` with a URL is checked the same way. A navigation to the RP still works afterwards.
// Port-only: Playwright MCP needs a CDP endpoint (ADR 0014 §4.3).
scenario({ id: 'E2E-77', title: 'raa-gateway: navigation to loopback, link-local or non-http URLs is refused', ci: true, timeoutMs: 180000 }, async ctx => {
  const stack = await ctx.stack({ rps: { a: { host: 'rp-a.test' } }, profiles });
  const hits = [];
  const local = http.createServer((req, res) => { hits.push(req.url); res.end('local service'); });
  await new Promise(resolve => local.listen(0, '127.0.0.1', resolve));
  const { port } = local.address();
  try {
    const gw = await stack.gateway({ tokens: [{ id: 'agent1', profile: 'remote' }] });
    const client = gw.client(gw.tokens.agent1);
    await client.initialize();

    const marker = 'e2e-77-url-marker';
    const refused = [
      `http://127.0.0.1:${port}/${marker}`,
      `http://127.1:${port}/${marker}`,
      `http://2130706433:${port}/${marker}`,
      `http://0x7f000001:${port}/${marker}`,
      `http://[::1]:${port}/${marker}`,
      `http://[::ffff:127.0.0.1]:${port}/${marker}`,
      `http://localhost.:${port}/${marker}`,
      `http://LOCALHOST:${port}/${marker}`,
      `http://e2e.localhost:${port}/${marker}`,
      `http://user@127.0.0.1:${port}/${marker}`,
      `localhost:${port}/${marker}`,
      `127.0.0.1:${port}/${marker}`,
      'http://169.254.169.254/latest/meta-data/',
      'http://0.0.0.0/',
      'http://10.96.0.1/',
      'http://192.168.1.1/',
      'http://[fd00::1]/',
      'file:///etc/passwd',
      'chrome://version',
      `javascript:location='http://127.0.0.1:${port}/${marker}'`,
    ];
    const calls = [
      ...refused.map(url => ['browser_navigate', { url }]),
      ['browser_tabs', { action: 'new', url: `http://127.0.0.1:${port}/${marker}` }],
    ];
    for (const [tool, args] of calls) {
      await assert.rejects(client.callTool(tool, args), e => {
        assert.ok(e.rpc, `${tool} ${args.url}: a JSON-RPC error, not ${e.message}`);
        assert.equal(e.rpc.code, REFUSED, `${tool} ${args.url}: ${JSON.stringify(e.rpc)}`);
        assert.match(e.rpc.message, /Argument 'url' of tool '.*' is refused by this gateway/);
        assert.ok(!e.rpc.message.includes(marker), 'the URL is not echoed');
        return true;
      });
    }
    assert.deepEqual(hits, [], 'the loopback service was never reached');
    assert.deepEqual(browserProcesses(stack, processesMentioning), [], 'no browser was started for a refused call');
    const leases = auditEvents(await stack.daemon.audit()).filter(e => e.kind === 'browser_lease.launch');
    assert.deepEqual(leases, [], 'the daemon issued no browser lease for a refused call');

    const refusals = gw.audit().filter(e => e.event === 'refusal');
    assert.deepEqual(refusals.map(e => [e.token_id, e.method, e.tool, e.outcome]),
      calls.map(([tool]) => ['agent1', 'tools/call', tool, 'url_refused']), JSON.stringify(gw.audit()));
    assert.ok(!gw.auditText().includes(marker), 'the URLs are not in the gateway audit');

    // The session goes on: a public navigation is forwarded.
    const nav = await client.callTool('browser_navigate', { url: `${stack.rp.a.origin}/sw` }, 120000);
    assert.ok(!nav.isError, `browser_navigate to the RP: ${toolText(nav).slice(0, 600)}`);
    assert.deepEqual(hits, [], 'the loopback service was never reached');
    assert.equal(await client.close(), 204);
  } finally {
    await new Promise(resolve => local.close(resolve));
  }
});
