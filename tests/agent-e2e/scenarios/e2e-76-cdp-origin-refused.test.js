'use strict';
const fs = require('node:fs');
const http = require('node:http');

const { scenario, assert } = require('../lib/scenario');
const { connect } = require('../lib/browser');

/**
 * A raw WebSocket upgrade to the browser endpoint, with or without an `Origin` header. Resolves the HTTP status:
 * 101 when the endpoint accepts the client; a refusal is a 4xx or a connection closed without a response (`closed`).
 */
function upgrade(wsUrl, origin) {
  const u = new URL(wsUrl);
  const headers = { Connection: 'Upgrade', Upgrade: 'websocket', 'Sec-WebSocket-Version': '13', 'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==' };
  if (origin) headers.Origin = origin;
  return new Promise((resolve, reject) => {
    const req = http.request({ host: u.hostname, port: u.port, path: u.pathname, headers, timeout: 5000 });
    req.on('upgrade', (res, socket) => { socket.destroy(); resolve(res.statusCode); });
    req.on('response', res => { res.resume(); resolve(res.statusCode); });
    req.on('timeout', () => req.destroy(new Error('upgrade timed out')));
    req.on('error', err => (err.code === 'ECONNRESET' ? resolve('closed') : reject(err)));
    req.end();
  });
}

/** Open a WebSocket to `wsUrl` from inside `page`: `OPEN`, `rejected` or `timeout`. */
const pageWebSocket = (page, wsUrl) => page.evaluate(u => new Promise(resolve => {
  const ws = new WebSocket(u);
  ws.onopen = () => { ws.close(); resolve('OPEN'); };
  ws.onerror = () => resolve('rejected');
  setTimeout(() => resolve('timeout'), 5000);
}), wsUrl);

// Catalogue E2E-76 (RAA V1 security review C1): in port mode the managed browser is started without
// `--remote-allow-origins`. CDP clients (Playwright here, which sends no Origin) still connect; a WebSocket a web page
// opens to the browser endpoint carries the page's origin and is refused, so a page the agent visits cannot drive the
// browser (and the agent's passkeys) through the debugging port.
scenario({ id: 'E2E-76', title: 'port mode: the CDP endpoint refuses WebSockets from page origins', ci: true }, async ctx => {
  const stack = await ctx.stack({
    rps: { a: { host: 'rp-a.test' } },
    profiles: { agent: { mode: 'same-user', rules: [{ rp: 'rp-a.test', authenticate: 'allow', register: 'deny' }] } },
  });
  const rp = stack.rp.a;
  const lease = await stack.daemon.launchBrowser('agent');
  assert.match(lease.cdpWs, /^ws:\/\/127\.0\.0\.1:\d+\/devtools\/browser\//, JSON.stringify(lease));

  const cmdline = fs.readFileSync(`/proc/${lease.pid}/cmdline`, 'utf8').split('\0');
  assert.ok(cmdline.some(a => a.startsWith('--remote-debugging-port=')), `port mode: ${cmdline.join(' ')}`);
  assert.ok(!cmdline.some(a => a.startsWith('--remote-allow-origins')), `no --remote-allow-origins: ${cmdline.join(' ')}`);

  // At the protocol level: no Origin is accepted, any foreign Origin is refused.
  assert.equal(await upgrade(lease.cdpWs), 101, 'a CDP client without Origin connects');
  for (const origin of [rp.origin, 'http://localhost', 'http://127.0.0.1:1', 'null']) {
    const status = await upgrade(lease.cdpWs, origin);
    assert.ok(status === 'closed' || (status >= 400 && status < 500), `Origin ${origin}: expected a refusal, got ${status}`);
  }

  // From real pages: a loopback page on another port (any host name) and the RP's HTTPS origin.
  const site = http.createServer((req, res) => { res.setHeader('Content-Type', 'text/html'); res.end('<p>page</p>'); });
  await new Promise(resolve => site.listen(0, '127.0.0.1', resolve));
  const { browser, context } = await connect(lease.cdpUrl);
  try {
    const page = await context.newPage();
    const { port } = site.address();
    for (const url of [`http://127.0.0.1:${port}/`, `http://localhost:${port}/`, `${rp.origin}/`]) {
      await page.goto(url);
      const outcome = await pageWebSocket(page, lease.cdpWs);
      assert.notEqual(outcome, 'OPEN', `a page at ${url} opened the browser endpoint`);
    }
    await page.close();
  } finally {
    await browser.close().catch(() => {});
    await new Promise(resolve => site.close(resolve));
  }
});
