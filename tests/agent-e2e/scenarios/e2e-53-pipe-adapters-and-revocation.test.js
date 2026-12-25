'use strict';
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { scenario, assert } = require('../lib/scenario');
const {
  authenticate, auditEvents, grantedRuleEvents, escalationEvents, assertVerifiedAssertion, assertInterceptionActive, waitFor,
} = require('../lib/helpers');
const { requestProfile } = require('../lib/escalation');
const { browserProcesses, toolText, evalJson, authenticateFn } = require('../lib/adapters');
const { processesMentioning } = require('../lib/env');

const PIPE_RULES = [{ rp: 'rp-a.test', authenticate: 'allow', register: 'deny' }];

/** The status an upgrade to the WebSocket `url` gets. */
const upgradeStatus = (url, headers = {}) => new Promise((resolve, reject) => {
  const { hostname, port, pathname } = new URL(url);
  const req = http.get({
    hostname, port, path: pathname, timeout: 10000,
    headers: { connection: 'Upgrade', upgrade: 'websocket', 'sec-websocket-version': '13', 'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==', ...headers },
  });
  req.on('response', res => { res.resume(); resolve(res.statusCode); });
  req.on('upgrade', (res, socket) => { socket.destroy(); resolve(res.statusCode); });
  req.on('timeout', () => req.destroy(new Error('timeout')));
  req.on('error', reject);
});

// ADR 0014 section 4.3: in pipe mode the daemon serves the browser to an MCP server through its relay, which has one client and
// passes every CDP message through the extension filter.
// - The browser has no DevTools port. The relay refuses who is not the session's MCP server: a wrong path, a web page (`Origin`)
//   and another process of the same user that knows the URL (chrome-devtools-mcp has it in its arguments).
// - What the filter refuses to `browser-control` it refuses to code that runs in the MCP server, and the refusal is audited.
// - A profile whose sessions share the browser is refused before a browser starts.
// `pinsExpose: 'pipe'`: this scenario writes its own pipe-mode profiles, whatever attach mode the run's axis selects.
scenario({
  id: 'E2E-53', title: 'pipe mode: the relay serves the session\'s MCP server only, through the filter; a shared browser is refused',
  ci: true, pinsExpose: 'pipe', timeoutMs: 240000,
}, async ctx => {
  const stack = await ctx.stack({
    rps: { a: { host: 'rp-a.test' } },
    profiles: {
      agent: { mode: 'same-user', cdpExpose: 'pipe', browserScope: 'session', rules: PIPE_RULES },
      shared: { mode: 'same-user', cdpExpose: 'pipe', browserScope: 'profile', rules: PIPE_RULES },
    },
  });
  const rp = stack.rp.a;
  await stack.seedHuman(rp, 'alice');
  const documented = /an MCP server cannot use a browser that sessions share \(browser_scope = 'profile'\)/;

  // A shared browser: chrome-devtools exits with the reason, Playwright MCP (lazy) fails its first browser call with the class.
  const refusedDevtools = stack.adapter('chrome-devtools', { profile: 'shared' });
  const exit = await waitFor('the chrome-devtools adapter to exit', () => (refusedDevtools.client.child.exitCode !== null || refusedDevtools.client.child.signalCode !== null
    ? { code: refusedDevtools.client.child.exitCode } : null), { timeoutMs: 60000, intervalMs: 100 });
  assert.notEqual(exit.code, 0, JSON.stringify(exit));
  assert.match(refusedDevtools.client.stderr, documented);
  assert.deepEqual(refusedDevtools.npxCalls(), [], 'the adapter never reached npx');
  const refusedPlaywright = stack.adapter('playwright', { profile: 'shared' });
  await refusedPlaywright.client.initialize();
  let refusal = '';
  try {
    const nav = await refusedPlaywright.client.callTool('browser_navigate', { url: `${rp.origin}/sw` }, 120000);
    assert.equal(nav.isError, true, JSON.stringify(nav).slice(0, 400));
    refusal = toolText(nav);
  } catch (e) { refusal = String(e.message || e); }
  assert.match(refusal, /managed browser unavailable \(refused\)/, refusal.slice(0, 600));
  await waitFor('the wrapper to print the refusal on stderr', () => documented.test(refusedPlaywright.client.stderr), { timeoutMs: 15000, intervalMs: 100 });
  assert.deepEqual(browserProcesses(stack, processesMentioning), [], 'a browser was started for a refused adapter');

  // The relay's URL is in chrome-devtools-mcp's arguments.
  const devtools = stack.adapter('chrome-devtools', { profile: 'agent' });
  await devtools.client.initialize();
  await devtools.client.callTool('list_pages', {}, 120000);
  const argv = devtools.npxCalls().find(a => a.includes('chrome-devtools-mcp'));
  const endpoint = argv[argv.indexOf('--wsEndpoint') + 1];
  assert.match(endpoint, /^ws:\/\/127\.0\.0\.1:\d+\/passless\/[\w-]{43}$/);
  for (const pid of browserProcesses(stack, processesMentioning)) {
    const cmdline = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8');
    assert.ok(!cmdline.includes('--remote-debugging-port'), 'the browser opens no DevTools port');
  }
  assert.equal(await upgradeStatus(endpoint), 403, 'another process of the same user');
  assert.equal(await upgradeStatus(endpoint, { origin: 'https://evil.test' }), 403, 'a web page');
  assert.equal(await upgradeStatus(endpoint.slice(0, -1)), 404, 'a wrong path');
  assert.equal(await upgradeStatus(new URL('/json/version', endpoint).href), 404, 'no discovery');
  const pages = await devtools.client.callTool('list_pages', {}, 120000);
  assert.ok(!pages.isError, `the MCP server is not disturbed: ${toolText(pages)}`);

  // What the MCP server asks for passes the filter: no internal page, and no CDP session beside the filtered one for code that
  // runs in Playwright MCP's own process.
  const playwright = stack.adapter('playwright', { profile: 'agent' });
  await playwright.client.initialize();
  const tool = async (name, args) => {
    const text = await playwright.client.callTool(name, args, 120000).then(toolText, e => String(e.message));
    return text;
  };
  assert.doesNotMatch(await tool('browser_navigate', { url: `${rp.origin}/sw` }), /### Error/);
  assert.match(await tool('browser_navigate', { url: 'chrome://version/' }), /Page\.navigate.*browser-internal/);
  const code = 'async page => { const cdp = await page.context().newCDPSession(page); return await cdp.send("Target.getTargets"); }';
  assert.match(await tool('browser_run_code_unsafe', { code }), /Target\.attachToBrowserTarget is not available to agents/);

  // The passkey works through the relay, and the refusals are on record.
  assertVerifiedAssertion(rp, evalJson(await playwright.client.callTool('browser_evaluate', { function: authenticateFn('alice') })), { username: 'alice' });
  const audit = auditEvents(await stack.daemon.audit());
  const launches = audit.filter(e => e.kind === 'browser_lease.launch');
  assert.deepEqual(launches.map(e => [e.profile_id, e.cdp_expose]), [['agent', 'pipe'], ['agent', 'pipe']], 'the refused callers started no lease');
  const leases = kind => audit.filter(e => e.kind === kind).map(e => e.lease_id).sort();
  assert.deepEqual(leases('browser_lease.relay'), leases('browser_lease.launch'), 'each MCP server that got a browser is on record, once');
  assert.ok(audit.some(e => e.cdp_method === 'Target.attachToBrowserTarget' && e.outcome === 'denied'), 'the refused command is audited');
  assert.ok(!JSON.stringify(audit).includes(new URL(endpoint).pathname), "the relay's secret is not in the audit log");
});

// Session revocation in pipe mode (the pipe-mode counterpart of E2E-31's revocation, which reads the extension's bearer and so
// needs port mode): "Allow always" persists a grant; `agent-admin grants revoke` bumps the revocation epoch, the daemon
// revokes the principal session and terminates its browser; browser-control on that session is refused afterwards; a new
// session gets a fresh browser, and the revoked RP prompts again while the surviving grant needs no prompt.
scenario({
  id: 'E2E-54', title: 'pipe mode: grants revoke ends the principal session and its browser; browser-control is refused; a new session prompts again',
  pinsExpose: 'pipe', timeoutMs: 240000,
}, async ctx => {
  const profiles = { agent: { ...requestProfile(['rp-a.test', 'rp-b.test']), cdpExpose: 'pipe' } };
  const stack = await ctx.stack({
    rps: { a: { host: 'rp-a.test' }, b: { host: 'rp-b.test' } },
    profiles,
    notify: { script: Array(6).fill('approve:1500') },
  });
  const [rpA, rpB] = [stack.rp.a, stack.rp.b];
  await stack.seedHuman(rpA, 'alice');
  await stack.seedHuman(rpB, 'bob');
  const notified = () => stack.notify.notifications().length;

  const b = await stack.open('agent', `${rpA.origin}/sw`);
  assertInterceptionActive(b);
  assertVerifiedAssertion(rpA, await authenticate(b.page, { username: 'alice' }), { username: 'alice' });
  await b.page.goto(`${rpB.origin}/sw`);
  assertVerifiedAssertion(rpB, await authenticate(b.page, { username: 'bob' }), { username: 'bob' });
  assert.equal(notified(), 2, 'both first ceremonies prompted');
  assert.deepEqual(grantedRuleEvents(await stack.daemon.audit(), 'add').map(e => e.rp_id).sort(), ['rp-a.test', 'rp-b.test']);
  const leaseId = auditEvents(await stack.daemon.audit()).find(e => e.kind === 'browser_lease.launch' && e.profile_id === 'agent').lease_id;
  assert.ok(leaseId, 'the pipe lease is audited');

  // Revoke one RP: the session dies and the browser is terminated.
  const revoked = await stack.daemon.adminJson('grants', 'revoke', '--profile', 'agent', '--rp', 'rp-a.test', '--confirm');
  assert.equal(revoked.revoked, 1, JSON.stringify(revoked));
  await waitFor("the daemon to terminate the session's browser", () => browserProcesses(stack, processesMentioning).length === 0, { timeoutMs: 60000, intervalMs: 200 });
  const audit = await waitFor('the lease revocation to be audited', async () => {
    const events = await stack.daemon.audit();
    return auditEvents(events).some(e => e.kind === 'browser_lease.revoke' && e.lease_id === leaseId) ? events : null;
  }, { timeoutMs: 60000 });
  assert.deepEqual(grantedRuleEvents(audit, 'revoke').map(e => e.rp_id), ['rp-a.test']);

  // browser-control on the dead session is refused (the lease is gone), never served by some other browser.
  const late = await b.pipe.control('Runtime.evaluate', { expression: '1 + 1', returnByValue: true }, b.page.sessionId);
  assert.notEqual(late.rc, 0, `browser-control after the revocation must fail: ${JSON.stringify(late.messages)}`);
  assert.match(late.stderr, /lease|browser|session|denied|forbidden|unauthorized/i, late.stderr);
  assert.equal(notified(), 2, 'a revoked session does not prompt');

  // A new principal session: a fresh browser. The revoked RP prompts again, the surviving grant does not.
  const fresh = await stack.open('agent', `${rpA.origin}/sw`);
  assertInterceptionActive(fresh);
  assertVerifiedAssertion(rpA, await authenticate(fresh.page, { username: 'alice' }), { username: 'alice' });
  assert.equal(notified(), 3, 'the revoked RP prompts again');
  await fresh.page.goto(`${rpB.origin}/sw`);
  assertVerifiedAssertion(rpB, await authenticate(fresh.page, { username: 'bob' }), { username: 'bob' });
  assert.equal(notified(), 3, 'the surviving grant needs no prompt');
  const launches = auditEvents(await stack.daemon.audit()).filter(e => e.kind === 'browser_lease.launch' && e.profile_id === 'agent');
  assert.equal(launches.length, 2, 'a second lease for the new session');
  assert.notEqual(launches[1].lease_id, leaseId, 'a fresh lease, not the revoked one');
  assert.equal(escalationEvents(await stack.daemon.audit(), 'approved').length, 3);
});

/**
 * A script that starts `exe` with one more extension, which takes a tab to an internal page when its URL ends in
 * `#internal`. No page and no CDP client can do that, but a user can, in a browser with a window.
 */
function browserWithNavigator(dir, exe) {
  const extension = path.join(dir, 'navigator');
  fs.mkdirSync(extension, { recursive: true });
  fs.writeFileSync(path.join(extension, 'manifest.json'), JSON.stringify({
    manifest_version: 3, name: 'navigator', version: '1', permissions: ['tabs'], background: { service_worker: 'worker.js' },
  }));
  fs.writeFileSync(path.join(extension, 'worker.js'),
    "chrome.tabs.onUpdated.addListener((id, change) => { if (/#internal$/.test(change.url || '')) chrome.tabs.update(id, { url: 'chrome://version/' }); });\n");
  const script = path.join(dir, 'chromium-with-navigator');
  fs.writeFileSync(script, `#!/bin/bash
args=()
for arg in "$@"; do
  case "$arg" in --load-extension=*) arg="$arg,${extension}" ;; esac
  args+=("$arg")
done
exec ${JSON.stringify(exe)} "\${args[@]}"
`, { mode: 0o755 });
  return script;
}

// A page that turns into an internal one is taken from the MCP server: the filter ends its session and hides that. Playwright
// has to get an answer to what it still asks on that session, or its call hangs.
scenario({
  id: 'E2E-53/internal', title: 'pipe mode: Playwright MCP gets an error, and does not hang, on a page that turned internal',
  pinsExpose: 'pipe', timeoutMs: 180000,
}, async ctx => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'navigator-'));
  try {
    const stack = await ctx.stack({
      rps: { a: { host: 'rp-a.test' } },
      browserExe: browserWithNavigator(dir, ctx.variant.browser.exe),
      profiles: { agent: { mode: 'same-user', cdpExpose: 'pipe', browserScope: 'session', rules: PIPE_RULES } },
    });
    const rp = stack.rp.a;
    const playwright = stack.adapter('playwright', { profile: 'agent' });
    await playwright.client.initialize();
    const opened = await playwright.client.callTool('browser_navigate', { url: `${rp.origin}/raw` }, 120000);
    assert.ok(!opened.isError, toolText(opened));

    // Neither call has a time limit: without an answer it never settles.
    const code = `async page => {
      const settled = call => Promise.race([
        call.then(() => 'done', e => 'error: ' + e.message),
        new Promise(resolve => setTimeout(resolve, 15000, 'hangs')),
      ]);
      await page.evaluate(() => { location.hash = 'internal'; });
      await new Promise(resolve => setTimeout(resolve, 3000));
      return { reload: await settled(page.reload({ timeout: 0 })), goto: await settled(page.goto(${JSON.stringify(`${rp.origin}/raw`)}, { timeout: 0 })) };
    }`;
    const answer = toolText(await playwright.client.callTool('browser_run_code_unsafe', { code }, 60000));
    assert.match(answer, /"reload":\s*"error: [^"]*browser-internal target/, answer);
    assert.match(answer, /"goto":\s*"error: [^"]*browser-internal target/, answer);
    assert.match(stack.daemon.log(), /cdp filter: hid browser-internal target/);

    // The relay and the browser still work: another tab opens.
    const tab = await playwright.client.callTool('browser_run_code_unsafe', {
      code: `async page => { const p = await page.context().newPage(); await p.goto(${JSON.stringify(`${rp.origin}/raw`)}); return p.url(); }`,
    }, 60000);
    assert.match(toolText(tab), /rp-a\.test/, toolText(tab));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
