'use strict';
const { scenario, assert } = require('../lib/scenario');
const { HttpStatusError } = require('../lib/mcp-client');
const { toolText } = require('../lib/adapters');
const { footprint, assertEnded } = require('../lib/gateway');

const profiles = { remote: { mode: 'same-user', rules: [{ rp: 'rp-a.test', authenticate: 'allow', register: 'deny' }] } };

/** Open a session for `token` and start its browser (the wrapper launches the principal session's browser lazily). */
async function openWithBrowser(gw, token, rp) {
  const client = gw.client(token);
  await client.initialize();
  const nav = await client.callTool('browser_navigate', { url: `${rp.origin}/sw` }, 120000);
  assert.ok(!nav.isError, `browser_navigate: ${toolText(nav).slice(0, 600)}`);
  return client;
}

/** The session is gone for its own token: the next request names an unknown session. */
async function assertUnknownSession(client, what) {
  await assert.rejects(client.listTools(), e => e instanceof HttpStatusError && e.status === 404, `${what}: the next request is refused`);
}

// Catalogue E2E-71 (RAA POC R6): `DELETE /mcp` ends the principal session. The gateway closes the wrapper's stdin; the
// wrapper and its Playwright MCP server exit (within the gateway's grace: it never has to signal them), the principal
// session ends (the daemon no longer lists it), and the daemon closes its browser and audits the lease's end
// (`browser_lease.revoke` reason `principal_exit`, then `browser_lease.cleanup`). The gateway audits `session_end` with outcome
// `deleted`, and the session ID is dead afterwards (404).
// Port-only: Playwright MCP needs a CDP endpoint, which a pipe-mode profile refuses (ADR 0014 §4.3; the refusal is E2E-53).
scenario({ id: 'E2E-71', title: 'raa-gateway: DELETE /mcp ends the wrapper, the principal session and its browser', ci: true, timeoutMs: 180000 }, async ctx => {
  const stack = await ctx.stack({ rps: { a: { host: 'rp-a.test' } }, profiles });
  const gw = await stack.gateway({ tokens: [{ id: 'agent1', profile: 'remote' }] });
  const client = await openWithBrowser(gw, gw.tokens.agent1, stack.rp.a);
  const sessionId = client.sessionId;

  const fp = await footprint(stack, gw, 'remote');
  assert.equal(fp.wrappers.length, 1, `one wrapper for the session: ${JSON.stringify(fp)}`);
  assert.equal(fp.brokers.length, 1, `one principal session: ${JSON.stringify(fp)}`);
  assert.ok(fp.browsers.length >= 1, `a managed browser: ${JSON.stringify(fp)}`);
  assert.equal(fp.sessions.length, 1, `the daemon lists one principal session: ${JSON.stringify(fp.sessions)}`);
  assert.equal(fp.leases.length, 1, `the daemon audited one browser lease: ${JSON.stringify(fp.leases)}`);

  assert.equal(await client.close(), 204, 'DELETE /mcp');
  await assertEnded(stack, fp, 'DELETE');
  assert.deepEqual(gw.wrappers(), [], 'the gateway runs no wrapper');
  assert.doesNotMatch(gw.log(), /did not exit within/, 'the wrapper exited on stdin EOF, without a signal from the gateway');

  const ends = gw.audit().filter(e => e.event === 'session_end');
  assert.deepEqual(ends.map(e => [e.token_id, e.session_id, e.outcome]), [['agent1', sessionId, 'deleted']]);
  await assertUnknownSession(client, 'after DELETE');
  const again = await client.raw('DELETE', {});
  assert.equal(again.status, 404, 'a second DELETE names an unknown session');
});

// E2E-71/idle (RAA POC R6): an idle session ends by itself. With `--idle-timeout 3`, a session with a running browser that
// sees no request is ended by the gateway's reaper: the same teardown as DELETE (wrapper, principal session, browser,
// lease), audited as `session_end` with outcome `idle_timeout`; the session ID is dead afterwards.
scenario({ id: 'E2E-71/idle', title: 'raa-gateway: an idle session ends with its principal session and browser', ci: true, timeoutMs: 180000 }, async ctx => {
  const stack = await ctx.stack({ rps: { a: { host: 'rp-a.test' } }, profiles });
  const gw = await stack.gateway({ idleTimeout: 3, tokens: [{ id: 'agent1', profile: 'remote' }] });
  const client = await openWithBrowser(gw, gw.tokens.agent1, stack.rp.a);
  const sessionId = client.sessionId;
  const fp = await footprint(stack, gw, 'remote');
  assert.ok(fp.wrappers.length === 1 && fp.brokers.length === 1 && fp.browsers.length >= 1 && fp.sessions.length === 1 && fp.leases.length === 1,
    `a live session with a browser: ${JSON.stringify(fp)}`);

  // No request from here on: the reaper (every idle-timeout / 4) ends the session after 3 s of silence.
  await assertEnded(stack, fp, 'idle timeout', 45000);
  const ends = gw.audit().filter(e => e.event === 'session_end');
  assert.deepEqual(ends.map(e => [e.token_id, e.session_id, e.outcome]), [['agent1', sessionId, 'idle_timeout']]);
  assert.doesNotMatch(gw.log(), /did not exit within/, 'the wrapper exited on stdin EOF, without a signal from the gateway');
  await assertUnknownSession(client, 'after the idle timeout');

  // The token still works: a new session starts.
  const fresh = gw.client(gw.tokens.agent1);
  await fresh.initialize();
  assert.notEqual(fresh.sessionId, sessionId, 'a new session ID');
  assert.equal(await fresh.close(), 204);
});
