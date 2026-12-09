'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');

const { scenario, assert } = require('../lib/scenario');
const { HttpStatusError } = require('../lib/mcp-client');
const { toolText } = require('../lib/adapters');
const { footprint, assertEnded } = require('../lib/gateway');

const profiles = { remote: { mode: 'same-user', rules: [{ rp: 'rp-a.test', authenticate: 'allow', register: 'deny' }] } };
const INITIALIZE = { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'e2e', version: '0' } } };
const TOOLS_LIST = { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} };

const rejectsWith = (status, what) => e => {
  assert.ok(e instanceof HttpStatusError, `${what}: an HTTP refusal, not ${e && e.message}`);
  assert.equal(e.status, status, `${what}: HTTP ${e.status}: ${e.body}`);
  return true;
};

function assertUnauthorized(res, what) {
  assert.equal(res.status, 401, `${what}: HTTP ${res.status}: ${res.text}`);
  assert.match(String(res.headers.get('www-authenticate')), /^Bearer\b/, `${what}: WWW-Authenticate`);
}

// Catalogue E2E-68 (RAA POC R2, R3): `raa-gateway` admits only its bearer tokens, binds each session to the token that
// opened it, and a revoked token ends its live session. In front of the real wrapper, daemon and managed browser:
// - `/healthz` answers without a token; `POST /mcp` with no token, an unknown token, a token of the right shape that was
//   never issued, or Basic credentials is 401 with `WWW-Authenticate: Bearer`, and nothing is spawned;
// - R3: a second token naming the first token's session ID gets 404 (POST and DELETE), and the first session is untouched;
// - R2: `raa-gateway token revoke` while the session is live: the token's next request is 401, and the session ends with
//   everything under it (wrapper, Playwright MCP server, principal session, browser; the daemon audits the lease's end);
//   the other token's session is unaffected. The gateway audits the refusals and `session_end` `token_revoked`, and never
//   writes a token.
// Port-only: Playwright MCP needs a CDP endpoint, which a pipe-mode profile refuses (ADR 0014 §4.3; the refusal is E2E-53).
scenario({ id: 'E2E-68', title: 'raa-gateway: bearer tokens, token-bound sessions, revocation ends the live session', ci: true, timeoutMs: 180000 }, async ctx => {
  const stack = await ctx.stack({ rps: { a: { host: 'rp-a.test' } }, profiles });
  const gw = await stack.gateway({ tokens: [{ id: 'agent1', profile: 'remote' }, { id: 'agent2', profile: 'remote' }] });
  assert.deepEqual(gw.list().map(t => [t.id, t.profile]), [['agent1', 'remote'], ['agent2', 'remote']]);
  const tokenFile = fs.readFileSync(gw.tokensPath, 'utf8');
  assert.ok(Object.values(gw.tokens).every(t => !tokenFile.includes(t)), 'the token file holds digests, never a token');

  // ---- R2: no valid token, no session.
  assert.deepEqual(await gw.healthz(), { status: 200, text: 'ok\n' });
  const anon = gw.client(null);
  assertUnauthorized(await anon.raw('POST', { body: INITIALIZE }), 'no token');
  assertUnauthorized(await gw.client('not-a-token').raw('POST', { body: INITIALIZE }), 'garbage token');
  const forged = crypto.randomBytes(32).toString('base64url');
  assertUnauthorized(await gw.client(forged).raw('POST', { body: INITIALIZE }), 'a well-formed token that was never issued');
  assertUnauthorized(await anon.raw('POST', { body: INITIALIZE, headers: { authorization: `Basic ${Buffer.from(`agent1:${gw.tokens.agent1}`).toString('base64')}` } }), 'Basic credentials');
  assertUnauthorized(await anon.raw('DELETE', { headers: { 'mcp-session-id': 'x'.repeat(43) } }), 'DELETE with no token');
  assert.deepEqual(gw.wrappers(), [], 'no wrapper was spawned for an unauthenticated request');
  let audit = gw.audit();
  assert.equal(audit.filter(e => e.event === 'auth_failure' && e.outcome === 'unauthorized' && e.token_id === null).length, 5, JSON.stringify(audit));
  assert.deepEqual(audit.filter(e => e.event !== 'auth_failure'), [], 'nothing but the refusals was audited');

  // ---- agent1's session, with a browser.
  const one = gw.client(gw.tokens.agent1);
  await one.initialize();
  const nav = await one.callTool('browser_navigate', { url: `${stack.rp.a.origin}/sw` }, 120000);
  assert.ok(!nav.isError, `browser_navigate: ${toolText(nav).slice(0, 600)}`);
  const get = await one.raw('GET');
  assert.equal(get.status, 405, `GET /mcp: no server-initiated stream (${get.status})`);
  const fp = await footprint(stack, gw, 'remote');
  assert.ok(fp.wrappers.length === 1 && fp.brokers.length === 1 && fp.browsers.length >= 1 && fp.sessions.length === 1 && fp.leases.length === 1,
    `agent1's session runs a wrapper, a principal session and a browser: ${JSON.stringify(fp)}`);

  // ---- R3: agent2 cannot use agent1's session.
  const two = gw.client(gw.tokens.agent2);
  await two.initialize();
  assert.notEqual(two.sessionId, one.sessionId);
  const hijack = gw.client(gw.tokens.agent2);
  hijack.sessionId = one.sessionId;
  await assert.rejects(hijack.listTools(), rejectsWith(404, 'agent2 POST on agent1\'s session'));
  await assert.rejects(hijack.callTool('browser_snapshot', {}), rejectsWith(404, 'agent2 tools/call on agent1\'s session'));
  assert.equal((await hijack.raw('DELETE')).status, 404, 'agent2 DELETE of agent1\'s session');
  const noToken = gw.client(null);
  noToken.sessionId = one.sessionId;
  assertUnauthorized(await noToken.raw('POST', { body: TOOLS_LIST }), 'agent1\'s session ID without a token');
  assert.equal((await gw.client(gw.tokens.agent1).raw('POST', { body: TOOLS_LIST })).status, 400, 'a request with no session ID that is not initialize');
  // agent1's session is untouched: same wrapper, still answering.
  assert.deepEqual(gw.wrappers().filter(pid => fp.wrappers.includes(pid)), fp.wrappers, 'agent1\'s wrapper still runs');
  const snap = await one.callTool('browser_snapshot', {});
  assert.ok(!snap.isError, `agent1's session still works: ${toolText(snap).slice(0, 400)}`);

  // ---- R2: revoke agent1 while its session is live.
  gw.revoke('agent1');
  assert.deepEqual(gw.list().map(t => t.id), ['agent2'], 'the token file lists agent2 only');
  await assert.rejects(one.listTools(), e => {
    rejectsWith(401, 'agent1 after revocation')(e);
    assert.match(String(e.headers.get('www-authenticate')), /^Bearer\b/);
    return true;
  });
  await assertEnded(stack, fp, 'revocation');
  assertUnauthorized(await gw.client(gw.tokens.agent1).raw('POST', { body: INITIALIZE }), 'a new session for the revoked token');
  // agent2's session goes on.
  assert.ok((await two.listTools()).some(t => t.name === 'browser_navigate'), 'agent2 is unaffected');
  assert.equal(await two.close(), 204);

  audit = gw.audit();
  const ends = audit.filter(e => e.event === 'session_end').map(e => [e.token_id, e.session_id, e.outcome]);
  assert.deepEqual(ends, [['agent1', one.sessionId, 'token_revoked'], ['agent2', two.sessionId, 'deleted']], JSON.stringify(audit));
  assert.deepEqual(audit.filter(e => e.event === 'session_start').map(e => e.token_id), ['agent1', 'agent2']);
  assert.ok(audit.filter(e => e.event === 'auth_failure').length >= 8, 'every 401 was audited');
  const text = gw.auditText();
  for (const [id, token] of Object.entries(gw.tokens)) assert.ok(!text.includes(token), `token ${id} is not in the gateway audit`);
});
