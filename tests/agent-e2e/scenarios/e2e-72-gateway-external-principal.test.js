'use strict';
const { scenario, assert } = require('../lib/scenario');
const { auditEvents, policyEvents, waitFor } = require('../lib/helpers');
const { toolText } = require('../lib/adapters');
const { snapshotRef, snapshotStatus, footprint, assertEnded } = require('../lib/gateway');

const profiles = { remote: { mode: 'same-user', rules: [{ rp: 'rp-a.test', authenticate: 'allow', register: 'allow' }] } };
const TOKENS = ['agent1', 'agent2'];
const label = id => `token:${id}`;

/** Poll the page's status line through `browser_snapshot` until it leaves "Working"; returns it. */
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

/** An initialized gateway session of `token` with a `call(name, args)` that fails on a tool error and `el()` for snapshot refs. */
async function session(gw, token) {
  const client = gw.client(gw.tokens[token]);
  await client.initialize();
  const clickProps = (await client.listTools()).find(t => t.name === 'browser_click').inputSchema?.properties || {};
  const refKey = 'target' in clickProps ? 'target' : 'ref';
  const call = async (name, args, timeoutMs) => {
    const res = await client.callTool(name, args, timeoutMs);
    assert.ok(!res.isError, `${token}: ${name}: ${toolText(res).slice(0, 800)}`);
    return toolText(res);
  };
  const el = (page, role, name) => ({ element: name, [refKey]: snapshotRef(page, role, name) });
  /** At `/login`: type alice and press `button`; returns the settled status line. */
  const passkey = async (origin, button, firstNav) => {
    await call('browser_navigate', { url: `${origin}/login` }, firstNav ? 120000 : 60000);
    const page = await call('browser_snapshot', {});
    await call('browser_type', { ...el(page, 'textbox', 'Username'), text: 'alice' });
    await call('browser_click', el(page, 'button', button));
    return settledStatus(client, `${token}: ${button}`);
  };
  return { client, passkey };
}

// Catalogue E2E-72 (RAA V1-A, V1-B): two tokens on one gateway, each followed from the gateway's audit through the daemon's.
// The gateway labels every wrapper it spawns with `PASSLESS_AGENT_EXTERNAL_PRINCIPAL=token:<id>`, which the wrapper asserts
// on `LaunchPrincipal`. Tokens `agent1` and `agent2` each open a session, both live at once, each with its own browser
// (`browser_scope = "session"`): agent1 registers a passkey and signs in with it, agent2 signs in with it; both end with
// DELETE. Then:
//   - the gateway's audit has one session per token;
//   - while both run, `agent-admin principals list` and `show` name each session's label;
//   - the daemon's audit has one `principal.launch` and one `principal.exit` per session (same `principal_session_id_hash`),
//     each carrying its own token's label; the session's browser lease records carry it too, in order launch, lease,
//     signatures, exit;
//   - the reservations (`policy.allow`) and terminal records are attributed per token: agent1 register and authenticate,
//     agent2 authenticate;
//   - records that belong to no session (`daemon.start`) carry no label; every record has one schema version, at least 7.
scenario({ id: 'E2E-72', exposeModes: ['port', 'pipe'], relay: true, title: 'raa-gateway: each token is the external principal of every daemon audit record of its own session, launch to exit', ci: true, timeoutMs: 240000 }, async ctx => {
  const stack = await ctx.stack({ rps: { a: { host: 'rp-a.test' } }, profiles, browserScope: 'session' });
  const rp = stack.rp.a;
  const gw = await stack.gateway({ tokens: TOKENS.map(id => ({ id, profile: 'remote' })) });
  const s1 = await session(gw, 'agent1');
  const s2 = await session(gw, 'agent2');

  // ---- agent1 registers and signs in, agent2 signs in: three signatures, two sessions live at once.
  assert.equal(await s1.passkey(rp.origin, 'Create passkey', true), 'Passkey created for alice');
  assert.equal(await s1.passkey(rp.origin, 'Sign in with passkey'), 'Signed in as alice');
  assert.equal(await s2.passkey(rp.origin, 'Sign in with passkey', true), 'Signed in as alice');
  assert.equal(rp.authentications.length, 2);
  assert.ok(rp.authentications.every(a => a.ok), `RP verification failed: ${JSON.stringify(rp.authentications)}`);

  // ---- the administrative view names the label of each live session.
  const fp = await footprint(stack, gw, 'remote');
  assert.equal(fp.sessions.length, 2, `two principal sessions: ${JSON.stringify(fp.sessions)}`);
  assert.equal(fp.leases.length, 2, `a browser lease per session: ${JSON.stringify(fp.leases)}`);
  const list = await stack.daemon.adminJson('principals', 'list', '--profile', 'remote');
  assert.deepEqual(list.sessions.map(s => s.external_principal).sort(), TOKENS.map(label), JSON.stringify(list));
  for (const s of list.sessions) {
    const show = await stack.daemon.adminJson('principals', 'show', s.session_id);
    assert.equal(show.external_principal, s.external_principal, JSON.stringify(show));
  }

  // ---- DELETE ends both sessions; their exits are audited.
  assert.equal(await s1.client.close(), 204, 'DELETE /mcp (agent1)');
  assert.equal(await s2.client.close(), 204, 'DELETE /mcp (agent2)');
  await assertEnded(stack, fp, 'DELETE');
  let audit = [];
  await waitFor('the daemon to audit both principal.exit', async () => {
    audit = auditEvents(await stack.daemon.audit());
    return audit.filter(e => e.kind === 'principal.exit').length >= 2;
  }, { timeoutMs: 30000, intervalMs: 500 });
  for (const id of fp.sessions) assert.ok(!JSON.stringify(audit).includes(id), 'a session ID itself is never recorded');

  // ---- the gateway's side: one session per token.
  const gwStarts = gw.audit().filter(e => e.event === 'session_start').map(e => [e.token_id, e.outcome]);
  assert.deepEqual(gwStarts.sort(), TOKENS.map(id => [id, 'ok']), JSON.stringify(gwStarts));

  // ---- the daemon's side, per token: launch, lease, signatures and exit of its own session, all carrying its label.
  const launches = audit.filter(e => e.kind === 'principal.launch');
  const exits = audit.filter(e => e.kind === 'principal.exit');
  assert.deepEqual(launches.map(e => e.external_principal).sort(), TOKENS.map(label), JSON.stringify(launches));
  assert.equal(exits.length, 2, `two principal.exit: ${JSON.stringify(exits)}`);
  const allows = policyEvents(audit, 'policy.allow').filter(e => e.profile_id === 'remote');
  const terminals = policyEvents(audit, 'operation.terminal');
  assert.equal(allows.length, 3, JSON.stringify(allows));
  const expectedActions = { agent1: ['authenticate', 'register'], agent2: ['authenticate'] };
  for (const id of TOKENS) {
    const want = label(id);
    const launch = launches.find(e => e.external_principal === want);
    assert.equal(launch.profile_id, 'remote');
    assert.match(launch.principal_session_id_hash, /^[0-9a-f]{16,}$/, JSON.stringify(launch));
    const hash = launch.principal_session_id_hash;
    const exit = exits.find(e => e.principal_session_id_hash === hash);
    assert.ok(exit, `${id}: the exit names the launched session: ${JSON.stringify(exits)}`);
    assert.equal(exit.external_principal, want, JSON.stringify(exit));
    assert.ok(['exited', 'terminated', 'revoked', 'client_gone'].includes(exit.reason), `${id}: exit reason: ${JSON.stringify(exit)}`);
    const ofSession = audit.filter(e => e.principal_session_id_hash === hash);
    assert.ok(ofSession.every(e => e.external_principal === want), `${id}: ${JSON.stringify(ofSession)}`);

    // Its browser lease: launch, revoke and cleanup, all labelled, after the session's launch and before its exit.
    const leaseLaunch = audit.find(e => e.kind === 'browser_lease.launch' && fp.leases.includes(e.lease_id) && e.external_principal === want);
    assert.ok(leaseLaunch, `${id}: a browser lease of its own: ${JSON.stringify(audit.filter(e => e.kind === 'browser_lease.launch'))}`);
    for (const kind of ['browser_lease.launch', 'browser_lease.revoke', 'browser_lease.cleanup']) {
      const records = audit.filter(e => e.kind === kind && e.lease_id === leaseLaunch.lease_id);
      assert.equal(records.length, 1, `${id}: one ${kind}: ${JSON.stringify(records)}`);
      assert.equal(records[0].external_principal, want, `${id}: ${kind}: ${JSON.stringify(records[0])}`);
    }

    // Its signatures: reservations and terminal records, attributed to it alone, between the lease and the exit.
    const mine = allows.filter(e => e.external_principal === want);
    assert.deepEqual(mine.map(e => e.action).sort(), expectedActions[id], `${id}: ${JSON.stringify(mine)}`);
    const myTerminals = terminals.filter(e => mine.some(a => a.request_id === e.request_id));
    assert.equal(myTerminals.length, mine.length, `${id}: ${JSON.stringify(myTerminals)}`);
    assert.ok(myTerminals.every(e => e.result === 'success' && e.external_principal === want), `${id}: ${JSON.stringify(myTerminals)}`);
    const at = e => audit.indexOf(e);
    for (const e of [...mine, ...myTerminals]) {
      assert.ok(at(leaseLaunch) < at(e) && at(e) < at(exit), `${id}: ${e.kind} ${e.action} lies between its lease and its exit`);
    }
    assert.ok(at(launch) < at(leaseLaunch), `${id}: launch before lease`);
  }

  // ---- labelled records carry one of the two labels; daemon records carry none; one schema version.
  const attributed = audit.filter(e => e.external_principal !== undefined);
  assert.ok(attributed.every(e => TOKENS.map(label).includes(e.external_principal)), JSON.stringify(attributed));
  const daemonRecords = audit.filter(e => /^daemon\./.test(e.kind));
  assert.ok(daemonRecords.length >= 1, 'daemon.start is audited');
  assert.ok(daemonRecords.every(e => !('external_principal' in e)), JSON.stringify(daemonRecords));
  const versions = [...new Set(audit.map(e => e.v))];
  assert.equal(versions.length, 1, `one schema version: ${versions}`);
  assert.ok(versions[0] >= 7, `schema version 7 or later: ${versions}`);
});

// E2E-72/unlabelled: the wrapper started directly over stdio (`passless agent mcp playwright`, as a local MCP client
// does), without `PASSLESS_AGENT_EXTERNAL_PRINCIPAL`: its session still gets principal.launch and principal.exit (the
// wrapper's sessions were missing them before schema 7), and no daemon record carries an external principal.
scenario({ id: 'E2E-72/unlabelled', title: 'agent mcp over stdio without an external principal: launch and exit are audited, no record is attributed', ci: true, timeoutMs: 180000 }, async ctx => {
  const stack = await ctx.stack({ rps: { a: { host: 'rp-a.test' } }, profiles });
  assert.ok(!('PASSLESS_AGENT_EXTERNAL_PRINCIPAL' in stack.daemon.cliEnv), 'the wrapper is given no external principal');
  const mcp = stack.adapter('playwright', { profile: 'remote' });
  await mcp.client.initialize();
  const nav = await mcp.client.callTool('browser_navigate', { url: `${stack.rp.a.origin}/sw` }, 120000);
  assert.ok(!nav.isError, `browser_navigate: ${toolText(nav).slice(0, 600)}`);
  const list = await stack.daemon.adminJson('principals', 'list', '--profile', 'remote');
  assert.ok(list.sessions.length === 1 && !('external_principal' in list.sessions[0]), JSON.stringify(list));
  const [sessionId] = list.sessions.map(s => s.session_id);

  // End the wrapper as its MCP client would: close its stdin.
  const child = mcp.client.child;
  const exited = child.exitCode !== null ? Promise.resolve() : new Promise(r => child.once('exit', r));
  child.stdin.end();
  await Promise.race([exited, new Promise((_, reject) => setTimeout(() => reject(new Error(`the wrapper did not exit on stdin EOF: ${mcp.client.stderr.slice(-600)}`)), 30000))]);
  let audit = [];
  await waitFor('the daemon to drop the session and audit principal.exit', async () => {
    const live = (await stack.daemon.adminJson('principals', 'list', '--profile', 'remote')).sessions;
    audit = auditEvents(await stack.daemon.audit());
    return live.length === 0 && audit.some(e => e.kind === 'principal.exit');
  }, { timeoutMs: 30000, intervalMs: 500 });
  const launches = audit.filter(e => e.kind === 'principal.launch');
  const exits = audit.filter(e => e.kind === 'principal.exit');
  assert.equal(launches.length, 1, JSON.stringify(launches));
  assert.equal(exits.length, 1, JSON.stringify(exits));
  assert.equal(launches[0].profile_id, 'remote');
  assert.equal(exits[0].principal_session_id_hash, launches[0].principal_session_id_hash);
  assert.ok(audit.indexOf(launches[0]) < audit.indexOf(exits[0]), 'launch before exit');
  assert.ok(!JSON.stringify(audit).includes(sessionId), 'the session ID itself is never recorded');
  assert.ok(audit.some(e => e.kind === 'browser_lease.launch'), 'the session launched a browser');
  assert.deepEqual(audit.filter(e => 'external_principal' in e), [], 'no record is attributed');
  const versions = [...new Set(audit.map(e => e.v))];
  assert.equal(versions.length, 1, `one schema version: ${versions}`);
  assert.ok(versions[0] >= 7, `schema version 7 or later: ${versions}`);
});
