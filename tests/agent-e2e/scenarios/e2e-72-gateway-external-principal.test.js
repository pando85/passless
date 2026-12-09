'use strict';
const { scenario, assert } = require('../lib/scenario');
const { auditEvents, policyEvents, waitFor } = require('../lib/helpers');
const { toolText } = require('../lib/adapters');
const { snapshotRef, snapshotStatus, footprint, assertEnded } = require('../lib/gateway');

const profiles = { remote: { mode: 'same-user', rules: [{ rp: 'rp-a.test', authenticate: 'allow', register: 'allow' }] } };
const LABEL = 'token:agent1';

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

// Catalogue E2E-72 (RAA V1-A, V1-B): one token followed from the gateway's audit through the daemon's. The gateway runs
// with `PASSLESS_AGENT_EXTERNAL_PRINCIPAL=token:agent1`, which its wrapper inherits and asserts on `LaunchPrincipal`. Through
// the gateway the agent registers a passkey and signs in with it, then ends the session with DELETE. Then:
//   - the gateway's audit has one session for token `agent1`;
//   - while the session runs, `agent-admin principals list` and `show` name the label;
//   - the daemon's audit has one `principal.launch` and, after DELETE, one `principal.exit` for the session (same
//     `principal_session_id_hash`), each carrying `external_principal = token:agent1`;
//   - the browser lease records, the reservations (`policy.allow`) and terminal records of both signatures carry it too;
//   - records that belong to no session (`daemon.start`) do not; every record is schema version 7.
// Port-only: Playwright MCP needs a CDP endpoint, which a pipe-mode profile refuses (ADR 0014 §4.3; the refusal is E2E-53).
scenario({ id: 'E2E-72', title: 'raa-gateway: the token is the external principal of every daemon audit record of its session, launch to exit', ci: true, timeoutMs: 240000 }, async ctx => {
  const stack = await ctx.stack({ rps: { a: { host: 'rp-a.test' } }, profiles });
  const rp = stack.rp.a;
  const gw = await stack.gateway({ tokens: [{ id: 'agent1', profile: 'remote' }], externalPrincipal: LABEL });
  const client = gw.client(gw.tokens.agent1);
  const call = async (name, args, timeoutMs) => {
    const res = await client.callTool(name, args, timeoutMs);
    assert.ok(!res.isError, `${name}: ${toolText(res).slice(0, 800)}`);
    return toolText(res);
  };

  await client.initialize();
  const listed = await client.listTools();
  const clickProps = listed.find(t => t.name === 'browser_click').inputSchema?.properties || {};
  const refKey = 'target' in clickProps ? 'target' : 'ref';
  const el = (page, role, name) => ({ element: name, [refKey]: snapshotRef(page, role, name) });

  // ---- register, then sign in: two signatures by the token's session.
  await call('browser_navigate', { url: `${rp.origin}/login` }, 120000);
  let page = await call('browser_snapshot', {});
  await call('browser_type', { ...el(page, 'textbox', 'Username'), text: 'alice' });
  await call('browser_click', el(page, 'button', 'Create passkey'));
  assert.equal(await settledStatus(client, 'registration'), 'Passkey created for alice');
  await call('browser_navigate', { url: `${rp.origin}/login` }, 60000);
  page = await call('browser_snapshot', {});
  await call('browser_type', { ...el(page, 'textbox', 'Username'), text: 'alice' });
  await call('browser_click', el(page, 'button', 'Sign in with passkey'));
  assert.equal(await settledStatus(client, 'sign-in'), 'Signed in as alice');
  assert.equal(rp.authentications.length, 1);
  assert.equal(rp.authentications[0].ok, true, `RP verification failed: ${rp.authentications[0].error}`);

  // ---- the administrative view names the label of the live session.
  const fp = await footprint(stack, gw, 'remote');
  assert.equal(fp.sessions.length, 1, `one principal session: ${JSON.stringify(fp.sessions)}`);
  const list = await stack.daemon.adminJson('principals', 'list', '--profile', 'remote');
  assert.deepEqual(list.sessions.map(s => s.external_principal), [LABEL], JSON.stringify(list));
  const show = await stack.daemon.adminJson('principals', 'show', fp.sessions[0]);
  assert.equal(show.external_principal, LABEL, JSON.stringify(show));

  // ---- DELETE ends the session; its exit is audited.
  assert.equal(await client.close(), 204, 'DELETE /mcp');
  await assertEnded(stack, fp, 'DELETE');
  let audit = [];
  await waitFor('the daemon to audit principal.exit', async () => {
    audit = auditEvents(await stack.daemon.audit());
    return audit.some(e => e.kind === 'principal.exit');
  }, { timeoutMs: 30000, intervalMs: 500 });

  // ---- the gateway's side: one session, for token agent1.
  const gwAudit = gw.audit();
  assert.deepEqual(gwAudit.filter(e => e.event === 'session_start').map(e => [e.token_id, e.outcome]), [['agent1', 'ok']]);

  // ---- the daemon's side: launch and exit of that one session, both attributed.
  const launches = audit.filter(e => e.kind === 'principal.launch');
  const exits = audit.filter(e => e.kind === 'principal.exit');
  assert.equal(launches.length, 1, `one principal.launch: ${JSON.stringify(launches)}`);
  assert.equal(exits.length, 1, `one principal.exit: ${JSON.stringify(exits)}`);
  const [launch] = launches;
  const [exit] = exits;
  assert.equal(launch.external_principal, LABEL, JSON.stringify(launch));
  assert.equal(launch.profile_id, 'remote');
  assert.match(launch.principal_session_id_hash, /^[0-9a-f]{16,}$/, JSON.stringify(launch));
  assert.ok(!JSON.stringify(audit).includes(fp.sessions[0]), 'the session ID itself is never recorded');
  assert.equal(exit.external_principal, LABEL, JSON.stringify(exit));
  assert.equal(exit.principal_session_id_hash, launch.principal_session_id_hash, 'the exit names the launched session');
  assert.ok(['exited', 'terminated', 'revoked', 'client_gone'].includes(exit.reason), `exit reason: ${JSON.stringify(exit)}`);
  assert.ok(audit.indexOf(launch) < audit.indexOf(exit), 'launch before exit');

  // ---- the browser lease, both reservations and both terminal records carry the label.
  const leaseKinds = ['browser_lease.launch', 'browser_lease.revoke', 'browser_lease.cleanup'];
  for (const kind of leaseKinds) {
    const records = audit.filter(e => e.kind === kind && fp.leases.includes(e.lease_id));
    assert.equal(records.length, 1, `one ${kind}: ${JSON.stringify(records)}`);
    assert.equal(records[0].external_principal, LABEL, `${kind}: ${JSON.stringify(records[0])}`);
  }
  const allows = policyEvents(audit, 'policy.allow').filter(e => e.profile_id === 'remote');
  assert.deepEqual(allows.map(e => e.action).sort(), ['authenticate', 'register'], JSON.stringify(allows));
  const terminals = policyEvents(audit, 'operation.terminal').filter(e => allows.some(a => a.request_id === e.request_id));
  assert.equal(terminals.length, 2, JSON.stringify(terminals));
  for (const e of [...allows, ...terminals]) {
    assert.equal(e.external_principal, LABEL, `${e.kind} ${e.action}: ${JSON.stringify(e)}`);
  }
  assert.ok(terminals.every(e => e.result === 'success'), JSON.stringify(terminals));
  const between = audit.slice(audit.indexOf(launch), audit.indexOf(exit) + 1);
  for (const e of [...allows, ...terminals]) assert.ok(between.includes(e), `${e.kind} lies between launch and exit`);

  // ---- every record of the session carries it; daemon records do not; one schema version.
  const attributed = audit.filter(e => e.external_principal !== undefined);
  assert.ok(attributed.every(e => e.external_principal === LABEL), JSON.stringify(attributed.filter(e => e.external_principal !== LABEL)));
  const sessionHash = launch.principal_session_id_hash;
  const ofSession = audit.filter(e => e.principal_session_id_hash === sessionHash);
  assert.ok(ofSession.every(e => e.external_principal === LABEL), JSON.stringify(ofSession));
  const daemonRecords = audit.filter(e => /^daemon\./.test(e.kind));
  assert.ok(daemonRecords.length >= 1, 'daemon.start is audited');
  assert.ok(daemonRecords.every(e => !('external_principal' in e)), JSON.stringify(daemonRecords));
  const versions = [...new Set(audit.map(e => e.v))];
  assert.deepEqual(versions, [7], `one schema version: ${versions}`);
});

// E2E-72/unlabelled: without the variable, the same gateway session still gets principal.launch and principal.exit (the
// wrapper's sessions were missing them before schema 7), and no daemon record carries an external principal.
scenario({ id: 'E2E-72/unlabelled', title: 'raa-gateway without an external principal: launch and exit are audited, no record is attributed', ci: true, timeoutMs: 180000 }, async ctx => {
  const stack = await ctx.stack({ rps: { a: { host: 'rp-a.test' } }, profiles });
  const gw = await stack.gateway({ tokens: [{ id: 'agent1', profile: 'remote' }] });
  const client = gw.client(gw.tokens.agent1);
  await client.initialize();
  const nav = await client.callTool('browser_navigate', { url: `${stack.rp.a.origin}/sw` }, 120000);
  assert.ok(!nav.isError, `browser_navigate: ${toolText(nav).slice(0, 600)}`);
  const fp = await footprint(stack, gw, 'remote');
  const list = await stack.daemon.adminJson('principals', 'list', '--profile', 'remote');
  assert.ok(list.sessions.length === 1 && !('external_principal' in list.sessions[0]), JSON.stringify(list));

  assert.equal(await client.close(), 204, 'DELETE /mcp');
  await assertEnded(stack, fp, 'DELETE');
  let audit = [];
  await waitFor('the daemon to audit principal.exit', async () => {
    audit = auditEvents(await stack.daemon.audit());
    return audit.some(e => e.kind === 'principal.exit');
  }, { timeoutMs: 30000, intervalMs: 500 });
  const launches = audit.filter(e => e.kind === 'principal.launch');
  const exits = audit.filter(e => e.kind === 'principal.exit');
  assert.equal(launches.length, 1, JSON.stringify(launches));
  assert.equal(exits.length, 1, JSON.stringify(exits));
  assert.equal(exits[0].principal_session_id_hash, launches[0].principal_session_id_hash);
  assert.deepEqual(audit.filter(e => 'external_principal' in e), [], 'no record is attributed');
});
