'use strict';
const fs = require('node:fs');
const path = require('node:path');

const { scenario, assert } = require('../lib/scenario');
const { waitFor } = require('../lib/helpers');
const { toolText } = require('../lib/adapters');

// Two people behind one gateway and daemon, whose browsers may take 64 MiB each (`agents.browser_profile_mib`).
//
//   one site    alice's page at rp-a stores all it can: Chromium refuses it with QuotaExceededError at half of the limit
//   more sites  the same at three sites at once, two of them in frames, takes the profile over the limit: the daemon ends that browser and removes it
//   told        alice's agent reads why, and its next call gets a new browser
//   bob         his browser is the same process, on the same page, all the time
// Port-only: Playwright MCP needs a CDP endpoint, which a pipe-mode profile refuses.
const MIB = 1024 * 1024;
const person = () => ({ mode: 'same-user', rules: ['rp-a.test', 'rp-b.test', 'rp-c.test'].map(rp => ({ rp, authenticate: 'allow', register: 'deny' })) });

scenario({ id: 'E2E-91', title: 'a browser whose websites store too much is ended alone, and its agent is told why', ci: true, timeoutMs: 240000 }, async ctx => {
  const stack = await ctx.stack({
    rps: { a: { host: 'rp-a.test' }, b: { host: 'rp-b.test' }, c: { host: 'rp-c.test' } },
    profiles: { alice: person(), bob: person() },
    agentsOnly: true,
    notify: false,
    agents: { browser_profile_mib: 64 },
  });
  const { a, b, c } = stack.rp;
  const gw = await stack.gateway({ tokens: ['alice', 'bob'].map(id => ({ id, profile: id })) });
  const open = async id => {
    const client = gw.client(gw.tokens[id]);
    await client.initialize();
    return client;
  };
  const visit = (client, rp, query = '') => client.callTool('browser_navigate', { url: `${rp.origin}/store${query}` }, 120000);
  const snapshot = async client => toolText(await client.callTool('browser_snapshot', {}, 60000));

  const bob = await open('bob');
  assert.ok(!(await visit(bob, a)).isError);
  const pageOf = text => text.match(/Page ([0-9a-f-]{36})/)?.[1];
  const page = pageOf(await snapshot(bob));
  assert.ok(page);

  const alice = await open('alice');
  assert.ok(!(await visit(alice, a)).isError);
  const leases = async kind => (await stack.daemon.audit()).map(e => e.event || e).filter(e => e.kind === `browser_lease.${kind}`);
  const mine = (await leases('launch')).find(e => e.profile_id === 'alice').lease_id;
  const profileOf = lease => fs.readdirSync(path.join(stack.env.dirs.run, 'browser')).find(name => name.includes(lease));
  assert.ok(profileOf(mine), 'its profile is where the scenario looks');

  // ---- one site
  assert.ok(!(await visit(alice, a, '?store')).isError);
  let text;
  await waitFor('the site to be refused', async () => { text = await snapshot(alice); return /Stored \d+ bytes/.test(text); }, { timeoutMs: 30000 });
  const [, stored, end] = text.match(/Stored (\d+) bytes, (\w+)/);
  assert.equal(end, 'QuotaExceededError', text);
  assert.ok(Number(stored) > 0 && Number(stored) <= 32 * MIB, `one site stored ${stored / MIB} MiB`);
  assert.ok(!(await visit(alice, b)).isError, 'the browser goes on');
  assert.deepEqual(await leases('revoke'), []);

  // ---- more sites
  let told = toolText(await visit(alice, a, `?store#${b.origin},${c.origin}`));
  await waitFor('alice\'s browser to be ended', async () => (await leases('cleanup')).length > 0, { timeoutMs: 15000 });
  assert.deepEqual((await leases('revoke')).map(e => [e.lease_id, e.reason]), [[mine, 'profile_over_limit']]);
  assert.deepEqual(await leases('crash'), []);
  assert.equal(profileOf(mine), undefined, 'its profile is removed');

  // ---- told
  for (let i = 0; i < 3 && !/profile_over_limit/.test(told); i++) told = toolText(await visit(alice, a));
  assert.match(told, /managed browser unavailable \(profile_over_limit\): .*stored more than one browser may/s, told);
  assert.ok(!(await visit(alice, a)).isError, 'a new browser');
  assert.notEqual((await leases('launch')).filter(e => e.profile_id === 'alice').at(-1).lease_id, mine);

  // ---- bob
  assert.equal(pageOf(await snapshot(bob)), page, 'the same page, not loaded again');
  assert.equal((await leases('launch')).filter(e => e.profile_id === 'bob').length, 1);
});
