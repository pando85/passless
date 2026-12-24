'use strict';
const fs = require('node:fs');

const { scenario, assert } = require('../lib/scenario');
const { waitFor } = require('../lib/helpers');

const runs = pid => fs.existsSync(`/proc/${pid}`);

// Catalogue E2E-87: a browser that `agent-admin browser launch` started belongs to no session. Disabling its profile ends
// it like those of the sessions, with its sign bearer, and gives out no other one until the profile is enabled again.
scenario({ id: 'E2E-87', exposeModes: ['port', 'pipe'], title: 'disabling a profile ends a browser that the administrator launched, and no other is launched', ci: true }, async ctx => {
  const rules = [{ rp: 'rp-a.test', authenticate: 'allow', register: 'deny' }];
  const stack = await ctx.stack({
    rps: { a: { host: 'rp-a.test' } },
    profiles: { agent: { mode: 'same-user', rules }, other: { mode: 'same-user', rules } },
  });
  const launch = async profile => {
    const lease = await stack.daemon.adminJson('browser', 'launch', '--profile', profile);
    stack.env.trackPid(lease.pid);
    assert.equal(lease.interception, 'attached', JSON.stringify(lease));
    return lease;
  };
  const lease = await launch('agent');
  const other = await launch('other');

  await stack.daemon.adminJson('profile', 'disable', 'agent');
  await waitFor('the browser to end', () => !runs(lease.pid), { timeoutMs: 5000 });
  assert.ok(runs(other.pid), 'the browser of another profile goes on');

  const refused = await stack.daemon.admin('browser', 'launch', '--profile', 'agent');
  assert.notEqual(refused.code, 0, refused.stdout);
  assert.match(refused.stderr + refused.stdout, /profile 'agent' is disabled/);

  const kinds = (await stack.daemon.audit()).map(e => e.event || e).filter(e => e.lease_id === lease.lease_id).map(e => e.kind);
  assert.deepEqual(kinds, ['browser_lease.launch', 'browser_lease.revoke', 'browser_lease.cleanup'], kinds.join(', '));

  await stack.daemon.adminJson('profile', 'enable', 'agent');
  assert.notEqual((await launch('agent')).lease_id, lease.lease_id);
});
