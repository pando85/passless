'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const { scenario, assert } = require('../lib/scenario');
const { authenticate, assertVerifiedAssertion } = require('../lib/helpers');
const { DaemonStartError } = require('../lib/daemon');

// `PASSLESS_ENCRYPTION_KEY`: a profile's own `local` store is encrypted on disk, still signs in after a daemon restart, and
// the daemon refuses to start with another key instead of serving passkeys it cannot open.
// No process, the browser included, has the key in its environment.
const profiles = () => ({
  alice: { mode: 'same-user', ownStore: true, rules: [{ rp: 'rp-a.test', authenticate: 'allow', register: 'allow' }] },
});

scenario({ id: 'E2E-83', exposeModes: ['port'], title: 'encrypted local stores: ciphertext on disk, sign-in after a restart, another key is refused', ci: true, timeoutMs: 300000 }, async ctx => {
  const daemonEnv = { PASSLESS_ENCRYPTION_KEY: crypto.randomBytes(32).toString('base64') };
  const stack = await ctx.stack({
    rps: { a: { host: 'rp-a.test' } },
    profiles: profiles(),
    agentsOnly: true,
    notify: false,
    daemonEnv,
  });
  const rp = stack.rp.a;
  const open = async () => {
    const b = await stack.open('alice', `${rp.origin}/sw`);
    await b.page.waitForFunction(() => window.e2e);
    return b.page;
  };
  const registered = await (await open()).evaluate(() => window.e2e.register({ username: 'alice', userVerification: 'preferred', timeout: 20000 }));
  assert.equal(registered.ok, true, JSON.stringify(registered));

  const files = stack.daemon.profileStorePaths('alice');
  assert.equal(files.length, 1);
  const stored = fs.readFileSync(files[0]);
  assert.equal(stored.subarray(0, 5).toString(), 'PLENV');
  assert.ok(!stored.includes('alice'), 'the account name is not readable on disk');

  const key = daemonEnv.PASSLESS_ENCRYPTION_KEY;
  for (const pid of fs.readdirSync('/proc').filter(name => /^\d+$/.test(name))) {
    let environ = '';
    try { environ = fs.readFileSync(`/proc/${pid}/environ`, 'latin1'); } catch { continue; }
    assert.ok(!environ.includes(key), `process ${pid} has the key in its environment`);
  }

  await stack.restartDaemon(profiles());
  assertVerifiedAssertion(rp, await authenticate(await open(), {}), { username: 'alice' });

  daemonEnv.PASSLESS_ENCRYPTION_KEY = crypto.randomBytes(32).toString('base64');
  await assert.rejects(stack.restartDaemon(profiles()), error =>
    error instanceof DaemonStartError && /encrypted with a key that is not configured/.test(error.message));
});
