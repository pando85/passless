'use strict';
const { scenario, assert } = require('../lib/scenario');
const { authenticate, auditEvents, policyEvents, escalationEvents, denyReasons, assertVerifiedAssertion, assertInterceptionActive, assertNoNotification } = require('../lib/helpers');
const { requestAccess } = require('../lib/agent-session');
const { DaemonStartError } = require('../lib/daemon');

// ADR 0015 (RAA proof of concept, W1): `passless --agents-only` runs the agent runtime without a UHID device or a human
// CTAP loop. `allow` and `deny` work as usual; a `request` rule fails closed: the ceremony and a pre-request are refused at
// once, without a prompt and without touching the session bus, and audited as `policy.deny` with reason `headless`.
//
//   rp-a   allow: register then a verified sign-in (the credential lands in the same-user store with no UHID device)
//   rp-b   deny: NotAllowedError, `action_not_allowed`
//   rp-c   request: sign-in and registration are NotAllowedError at once, `request-access` is `unavailable`; all three
//          are `headless`, no escalation record, and the notification double (scripted to approve) is never called
const PROFILES = {
  agent: {
    mode: 'same-user',
    extra: { pre_request_actions: ['authenticate'] },
    rules: [
      { rp: 'rp-a.test', authenticate: 'allow', register: 'allow' },
      { rp: 'rp-b.test', authenticate: 'deny', register: 'deny' },
      { rp: 'rp-c.test', authenticate: 'request', register: 'request' },
    ],
  },
};

scenario({ id: 'E2E-67', exposeModes: ['port', 'pipe'], title: 'agents-only daemon: no UHID device, allow and deny work, request is refused headless without a prompt', ci: true }, async ctx => {
  const stack = await ctx.stack({
    rps: { a: { host: 'rp-a.test' }, b: { host: 'rp-b.test' }, c: { host: 'rp-c.test' } },
    profiles: PROFILES,
    agentsOnly: true,
    // A prompt would be approved: a refusal therefore proves the daemon never asked.
    notify: { script: ['approve', 'approve', 'approve'] },
  });
  const { a: rpA, b: rpB, c: rpC } = stack.rp;

  // No human authenticator.
  assert.equal(stack.daemon.hidraw, null);
  assert.equal(stack.daemon.humanHidrawAppeared(), false, 'an agents-only daemon creates no UHID device');
  assert.match(stack.daemon.log(), /Agents-only mode: no UHID device is created/);
  assert.doesNotMatch(stack.daemon.log(), /Creating UHID device/);

  // ---- rp-a: allow
  const b = await stack.open('agent', `${rpA.origin}/sw`);
  assertInterceptionActive(b);
  await b.page.waitForFunction(() => window.e2e);
  const reg = await b.page.evaluate(() => window.e2e.register({ username: 'dave', userVerification: 'preferred', timeout: 20000 }));
  assert.equal(reg.ok, true, `registration failed: ${JSON.stringify(reg)}`);
  assert.equal(stack.daemon.humanStore().length, 1, 'the same-user credential is in the configured store');
  const auth = await authenticate(b.page, { username: 'dave' });
  assertVerifiedAssertion(rpA, auth, { username: 'dave' });
  assert.equal(auth.credentialId, reg.credentialId);

  // ---- rp-b: deny
  await b.page.goto(`${rpB.origin}/sw`);
  const denied = await authenticate(b.page, { username: 'dave' });
  assert.equal(denied.ok, false, JSON.stringify(denied));
  assert.equal(denied.name, 'NotAllowedError');
  assert.equal(rpB.authentications.length, 0);

  // ---- rp-c: request, refused headless
  await b.page.goto(`${rpC.origin}/sw`);
  await b.page.waitForFunction(() => window.e2e);
  const t0 = Date.now();
  const headlessAuth = await authenticate(b.page, { username: 'dave' });
  assert.equal(headlessAuth.ok, false, JSON.stringify(headlessAuth));
  assert.equal(headlessAuth.name, 'NotAllowedError');
  assert.ok(Date.now() - t0 < 8000, `a headless refusal is immediate (${Date.now() - t0} ms)`);
  const headlessReg = await b.page.evaluate(() => window.e2e.register({ username: 'erin', timeout: 20000 }));
  assert.equal(headlessReg.ok, false, JSON.stringify(headlessReg));
  assert.equal(headlessReg.name, 'NotAllowedError');
  assert.equal(rpC.authentications.length, 0);

  const pre = await requestAccess(stack, 'agent', 'rp-c.test', { wait: 5 });
  assert.equal(pre.code, 0, pre.stderr);
  assert.equal(pre.status.state, 'unavailable', JSON.stringify(pre.status));
  assert.match(pre.status.message, /agents-only/);

  assertNoNotification(stack);
  assert.equal(stack.daemon.humanStore().length, 1, 'nothing else was registered');

  const audit = await stack.daemon.audit();
  assert.deepEqual(denyReasons(audit, { rpId: 'rp-b.test' }), ['action_not_allowed']);
  assert.deepEqual(denyReasons(audit, { rpId: 'rp-c.test' }), ['headless', 'headless', 'headless'],
    'the sign-in, the registration and the pre-request');
  assert.deepEqual(policyEvents(audit, 'policy.deny').filter(e => e.rp_id === 'rp-c.test').map(e => e.action).sort(),
    ['authenticate', 'authenticate', 'register']);
  assert.equal(escalationEvents(audit).length, 0, 'no escalation was started');
  assert.equal(policyEvents(audit, 'policy.allow').filter(e => e.rp_id === 'rp-a.test').length, 2, 'register and authenticate allowed');
  const versions = [...new Set(auditEvents(audit).map(e => e.v))];
  assert.equal(versions.length, 1, `one schema version: ${versions}`);
  assert.ok(versions[0] >= 7, `schema version 7 or later: ${versions}`);
});

// Agents-only needs agent mode with at least one profile: without a profile the daemon refuses to start, naming the fix.
scenario({ id: 'E2E-67/refused', exposeModes: ['port'], title: 'agents-only without a profile refuses to start with an actionable error', ci: true }, async ctx => {
  let error = null;
  try {
    await ctx.stack({ rps: {}, profiles: {}, agentsOnly: true, notify: false });
  } catch (e) {
    error = e;
  }
  assert.ok(error instanceof DaemonStartError, `the daemon must refuse to start${error ? `: ${error.message}` : ''}`);
  assert.match(String(error.message), /agents_only/);
  assert.match(String(error.message), /\[agents\.profiles\.<name>\]/);
});
