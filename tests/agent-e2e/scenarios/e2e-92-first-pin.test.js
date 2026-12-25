'use strict';
const { execFile } = require('node:child_process');

const { scenario, assert } = require('../lib/scenario');
const { bwrapPath, connect, launchPlain } = require('../lib/browser');
const { waitForHidrawAccess } = require('../lib/daemon');

const QUESTION = '🔑 Set a PIN for your passkeys?';
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

/** `passless client --output json <args>` with a private /dev that holds only this daemon's hidraw node (see E2E-88). */
function client(stack, args, { killAfter } = {}) {
  const { bin, cliEnv, hidraw } = stack.daemon;
  const sandbox = ['--dev-bind', '/', '/', '--dev', '/dev', '--dev-bind', hidraw, hidraw, '--die-with-parent'];
  const started = Date.now();
  return new Promise(resolve => {
    const child = execFile(bwrapPath(), [...sandbox, bin, 'client', '--output', 'json', ...args], { env: cliEnv, timeout: 40000 },
      (error, stdout, stderr) => resolve({ code: error ? (error.code ?? error.signal) : 0, text: stdout + stderr, ms: Date.now() - started }));
    if (killAfter) setTimeout(() => child.kill('SIGKILL'), killAfter);
  });
}

async function stackWith(ctx, script, env = {}) {
  const stack = await ctx.stack({
    rps: { a: { host: 'rp-a.test' } },
    profiles: { agent: { rules: [{ rp: 'rp-a.test', authenticate: 'deny' }] } }, // agents take no part
    notify: { script },
    daemonEnv: { PASSLESS_E2E_AUTO_ACCEPT_UV: undefined, ...env }, // the daemon asks, the notification double answers
  });
  assert.ok(stack.daemon.hidraw, `cannot identify this daemon's hidraw node: ${stack.daemon.hidrawError}`);
  await waitForHidrawAccess(stack.daemon.hidraw);
  return stack;
}
const asked = stack => stack.notify.notifications().map(n => n.summary);
const pinIsSet = async stack => {
  const info = await client(stack, ['info']);
  assert.equal(info.code, 0, info.text);
  const found = /"?client_?pin"?\s*:\s*(true|false)/i.exec(info.text);
  assert.ok(found, `no clientPin in ${info.text}`);
  return found[1] === 'true';
};

// Port-only (axis-independent): no managed browser takes part.
scenario({ id: 'E2E-92/client', humanDevice: true, ci: true, title: '`client pin set` asks on the desktop before the first PIN' }, async ctx => {
  const stack = await stackWith(ctx, ['invoke=deny:600', 'close:600', 'close:5000', 'invoke=approve:600']);
  for (const answer of ['denied', 'closed']) {
    const r = await client(stack, ['pin', 'set', '1234']);
    assert.notEqual(r.code, 0, `${answer}: ${r.text}`);
    assert.match(r.text, /refused, closed or not answered/);
    assert.equal(await pinIsSet(stack), false, answer);
  }
  // The client goes away while the question is open: nothing is set, and the next request is served.
  await client(stack, ['pin', 'set', '1234'], { killAfter: 1500 });
  assert.equal(await pinIsSet(stack), false, 'after the client was killed');

  const set = await client(stack, ['pin', 'set', '1234']);
  assert.equal(set.code, 0, set.text);
  assert.ok(set.ms >= 600, `answered after ${set.ms} ms`);
  assert.equal(await pinIsSet(stack), true);
  const before = asked(stack).length;
  const changed = await client(stack, ['pin', 'change', '1234', '5678']);
  assert.equal(changed.code, 0, changed.text);
  assert.equal(asked(stack).length, before, 'a change needs the old PIN and no click');
  assert.deepEqual(asked(stack), Array(4).fill(QUESTION));
});

scenario({ id: 'E2E-92/headless', humanDevice: true, ci: true, title: 'without notifications no PIN is set, unless Passless answers itself' }, async ctx => {
  const stack = await stackWith(ctx, ['ignore']);
  await stack.notify.stop();
  const r = await client(stack, ['pin', 'set', '1234']);
  assert.notEqual(r.code, 0, r.text);
  assert.match(r.text, /cannot show a notification/);
  assert.equal(await pinIsSet(stack), false);
});

scenario({ id: 'E2E-92/automatic', humanDevice: true, ci: true, title: 'in automatic mode the first PIN is set without a question' }, async ctx => {
  const stack = await stackWith(ctx, ['ignore'], { PASSLESS_INTERACTION_MODE: 'automatic' });
  const r = await client(stack, ['pin', 'set', '1234']);
  assert.equal(r.code, 0, r.text);
  assert.deepEqual(asked(stack), []);
});

/** Chromium's own "Create a PIN" dialog, up to the page it ends on. */
async function createPin(page, pin, { cancelWhen } = {}) {
  await page.goto('chrome://settings/securityKeys');
  await page.locator('#setPINButton').click();
  const dialog = page.locator('settings-security-keys-set-pin-dialog');
  await dialog.locator('#newPIN').waitFor({ timeout: 30000 });
  await dialog.locator('#newPIN').locator('input').fill(pin);
  await dialog.locator('#confirmPIN').locator('input').fill(pin);
  await dialog.locator('#pinSubmit').click();
  if (cancelWhen) {
    await cancelWhen();
    await dialog.locator('#closeButton').click();
    return 'cancelled';
  }
  for (let i = 0; i < 300; i++) {
    const shown = await dialog.evaluate(d => d.shown_ ?? d.shadowRoot.querySelector('cr-page-selector')?.selected).catch(() => null);
    if (shown === 'success' || shown === 'error') {
      return `${shown}: ${(await dialog.locator(`cr-page-selector > #${shown}`).innerText()).trim()}`;
    }
    await sleep(100);
  }
  return 'hangs';
}

scenario({ id: 'E2E-92/chromium', humanDevice: true, ci: true, title: "Chromium's own dialog waits for the answer before the first PIN" }, async ctx => {
  const stack = await stackWith(ctx, ['invoke=approve:600', 'invoke=deny:3000', 'invoke=approve:600', 'close:4000', 'invoke=approve:600', 'invoke=approve:3000']);
  const plain = await launchPlain(stack.env, ctx.variant, [], { hidraw: stack.daemon.hidraw });
  try {
    const { browser, context } = await connect(plain.cdpUrl);
    const page = context.pages()[0] || await context.newPage();
    const questions = () => asked(stack).filter(s => s === QUESTION).length;

    const denied = await createPin(page, '1234');
    assert.match(denied, /^error: .*39/); // CTAP2_ERR_OPERATION_DENIED
    assert.equal(await pinIsSet(stack), false);

    await createPin(page, '1234', { cancelWhen: async () => { while (questions() < 2) await sleep(50); } });
    await sleep(5000);
    assert.equal(await pinIsSet(stack), false, 'after the dialog was closed');

    const set = await createPin(page, '1234');
    assert.match(set, /^success/);
    assert.equal(questions(), 3);
    assert.equal(await pinIsSet(stack), true);
    await browser.close().catch(() => {});
  } finally { plain.kill(); }
});
