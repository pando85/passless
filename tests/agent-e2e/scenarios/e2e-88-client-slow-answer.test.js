'use strict';
const { execFile } = require('node:child_process');

const { scenario, assert } = require('../lib/scenario');
const { bwrapPath } = require('../lib/browser');

// Well over the 100 ms after which the daemon sends CTAPHID keepalives for a request that waits.
const ANSWER_MS = 600;

/**
 * Run `passless client --output json <args>` against this daemon's own hidraw node. The client takes any FIDO device it
 * can open, so it runs under bwrap with a private /dev that holds only that node.
 */
function client(stack, ...args) {
  const { bin, cliEnv, hidraw, hidrawError } = stack.daemon;
  assert.ok(hidraw, `cannot identify this daemon's hidraw node: ${hidrawError}`);
  const sandbox = ['--dev-bind', '/', '/', '--dev', '/dev', '--dev-bind', hidraw, hidraw, '--die-with-parent'];
  return new Promise(resolve => {
    execFile(bwrapPath(), [...sandbox, bin, 'client', '--output', 'json', ...args], { env: cliEnv, timeout: 30000 },
      (error, stdout, stderr) => resolve({ code: error ? (error.code ?? error.signal) : 0, stdout, stderr }));
  });
}

// `passless client` waits for a person who takes a moment to answer the verification prompt (issue #753): the keepalives
// the daemon sends meanwhile are not the answer to the request.
// Port-only (axis-independent): no managed browser takes part.
scenario({ id: 'E2E-88', humanDevice: true, title: 'client commands wait for a verification prompt that is answered late', ci: true }, async ctx => {
  const stack = await ctx.stack({
    rps: { a: { host: 'rp-a.test' } },
    profiles: { agent: { rules: [{ rp: 'rp-a.test', authenticate: 'allow' }] } },
    notify: { script: [`invoke=approve:${ANSWER_MS}`] },
    daemonEnv: { PASSLESS_E2E_AUTO_ACCEPT_UV: undefined }, // the daemon asks, the notification double answers
  });
  await stack.seedHuman(stack.rp.a, 'alice');

  /** Run a client command that asks exactly once and succeeds; returns its JSON output. */
  const answered = async (...args) => {
    const before = stack.notify.notifications().length;
    const r = await client(stack, ...args);
    assert.equal(r.code, 0, `client ${args[0]} failed (${r.code}): ${r.stderr}${r.stdout}`);
    const prompts = stack.notify.notifications().slice(before);
    assert.deepEqual(prompts.map(n => n.summary), ['🔒 User Verification Required'], `client ${args[0]}: ${JSON.stringify(prompts)}`);
    return JSON.parse(r.stdout);
  };
  const accounts = list => list.relying_parties.flatMap(rp => rp.credentials.map(c => `${c.user_name}@${rp.id}`));

  const listed = await answered('list');
  assert.deepEqual(accounts(listed), ['alice@rp-a.test']);

  await answered('rename', listed.relying_parties[0].credentials[0].credential_id, '--user-name', 'alice2');
  assert.deepEqual(accounts(await answered('list')), ['alice2@rp-a.test']);
});
