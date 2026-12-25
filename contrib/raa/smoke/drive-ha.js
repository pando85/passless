'use strict';
// An agent at work while gateways stop, for the chart's test of several pods (charts/passless-raa/tests/e2e-ha.sh). It
// is alice of drive-oidc.js, whose environment it needs too.
//
//   node drive-ha.js register          creates her passkey, once
//   node drive-ha.js leave             opens a session, leaves it open, and prints who has it
//   node drive-ha.js work FILE         works through the Service until FILE exists: no call may fail
//   node drive-ha.js drain SECONDS IDLE ADDRESS ADDRESS
//                                      with the addresses of two gateways: waits until the one with her session
//                                      drains, works on through the other until the time is over, then signs in again
//   node drive-ha.js crash ADDRESS ADDRESS
//                                      the same, but the daemon of the draining gateway dies: prints "kill it now"
//
// `drain` and `crash` print the address of the gateway that has the session, for the script to stop it.

const fs = require('node:fs');

const { Agent } = require('./drive-oidc');

const started = Date.now();
const log = (...args) => console.log(`[${((Date.now() - started) / 1000).toFixed(1)} s]`, ...args);
function check(condition, message) {
  if (!condition) throw new Error(`check failed: ${message}`);
  log(`ok: ${message}`);
}
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const at = address => `http://${address}:8080/mcp`;

/** The gateway that has the session: its IPv4 address is at the start of the session ID. */
const owner = agent => [...Buffer.from(agent.session, 'base64url').subarray(0, 4)].join('.');

async function draining(address) {
  const res = await fetch(new URL('/readyz', at(address)), { signal: AbortSignal.timeout(2000) });
  return res.status === 503;
}

async function signIn(agent) {
  const result = await agent.press('Sign in with a passkey', agent.account);
  if (result !== `Signed in as ${agent.account}`) throw new Error(`${agent.name}'s sign-in on ${owner(agent)}: ${result}`);
}

/** One look at the page, which has to be as the last sign-in left it: the same browser. */
async function look(agent) {
  const page = await agent.call('browser_snapshot');
  if (!page.includes(`Signed in as ${agent.account}`)) throw new Error(`not signed in any more: ${page}`);
}

/** A tool call that is under way when the session is cut off. Resolves to its answer, and when that came. */
function hang(agent, seconds) {
  const message = { id: 'hang', method: 'tools/call', params: { name: 'browser_wait_for', arguments: { time: seconds } } };
  const answer = agent.request(message).then(
    reply => reply.error ? reply.error.message : (reply.result.isError ? 'isError: ' : '') + reply.result.content[0].text,
    err => String(err.message));
  return answer.then(text => ({ text, time: Date.now() }));
}

/** What a client does after a session was lost: the next call gets 404, then it starts a new one. */
async function startsAgain(agent, lost) {
  const status = await agent.call('browser_snapshot').then(() => 200, err => err.status);
  check(status === 404, `the next call gets 404 (${status})`);
  const next = new Agent('alice', agent.url);
  await next.open();
  check(owner(next) !== lost, `a new session is on ${owner(next)}`);
  await signIn(next);
  log('ok: alice signs in again there');
  await next.end();
}

/** A session on one of the gateways, `lost`, that is used through the `other`. */
async function sessionToLose(addresses) {
  const agent = new Agent('alice', at(addresses[0]));
  await agent.open();
  const lost = owner(agent);
  if (!addresses.includes(lost)) throw new Error(`${lost} is not one of ${addresses}`);
  const other = addresses.find(address => address !== lost);
  agent.url = at(other);
  await signIn(agent);
  return { agent, lost, other };
}

async function untilDraining(address) {
  while (!await draining(address)) await sleep(100);
  log(`${address} drains`);
  return Date.now();
}

const steps = {
  async register() {
    const agent = new Agent('alice');
    await agent.open();
    check(await agent.press('Create passkey', 'alice') === 'Passkey created as alice', 'alice creates a passkey');
    await agent.end();
  },

  async leave() {
    const agent = new Agent('alice');
    await agent.open();
    console.log(`owner ${owner(agent)}`);
  },

  async work(file) {
    const agent = new Agent('alice');
    await agent.open();
    await signIn(agent);
    log(`at work, session on ${owner(agent)}`);
    let calls = 0;
    for (; !fs.existsSync(file); calls += 1) {
      await look(agent);
      await sleep(100);
    }
    await signIn(agent);
    check(calls > 20, `${calls} calls and another sign-in in the same browser, none failed`);
    check((await agent.end()).ok, 'alice ends the session');
  },

  async drain(limit, idle, ...addresses) {
    const { agent, lost, other } = await sessionToLose(addresses);
    const paused = new Agent('alice', at(other));
    await paused.open();
    check(owner(paused) === lost, 'a second session of alice is on the same gateway, and then not used');
    const waiting = new Agent('alice', at(other));
    await waiting.open();
    check(owner(waiting) === lost, 'and a third one');
    console.log(`owner ${lost}`);
    const since = await untilDraining(lost);
    const passed = () => (Date.now() - since) / 1000;

    const next = new Agent('alice', at(lost));
    await next.open();
    check(owner(next) !== lost, `a new session at the draining gateway opens on ${owner(next)}`);
    await signIn(next);
    log('ok: with the same passkey, while the other sessions go on');
    await next.end();

    // `waiting` must not be idle for so long that the drain ends it.
    let calls = 0;
    while (passed() < limit - Math.min(idle / 2, 5)) {
      await look(agent);
      // Not one that the end of the drain could cut off.
      if (calls % 20 === 0 && passed() < limit - 20) await signIn(agent);
      if (calls % 5 === 0) await waiting.call('browser_snapshot');
      calls += 1;
      await sleep(400);
    }
    check(true, `${calls} calls through ${other} in ${passed().toFixed(0)} s, sign-ins among them, none failed`);
    const cut = await hang(waiting, limit);
    const seconds = (cut.time - since) / 1000;
    check(/isError.*result is unknown/.test(cut.text), `the call under way: ${cut.text}`);
    check(seconds > limit - 1 && seconds < limit + 20, `it was cut off after ${seconds.toFixed(1)} s, the limit is ${limit} s`);
    const status = await paused.call('browser_snapshot').then(() => 200, err => err.status);
    check(status === 404, 'the session that was not used has ended too');
    await startsAgain(agent, lost);
  },

  async crash(...addresses) {
    const { agent, lost } = await sessionToLose(addresses);
    console.log(`owner ${lost}`);
    await untilDraining(lost);
    await look(agent);
    log('ok: the session goes on');
    const call = hang(agent, 60);
    await sleep(1000);
    console.log('kill it now');
    const killed = Date.now();
    const cut = await call;
    const seconds = (cut.time - killed) / 1000;
    check(/result is unknown/.test(cut.text), `the call under way: ${cut.text}`);
    check(seconds < 25, `it was cut off ${seconds.toFixed(1)} s after that`);
    await startsAgain(agent, lost);
  },
};

/** Run the step that the command line names. */
function run(steps) {
  const [step, ...args] = process.argv.slice(2);
  steps[step](...args.map(arg => /^\d+$/.test(arg) ? Number(arg) : arg)).catch(err => {
    console.error(`[${((Date.now() - started) / 1000).toFixed(1)} s] FAIL: ${err.stack || err}`);
    process.exit(1);
  });
}

module.exports = { at, check, hang, log, look, owner, run, signIn, sleep };

if (require.main === module) run(steps);
