'use strict';
// Agents at work while things break, for charts/passless-raa/tests/ha-gate.sh. It needs the environment of drive-oidc.js.
// Each step is described there, beside the part of the gate that uses it. `/tmp/broken` and `/tmp/mended` in this pod
// say when the script has broken something and when it is whole again.
//
//   node drive-ha-gate.js STEP ARGUMENT...

const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');

const { Agent, INITIALIZE, send } = require('./drive-oidc');
const { syncToken } = require('./kanidm');
const { at, check, hang, log, look, owner, run, signIn, sleep } = require('./drive-ha');
const { Stateless } = require('./stateless');
// tests/agent-e2e/lib/sync.js, a user's own passless as the server sees it.
const { registerPasskey, sealPasskey, syncRequest } = require('./sync');

const { MCP_URL, RP_ORIGIN } = process.env;
/** Which of their two accounts at the website alice and bob use while the encryption key changes: see `second`. */
const ACCOUNTS = '/tmp/accounts.json';

/** For the script and the documentation: how long something took. More than `limit` seconds is a failure. */
function time(what, ms, limit) {
  console.log(`TIME ${what}: ${(ms / 1000).toFixed(1)} s`);
  if (ms > limit * 1000) throw new Error(`${what}: that took more than ${limit} s`);
}

/** Tries again until `test` is true, for `limit` seconds. */
async function until(what, limit, test) {
  for (const end = Date.now() + limit * 1000; !await test(); await sleep(500)) {
    if (Date.now() > end) throw new Error(`${what}: not within ${limit} s`);
  }
}

/** When the file appeared. */
async function appears(file) {
  while (!fs.existsSync(file)) await sleep(20);
  return Date.now();
}

/** What the website has seen, or its answer to `body`. */
function website(path = '/api/state', body = undefined) {
  return new Promise((resolve, reject) => {
    const method = body ? 'POST' : 'GET';
    https.request(`${RP_ORIGIN}${path}`, { method, rejectUnauthorized: false, headers: { 'content-type': 'application/json' } }, res => {
      let text = '';
      res.on('data', chunk => { text += chunk; });
      res.on('end', () => resolve(JSON.parse(text)));
    }).on('error', reject).end(body && JSON.stringify(body));
  });
}

/** The accounts from `second`: `{alice: {used, left}, bob: {used, left}}`. */
const accounts = () => (fs.existsSync(ACCOUNTS) ? JSON.parse(fs.readFileSync(ACCOUNTS, 'utf8')) : {});

/** The counter of a sign-in, also of one that the website refused because a later one overtook it. */
function counterOf(event) {
  return event.counter ?? Number(/counter value (\d+) was lower/.exec(event.error || '')?.[1]);
}

/** No signature counter may appear twice. Returns the user's sign-ins that the website accepted. */
async function countersOnce(username, since = 0) {
  const { users, authentications } = await website();
  const ids = users.find(user => user.name === username).credentials.map(credential => credential.id);
  const events = authentications.filter(event => ids.includes(event.credentialId) && event.ts >= since);
  const unexplained = events.filter(event => !Number.isInteger(counterOf(event)));
  check(unexplained.length === 0, `the website knows why it refused each sign-in ${JSON.stringify(unexplained)}`);
  for (const id of ids) {
    const counters = events.filter(event => event.credentialId === id).map(counterOf);
    check(new Set(counters).size === counters.length, `${counters.length} sign-ins of ${username}, no signature counter twice`);
  }
  return events.filter(event => event.ok);
}

/** One request on a connection of its own, as from a client that is new each time. Resolves to the status or the error. */
async function alone(agent, url, limit = 5000) {
  const token = await agent.token();
  const body = JSON.stringify({ jsonrpc: '2.0', id: 'alone', method: 'tools/call', params: { name: 'browser_snapshot', arguments: {} } });
  return new Promise(resolve => {
    const req = http.request(url, { method: 'POST', agent: false, timeout: limit, headers: {
      authorization: `Bearer ${token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream',
      'mcp-session-id': agent.session, 'content-length': Buffer.byteLength(body),
    } }, res => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
    req.on('timeout', () => req.destroy(new Error(`no answer in ${limit / 1000} s`)));
    req.on('error', err => resolve(err.message));
    req.end(body);
  });
}

/** Requests through the Service, each on a new connection, until none has failed for a while. Tells what clients see. */
async function throughService(agent, broken) {
  let asked = 0;
  const failed = [];
  const slow = 25000;
  while (Date.now() - broken < 60000 || (failed.length && Date.now() - failed.at(-1).at < slow)) {
    const started = Date.now();
    if (started - broken > 180000) throw new Error(`requests through the Service still fail: ${failed.at(-1).status}`);
    const status = await alone(agent, MCP_URL);
    asked += 1;
    if (status !== 200) failed.push({ status, at: Date.now() });
    await sleep(Math.max(0, 500 - (Date.now() - started)));
  }
  const reasons = [...new Set(failed.map(failure => failure.status))].join(', ');
  log(`through the Service: ${failed.length} of ${asked} requests failed (${reasons})`);
  if (failed.length) time('last request through the Service that failed', failed.at(-1).at - broken, 75);
}

/** Looks at the page all the time until `done`. No look may fail. */
async function goesOn(agent, done) {
  let looks = 0;
  let longest = 0;
  while (!done()) {
    const started = Date.now();
    await look(agent);
    longest = Math.max(longest, Date.now() - started);
    looks += 1;
    await sleep(200);
  }
  log(`ok: ${agent.name}'s session goes on: ${looks} calls, none failed, the longest took ${longest} ms`);
}

async function opened(name, url) {
  const agent = new Agent(name, url);
  agent.account = accounts()[name]?.used ?? name;
  await agent.open();
  return agent;
}

/** Two agents of a user, one whose client has a session and one whose client has none. Each marks its page. */
async function pair(name, url) {
  const agents = [new Agent(name, url), new Stateless(name, url)];
  for (const agent of agents) {
    agent.mark = agent instanceof Stateless ? 'stateless' : 'session';
    await agent.open();
    await agent.navigate(`?by=${agent.mark}`);
  }
  return agents;
}

/** Both are signed in, each on its own page. One after the other: the website may refuse the first of two counters. */
async function bothSignIn(agents) {
  for (const agent of agents) await signIn(agent);
}

async function bothLook(agents) {
  await Promise.all(agents.map(async agent => {
    const page = await agent.call('browser_snapshot');
    if (!page.includes(`Signed in as ${agent.name}`) || !page.includes(`/login?by=${agent.mark}`)) {
      throw new Error(`${agent.name} (${agent.mark}) has another page: ${page}`);
    }
  }));
}

/** Agents with stores that were open before use a passkey that was sent then. docs/raa/vault.md: within a minute. */
async function allUse(agents, account, sent) {
  for (const agent of agents) {
    await until(`the sent passkey on ${owner(agent)}`, 75, () => agent.signsIn(account));
    time(`the agent on ${owner(agent)} signs in with it`, Date.now() - sent);
  }
}

async function noneUses(agents, account, deleted) {
  for (const agent of agents) {
    await until(`the end of the passkey on ${owner(agent)}`, 75, async () => !await agent.signsIn(account));
    time(`the agent on ${owner(agent)} cannot use it any more`, Date.now() - deleted);
  }
}

/** Asks the pods as alice's passless does: `ask(ADDRESS, METHOD, PATH, BODY)`. */
async function syncClient() {
  const { access_token: token } = await syncToken('alice', JSON.parse(process.env.USERS).alice.password);
  return async (address, ...request) => {
    const { status, json } = await syncRequest({ base: new URL(at(address)).origin }, token, ...request);
    if (status !== 200) throw new Error(`${request[0]} ${request[1]} at ${address}: ${status} ${JSON.stringify(json)}`);
    return json;
  };
}

/** One agent of alice on each of two pods that have room for one. */
async function onBoth(addresses) {
  const agents = [await opened('alice', at(addresses[0])), await opened('alice', at(addresses[0]))];
  const [here, there] = agents.map(owner);
  check(here !== there, `alice's agents are on ${here} and ${there}`);
  return agents;
}

/** What the tool tells an agent that it refuses. */
const refusal = promise => promise.then(() => 'not refused', err => err.status ? `status ${err.status}` : err.message);

const statusOf = promise => promise.then(() => 200, err => err.status || String(err));

const steps = {
  async register(...names) {
    for (const name of names) {
      const agent = await opened(name);
      check(await agent.press('Create passkey', name) === `Passkey created as ${name}`, `${name} creates a passkey`);
      await agent.end();
    }
  },

  /** One sign-in of each user in a session of its own. */
  async signin(...names) {
    for (const name of names) {
      const agent = await opened(name);
      await signIn(agent);
      await agent.end();
      log(`ok: ${name} signs in as ${agent.account}`);
    }
  },

  /** One user after the other signs in and opens pages, while DNS questions are lost. */
  async lossy(...names) {
    for (const name of names) {
      const agent = await opened(name);
      let longest = 0;
      const timed = async what => {
        const started = Date.now();
        await what();
        longest = Math.max(longest, Date.now() - started);
      };
      // A session may use passkeys 32 times (`passless.maxOperations`).
      for (let i = 0; i < 20; i += 1) await timed(() => signIn(agent));
      for (let i = 0; i < 10; i += 1) await timed(() => agent.navigate());
      check((await agent.end()).ok, `${name}: 20 sign-ins and 10 pages, the longest took ${longest} ms`);
    }
  },

  /** The node with alice's sessions is lost: `addresses` are those of all pods. */
  async ownerLost(...addresses) {
    const alice = await opened('alice', at(addresses[0]));
    const signer = await opened('alice', at(addresses[0]));
    const lost = owner(alice);
    check(owner(signer) === lost, 'two sessions of alice are on one pod');
    const others = [await opened('bob', at(addresses[0])), await opened('carol', at(addresses[0]))];
    const witness = others.find(agent => owner(agent) !== lost);
    check(witness, `${witness?.name} is on another one`);
    const other = addresses.find(address => address !== lost && address !== owner(witness));
    for (const agent of [alice, signer, ...others]) agent.url = at(other);
    await signIn(alice);
    await signIn(witness);
    console.log(`owner ${lost}`);
    const begun = Date.now();

    let done = false;
    const witnessed = goesOn(witness, () => done);
    let known = 0;
    let signerSaw = '';
    const signing = (async () => {
      while (true) { await signIn(signer); known += 1; }
    })().catch(err => { signerSaw = `${err.message}`; return Date.now(); });
    const call = hang(alice, 60);
    await sleep(3000);
    // The node is cut off a moment before /tmp/broken appears.
    const told = Date.now();
    console.log('break it now');
    const broken = await appears('/tmp/broken');
    const prober = new Agent(witness.name);
    prober.session = witness.session;
    const probed = throughService(prober, broken);

    const cut = await call;
    check(/isError.*result is unknown/.test(cut.text), `the call under way: ${cut.text}`);
    time('answer to the call under way', cut.time - broken, 25);
    const asked = Date.now();
    const status = await statusOf(alice.call('browser_snapshot'));
    check(status === 404, `the next call gets 404 (${status})`);
    time('404 for the next call, after that', Date.now() - asked, 5);
    const next = await opened('alice', at(other));
    check(owner(next) !== lost, `a new session is on ${owner(next)}`);
    await signIn(next);
    time('alice is signed in again, in a new session', Date.now() - broken, 60);
    const signerEnded = await signing;
    const after = ((signerEnded - broken) / 1000).toFixed(1);
    check(signerEnded >= told && /404 unknown session|result is unknown/.test(signerSaw),
      `the sign-ins were cut off after ${after} s: ${signerSaw.slice(0, 160)}`);
    await probed;
    done = true;
    await witnessed;

    const count = (await countersOnce('alice', begun)).length;
    // The one that was cut off may have reached the website: nobody can know. But none was repeated.
    check(count - known - 1 === 0 || count - known - 1 === 1, `the website saw ${count} sign-ins, alice knows of ${known + 1}`);
    fs.writeFileSync('/tmp/count', String(count));
    fs.writeFileSync('/tmp/begun', String(begun));
  },

  /** Nothing that was cut off is carried out later, when the node is back. */
  async sameCount() {
    const count = (await countersOnce('alice', Number(fs.readFileSync('/tmp/begun')))).length;
    check(count === Number(fs.readFileSync('/tmp/count')), `still ${count} sign-ins`);
  },

  /** The container of the pod with alice's session is killed, and starts again at the same address. */
  async killed(...addresses) {
    const alice = await opened('alice', at(addresses[0]));
    const lost = owner(alice);
    const other = at(addresses.find(address => address !== lost));
    alice.url = other;
    await signIn(alice);
    console.log(`owner ${lost}`);
    console.log('break it now');
    const broken = await appears('/tmp/broken');
    const status = await statusOf(alice.call('browser_snapshot'));
    check(status === 404, `the next call gets 404 (${status})`);
    const next = await opened('alice', other);
    await signIn(next);
    time(`alice is signed in again, on ${owner(next)}`, Date.now() - broken, 30);
    await next.end();
  },

  /** The node of a pod without sessions is lost. */
  async bystanderLost(...addresses) {
    const alice = await opened('alice', at(addresses[0]));
    const [lost, other] = addresses.filter(address => address !== owner(alice));
    alice.url = at(other);
    await signIn(alice);
    const users = ['bob', 'carol'].map(name => new Agent(name, at(other)));
    for (const user of users) await user.token();
    console.log(`owner ${lost}`);
    let done = false;
    const witnessed = goesOn(alice, () => done);
    console.log('break it now');
    const broken = await appears('/tmp/broken');
    const prober = new Agent('alice');
    prober.session = alice.session;
    const probed = throughService(prober, broken);
    for (const user of users) {
      const started = Date.now();
      await user.open();
      await signIn(user);
      time(`a new session of ${user.name} on ${owner(user)}, signed in`, Date.now() - started);
      await user.end();
    }
    await probed;
    done = true;
    await witnessed;
  },

  /** Users work in one session each, through the Service, until the file exists. */
  async work(file, ...names) {
    const agents = await Promise.all(names.map(name => opened(name)));
    for (const agent of agents) await signIn(agent);
    log(`at work, sessions on ${agents.map(owner).join(', ')}`);
    await Promise.all(agents.map(agent => goesOn(agent, () => fs.existsSync(file))));
    for (const agent of agents) {
      await signIn(agent);
      check((await agent.end()).ok, `${agent.name} signs in once more in the same browser, and ends the session`);
    }
  },

  /**
   * Two agents of each user, with and without a session, work until the file exists. No call may fail. Then they pause
   * for longer than `idle` seconds, after which a pod that drains ends their browsers, and each kind is told so.
   */
  async bothWork(file, idle, ...names) {
    const pairs = await Promise.all(names.map(name => pair(name)));
    await Promise.all(pairs.map(bothSignIn));
    log(`at work, browsers without a session on ${pairs.map(agents => owner(agents[1])).join(', ')}`);
    await Promise.all(pairs.map(async agents => {
      let looks = 0;
      let signIns = 2;
      for (let last = Date.now(); !fs.existsSync(file); looks += 2) {
        if (Date.now() - last > 10000) { await bothSignIn(agents); signIns += 2; last = Date.now(); }
        await bothLook(agents);
        await sleep(200);
      }
      await bothSignIn(agents);
      log(`ok: ${agents[0].name}'s two agents: ${looks} looks and ${signIns + 2} sign-ins, none failed`);
    }));
    await sleep((idle + 15) * 1000);
    for (const [session, stateless] of pairs) {
      const status = await statusOf(session.call('browser_snapshot'));
      check(status === 404, `${session.name}'s session has ended: ${status}`);
      const told = await refusal(stateless.call('browser_snapshot'));
      check(/has ended.*passless_open_browser/.test(told), `${session.name}'s agent without one is told to open a browser`);
      await stateless.openBrowser();
      await stateless.navigate();
      await signIn(stateless);
      log(`ok: ${stateless.name}'s agent does, and signs in`);
    }
  },

  /**
   * What belongs to whom, with both kinds of clients at once. With the addresses of two pods, each browser is used
   * through the one that does not have it, and bob tries alice's at both.
   */
  async kinds(...addresses) {
    const begun = Date.now();
    const names = ['alice', 'bob', 'carol'];
    const pairs = await Promise.all(names.map(name => pair(name, addresses.length ? at(addresses[0]) : MCP_URL)));
    if (addresses.length) for (const agent of pairs.flat()) agent.url = at(addresses.find(address => address !== owner(agent)));
    const rounds = 4;
    for (let i = 0; i < rounds; i += 1) await Promise.all(pairs.map(async agents => { await bothSignIn(agents); await bothLook(agents); }));
    log(`ok: ${rounds} times all six sign in and have their own page`);
    for (const name of names) check((await countersOnce(name, begun)).length === 2 * rounds, `and the website saw those of ${name}`);

    const [alice, bob] = pairs;
    const unknown = /does not exist or has ended/;
    const urls = addresses.length ? addresses.map(at) : [MCP_URL];
    const [own, ownStateless] = bob.map(agent => agent.url);
    for (const url of urls) {
      for (const agent of bob) agent.url = url;
      check(unknown.test(await refusal(bob[1].call('browser_snapshot', {}, alice[1].session))), `alice's handle is unknown for bob at ${url}`);
      // An MCP gateway may give its clients session IDs of its own. Then only part `revisions` tests RAA with these two.
      check(unknown.test(await refusal(bob[1].call('browser_snapshot', {}, alice[0].session))), 'her session ID too, as a handle');
      const status = await statusOf(bob[0].call('browser_snapshot', {}, alice[0].session));
      check(status === 404, `and gets 404 as a session ID (${status})`);
      // It may also answer 202 to any DELETE: what counts is that alice goes on, below.
      await send(await bob[0].token(), null, alice[0].session, url);
    }
    [bob[0].url, bob[1].url] = [own, ownStateless];
    const unnamed = await refusal(bob[1].call('browser_snapshot', {}, null));
    check(/does not name a browser/.test(unnamed), `a call that names none is not guessed: ${unnamed.slice(0, 120)}`);

    // The limit is 4 for each user (`gateway.maxSessionsPerUser`).
    const more = [new Stateless('bob', bob[1].url), new Stateless('bob', bob[1].url)];
    for (const agent of more) await agent.open();
    const refused = await refusal(new Stateless('bob', bob[1].url).open());
    check(/as many browsers as you may/.test(refused), "bob's fifth browser is refused");
    await Promise.all(pairs.map(async agents => { await bothLook(agents); await bothSignIn(agents); }));
    log('ok: and all go on, also those that bob used before');
    for (const [session] of pairs) check((await session.end()).ok, `${session.name} ends the session`);
  },

  /** A page in alice's browser stores all it can, at one site and then at `origins` too. Bob's browser and new ones go on. */
  async fills(...origins) {
    const [alice, bob] = [await opened('alice'), await opened('bob')];
    for (const agent of [alice, bob]) await signIn(agent);
    let done = false;
    const witnessed = goesOn(bob, () => done);
    const visit = query => alice.call('browser_navigate', { url: `${RP_ORIGIN}/store?store${query}` });

    await visit('');
    let stored;
    await until('the site is refused', 60, async () => {
      stored = /Stored (\d+) bytes, (\w+)/.exec(await alice.call('browser_snapshot'));
      return stored;
    });
    const [, bytes, end] = stored;
    // Half of what the chart gives each browser (`passless.browserProfileMib`).
    check(end === 'QuotaExceededError' && bytes > 0 && bytes <= 64 << 20, `one site stores ${bytes >> 20} MiB, then: ${end}`);
    await alice.navigate();
    await signIn(alice);
    log('ok: and alice signs in in the same browser');

    for (let round = 1; round <= 3; round += 1) {
      const other = opened('carol').then(async carol => { await signIn(carol); await carol.end(); });
      let why = await visit(`#${origins}`).catch(err => err.message);
      await until('alice is told why her browser ended', 60, async () => {
        if (/profile_over_limit/.test(why)) return true;
        why = await alice.call('browser_snapshot').catch(err => err.message);
        return false;
      });
      if (round === 1) log(why);
      await alice.navigate();
      await signIn(alice);
      await other;
      log(`ok: ${round}: alice's browser is ended, she signs in in a new one, and carol does meanwhile`);
    }
    done = true;
    await witnessed;
    await signIn(bob);
    for (const agent of [alice, bob]) check((await agent.end()).ok, `${agent.name} ends the session`);
  },

  /** Users open a session, sign in for some seconds and end it, again and again until the file exists. */
  async busy(file, ...names) {
    log('at work');
    await Promise.all(names.map(async name => {
      let sessions = 0;
      let signIns = 0;
      while (!fs.existsSync(file)) {
        const agent = await opened(name);
        for (const until = Date.now() + 12000; Date.now() < until; signIns += 1) await signIn(agent);
        check((await agent.end()).ok, `${name}: session ${sessions += 1}, ${signIns} sign-ins so far`);
      }
    }));
  },

  /** Tries until alice can sign in, with sessions that end: how long an update without peers interrupts. */
  async interrupted() {
    let agent = await opened('alice');
    await signIn(agent);
    console.log('break it now');
    let failed = 0;
    let last = Date.now();
    let ended = false;
    let why;
    const started = Date.now();
    while (!ended || failed) {
      if (Date.now() - started > 300000) throw new Error(failed ? 'no sign-in for a long time' : 'the session never ended');
      try {
        if (failed) { agent = await opened('alice'); await signIn(agent); } else await look(agent);
        if (failed) { time('from the last answer to the next sign-in', Date.now() - last, 60); failed = 0; ended = true; }
        last = Date.now();
      } catch (err) {
        failed += 1;
        const reason = String(err.cause?.code || err.message).slice(0, 120);
        if (reason !== why) log(why = reason);
      }
      await sleep(200);
    }
    await agent.end();
  },

  /**
   * Another passkey of alice and bob, each in an account "NAME at work". They use one of the two and leave the other.
   * RAA reads a user's passkeys at a site in the order of their IDs, so that alice's unused one comes before the one
   * that she uses, and bob's after it.
   */
  async second() {
    const chosen = {};
    for (const [name, leftFirst] of [['alice', true], ['bob', false]]) {
      const agent = await opened(name);
      const work = `${name} at work`;
      check(await agent.press('Create passkey', work) === `Passkey created as ${work}`, `${name} creates another passkey`);
      await agent.end();
      const { users } = await website();
      const id = account => Buffer.from(users.find(user => user.name === account).credentials[0].id, 'base64url').toString('hex');
      const inOrder = [name, work].sort((a, b) => (id(a) < id(b) ? -1 : 1));
      const [left, used] = leftFirst ? inOrder : inOrder.toReversed();
      log(`${name} uses "${used}" (${id(used).slice(0, 8)}) and leaves "${left}" (${id(left).slice(0, 8)})`);
      chosen[name] = { used, left };
    }
    fs.writeFileSync(ACCOUNTS, JSON.stringify(chosen));
  },

  /** The old encryption key was removed too early: passkeys that nobody used since it was replaced do not work. */
  async notWithout() {
    const { alice, bob } = accounts();
    for (const [user, account] of [['carol', 'carol'], ['alice', alice.left], ['bob', bob.left]]) {
      const agent = await opened(user);
      const result = await agent.press('Sign in with a passkey', account);
      check(/^"?Sign-in failed/.test(result), `${user} cannot sign in as ${account}: ${result}`);
      await agent.end();
    }
    for (const name of ['alice', 'bob']) {
      const agent = await opened(name);
      const result = await agent.press('Sign in with a passkey', '');
      check(result === `Signed in as ${accounts()[name].used}`, `${name} signs in without naming an account: ${result}`);
      await agent.end();
    }
  },

  /** With both keys they do. */
  async withBoth() {
    for (const [name, { left }] of Object.entries(accounts())) {
      const agent = await opened(name);
      check(await agent.signsIn(left), `${name} signs in as ${left}`);
      await agent.end();
    }
  },

  /** A user whom the pods do not know is refused with 403; `expected` 200: they get a session. */
  async known(name, expected) {
    const agent = new Agent(name);
    check(await statusOf(agent.open()) === expected, `${name} gets ${expected}`);
    if (expected === 200) { await signIn(agent); await agent.end(); }
  },

  /** A session on one pod, used through another at once. */
  async fresh(...addresses) {
    for (const [i, address] of addresses.entries()) {
      const agent = await opened('alice', at(address));
      agent.url = at(addresses[(i + 1) % addresses.length]);
      await signIn(agent);
      check((await agent.end()).ok, `opened at ${address}, used through the next one, on ${owner(agent)}`);
    }
  },

  /** Vault does not answer from /tmp/broken to /tmp/mended. */
  async withoutVault() {
    const alice = await opened('alice');
    await signIn(alice);
    // Two loops use her token, and a refresh token is good for one use.
    alice.keepsToken = true;
    const bob = new Agent('bob');
    let done = false;
    // The page says something else after a sign-in that failed: it has to answer.
    let looks = 0;
    const live = (async () => { for (; !done; looks += 1) { await alice.call('browser_snapshot'); await sleep(300); } })();
    console.log('break it now');
    await appears('/tmp/broken');
    let started = Date.now();
    const result = await alice.press('Sign in with a passkey', 'alice');
    check(/^"?Sign-in failed/.test(result), `a sign-in fails: ${result}`);
    time('a sign-in fails', Date.now() - started);
    started = Date.now();
    const status = await statusOf(bob.open());
    check(status === 502, `a new session gets 502 (${status})`);
    time('a new session fails', Date.now() - started);
    const mended = await appears('/tmp/mended');
    await until('alice signs in again', 60, () => alice.signsIn());
    time('alice signs in again in the same session', Date.now() - mended);
    await until('a session of bob', 60, async () => await statusOf(bob.open()) === 200);
    await signIn(bob);
    time('bob gets a session', Date.now() - mended);
    done = true;
    await live;
    log(`ok: the page answered ${looks} calls, none failed`);
    await alice.end();
    await bob.end();
  },

  /** The identity provider does not answer from /tmp/broken to /tmp/mended. */
  async withoutProvider() {
    const alice = await opened('alice');
    await signIn(alice);
    const bob = new Agent('bob');
    await bob.token();
    for (const agent of [alice, bob]) agent.keepsToken = true;
    console.log('break it now');
    await appears('/tmp/broken');
    const status = await statusOf(bob.open());
    check(status === 200, `bob, with a token from before, gets a session (${status})`);
    await signIn(bob);
    check(!fs.existsSync('/tmp/mended'), 'and signs in, all without the provider');
    let signIns = 0;
    for (; !fs.existsSync('/tmp/mended'); signIns += 1) { await signIn(alice); await sleep(1000); }
    log(`ok: alice signed in ${signIns} times without the provider`);
    await alice.end();
    await bob.end();
  },

  /** Two sessions of alice on different pods use one passkey at once, and then a new one. */
  async counters(...addresses) {
    const work = 'alice at work';
    const begun = Date.now();
    const agents = [await opened('alice', at(addresses[0])), await opened('alice', at(addresses[0]))];
    check(owner(agents[0]) !== owner(agents[1]), `alice's sessions are on ${agents.map(owner).join(' and ')}`);
    const rounds = 15;
    const results = [];
    for (let i = 0; i < rounds; i += 1) results.push(...await Promise.all(agents.map(agent => agent.press('Sign in with a passkey', 'alice'))));
    const accepted = (await countersOnce('alice', begun)).length;
    const signedIn = results.filter(result => result === 'Signed in as alice').length;
    check(accepted === signedIn, `of ${2 * rounds} at once the website accepted ${accepted}`);
    const other = [...new Set(results.filter(result => result !== 'Signed in as alice'))];
    check(other.every(result => /counter/.test(result)), `the others came after a later one ${JSON.stringify(other)}`);

    check(await agents[0].press('Create passkey', work) === `Passkey created as ${work}`, 'alice creates another passkey on one pod');
    const created = Date.now();
    // docs/raa/vault.md: within a minute
    await until('the new passkey on the other pod', 75, () => agents[1].signsIn(work));
    time('the other pod uses a new passkey', Date.now() - created);
    await countersOnce(work);
    for (const agent of agents) await agent.end();
  },

  /**
   * alice's own passless sends a passkey to one pod and deletes it at the other. Her agents on both follow, with stores
   * that were open before.
   */
  async sync(...addresses) {
    const ask = await syncClient();
    const infos = await Promise.all(addresses.map(address => ask(address, 'GET', 'info')));
    check(new Set(infos.map(info => JSON.stringify(info))).size === 1, `all pods have the key ${infos[0].key.id}`);

    const agents = await onBoth(addresses);
    const [here, there] = agents.map(owner);
    for (const agent of agents) await signIn(agent);

    const account = 'alice at home';
    const rp = {
      rpID: new URL(RP_ORIGIN).hostname, origin: RP_ORIGIN,
      registerOptions: body => website('/api/register/options', body), registerVerify: body => website('/api/register/verify', body),
    };
    const passkey = await registerPasskey(rp, account);
    const id = passkey.id.toString('base64url');
    const put = { v: 1, rp: passkey.rp, key: infos[0].key.id, sealed: sealPasskey(infos[0], passkey) };
    check((await ask(here, 'PUT', `passkeys/${id}`, put)).result === 'created', `a passkey is sent to ${here}`);
    const sent = Date.now();
    const lists = await Promise.all(addresses.map(address => ask(address, 'GET', 'passkeys')));
    check(lists.every(list => list.items.some(item => item.id === id && item.synced)), 'both pods list it');
    await allUse(agents.toReversed(), account, sent);
    check((await ask(there, 'DELETE', `passkeys/${id}`, { v: 1, rp: passkey.rp })).result === 'deleted', `it is deleted at ${there}`);
    const deleted = Date.now();
    for (const address of addresses) {
      check(!(await ask(address, 'GET', 'passkeys')).items.some(item => item.id === id), `${address} no longer lists it`);
    }
    await noneUses(agents, account, deleted);
    for (const agent of agents) { await signIn(agent); await agent.end(); }
  },

  /** alice's passless sends the passkey of `account` before /tmp/broken and deletes it before /tmp/mended. */
  async follows(account, ...addresses) {
    const agents = await onBoth(addresses);
    for (const agent of agents) await signIn(agent);
    check(!await agents[0].signsIn(account), `there is no ${account} yet`);
    console.log('send it now');
    await allUse(agents, account, await appears('/tmp/broken'));
    console.log('delete it now');
    await noneUses(agents, account, await appears('/tmp/mended'));
    for (const agent of agents) { await signIn(agent); await agent.end(); }
  },

  /** Every pod lists the passkeys with these IDs, and no other one that came through the sync. */
  async sent(ids, ...addresses) {
    const ask = await syncClient();
    const expected = ids.split(',').filter(Boolean).sort().join();
    for (const address of addresses) {
      const { items } = await ask(address, 'GET', 'passkeys');
      const found = items.filter(item => item.synced).map(item => item.id).sort().join();
      check(found === expected, `${address} has ${expected || 'none'} (${found})`);
    }
  },

  /** Agents on both pods use a passkey that was sent before. */
  async use(account, ...addresses) {
    const agents = await onBoth(addresses);
    await allUse(agents, account, Date.now());
    for (const agent of agents) await agent.end();
  },

  /** What a pod that does not have the session refuses. */
  async refused(...addresses) {
    const alice = await opened('alice', at(addresses[0]));
    const other = at(addresses.find(address => address !== owner(alice)));
    alice.url = other;
    await signIn(alice);
    const handle = Buffer.from(alice.session, 'base64url');
    for (const [part, byte] of [['address', 3], ['random part', 10], ['MAC', handle.length - 1]]) {
      const changed = Buffer.from(handle);
      changed[byte] ^= 1;
      const status = await statusOf(alice.call('browser_snapshot', {}, changed.toString('base64url')));
      check(status === 404, `a session ID with another ${part} gets 404 (${status})`);
    }
    const bob = new Agent('bob', other);
    const stolen = await statusOf(bob.call('browser_snapshot', {}, alice.session));
    check(stolen === 404, `bob gets 404 with alice's session ID (${stolen})`);
    check((await send(await bob.token(), null, alice.session, other)).status === 404, 'and cannot end her session');
    check((await send(null, { id: 1, method: 'ping' }, alice.session, other)).status === 401, 'without a token it is 401');
    check((await send('x', INITIALIZE, undefined, other)).status === 401, 'as with a wrong one');
    await look(alice);
    await signIn(alice);
    check((await alice.end()).ok, 'alice goes on');
  },
};

if (require.main === module) run(steps);
