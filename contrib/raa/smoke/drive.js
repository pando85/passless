'use strict';
// The remote agent of contrib/raa/smoke.sh and smoke-pass.sh: speaks MCP Streamable HTTP to
// raa-gateway with a bearer token, uses only allowlisted Playwright MCP tools to create a passkey
// and/or sign in at the test RP, then asks the RP itself whether the ceremonies verified.
//
//   node drive.js   (configuration in the environment, see below)
//
// RAA_URL        gateway MCP endpoint, e.g. http://127.0.0.1:8080/mcp
// RAA_TOKEN      bearer token
// RP_ORIGIN      origin the container's browser opens, e.g. https://rp-a.test
// RP_STATE_URL   the RP's /api/state as reachable from here, e.g. https://127.0.0.1:8443/api/state
// RP_CA          CA certificate (PEM) the RP's certificate chains to
// RP_ID          RP ID (TLS server name for RP_STATE_URL)
// DRIVE_STEPS    optional: what to do, in order, e.g. `signin` (default `register,signin`). `scrape`, after a
//                sign-in, reads the RP's private page through Firecrawl (`passless_scrape`). `denied` tries a
//                sign-in that the rules must refuse. `replaced`, after a sign-in, waits until something else ends
//                the browser, and opens the RP in the next one
//
// Afterwards the RP must have verified every ceremony it saw (on this or an earlier run against the
// same RP), with one registered credential, each sign-in with that credential and a sign counter
// above the previous one, and as many sign-ins in all as there were sign-in steps on all runs.

const fs = require('node:fs');
const https = require('node:https');

const env = name => {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set`);
  return value;
};
const URL_MCP = env('RAA_URL');
const TOKEN = env('RAA_TOKEN');
const RP_ORIGIN = env('RP_ORIGIN');
const RP_STATE_URL = env('RP_STATE_URL');
const RP_CA = fs.readFileSync(env('RP_CA'));
const RP_ID = env('RP_ID');
const USERNAME = 'alice';
const STEPS = (process.env.DRIVE_STEPS || 'register,signin').split(',');
if (STEPS.some(s => !['register', 'signin', 'scrape', 'denied', 'replaced'].includes(s))) throw new Error(`DRIVE_STEPS: ${STEPS}`);

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const log = (...args) => console.log('[drive]', ...args);
function check(condition, message) {
  if (!condition) throw new Error(`check failed: ${message}`);
  log(`ok: ${message}`);
}

let session = null;
let nextId = 1;

/** One JSON-RPC message to the gateway; returns {status, headers, body}. */
async function post(message, { token = TOKEN, sessionId = session } = {}) {
  const headers = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'mcp-protocol-version': '2025-06-18',
  };
  if (token) headers.authorization = `Bearer ${token}`;
  if (sessionId) headers['mcp-session-id'] = sessionId;
  const res = await fetch(URL_MCP, { method: 'POST', headers, body: JSON.stringify(message) });
  const text = await res.text();
  let body = text || null;
  if ((res.headers.get('content-type') || '').includes('json') && text) body = JSON.parse(text);
  return { status: res.status, headers: res.headers, body };
}

async function request(method, params, opts) {
  const res = await post({ jsonrpc: '2.0', id: nextId++, method, params }, opts);
  if (res.status !== 200) throw new Error(`${method}: HTTP ${res.status} ${JSON.stringify(res.body)}`);
  return res;
}

const text = result => (result.content || []).filter(c => c.type === 'text').map(c => c.text).join('\n');

/** tools/call through the gateway; returns the tool result (throws on a JSON-RPC error). */
async function call(name, args = {}) {
  const { body } = await request('tools/call', { name, arguments: args });
  if (body.error) throw new Error(`${name}: ${JSON.stringify(body.error)}`);
  if (body.result.isError) throw new Error(`${name} failed: ${text(body.result).slice(0, 800)}`);
  return body.result;
}

/** The `[ref=...]` of the first snapshot line with this role and accessible name. */
function ref(snapshot, role, name) {
  const line = snapshot.split('\n').find(l => l.includes(`${role} "${name}"`) && l.includes('[ref='));
  if (!line) throw new Error(`no ${role} "${name}" in the snapshot:\n${snapshot}`);
  return line.match(/\[ref=([^\]]+)\]/)[1];
}

/** Poll the page's status line until it leaves "in progress". */
async function statusAfter(label) {
  const deadline = Date.now() + 60000;
  for (;;) {
    const snapshot = text(await call('browser_snapshot'));
    const line = snapshot.split('\n').find(l => /status/.test(l) && /(Idle|progress|created|Signed in|failed)/.test(l)) || '';
    if (!/progress/.test(line) && !/Idle/.test(line)) return line.trim();
    if (Date.now() > deadline) throw new Error(`${label}: still in progress after 60 s:\n${snapshot}`);
    await sleep(500);
  }
}

function rpState() {
  return new Promise((resolve, reject) => {
    const req = https.get(RP_STATE_URL, { ca: RP_CA, servername: RP_ID }, res => {
      let data = '';
      res.on('data', chunk => { data += chunk; });
      res.on('end', () => { try { resolve(JSON.parse(data)); } catch (e) { reject(e); } });
    });
    req.on('error', reject);
  });
}

async function main() {
  // Authentication: no token and a wrong token are refused before anything runs.
  const init = { jsonrpc: '2.0', id: 0, method: 'initialize', params: {
    protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'raa-smoke', version: '0' },
  } };
  check((await post(init, { token: null })).status === 401, 'initialize without a token is refused (401)');
  check((await post(init, { token: 'not-a-token' })).status === 401, 'initialize with a wrong token is refused (401)');

  const started = Date.now();
  const res = await request('initialize', init.params, { sessionId: null });
  session = res.headers.get('mcp-session-id');
  check(!!session, `initialize returns a session (${res.body.result.serverInfo.name} ${res.body.result.serverInfo.version}, ${Date.now() - started} ms)`);
  const notified = await post({ jsonrpc: '2.0', method: 'notifications/initialized' });
  check(notified.status === 202, 'notifications/initialized is accepted (202)');

  // An agent and its subagent share a token: a second session leaves the first one open.
  const second = (await request('initialize', init.params, { sessionId: null })).headers.get('mcp-session-id');
  check(second && second !== session, 'the same token opens a second session');
  const kept = await post({ jsonrpc: '2.0', id: nextId++, method: 'ping' });
  check(kept.status === 200, `the first session is still open (${kept.status})`);
  const ended = await fetch(URL_MCP, { method: 'DELETE', headers: { authorization: `Bearer ${TOKEN}`, 'mcp-session-id': second } });
  check(ended.ok, `DELETE ends the second session (${ended.status})`);

  const { body: listed } = await request('tools/list', {});
  const tools = listed.result.tools.map(t => t.name).sort();
  log(`tools/list: ${tools.join(', ')}`);
  check(!tools.includes('browser_evaluate'), 'browser_evaluate is not listed');
  check(!tools.includes('browser_run_code'), 'browser_run_code is not listed');
  for (const t of ['browser_navigate', 'browser_snapshot', 'browser_click', 'browser_type']) check(tools.includes(t), `${t} is listed`);
  const { body: refused } = await request('tools/call', { name: 'browser_evaluate', arguments: { function: '() => document.cookie' } });
  check(!!refused.error, `calling browser_evaluate is refused by the gateway (${refused.error && refused.error.message})`);

  const navStarted = Date.now();
  await call('browser_navigate', { url: `${RP_ORIGIN}/login` });
  const nav = text(await call('browser_snapshot'));
  if (!/RAA smoke relying party/.test(nav)) log(nav);
  check(/RAA smoke relying party/.test(nav), `browser_navigate opened ${RP_ORIGIN}/login (first browser call ${Date.now() - navStarted} ms)`);

  const before = await rpState();
  for (const step of STEPS) {
    if (step === 'scrape') {
      const page = text(await call('passless_scrape', { url: `${RP_ORIGIN}/private` }));
      check(page.includes(`Private page of ${USERNAME}`), `passless_scrape returned the private page (${JSON.stringify(page)})`);
      continue;
    }
    if (step === 'replaced') {
      log('waiting for the end of the browser');
      const deadline = Date.now() + 200000;
      let answer = '';
      do {
        if (Date.now() > deadline) throw new Error(`the browser still has the page:\n${answer}`);
        await sleep(2000);
        const { body } = await request('tools/call', { name: 'browser_snapshot', arguments: {} });
        answer = JSON.stringify(body.result || body.error);
      } while (answer.includes(`Signed in as ${USERNAME}`));
      log(`the first answer after it: ${answer}`);
      check(answer.includes('(policy_changed)') && answer.includes('sign-ins are gone'), 'the agent is told why, and what is gone');
      await call('browser_navigate', { url: `${RP_ORIGIN}/login` });
      check(!text(await call('browser_snapshot')).includes(`Signed in as ${USERNAME}`), 'the session goes on with a new browser');
      continue;
    }
    const page = text(await call('browser_snapshot'));
    await call('browser_type', { element: 'Username', target: ref(page, 'textbox', 'Username'), text: USERNAME });
    if (step === 'register') {
      await call('browser_click', { element: 'Create passkey', target: ref(page, 'button', 'Create passkey') });
      const registered = await statusAfter('registration');
      check(registered.includes(`Passkey created as ${USERNAME}`), `registration: page says "${registered}"`);
    } else if (step === 'denied') {
      await call('browser_click', { element: 'Sign in with a passkey', target: ref(page, 'button', 'Sign in with a passkey') });
      const refusedSignIn = await statusAfter('sign-in');
      check(/failed/.test(refusedSignIn), `the sign-in is refused: page says "${refusedSignIn}"`);
    } else {
      await call('browser_click', { element: 'Sign in with a passkey', target: ref(page, 'button', 'Sign in with a passkey') });
      const signedIn = await statusAfter('sign-in');
      check(signedIn.includes(`Signed in as ${USERNAME}`), `sign-in: page says "${signedIn}"`);
    }
  }

  // The RP's own record: every ceremony verified with @simplewebauthn/server.
  const state = await rpState();
  const reg = state.registrations.filter(r => r.ok);
  const auth = state.authentications.filter(a => a.ok);
  const signIns = STEPS.filter(s => s === 'signin').length;
  check(reg.length === 1 && reg[0].username === USERNAME, `RP verified 1 registration for ${USERNAME} (credential ${reg[0] && reg[0].credentialId}, aaguid ${reg[0] && reg[0].aaguid})`);
  const mine = auth.slice(before.authentications.filter(a => a.ok).length);
  check(mine.length === signIns && mine.every(a => a.username === USERNAME && a.credentialId === reg[0].credentialId && a.counterIncreased),
    `RP verified ${signIns} sign-in(s) with that credential, each with a higher counter (origin ${mine[0] && mine[0].origin}, uv ${mine[0] && mine[0].userVerified}, counters ${mine.map(a => `${a.previousCounter}->${a.counter}`).join(', ')})`);
  check(state.registrations.length === reg.length && state.authentications.length === auth.length, 'RP saw no failed ceremony');

  const del = await fetch(URL_MCP, { method: 'DELETE', headers: { authorization: `Bearer ${TOKEN}`, 'mcp-session-id': session } });
  check(del.status >= 200 && del.status < 300, `DELETE ends the session (${del.status})`);
  const after = await post({ jsonrpc: '2.0', id: nextId++, method: 'tools/list', params: {} });
  check(after.status === 404, 'the ended session is gone (404)');
  log('PASS');
}

main().catch(err => {
  console.error(`[drive] FAIL: ${err.stack || err}`);
  process.exit(1);
});
