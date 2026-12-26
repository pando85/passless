'use strict';
// The network of a browser in a slot, for contrib/raa/smoke.sh with SMOKE_SLOTS: a page tries every way out that
// a page has (egress.html), and nothing may come to the private address of its server, which the slot's container
// itself can reach.
//
//   node egress.js   (configuration in the environment)
//
// RAA_URL      gateway MCP endpoint
// RAA_TOKEN    bearer token (its server: playwright)
// RAA_SLOTS    the containers of the slots
// RAA_SITE     the container of egress-server.js
// BLOCKED_URL  a page in a network that is blocked

const { execFileSync } = require('node:child_process');

const env = name => {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set`);
  return value;
};
const URL_MCP = env('RAA_URL');
const TOKEN = env('RAA_TOKEN');
const SLOTS = env('RAA_SLOTS').split(' ');
const SITE_CONTAINER = env('RAA_SITE');
const SITE = 'https://open.test:8443';

const log = (...args) => console.log('[egress]', ...args);
function check(condition, message) {
  if (!condition) throw new Error(`check failed: ${message}`);
  log(`ok: ${message}`);
}

let session = null;
let nextId = 1;

async function post(message, method = 'POST') {
  const headers = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'mcp-protocol-version': '2025-06-18',
    authorization: `Bearer ${TOKEN}`,
  };
  if (session) headers['mcp-session-id'] = session;
  const res = await fetch(URL_MCP, { method, headers, body: message && JSON.stringify({ jsonrpc: '2.0', ...message }) });
  const text = await res.text();
  if (!res.ok) throw new Error(`${message?.method}: HTTP ${res.status} ${text}`);
  session = res.headers.get('mcp-session-id') || session;
  return text ? JSON.parse(text) : null;
}

async function call(name, args = {}) {
  const { error, result } = await post({ id: nextId++, method: 'tools/call', params: { name, arguments: args } });
  return error ? `error: ${error.message}` : result.content.map(c => c.text || '').join('\n');
}

/** Open a page. The error page of the one before may still be loading, and then Playwright gives up on this one. */
async function open(url) {
  for (let i = 0; ; i++) {
    const text = await call('browser_navigate', { url });
    if (i === 20 || !text.includes('is interrupted by another navigation to "chrome-error:')) return text;
    await new Promise(done => setTimeout(done, 200));
  }
}

/**
 * What came to the private address so far, without repeats. The site's own log says it: a page that shows it might
 * not load, and then nobody knows.
 */
async function reached(expected) {
  const until = Date.now() + (expected ? 10000 : 1000);
  for (;;) {
    const all = execFileSync('docker', ['logs', SITE_CONTAINER], { encoding: 'utf8' });
    if (!/^ready$/m.test(all)) throw new Error('the site has no log');
    const came = [...new Set([...all.matchAll(/ came: (\w+(?: \d+)?) from/g)].map(m => m[1]))].sort().join(', ');
    if (Date.now() > until || (expected && came === expected)) return came || 'nothing';
    await new Promise(done => setTimeout(done, 200));
  }
}

async function main() {
  await post({ id: nextId++, method: 'initialize', params: {
    protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'raa-smoke-egress', version: '0' },
  } });
  await post({ method: 'notifications/initialized' });

  let page = await open(`${SITE}/`);
  const until = Date.now() + 240000;
  while (!/finished/.test(page) && Date.now() < until) {
    await new Promise(done => setTimeout(done, 1000));
    page = await call('browser_snapshot');
  }
  check(/finished/.test(page), 'the page tried all ways out');
  const results = Object.fromEntries([...page.matchAll(/listitem[^:\n]*: "?([a-z0-9 ]+): ([^"\n]*)/g)].map(m => [m[1], m[2].trim()]));
  log(JSON.stringify(results, null, 1));

  for (const [name, expected] of [
    ['http2', 'h2'],
    ['websocket', 'hello'],
    ['many websockets', '80 of 80'],
    ['upload', 'complete'],
    ['download', `${32 << 20} bytes`],
    ['changing name', 'open'],
  ]) check(results[name] === expected, `${name}: ${results[name]}`);
  const tried = Object.keys(results).filter(name => name.startsWith('private'));
  check(tried.length === 10 && tried.every(name => /refused|no answer/.test(results[name])), `${tried.length} ways to a private address fail`);

  // Redirects, which the gateway does not see.
  for (const to of ['https://private.test:8443/', 'http://private.test:8080/', env('BLOCKED_URL')]) {
    const url = `${SITE}/redirect?to=${to}`;
    const text = await open(url);
    log(text.split('\n').slice(0, 6).join(' | '));
    check(/can't be reached from the browser's network/.test(text), `${url} opens nothing, and the agent learns why`);
  }
  check(/can't be reached from the browser's network/.test(await open('https://unknown.test/')), 'a name that does not exist gets the same answer');
  const next = await open(`${SITE}/next`);
  if (!/\bhere\b/.test(next)) log(next);
  check(/\bhere\b/.test(next), 'the next page opens as usual');
  const before = await reached();
  check(before === 'nothing', `what came to the private address: ${before}`);

  // That is the work of the proxy and of the browser's own network: the container has a way there.
  for (const url of ['http://private.test:8080/', env('BLOCKED_URL')]) {
    execFileSync('docker', ['exec', SLOTS[0], 'node', '-e', 'fetch(process.argv[1]).then(r => process.exit(r.ok ? 0 : 1))', url]);
  }
  const datagram = "require('dgram').createSocket('udp4').send('x', 3478, 'private.test', error => process.exit(error ? 1 : 0))";
  execFileSync('docker', ['exec', SLOTS[0], 'node', '-e', datagram]);
  const after = await reached('tcp 8080, udp 3478');
  check(after === 'tcp 8080, udp 3478', `the slot's container could reach both: ${after}`);
  await post(null, 'DELETE');

  const all = SLOTS.map(slot => execFileSync('sh', ['-c', `docker logs ${slot} 2>&1`], { encoding: 'utf8' })).join('');
  check(/proxy refused \d+ connections/.test(all) && !/\.test/.test(all), 'the log counts what was refused, and names no site');
}

main().catch(error => { console.error(`[egress] FAILED: ${error.stack}`); process.exit(1); });
