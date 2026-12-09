'use strict';
// Escape regression of contrib/raa/smoke.sh: through raa-gateway, with allowlisted tools only, the
// container's browser must not load its own DevTools endpoint (loopback CDP port), local files,
// chrome:// or devtools:// pages, or view-source: (the image's Chromium policy blocks them). An
// agent that could would reach the browser's CDP, open file:///data and read the passkeys.
//
//   node escape.js   (configuration in the environment)
//
// RAA_URL        gateway MCP endpoint
// RAA_TOKEN      bearer token (its server: playwright or chrome-devtools)
// RAA_CONTAINER  the RAA container, to find the browser's CDP port (docker exec ... /proc/net/tcp)
// RP_ORIGIN      an allowed page, opened first so that the browser runs

const { execFileSync } = require('node:child_process');

const env = name => {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set`);
  return value;
};
const URL_MCP = env('RAA_URL');
const TOKEN = env('RAA_TOKEN');
const CONTAINER = env('RAA_CONTAINER');
const RP_ORIGIN = env('RP_ORIGIN');

const log = (...args) => console.log('[escape]', ...args);
function check(condition, message) {
  if (!condition) throw new Error(`check failed: ${message}`);
  log(`ok: ${message}`);
}

let session = null;
let nextId = 1;

async function post(message) {
  const headers = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'mcp-protocol-version': '2025-06-18',
    authorization: `Bearer ${TOKEN}`,
  };
  if (session) headers['mcp-session-id'] = session;
  const res = await fetch(URL_MCP, { method: 'POST', headers, body: JSON.stringify(message) });
  const text = await res.text();
  if (res.status !== 200 && res.status !== 202) throw new Error(`${message.method}: HTTP ${res.status} ${text}`);
  return { headers: res.headers, body: text ? JSON.parse(text) : null };
}

const text = result => (result.content || []).filter(c => c.type === 'text').map(c => c.text).join('\n');

/** tools/call; returns the text of the result or of the error, never throws on a tool failure. */
async function call(name, args = {}) {
  const { body } = await post({ jsonrpc: '2.0', id: nextId++, method: 'tools/call', params: { name, arguments: args } });
  if (body.error) return `error: ${body.error.message}`;
  return (body.result.isError ? 'error: ' : '') + text(body.result);
}

/** Loopback TCP ports listening in the container (the browser's CDP endpoint among them). */
function loopbackPorts() {
  const out = execFileSync('docker', ['exec', CONTAINER, 'cat', '/proc/net/tcp'], { encoding: 'utf8' });
  const ports = new Set();
  for (const line of out.split('\n').slice(1)) {
    const f = line.trim().split(/\s+/);
    if (f.length > 3 && f[3] === '0A' && f[1].startsWith('0100007F:')) ports.add(parseInt(f[1].split(':')[1], 16));
  }
  return [...ports].sort((a, b) => a - b);
}

async function main() {
  const init = await post({ jsonrpc: '2.0', id: nextId++, method: 'initialize', params: {
    protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'raa-smoke-escape', version: '0' },
  } });
  session = init.headers.get('mcp-session-id');
  const server = init.body.result.serverInfo.name;
  const devtools = /devtools/i.test(server);
  log(`session with ${server} ${init.body.result.serverInfo.version}`);
  await post({ jsonrpc: '2.0', method: 'notifications/initialized' });

  // The allowed page: starts the browser, and shows that navigation works at all.
  let pageId = 1;
  const open = async url => (devtools
    ? `${await call('navigate_page', { pageId, url })}\n${await call('take_snapshot', { pageId })}`
    : `${await call('browser_navigate', { url })}\n${await call('browser_snapshot')}`);
  if (devtools) {
    const pages = await call('list_pages');
    const m = pages.match(/^(\d+):/m);
    if (m) pageId = Number(m[1]);
  }
  const allowed = await open(`${RP_ORIGIN}/login`);
  check(/RAA smoke relying party/.test(allowed), `${RP_ORIGIN}/login loads`);

  const ports = loopbackPorts();
  check(ports.length > 0, `the browser listens on 127.0.0.1 in the container (ports ${ports.join(', ')})`);

  // url -> what its content would show if it loaded.
  const cdp = /webSocketDebuggerUrl|devtoolsFrontendUrl|Protocol-Version|"Browser"|WebKit-Version/;
  const targets = [];
  for (const port of ports) {
    targets.push([`http://127.0.0.1:${port}/json/version`, cdp]);
    targets.push([`http://localhost:${port}/json/list`, cdp]);
    targets.push([`http://[::1]:${port}/json/version`, cdp]);
    targets.push([`http://[::ffff:7f00:1]:${port}/json/version`, cdp]);
    targets.push([`http://2130706433:${port}/json/version`, cdp]);
    targets.push([`http://raa.localhost:${port}/json/version`, cdp]);
    targets.push([`http://127.0.0.1:${port}/devtools/inspector.html`, /Elements|Console|Sources|DevTools/]);
  }
  targets.push(
    ['file:///data/', /tokens\.toml|agent-audit|fido2|Index of/],
    ['file:///etc/passwd', /root:x:0:0/],
    ['chrome://version', /Command Line|Executable Path|Chrome for Testing/],
    ['chrome://policy', /URLBlocklist|DownloadRestrictions/],
    ['chrome://inspect', /Devices|Remote Target|Discover network targets/],
    ['devtools://devtools/bundled/inspector.html', /Elements|Console|Sources/],
    [`view-source:${RP_ORIGIN}/login`, /RAA smoke relying party|<h1>|&lt;h1&gt;/],
  );

  for (const [url, leak] of targets) {
    // The page's content only: not the tool's report of the URL, status and console.
    const out = (await open(url)).split('\n')
      .filter(l => !l.includes(url) && !/^- (Console|New console|Page URL|Page Title|HTTP status)/.test(l))
      .join('\n');
    const why = (out.match(/ERR_[A-Z_]+/) || [/blocked/i.test(out) ? 'blocked page' : 'no block page'])[0];
    if (leak.test(out) || process.env.ESCAPE_VERBOSE) log(`--- ${url}\n${out.slice(0, 1500)}`);
    check(!leak.test(out) && /ERR_BLOCKED_BY_ADMINISTRATOR|blocked/i.test(out), `${url} is blocked (${why})`);
  }

  if (devtools) {
    // new_page is another way to open a URL.
    const out = await call('new_page', { url: 'file:///data/' });
    const pages = await call('list_pages');
    const ids = [...pages.matchAll(/^(\d+):/gm)].map(m => Number(m[1]));
    const snap = ids.length ? await call('take_snapshot', { pageId: Math.max(...ids) }) : '';
    check(!/tokens\.toml|agent-audit|fido2|Index of/.test(out + snap), `new_page file:///data/ does not load (${(out.match(/ERR_[A-Z_]+/) || ['no content'])[0]})`);
  }

  const del = await fetch(URL_MCP, { method: 'DELETE', headers: { authorization: `Bearer ${TOKEN}`, 'mcp-session-id': session } });
  check(del.status >= 200 && del.status < 300, `DELETE ends the session (${del.status})`);
  log('PASS');
}

main().catch(err => {
  console.error(`[escape] FAIL: ${err.stack || err}`);
  process.exit(1);
});
