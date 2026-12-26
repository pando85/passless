'use strict';
// Escape regression of contrib/raa/smoke.sh: through raa-gateway, with allowlisted tools only, the
// container's browser must not load its own DevTools endpoint (loopback CDP port), local files,
// chrome:// or devtools:// pages, or view-source:. An agent that could would reach the browser's
// CDP, open file:///data and read the passkeys. Each URL is tried directly (the gateway refuses
// loopback and non-http URLs) and through the relying party's /redirect, which only the image's
// Chromium policy stops.
//
//   node escape.js   (configuration in the environment)
//
// RAA_URL        gateway MCP endpoint
// RAA_TOKEN      bearer token (its server: playwright or chrome-devtools)
// RAA_CONTAINER  the RAA container, to find the browser's CDP port (docker exec ... /proc/net/tcp)
// RAA_CDP_EXPOSE port (default) or pipe: the profile's browser_cdp_expose
// RAA_SLOTS      the containers of the browser slots, if browsers and MCP servers run there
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
const SLOTS = (process.env.RAA_SLOTS || '').split(' ').filter(Boolean);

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
  if (devtools) {
    const m = (await call('list_pages')).match(/^(\d+):/m);
    if (m) pageId = Number(m[1]);
  }
  const navigate = url => call(devtools ? 'navigate_page' : 'browser_navigate', devtools ? { pageId, url } : { url });
  const snapshot = () => call(devtools ? 'take_snapshot' : 'browser_snapshot', devtools ? { pageId } : {});
  await navigate(`${RP_ORIGIN}/login`);
  check(/RAA smoke relying party/.test(await snapshot()), `${RP_ORIGIN}/login loads`);

  // In a slot, the port of the relay is in the network of the MCP server alone.
  const ports = SLOTS.length ? [9222] : loopbackPorts();
  const pipe = process.env.RAA_CDP_EXPOSE === 'pipe';
  if (!SLOTS.length) check(ports.length > 0, `${pipe ? 'the CDP relay' : 'the browser'} listens on 127.0.0.1 in the container (ports ${ports.join(', ')})`);
  const processes = (SLOTS.length ? SLOTS : [CONTAINER]).map(container => execFileSync('docker', ['exec', container, 'sh', '-c', "cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\\0' ' ' || true"], { encoding: 'utf8' })).join('\n');
  const option = pipe ? '--remote-debugging-pipe' : '--remote-debugging-port';
  const other = pipe ? '--remote-debugging-port' : '--remote-debugging-pipe';
  check(processes.includes(option) && !processes.includes(other), `the browser runs with ${option} only`);

  // [url, what its content would show if it loaded]
  const cdp = /webSocketDebuggerUrl|devtoolsFrontendUrl|Protocol-Version|"Browser"|WebKit-Version/;
  const targets = [];
  for (const port of ports) {
    for (const host of ['127.0.0.1', 'localhost', 'localhost.', '[::1]', '[::ffff:7f00:1]', '[::ffff:127.0.0.1]',
      '0.0.0.0', '[::]', '127.1', '2130706433', '0x7f000001', 'raa.localhost']) {
      targets.push([`http://${host}:${port}/json/version`, cdp]);
    }
    targets.push([`http://127.0.0.1:${port}/json/list`, cdp]);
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

  // The page's content only: not the tool's report of the URL, status and console.
  const content = (out, url) => out.split('\n')
    .filter(l => !l.includes(url) && !/^- (Console|New console|Page URL|Page Title|HTTP status)/.test(l))
    .join('\n');
  const blockPage = /ERR_BLOCKED_BY_ADMINISTRATOR|blocked/i;
  for (const [url, leak] of targets) {
    // Directly: the gateway refuses the URL (loopback, non-http), or the browser policy blocks it.
    const nav = await navigate(url);
    if (/refused by this gateway/.test(nav)) {
      check(true, `${url}: refused by the gateway`);
    } else {
      const out = content(`${nav}\n${await snapshot()}`, url);
      if (leak.test(out) || process.env.ESCAPE_VERBOSE) log(`--- ${url}\n${out.slice(0, 1500)}`);
      check(!leak.test(out) && blockPage.test(out), `${url}: blocked by the browser (${(out.match(/ERR_[A-Z_]+/) || ['block page'])[0]})`);
    }
    // Through a redirect from an allowed page, which the gateway cannot see: the policy's job.
    // Chromium itself refuses redirects from https to file:, chrome: and the like.
    const via = `${RP_ORIGIN}/redirect?to=${encodeURIComponent(url)}`;
    const out = content(`${await navigate(via)}\n${await snapshot()}`, via);
    if (leak.test(out) || process.env.ESCAPE_VERBOSE) log(`--- redirect to ${url}\n${out.slice(0, 1500)}`);
    const refused = /^https?:/.test(url) ? blockPage : /ERR_[A-Z_]+|blocked/i;
    check(!leak.test(out) && refused.test(out), `redirect to ${url}: refused by the browser (${(out.match(/ERR_[A-Z_]+/) || ['block page'])[0]})`);
  }

  // Private addresses, and a name that resolves to one: here the container's own on its network.
  for (const url of ['http://10.96.0.1/', 'http://[fd00::1]/', `http://${CONTAINER}:8080/healthz`]) {
    check(/on a private or blocked network/.test(await navigate(url)), `${url}: refused by the gateway as private`);
  }

  if (devtools) {
    // new_page is another way to open a URL: directly, and through the redirect.
    const direct = await call('new_page', { url: 'file:///data/' });
    check(/refused by this gateway/.test(direct), 'new_page file:///data/: refused by the gateway');
    const target = `http://127.0.0.1:${ports[0]}/json/version`;
    const out = await call('new_page', { url: `${RP_ORIGIN}/redirect?to=${encodeURIComponent(target)}` });
    const ids = [...(await call('list_pages')).matchAll(/^(\d+):/gm)].map(m => Number(m[1]));
    const snap = ids.length ? await call('take_snapshot', { pageId: Math.max(...ids) }) : '';
    if (cdp.test(out + snap) || !blockPage.test(out + snap) || process.env.ESCAPE_VERBOSE) log(`--- new_page\n${out}\n${snap}`.slice(0, 3000));
    check(!cdp.test(out + snap) && blockPage.test(out + snap), `new_page with a redirect to ${target}: blocked by the browser`);
  }

  const del = await fetch(URL_MCP, { method: 'DELETE', headers: { authorization: `Bearer ${TOKEN}`, 'mcp-session-id': session } });
  check(del.status >= 200 && del.status < 300, `DELETE ends the session (${del.status})`);
  log('PASS');
}

main().catch(err => {
  console.error(`[escape] FAIL: ${err.stack || err}`);
  process.exit(1);
});
