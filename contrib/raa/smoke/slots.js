'use strict';
// Sessions in browser slots, for contrib/raa/smoke.sh with SMOKE_SLOTS: one session in each slot at the same
// time, one more that finds none, and one that gets the slot of a session that ended. No browser and no MCP
// server may run next to the daemon. The kernel's Landlock must be active in each slot, and hide the launcher from
// a session: slot-npx.sh looks there first.
//
//   node slots.js   (configuration in the environment)
//
// RAA_URL        gateway MCP endpoint
// RAA_TOKEN      bearer token
// RAA_CONTAINER  the RAA container
// RAA_SLOTS      the containers of the slots
// RP_ORIGIN      a page that the browsers can open
// RAA_NO_LANDLOCK  if set, the kernel's Landlock is too old: the slots must say so

const { execFileSync, spawnSync } = require('node:child_process');

const env = name => {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set`);
  return value;
};
const URL_MCP = env('RAA_URL');
const TOKEN = env('RAA_TOKEN');
const CONTAINER = env('RAA_CONTAINER');
const SLOTS = env('RAA_SLOTS').split(' ');
const RP_ORIGIN = env('RP_ORIGIN');

const log = (...args) => console.log('[slots]', ...args);
function check(condition, message) {
  if (!condition) throw new Error(`check failed: ${message}`);
  log(`ok: ${message}`);
}

let nextId = 1;

async function request(method, session, message) {
  const headers = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'mcp-protocol-version': '2025-06-18',
    authorization: `Bearer ${TOKEN}`,
  };
  if (session) headers['mcp-session-id'] = session;
  const res = await fetch(URL_MCP, { method, headers, body: message && JSON.stringify({ jsonrpc: '2.0', ...message }) });
  const text = await res.text();
  return { status: res.status, session: res.headers.get('mcp-session-id'), text };
}

const open = () => request('POST', null, { id: nextId++, method: 'initialize', params: {
  protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'raa-smoke-slots', version: '0' },
} });

/** Open a page in the browser of a session. The answer has its snapshot, which comes from a file in the slot. */
async function browse(session) {
  await request('POST', session, { method: 'notifications/initialized' });
  const answer = await request('POST', session, { id: nextId++, method: 'tools/call', params: {
    name: 'browser_navigate', arguments: { url: `${RP_ORIGIN}/login` },
  } });
  const text = JSON.parse(answer.text).result.content.map(c => c.text || '').join('\n');
  check(/RAA smoke relying party/.test(text) && text.includes('```yaml'), 'a page loads, and its snapshot is in the answer');
}

const end = session => request('DELETE', session);

const processes = container => execFileSync('docker', ['exec', container, 'sh', '-c',
  "for p in /proc/[0-9]*/cmdline; do tr '\\0' ' ' <$p 2>/dev/null; echo; done"], { encoding: 'utf8' });

const inSlot = (slot, command) => execFileSync('docker', ['exec', slot, 'sh', '-c', command], { encoding: 'utf8' });

/** The programs of a session cannot read the files of another process, while anybody else in the container can. */
function hidesProcesses(slot) {
  const { stdout, stderr } = spawnSync('docker', ['logs', slot], { encoding: 'utf8' });
  const says = /Landlock is active \(ABI \d+\)|WARNING: Landlock is not active/.exec(stdout + stderr)?.[0];
  const active = !process.env.RAA_NO_LANDLOCK;
  check(says?.startsWith(active ? 'Landlock is active' : 'WARNING'), `${slot}: ${says}`);
  const files = ['status', 'cmdline', 'net/tcp'];
  for (const file of files) inSlot(slot, `cat /proc/1/${file} >/dev/null`);
  const seen = inSlot(slot, 'cat /tmp/look-at-launcher').trim();
  const expected = files.map(file => `${file}: ${active ? 'refused' : 'read'}`).join('\n');
  check(seen === expected, `${slot}: a session sees ${active ? 'nothing of' : 'files about'} the launcher (${seen.replaceAll('\n', ', ')})`);
}

async function main() {
  const sessions = [];
  for (const _ of SLOTS) {
    const opened = await open();
    check(opened.status === 200 && opened.session, 'a session opens');
    sessions.push(opened.session);
  }
  await Promise.all(sessions.map(browse));
  for (const slot of SLOTS) {
    const running = processes(slot);
    check(/remote-debugging-pipe/.test(running) && /playwright/i.test(running), `${slot} has a browser and an MCP server`);
    hidesProcesses(slot);
  }
  check(!/remote-debugging|--cdp-endpoint/.test(processes(CONTAINER).replace(/.*agent mcp.*/g, '')),
    'no browser and no MCP server runs next to the daemon');

  const refused = await open();
  check(refused.status === 503, `one session more is refused (${refused.status})`);
  await end(sessions.pop());
  const next = await open();
  check(next.status === 200, `the slot of a session that ended is there for the next one (${next.status})`);
  sessions.push(next.session);
  await browse(next.session);
  await Promise.all(sessions.map(end));
}

main().catch(error => { console.error(`[slots] FAILED: ${error.stack}`); process.exit(1); });
