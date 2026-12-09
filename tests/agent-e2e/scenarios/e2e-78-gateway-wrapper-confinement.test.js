'use strict';
const fs = require('node:fs');
const path = require('node:path');

const { scenario, assert } = require('../lib/scenario');
const { waitFor } = require('../lib/helpers');
const { descendants } = require('../lib/env');
const { toolText } = require('../lib/adapters');

const profiles = { remote: { mode: 'same-user', rules: [{ rp: 'rp-a.test', authenticate: 'allow', register: 'deny' }] } };
/** JSON-RPC error code of the gateway's refusals (`REFUSED_CODE` in tools/raa-gateway/src/allowlist.rs). */
const REFUSED = -32602;

const environ = pid => {
  try { return Object.fromEntries(fs.readFileSync(`/proc/${pid}/environ`, 'utf8').split('\0').filter(Boolean).map(kv => [kv.slice(0, kv.indexOf('=')), kv.slice(kv.indexOf('=') + 1)])); } catch { return null; }
};
const cwdOf = pid => { try { return fs.readlinkSync(`/proc/${pid}/cwd`); } catch { return null; } };
const cmdline = pid => { try { return fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8').split('\0').filter(Boolean); } catch { return []; } };
const filesUnder = dir => {
  const out = [];
  const walk = d => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else out.push(p); } };
  if (fs.existsSync(dir)) walk(dir);
  return out;
};

// Catalogue E2E-78 (RAA V1 security review H1, L5): what a gateway session's wrapper and its Playwright MCP server can
// reach on the gateway host. Through a real session:
//   - `browser_take_screenshot` and `browser_snapshot` list no `filename` argument, and a call with one is refused
//     (-32602, audit outcome `refused`) without a file being written, wherever it points;
//   - the wrapper (and the Playwright MCP server, which inherits it) runs in a fresh `raa-session-*` directory of mode
//     0700 in the gateway's temp dir, removed with every file in it when the session ends (DELETE);
//   - their environment is the gateway's allowlist: the gateway's own RUST_LOG and the daemon-only PASSLESS_* variables
//     of its environment do not reach them, the external principal and the hermetic HOME/XDG_* do.
// Screenshots and snapshots without `filename` still work. Port-only: Playwright MCP needs a CDP endpoint (ADR 0014 §4.3).
scenario({ id: 'E2E-78', title: 'raa-gateway: no file arguments, a private working directory and a reduced environment for each wrapper', ci: true, timeoutMs: 180000 }, async ctx => {
  const stack = await ctx.stack({ rps: { a: { host: 'rp-a.test' } }, profiles });
  const gw = await stack.gateway({ tokens: [{ id: 'agent1', profile: 'remote' }] });
  assert.ok(gw.env.RUST_LOG && gw.env.PASSLESS_LOCAL_PATH && gw.env.PASSLESS_E2E_AUTO_ACCEPT_UV, 'the gateway runs with variables a wrapper must not get');
  const client = gw.client(gw.tokens.agent1);
  await client.initialize();

  const tools = await client.listTools();
  for (const name of ['browser_take_screenshot', 'browser_snapshot']) {
    const tool = tools.find(t => t.name === name);
    assert.ok(tool, `${name} is listed`);
    assert.ok(!('filename' in (tool.inputSchema.properties || {})), `${name} lists no filename: ${JSON.stringify(tool.inputSchema)}`);
    assert.ok(!(tool.inputSchema.required || []).includes('filename'));
  }

  const nav = await client.callTool('browser_navigate', { url: `${stack.rp.a.origin}/sw` }, 120000);
  assert.ok(!nav.isError, `browser_navigate: ${toolText(nav).slice(0, 600)}`);

  const [wrapper] = gw.wrappers('playwright');
  assert.ok(wrapper, 'the session runs a Playwright wrapper');
  const dir = cwdOf(wrapper);
  assert.ok(dir && path.basename(dir).startsWith('raa-session-'), `the wrapper's working directory: ${dir}`);
  assert.equal(path.dirname(dir), fs.realpathSync(gw.env.TMPDIR), 'in the gateway temp dir');
  const st = fs.statSync(dir);
  assert.equal(st.mode & 0o777, 0o700, `mode ${(st.mode & 0o777).toString(8)}`);
  assert.equal(st.uid, process.getuid());

  const server = descendants(wrapper).find(pid => cmdline(pid).some(a => /@playwright[\\/]mcp|playwright-mcp|mcp[\\/]cli\.js/.test(a)));
  assert.ok(server, `the Playwright MCP server under the wrapper: ${descendants(wrapper).map(p => cmdline(p).slice(0, 3).join(' ')).join('; ')}`);
  assert.equal(cwdOf(server), dir, 'the Playwright MCP server inherits the directory');
  for (const pid of [wrapper, server]) {
    const env = environ(pid);
    assert.ok(env, `environ of ${pid}`);
    for (const name of ['RUST_LOG', 'RUST_LOG_STYLE', 'PASSLESS_LOCAL_PATH', 'PASSLESS_BACKEND_TYPE', 'PASSLESS_E2E_AUTO_ACCEPT_UV', 'PASSLESS_E2E_AUTO_ACCEPT_STORAGE']) {
      assert.ok(!(name in env), `${name} reached ${cmdline(pid).slice(0, 3).join(' ')}`);
    }
    assert.equal(env.PASSLESS_AGENT_EXTERNAL_PRINCIPAL, 'token:agent1');
    assert.equal(env.HOME, gw.env.HOME);
    assert.equal(env.XDG_RUNTIME_DIR, gw.env.XDG_RUNTIME_DIR);
    assert.equal(env.PASSLESS_CONFIG, gw.env.PASSLESS_CONFIG);
  }
  assert.ok(!Object.keys(environ(wrapper)).some(n => /^PLAYWRIGHT_MCP_/.test(n)), 'no Playwright MCP options from the gateway');

  const outside = path.join(stack.env.dirs.work, 'e2e-78-outside');
  const targets = [path.join(outside, 'shot.png'), path.join(dir, 'shot.png'), 'shot.png', '../shot.png'];
  for (const [tool, filename] of [...targets.map(t => ['browser_take_screenshot', t]), ...targets.map(t => ['browser_snapshot', t.replace(/png$/, 'md')])]) {
    await assert.rejects(client.callTool(tool, { filename }), e => {
      assert.ok(e.rpc, `${tool} ${filename}: a JSON-RPC error, not ${e.message}`);
      assert.equal(e.rpc.code, REFUSED, JSON.stringify(e.rpc));
      assert.match(e.rpc.message, new RegExp(`Argument 'filename' of tool '${tool}' is not available through this gateway`));
      return true;
    });
  }
  assert.ok(!fs.existsSync(outside), 'nothing was written outside');
  assert.deepEqual(filesUnder(dir).filter(f => /shot\./.test(f)), [], 'nothing was written inside');
  const refusals = gw.audit().filter(e => e.event === 'refusal');
  assert.equal(refusals.length, targets.length * 2);
  assert.ok(refusals.every(e => e.outcome === 'refused'), JSON.stringify(refusals));

  // Without `filename` both still work.
  const shot = await client.callTool('browser_take_screenshot', {});
  assert.ok(!shot.isError && shot.content.some(c => c.type === 'image'), `browser_take_screenshot: ${JSON.stringify(shot).slice(0, 400)}`);
  const snap = await client.callTool('browser_snapshot', {});
  assert.ok(!snap.isError, `browser_snapshot: ${toolText(snap).slice(0, 400)}`);

  // Whatever the server wrote stays in the session's directory and goes with it.
  const written = filesUnder(dir);
  assert.equal(await client.close(), 204);
  await waitFor('the session directory to be removed', () => !fs.existsSync(dir), { timeoutMs: 20000, intervalMs: 200 });
  ctx.t.diagnostic(`files the session left in its directory (removed with it): ${written.map(f => path.relative(dir, f)).join(', ') || 'none'}`);
});
