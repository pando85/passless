'use strict';
// `raa-gateway` (tools/raa-gateway, docs/plans/raa-poc.md W2) in front of the real `passless agent mcp playwright` (or `chrome-devtools`):
// each MCP session over HTTP is one wrapper process the gateway spawns for the token's profile. The gateway runs with
// the daemon's own CLI environment (the hermetic HOME/XDG_*/PASSLESS_* of the scenario), of which every wrapper gets the
// gateway's allowlist (session.rs WRAPPER_ENV) plus the npx stand-in's variables, and with the harness's npx stand-in first on PATH (the gateway passes no `--npx`, as a real deployment would not).
// Its token file and audit log live in the scenario's temp root.

const fs = require('node:fs');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');

const { ensureBuilt } = require('./build');
const { descendants, processesMentioning } = require('./env');
const { HttpMcpClient, StatelessMcpClient } = require('./mcp-client');
const { npxOnPath, toolText, holderProcesses, browserProcesses } = require('./adapters');
const { auditEvents, waitFor } = require('./helpers');
const { REPO_ROOT } = require('./paths');

const sleep = ms => new Promise(r => setTimeout(r, ms));
const cmdline = pid => { try { return fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8').split('\0').filter(Boolean); } catch { return []; } };

let serial = 0;

/** A tool allowlist of the gateway, read from its source (`name` in tools/raa-gateway/src/allowlist.rs). */
function sourceList(name) {
  const src = fs.readFileSync(path.join(REPO_ROOT, 'tools', 'raa-gateway', 'src', 'allowlist.rs'), 'utf8');
  const body = new RegExp(`pub const ${name}: &\\[&str\\] = &\\[([\\s\\S]*?)\\];`).exec(src);
  if (!body) throw new Error(`${name} not found in tools/raa-gateway/src/allowlist.rs`);
  return [...body[1].matchAll(/"([^"]+)"/g)].map(m => m[1]);
}
/** The default allowlist of each MCP server the gateway can run (`--server`). */
const PLAYWRIGHT_TOOLS = sourceList('PLAYWRIGHT_TOOLS');
const CHROME_DEVTOOLS_TOOLS = sourceList('CHROME_DEVTOOLS_TOOLS');
/** The Playwright allowlist, the gateway's default server. */
const DEFAULT_TOOLS = PLAYWRIGHT_TOOLS;

/**
 * Start `raa-gateway serve` for `stack` on an ephemeral loopback port.
 * @param {object} stack
 * @param {object} [o]
 * @param {number} [o.idleTimeout]           `--idle-timeout` seconds (gateway default 900)
 * @param {number} [o.maxSessionsPerToken]   `--max-sessions-per-token`
 * @param {string} [o.server]               `--server` (`playwright` by default, or `chrome-devtools`)
 * @param {string[]} [o.allowTools]          `--allow-tool` each (replaces the default server's allowlist)
 * @param {boolean} [o.withAccessTool]       `--with-access-tool`
 * @param {string[]} [o.passEnv]             further `--pass-env` names (the npx stand-in's variables are always passed)
 * @param {Array<{id:string,profile:string,server?:string}>} [o.tokens]  tokens created before the gateway starts; their values are in `gw.tokens[id]`
 * @param {string} [o.config]                 text of a configuration file (`--config`), e.g. `[[oidc]]` tables
 */
async function startGateway(stack, o = {}) {
  const { env } = stack;
  const bins = ensureBuilt();
  const n = ++serial;
  const dir = path.join(env.dirs.work, `gateway-${n}`);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tokensPath = path.join(dir, 'tokens.toml');
  const auditPath = path.join(env.dirs.logs, `gateway-${n}-audit.jsonl`);
  const logFile = path.join(env.dirs.logs, `gateway-${n}.log`);
  const gwEnv = {
    ...stack.daemon.cliEnv,
    PATH: `${npxOnPath(stack)}:${stack.daemon.cliEnv.PATH}`,
    RUST_LOG: 'info,raa_gateway=debug',
    RUST_LOG_STYLE: 'never',
  };
  // As in the container: only the daemon gets the stores' key.
  delete gwEnv.PASSLESS_ENCRYPTION_KEY;
  const tokenCli = (...args) => execFileSync(bins.gateway, ['token', ...args, '--tokens', tokensPath], { env: gwEnv, encoding: 'utf8', timeout: 30000 });

  const gw = {
    bin: bins.gateway, dir, tokensPath, auditPath, logFile, env: gwEnv, tokens: {}, child: null, url: null, base: null,
    /** `raa-gateway token create`: returns the token (printed once) and remembers it in `gw.tokens[id]`. */
    createToken(id, profile, server) {
      const token = tokenCli('create', '--id', id, '--profile', profile, ...(server ? ['--server', server] : [])).trim();
      if (!/^[A-Za-z0-9_-]{40,}$/.test(token)) throw new Error(`token create printed no token: ${JSON.stringify(token)}`);
      gw.tokens[id] = token;
      return token;
    },
    /** `raa-gateway token revoke`. */
    revoke(id) { tokenCli('revoke', '--id', id); },
    /** `raa-gateway token list`: [{id, profile, created, server}] (`server` is null when the token names none). */
    list() {
      return tokenCli('list').split('\n').filter(Boolean).map(l => {
        const [id, profile, created, server] = l.split('\t');
        return { id, profile, created, server: server && server !== '-' ? server : null };
      });
    },
    /** An HTTP MCP client for `token` (a raw string; `null` sends no Authorization header). */
    client(token) { return new HttpMcpClient({ url: gw.url, token }); },
    /** The same for the MCP revision without sessions. */
    statelessClient(token) { return new StatelessMcpClient({ url: gw.url, token }); },
    /** The gateway's audit log: one object per line. */
    audit() {
      if (!fs.existsSync(auditPath)) return [];
      return fs.readFileSync(auditPath, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
    },
    auditText: () => (fs.existsSync(auditPath) ? fs.readFileSync(auditPath, 'utf8') : ''),
    /** The gateway's stderr (with the wrappers' own, which they inherit). */
    log: () => (fs.existsSync(logFile) ? fs.readFileSync(logFile, 'utf8') : ''),
    /** PIDs of the wrapper processes (`passless agent mcp <server>`, any server by default) the gateway runs now. */
    wrappers(server) {
      if (!gw.child || gw.child.exitCode !== null) return [];
      return descendants(gw.child.pid).filter(pid => {
        const argv = cmdline(pid);
        return argv[0] === stack.daemon.bin && argv[1] === 'agent' && argv[2] === 'mcp'
          && (server ? argv[3] === server : ['playwright', 'chrome-devtools'].includes(argv[3]));
      });
    },
    async healthz() {
      const res = await fetch(`${gw.base}/healthz`, { signal: AbortSignal.timeout(10000) });
      return { status: res.status, text: await res.text() };
    },
    /** SIGTERM (graceful: every session is ended), then SIGKILL of whatever is left. */
    async stop(signal = 'SIGTERM') {
      const child = gw.child;
      if (!child) return;
      if (child.exitCode === null && child.signalCode === null) {
        try { process.kill(child.pid, signal); } catch { /* gone */ }
        for (let i = 0; i < 200 && child.exitCode === null && child.signalCode === null; i++) await sleep(100);
      }
      env.killTree(child.pid);
    },
  };

  for (const t of o.tokens || []) gw.createToken(t.id, t.profile, t.server);

  const args = ['serve', '--tokens', tokensPath, '--listen', '127.0.0.1:0', '--passless', stack.daemon.bin, '--audit-log', auditPath];
  if (o.config) {
    const config = path.join(dir, 'gateway.toml');
    fs.writeFileSync(config, o.config, { mode: 0o600 });
    args.push('--config', config);
  }
  if (o.server) args.push('--server', o.server);
  if (o.idleTimeout !== undefined) args.push('--idle-timeout', String(o.idleTimeout));
  if (o.maxSessionsPerToken !== undefined) args.push('--max-sessions-per-token', String(o.maxSessionsPerToken));
  for (const tool of o.allowTools || []) args.push('--allow-tool', tool);
  if (o.withAccessTool) args.push('--with-access-tool');
  // The wrappers get a reduced environment (session.rs WRAPPER_ENV): the npx stand-in's own variables are passed by name.
  args.push('--pass-env', ['AGENT_E2E_NPX_LOG', 'AGENT_E2E_NPX_MODULES', ...(o.passEnv || [])].join(','));
  const out = fs.openSync(logFile, 'a');
  // The gateway looks up the RP's host; the preloaded library answers for `.test` (lib/test-dns.c). The wrappers do not get it.
  const child = env.spawnTracked(spawn, bins.gateway, args, { env: { ...gwEnv, LD_PRELOAD: bins.testDns }, cwd: dir, stdio: ['ignore', out, out] });
  fs.closeSync(out);
  gw.child = child;
  gw.args = args;

  const deadline = Date.now() + 20000;
  for (;;) {
    const m = /listening on (http:\/\/[\d.]+:\d+)\/mcp/.exec(gw.log());
    if (/LD_PRELOAD cannot be preloaded/.test(gw.log())) throw new Error(`the gateway did not load ${bins.testDns}: ${gw.log().slice(0, 600)}`);
    if (m) { gw.base = m[1]; gw.url = `${m[1]}/mcp`; break; }
    if (child.exitCode !== null || child.signalCode !== null) throw new Error(`raa-gateway exited (${child.exitCode ?? child.signalCode}): ${gw.log().slice(-1200)}`);
    if (Date.now() > deadline) { env.killTree(child.pid); throw new Error(`raa-gateway did not listen within 20 s: ${gw.log().slice(-1200)}`); }
    await sleep(100);
  }
  return gw;
}

const alive = pid => { try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; } };

/** The principal sessions of `profile` the daemon lists as live (`agent-admin principals list`). */
async function liveSessions(stack, profile) {
  return (await stack.daemon.adminJson('principals', 'list', '--profile', profile)).sessions.map(s => s.session_id);
}

/**
 * What the gateway's live sessions run now: the wrapper processes and their trees (the Playwright MCP server under each),
 * the principal sessions (`mcp-session-holder`) and managed browsers of the run, the principal sessions the daemon lists
 * for `profile`, and the browser leases it has audited for it. Take it while only the session under test is live.
 */
async function footprint(stack, gw, profile) {
  const wrappers = gw.wrappers();
  const audit = auditEvents(await stack.daemon.audit());
  return {
    profile,
    wrappers,
    tree: wrappers.flatMap(pid => [pid, ...descendants(pid)]),
    holders: holderProcesses(stack, processesMentioning),
    browsers: browserProcesses(stack, processesMentioning),
    sessions: await liveSessions(stack, profile),
    leases: audit.filter(e => e.kind === 'browser_lease.launch' && e.profile_id === profile).map(e => e.lease_id),
  };
}

/**
 * Wait until everything in `fp` (a `footprint`) is gone: every process has exited, the daemon no longer lists the
 * principal sessions, and it has audited each browser lease's end: `browser_lease.revoke` with reason `principal_exit`
 * (the session that held it ended) and `browser_lease.cleanup`. Returns the revoke records.
 */
async function assertEnded(stack, fp, what, timeoutMs = 30000) {
  const live = () => [...fp.tree, ...fp.holders, ...fp.browsers].filter(alive);
  await waitFor(`${what}: the wrapper, its Playwright MCP server, the principal session and the browser to exit`,
    () => live().length === 0, { timeoutMs, intervalMs: 200 }).catch(e => {
    throw new Error(`${e.message}; still running: ${live().map(pid => `${pid} ${cmdline(pid).slice(0, 4).join(' ')}`).join('; ')}`);
  });
  await waitFor(`${what}: the daemon to drop the principal session`, async () => {
    const now = await liveSessions(stack, fp.profile);
    return fp.sessions.every(id => !now.includes(id));
  }, { timeoutMs, intervalMs: 500 });
  let revokes = [];
  await waitFor(`${what}: the daemon to audit each lease's revoke (principal_exit) and cleanup`, async () => {
    const audit = auditEvents(await stack.daemon.audit());
    revokes = fp.leases.map(id => audit.find(e => e.kind === 'browser_lease.revoke' && e.lease_id === id));
    return revokes.every(Boolean) && fp.leases.every(id => audit.some(e => e.kind === 'browser_lease.cleanup' && e.lease_id === id));
  }, { timeoutMs, intervalMs: 500 });
  for (const r of revokes) if (r.reason !== 'principal_exit') throw new Error(`${what}: lease ${r.lease_id} revoked for ${JSON.stringify(r.reason)}, not principal_exit`);
  return revokes;
}

const reEscape = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * The `ref` of an element in a Playwright MCP accessibility snapshot (the YAML a browser tool returns), e.g.
 * `- button "Create passkey" [ref=e6]`. Throws with the snapshot when there is none.
 */
function snapshotRef(text, role, name) {
  const m = new RegExp(`- ${role} "${reEscape(name)}"[^\\n]*\\[ref=([\\w-]+)\\]`).exec(text);
  if (!m) throw new Error(`no ${role} "${name}" in the snapshot:\n${text.slice(0, 2000)}`);
  return m[1];
}

/** The text of the page's `role="status"` element in a snapshot (`- status [ref=e9]: Signed in as alice`). */
function snapshotStatus(text) {
  const m = /- status(?: "[^"]*")? \[ref=[\w-]+\]:\s*(.*)/.exec(text);
  if (!m) return null;
  const status = m[1].trim();
  if (status.startsWith('"')) {
    try { return JSON.parse(status); } catch { return status; } // YAML quotes a text with a colon
  }
  return status;
}

/**
 * Press `button` at `rp`'s login page as `username`, with allowlisted tools only: the settled status line and how long it
 * took.
 */
async function pressLogin(client, rp, username, button) {
  const call = async (name, args) => {
    const res = await client.callTool(name, args, 120000);
    if (res.isError) throw new Error(`${name}: ${toolText(res).slice(0, 800)}`);
    return toolText(res);
  };
  client.refKey ||= 'target' in ((await client.listTools()).find(t => t.name === 'browser_click').inputSchema.properties) ? 'target' : 'ref';
  await call('browser_navigate', { url: `${rp.origin}/login` });
  const page = await call('browser_snapshot', {});
  const el = (role, name) => ({ element: name, [client.refKey]: snapshotRef(page, role, name) });
  await call('browser_type', { ...el('textbox', 'Username'), text: username });
  const start = Date.now();
  await call('browser_click', el('button', button));
  let status;
  await waitFor(`${username}: ${button}`, async () => {
    status = snapshotStatus(await call('browser_snapshot', {}));
    return status !== null && !/^Working/.test(status);
  }, { timeoutMs: 45000, intervalMs: 100 });
  return { status, ms: Date.now() - start };
}

module.exports = { startGateway, footprint, assertEnded, snapshotRef, snapshotStatus, pressLogin, DEFAULT_TOOLS, PLAYWRIGHT_TOOLS, CHROME_DEVTOOLS_TOOLS };
