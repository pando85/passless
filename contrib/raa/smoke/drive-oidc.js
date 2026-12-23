'use strict';
// The remote agents of contrib/raa/smoke-oidc.sh: two Kanidm users, each with their own browser
// session, through agentgateway to raa-gateway.
//
//   node drive-oidc.js   (configuration in the environment, see below)
//
// MCP_URL       the MCP gateway's endpoint
// USERS         output of `kanidm.js setup`
// RP_ORIGIN     the relying party, as the browsers open it
// DRIVE_STEPS   `register,signin` or `signin` (after the container and its volume were replaced)
// KANIDM_*      see kanidm.js

const { accessToken, refresh } = require('./kanidm');

const { MCP_URL, RP_ORIGIN } = process.env;
const USERS = JSON.parse(process.env.USERS);
const REGISTER = process.env.DRIVE_STEPS.includes('register');

const log = (...args) => console.log('[drive]', ...args);
function check(condition, message) {
  if (!condition) throw new Error(`check failed: ${message}`);
  log(`ok: ${message}`);
}

function send(token, message, session) {
  return fetch(MCP_URL, {
    method: message ? 'POST' : 'DELETE',
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      ...(session && { 'mcp-session-id': session }),
    },
    body: message && JSON.stringify({ jsonrpc: '2.0', ...message }),
  });
}

const INITIALIZE = { id: 1, method: 'initialize', params: {
  protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'raa-smoke', version: '0' },
} };

class Agent {
  constructor(name) {
    this.name = name;
    this.requests = 0;
  }

  /** The user's access token, refreshed every few requests as a long session does. */
  async token() {
    if (!this.tokens) this.tokens = await accessToken(this.name, USERS[this.name].password);
    else if (this.requests % 5 === 0) this.tokens = await refresh(this.tokens.refresh_token);
    this.requests += 1;
    return this.tokens.access_token;
  }

  async request(message, session = this.session) {
    const res = await send(await this.token(), message, session);
    const text = await res.text();
    if (!res.ok) throw Object.assign(new Error(`${this.name}: ${message.method}: ${res.status} ${text}`), { status: res.status });
    if (message.method === 'initialize') this.session = res.headers.get('mcp-session-id');
    const data = text.split('\n').find(line => line.startsWith('data: {'));
    return text ? JSON.parse(data ? data.slice('data: '.length) : text) : null;
  }

  async call(name, args = {}, session = this.session) {
    const { error, result } = await this.request({ id: this.requests + 2, method: 'tools/call', params: { name, arguments: args } }, session);
    if (error || result.isError) throw new Error(`${this.name}: ${name}: ${JSON.stringify(error || result.content)}`);
    return result.content.map(part => part.text || '').join('\n');
  }

  async open() {
    await this.request(INITIALIZE);
    await this.request({ method: 'notifications/initialized' });
    await this.call('browser_navigate', { url: `${RP_ORIGIN}/login` });
  }

  /** Press a button of the RP's page for `username`; returns the page's status line. */
  async press(button, username) {
    const page = await this.call('browser_snapshot');
    const ref = label => page.match(new RegExp(`"${label}".*?\\[ref=(\\w+)\\]`))[1];
    await this.call('browser_type', { element: 'Username', target: ref('Username'), text: username });
    await this.call('browser_click', { element: button, target: ref(button) });
    for (const deadline = Date.now() + 60000; Date.now() < deadline;) {
      const status = (await this.call('browser_snapshot')).match(/status.*?: (.*)/);
      if (status && !/in progress/.test(status[1])) return status[1];
      await new Promise(resolve => setTimeout(resolve, 250));
    }
    throw new Error(`${this.name}: ${button}: still in progress after 60 s`);
  }

  async signsIn(username = this.name) {
    return (await this.press('Sign in with a passkey', username)) === `Signed in as ${username}`;
  }
}

async function main() {
  const agents = ['alice', 'bob'].map(name => new Agent(name));
  const [alice, bob] = agents;
  await Promise.all(agents.map(agent => agent.open()));

  for (const agent of agents) {
    if (REGISTER) {
      check(await agent.press('Create passkey', agent.name) === `Passkey created as ${agent.name}`, `${agent.name} creates a passkey`);
    }
    check(await agent.signsIn(), `${agent.name} signs in`);
  }
  check(!await bob.signsIn('alice'), "bob cannot use alice's passkey");
  check(!await alice.signsIn('bob'), "alice cannot use bob's passkey");
  check(await alice.signsIn(), 'alice signs in again');
  const other = await bob.call('browser_snapshot', {}, alice.session).then(() => 200, err => err.status);
  check(other === 404, "bob cannot use alice's session (404)");
  const refused = await accessToken('mallory', USERS.mallory.password).then(() => false, err => /refused/.test(err.message));
  check(refused, 'Kanidm refuses mallory, who is not in the group, the scope');
  const unscoped = (await accessToken('mallory', USERS.mallory.password, 'openid')).access_token;
  check((await send(unscoped, INITIALIZE)).status === 403, "mallory's token without the scope is refused (403)");
  if (process.env.RAA_URL) {
    const direct = await fetch(process.env.RAA_URL, { method: 'POST', headers: { authorization: `Bearer ${unscoped}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream' }, body: JSON.stringify({ jsonrpc: '2.0', ...INITIALIZE }) });
    check(direct.status === 403, 'raa-gateway itself refuses it too (403)');
  }
  for (const agent of agents) {
    const ended = await send(await agent.token(), null, agent.session);
    check(ended.ok, `${agent.name} ends the session (${ended.status})`);
  }
  log('PASS');
}

main().catch(err => {
  console.error(`[drive] FAIL: ${err.stack || err}`);
  process.exit(1);
});
