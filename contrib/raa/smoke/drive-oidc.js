'use strict';
// The remote agents of contrib/raa/smoke-oidc.sh (through agentgateway) and of the chart's multi-user
// test (through the Service): two Kanidm users, each with their own browser session on raa-gateway.
//
//   node drive-oidc.js   (configuration in the environment, see below)
//
// MCP_URL       the endpoint that the agents use
// RAA_URL       optional: raa-gateway's own endpoint, if MCP_URL is an MCP gateway in front of it
// ADVERTISED    optional: set if raa-gateway advertises the identity provider (`resource`)
// USERS         output of `kanidm.js setup`
// RP_ORIGIN     the relying party, as the browsers open it
// DRIVE_STEPS   `register,signin` or `signin` (after the container and its volume were replaced)
// KANIDM_*      see kanidm.js

const { accessToken, refresh, serverMetadata } = require('./kanidm');

const { MCP_URL, RP_ORIGIN } = process.env;
const RAA_URL = process.env.RAA_URL || MCP_URL;
const USERS = JSON.parse(process.env.USERS);
const REGISTER = (process.env.DRIVE_STEPS || '').includes('register');

const log = (...args) => console.log('[drive]', ...args);
function check(condition, message) {
  if (!condition) throw new Error(`check failed: ${message}`);
  log(`ok: ${message}`);
}

function send(token, message, session, url = MCP_URL, headers = {}) {
  return fetch(url, {
    method: message ? 'POST' : 'DELETE',
    headers: {
      ...(token && { authorization: `Bearer ${token}` }),
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      ...(session && { 'mcp-session-id': session }),
      ...headers,
    },
    body: message && JSON.stringify({ jsonrpc: '2.0', ...message }),
  });
}

const INITIALIZE = { id: 1, method: 'initialize', params: {
  protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'raa-smoke', version: '0' },
} };

class Agent {
  constructor(name, url = MCP_URL) {
    this.name = name;
    /** The user's account at the website. */
    this.account = name;
    this.url = url;
    this.requests = 0;
  }

  /** The user's access token, refreshed every few requests as a long session does. */
  async token() {
    if (!this.tokens) this.tokens = await accessToken(this.name, USERS[this.name].password);
    else if (!this.keepsToken && this.requests % 5 === 0) this.tokens = await refresh(this.tokens.refresh_token);
    this.requests += 1;
    return this.tokens.access_token;
  }

  async post(message, session) {
    return send(await this.token(), message, session, this.url);
  }

  async request(message, session = this.session) {
    const res = await this.post(message, session);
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
    await this.navigate();
  }

  navigate(query = '') {
    return this.call('browser_navigate', { url: `${RP_ORIGIN}/login${query}` });
  }

  end() { return this.token().then(token => send(token, null, this.session, this.url)); }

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

/** Alice's token as a client gets it that knows nothing but the URL (MCP authorization, RFC 9728). */
async function discoverAndLogIn() {
  const refused = await send(null, INITIALIZE, undefined, RAA_URL);
  const challenge = refused.headers.get('www-authenticate') || '';
  const parameter = name => (new RegExp(`${name}="([^"]*)"`).exec(challenge) || [])[1];
  check(refused.status === 401 && parameter('resource_metadata'), `without a token: 401, ${challenge}`);
  const metadata = await (await fetch(parameter('resource_metadata'))).json();
  check(metadata.resource === RAA_URL, `the metadata is for ${RAA_URL}`);
  const server = await serverMetadata(metadata.authorization_servers[0]);
  check(server.code_challenge_methods_supported.includes('S256') && server.token_endpoint, `it leads to ${server.issuer}`);
  return (await accessToken('alice', USERS.alice.password, parameter('scope'), metadata.resource)).access_token;
}

async function main() {
  if (process.env.ADVERTISED) {
    const token = await discoverAndLogIn();
    const opened = await send(token, INITIALIZE, undefined, RAA_URL);
    check(opened.ok, 'a client that knows only the URL signs alice in');
    await send(token, null, opened.headers.get('mcp-session-id'), RAA_URL);
  }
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
  // Without a username the site accepts any passkey: each browser offers only its own user's.
  for (const agent of agents) {
    check(await agent.press('Sign in with a passkey', '') === `Signed in as ${agent.name}`, `${agent.name}'s browser finds only the passkey of ${agent.name}`);
  }
  const other = await bob.call('browser_snapshot', {}, alice.session).then(() => 200, err => err.status);
  check(other === 404, "bob cannot use alice's session (404)");
  // agentgateway answers 202 to any DELETE, so what counts is that the session goes on.
  await send(await bob.token(), null, alice.session);
  check(await alice.signsIn(), "bob cannot end alice's session: alice signs in again");
  const carol = (await accessToken('carol', USERS.carol.password)).access_token;
  check((await send(carol, INITIALIZE, undefined, RAA_URL)).status === 403, 'carol, who has the scope but is not a listed user, is refused (403)');
  const refused = await accessToken('mallory', USERS.mallory.password).then(() => false, err => /refused/.test(err.message));
  check(refused, 'Kanidm refuses mallory, who is not in the group, the scope');
  const unscoped = (await accessToken('mallory', USERS.mallory.password, 'openid')).access_token;
  check((await send(unscoped, INITIALIZE)).status === 403, "mallory's token without the scope is refused (403)");
  if (RAA_URL !== MCP_URL) {
    check((await send(unscoped, INITIALIZE, undefined, RAA_URL)).status === 403, 'raa-gateway itself refuses it too (403)');
  }
  for (const agent of agents) {
    const ended = await agent.end();
    check(ended.ok, `${agent.name} ends the session (${ended.status})`);
  }
  log('PASS');
}

module.exports = { Agent, INITIALIZE, send };

if (require.main === module) {
  main().catch(err => {
    console.error(`[drive] FAIL: ${err.stack || err}`);
    process.exit(1);
  });
}
