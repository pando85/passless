'use strict';
// Kanidm for contrib/raa/smoke-oidc.sh and the chart's multi-user test, over its HTTP API: creates the
// users, the group and the OAuth2 client, and logs users in with the authorization code flow and PKCE, as
// an MCP client does.
//
//   node kanidm.js setup   prints {"<user>": {"password", "sub"}} for alice, bob, carol and mallory

const crypto = require('node:crypto');
const fs = require('node:fs');
const https = require('node:https');
const { execFileSync } = require('node:child_process');

const HOST = process.env.KANIDM_HOST;            // as in its origin, e.g. idp.test:8443
const ADDRESS = process.env.KANIDM_ADDRESS || '127.0.0.1';   // where it is reached from here
const PORT = process.env.KANIDM_PORT;
const EXEC = process.env.KANIDM_EXEC;            // for the setup, e.g. docker exec NAME
const CA = fs.readFileSync(process.env.KANIDM_CA);
const CLIENT = 'mcp';
const REDIRECT = 'http://localhost:9999/callback';

function request(method, path, { token, body, form, headers = {} } = {}) {
  const data = form ? new URLSearchParams(form).toString() : body === undefined ? '' : JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const req = https.request({
      host: ADDRESS, port: PORT, servername: HOST.split(':')[0], ca: CA, method, path,
      headers: {
        host: HOST,
        accept: 'application/json',
        'content-length': Buffer.byteLength(data),
        ...(data && { 'content-type': form ? 'application/x-www-form-urlencoded' : 'application/json' }),
        ...(token && { authorization: `Bearer ${token}` }),
        ...headers,
      },
    }, res => {
      let text = '';
      res.on('data', chunk => { text += chunk; });
      res.on('end', () => {
        let json = text;
        try { json = JSON.parse(text); } catch { /* not JSON */ }
        resolve({ status: res.statusCode, headers: res.headers, body: json });
      });
    });
    req.on('error', reject);
    req.end(data);
  });
}

async function api(method, path, options) {
  const res = await request(method, path, options);
  if (res.status >= 300) throw new Error(`Kanidm: ${method} ${path}: ${res.status} ${JSON.stringify(res.body)}`);
  return res.body;
}

/** Sets a new random password, also for people: what an administrator does on the server. */
function resetPassword(name) {
  const [command, ...args] = EXEC.split(' ');
  const out = execFileSync(command, [...args, '/sbin/kanidmd', 'scripting', 'recover-account',
    '-c', '/data/server.toml', name], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  return JSON.parse(out.trim().split('\n').pop()).output;
}

async function logIn(username, password) {
  let headers = {};
  let res;
  for (const step of [
    { init2: { username, issue: 'token', privileged: true } },
    { begin: 'password' },
    { cred: { password } },
  ]) {
    res = await request('POST', '/v1/auth', { body: { step }, headers });
    if (res.status !== 200) throw new Error(`Kanidm: login of ${username}: ${res.status} ${JSON.stringify(res.body)}`);
    const id = res.headers['x-kanidm-auth-session-id'];
    if (id) headers = { 'x-kanidm-auth-session-id': id };
  }
  if (!res.body.state.success) throw new Error(`Kanidm: login of ${username}: ${JSON.stringify(res.body)}`);
  return res.body.state.success;
}

/** alice, bob and carol are in the group that gets the scope `mcp_passless`; mallory is not. */
async function setup() {
  const token = await logIn('idm_admin', resetPassword('idm_admin'));
  const names = ['alice', 'bob', 'carol', 'mallory'];
  await api('POST', '/v1/group', { token, body: { attrs: { name: ['passless_users'] } } });
  for (const name of names) {
    await api('POST', '/v1/person', { token, body: { attrs: { name: [name], displayname: [name] } } });
  }
  await api('POST', '/v1/group/passless_users/_attr/member', { token, body: ['alice', 'bob', 'carol'] });
  await api('POST', '/v1/oauth2/_public', { token, body: { attrs: {
    name: [CLIENT], displayname: ['MCP gateway'],
    oauth2_rs_origin_landing: ['http://localhost:9999/'], oauth2_allow_localhost_redirect: ['true'],
  } } });
  await api('POST', `/v1/oauth2/${CLIENT}/_attr/oauth2_rs_origin`, { token, body: [REDIRECT] });
  await api('POST', `/v1/oauth2/${CLIENT}/_scopemap/idm_all_persons`, { token, body: ['openid'] });
  await api('POST', `/v1/oauth2/${CLIENT}/_scopemap/passless_users`, { token, body: ['openid', 'mcp_passless'] });
  const users = {};
  for (const name of names) {
    const sub = (await api('GET', `/v1/person/${name}`, { token })).attrs.uuid[0];
    users[name] = { password: resetPassword(name), sub };
  }
  return users;
}

/**
 * The metadata of the authorization server `issuer`, at the first place that has it: where MCP clients look, in their
 * order.
 */
async function serverMetadata(issuer) {
  const { origin, pathname } = new URL(issuer);
  if (origin !== `https://${HOST}`) throw new Error(`${issuer} is not this Kanidm`);
  for (const path of [
    `/.well-known/oauth-authorization-server${pathname}`,
    `/.well-known/openid-configuration${pathname}`,
    `${pathname}/.well-known/openid-configuration`,
  ]) {
    const { status, body } = await request('GET', path);
    if (status === 200 && body.issuer === issuer) return body;
  }
  throw new Error(`no metadata of ${issuer}`);
}

/** The token response of a new login; throws when Kanidm refuses the scopes. `resource`: as MCP clients send it. */
async function accessToken(username, password, scope = 'openid mcp_passless', resource = undefined) {
  const token = await logIn(username, password);
  const verifier = crypto.randomBytes(32).toString('base64url');
  const query = new URLSearchParams({
    response_type: 'code', client_id: CLIENT, redirect_uri: REDIRECT, scope, state: 'state',
    code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'),
    code_challenge_method: 'S256', ...(resource && { resource }),
  });
  let res = await request('GET', `/oauth2/authorise?${query}`, { token });
  if (res.body && res.body.ConsentRequested) {
    const consent = encodeURIComponent(res.body.ConsentRequested.consent_token);
    res = await request('GET', `/oauth2/authorise/permit?token=${consent}`, { token });
  }
  const code = res.headers.location && new URL(res.headers.location).searchParams.get('code');
  if (!code) throw new Error(`Kanidm: ${username} is refused (${res.status})`);
  return api('POST', '/oauth2/token', { form: {
    grant_type: 'authorization_code', code, redirect_uri: REDIRECT, client_id: CLIENT, code_verifier: verifier,
    ...(resource && { resource }),
  } });
}

const refresh = refreshToken => api('POST', '/oauth2/token', {
  form: { grant_type: 'refresh_token', refresh_token: refreshToken, client_id: CLIENT },
});

module.exports = { accessToken, refresh, serverMetadata };

if (require.main === module) {
  setup().then(users => console.log(JSON.stringify(users)), err => {
    console.error(err.message);
    process.exit(1);
  });
}
