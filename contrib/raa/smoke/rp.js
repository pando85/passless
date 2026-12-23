'use strict';
// Test relying party for contrib/raa/smoke.sh, run in a sidecar container whose network alias is
// the RP ID. It is the agent E2E harness RP (tests/agent-e2e/lib/rp-server.js: real verification
// with @simplewebauthn/server, results at GET /api/state) served on 0.0.0.0:443, plus a /login page
// with a form and buttons, so an agent can register and sign in with plain clicks: the gateway
// does not allow page evaluation.
//
//   node rp.js <rp-id> <tls-key> <tls-cert-chain>

const fs = require('node:fs');
const https = require('node:https');

const { RpServer } = require('./lib/rp-server');

const [host, key, cert] = process.argv.slice(2);
if (!host || !key || !cert) {
  console.error('usage: node rp.js <rp-id> <tls-key> <tls-cert-chain>');
  process.exit(2);
}

const LOGIN_PAGE = `<!doctype html><meta charset="utf-8"><title>RAA smoke RP</title>
<h1>RAA smoke relying party</h1>
<label>Username <input id="username" name="username" autocomplete="username webauthn"></label>
<button id="register" type="button">Create passkey</button>
<button id="signin" type="button">Sign in with a passkey</button>
<p id="status" role="status">Idle</p>
<script src="/rp.js"></script>
<script>
  const status = document.getElementById('status');
  const username = () => document.getElementById('username').value;
  async function run(label, done, call) {
    status.textContent = label + ' in progress';
    const r = await call();
    status.textContent = r.ok ? done + ' as ' + r.username : label + ' failed: ' + (r.name || '') + ' ' + (r.message || r.error || '');
  }
  document.getElementById('register').onclick = () =>
    run('Registration', 'Passkey created', () => e2e.register({ username: username() }));
  document.getElementById('signin').onclick = () =>
    run('Sign-in', 'Signed in', () => e2e.authenticate({ username: username() }));
</script>
`;

const rp = new RpServer({ name: 'raa-smoke', host, tls: { key, cert }, sessions: true });
const server = https.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(cert) }, (req, res) => {
  const url = new URL(req.url, 'http://x');
  // An open redirect, for smoke/escape.js: the gateway checks only the URL it is given, so a
  // redirect from an allowed page is how a page reaches what the gateway refuses (the browser
  // policy's job).
  if (req.method === 'GET' && url.pathname === '/redirect' && url.searchParams.get('to')) {
    res.writeHead(302, { location: url.searchParams.get('to'), 'cache-control': 'no-store' });
    return res.end();
  }
  if (req.method === 'GET' && url.pathname === '/login') {
    res.writeHead(200, { 'content-type': 'text/html', 'cache-control': 'no-store' });
    return res.end(LOGIN_PAGE);
  }
  return rp._handle(req, res).catch(err => {
    res.writeHead(500, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: String((err && err.message) || err) }));
  });
});
server.listen(443, '0.0.0.0', () => console.log(`rp: ${rp.origin} listening on 0.0.0.0:443`));
for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => process.exit(0));
