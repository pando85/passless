'use strict';
const { scenario, assert } = require('../lib/scenario');
const { assertVerifiedAssertion, auditEvents, policyEvents } = require('../lib/helpers');
const { pressLogin } = require('../lib/gateway');
const { HttpStatusError } = require('../lib/mcp-client');

const profile = () => ({ mode: 'same-user', ownStore: true, rules: [{ rp: 'rp-a.test', authenticate: 'allow', register: 'allow' }] });

const gatewayConfig = idp => `
[[oidc]]
name = "idp"
issuer = "${idp.issuer}"
audiences = ["mcp-gateway"]
required_scopes = ["mcp_passless"]

[[oidc.users]]
subject = "alice-id"
profile = "alice"

[[oidc.users]]
subject = "mallory-id"
blocked = true

[[oidc.rules]]
claims = { "/realm_access/roles" = ["raa-staff", "raa-admins"] }
profile = "team"
shared = true
`;

const CREATE = 'Create passkey';
const SIGN_IN = 'Sign in with passkey';

// Claim rules (docs/raa/oidc.md, "One profile for a group"): dave and erin have a role that a rule maps to the shared profile
// `team`; alice has it too, but is listed with a profile of her own.
scenario({ id: 'E2E-86', exposeModes: ['port'], title: 'raa-gateway: a claim rule gives a group one profile with its passkeys, and nobody else', ci: true, timeoutMs: 240000 }, async ctx => {
  const stack = await ctx.stack({ rps: { a: { host: 'rp-a.test' } }, profiles: { alice: profile(), team: profile() }, agentsOnly: true, notify: false, idp: true, browserScope: 'session' });
  const rp = stack.rp.a;
  const gw = await stack.gateway({ config: gatewayConfig(stack.idp) });
  const token = (user, ...roles) => stack.idp.token(`${user}-id`, { realm_access: { roles } });
  const session = async (user, ...roles) => {
    const client = gw.client(token(user, ...roles));
    await client.initialize();
    return client;
  };
  const [dave, erin, alice] = await Promise.all([session('dave', 'other', 'raa-staff'), session('erin', 'raa-admins'), session('alice', 'raa-staff')]);

  // ---- one of the group creates the passkey, and both sign in with it; alice's is her own.
  assert.equal((await pressLogin(dave, rp, 'team', CREATE)).status, 'Passkey created for team');
  assert.equal((await pressLogin(alice, rp, 'alice', CREATE)).status, 'Passkey created for alice');
  assert.equal(stack.daemon.profileStore('team').length, 1);
  assert.equal(stack.daemon.profileStore('alice').length, 1);
  for (const [client, username] of [[dave, 'team'], [erin, 'team'], [alice, 'alice']]) {
    assert.equal((await pressLogin(client, rp, username, SIGN_IN)).status, `Signed in as ${username}`);
    assertVerifiedAssertion(rp, rp.authentications.at(-1), { username });
  }
  const verified = () => rp.authentications.filter(a => a.ok).length;
  const before = verified();
  assert.doesNotMatch((await pressLogin(alice, rp, 'team', SIGN_IN)).status, /^Signed in/, "alice has no use of the team's passkey");
  assert.doesNotMatch((await pressLogin(erin, rp, 'alice', SIGN_IN)).status, /^Signed in/, "nor the team of alice's");
  assert.equal(verified(), before);

  // ---- a session is its user's, also within the group, and only while they have the role.
  const status = async (bearer, sessionId) => {
    const headers = { authorization: `Bearer ${bearer}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'mcp-session-id': sessionId };
    const res = await fetch(gw.url, { method: 'POST', headers, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }) });
    await res.text();
    return res.status;
  };
  assert.equal(await status(token('dave', 'raa-staff'), dave.sessionId), 200, 'a new token goes on with the session');
  assert.equal(await status(token('erin', 'raa-staff'), dave.sessionId), 404);
  assert.equal(await status(token('dave', 'former-staff'), dave.sessionId), 403);
  for (const [user, roles, outcome] of [['dave', ['former-staff'], 'unassigned_subject'], ['mallory', ['raa-staff'], 'blocked_subject']]) {
    await assert.rejects(session(user, ...roles), e => e instanceof HttpStatusError && e.status === 403);
    const last = gw.audit().at(-1);
    assert.deepEqual([last.token_id, last.outcome], [`oidc:idp:${user}-id`, outcome]);
  }

  assert.match(gw.log(), /started for token 'oidc:idp:erin-id' \(profile 'team' by rule 1,/);
  assert.match(gw.log(), /started for token 'oidc:idp:alice-id' \(profile 'alice',/);

  // ---- the daemon's audit names each person, though they share the profile; no log has their roles.
  const signed = policyEvents(auditEvents(await stack.daemon.audit()), 'operation.terminal').filter(e => e.result === 'success');
  assert.deepEqual(signed.map(e => `${e.external_principal} ${e.action}`), [
    'oidc:idp:dave-id register', 'oidc:idp:alice-id register',
    'oidc:idp:dave-id authenticate', 'oidc:idp:erin-id authenticate', 'oidc:idp:alice-id authenticate',
  ]);
  assert.ok(!/raa-staff|raa-admins|former-staff/.test(gw.auditText() + gw.log()));
});
