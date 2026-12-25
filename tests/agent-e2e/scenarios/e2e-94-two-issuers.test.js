'use strict';
const { scenario, assert } = require('../lib/scenario');
const { assertVerifiedAssertion, auditEvents, policyEvents } = require('../lib/helpers');
const { pressLogin } = require('../lib/gateway');
const { startIdp } = require('../lib/vault');

const profile = () => ({ mode: 'same-user', ownStore: true, rules: [{ rp: 'rp-a.test', authenticate: 'allow', register: 'allow' }] });

const AUDIENCE = 'https://raa.example.org/mcp';

const gatewayConfig = (idp, cluster) => `
[[oidc]]
name = "idp"
issuer = "${idp.issuer}"
audiences = ["mcp-gateway"]
required_scopes = ["mcp_passless"]

[[oidc.users]]
subject = "alice-id"
profile = "alice"

[[oidc]]
name = "cluster"
issuer = "${cluster.issuer}"
audiences = ["${AUDIENCE}"]
sole_audience = true

[[oidc.rules]]
claims = { "/kubernetes.io/namespace" = "agents" }
profile = "agents"
shared = true
`;

const CREATE = 'Create passkey';
const SIGN_IN = 'Sign in with passkey';

// Two issuers in one gateway (docs/raa/oidc.md, "Workloads"): the people's provider, and a cluster whose pods connect with
// their service account's token. Both have a key named `k1`, and the cluster also gives a token to a subject `alice-id`.
scenario({ id: 'E2E-94', exposeModes: ['port'], title: 'raa-gateway: with two issuers, a token counts only at its own, also with the same subject', ci: true, timeoutMs: 240000 }, async ctx => {
  const stack = await ctx.stack({ rps: { a: { host: 'rp-a.test' } }, profiles: { alice: profile(), agents: profile() }, agentsOnly: true, notify: false, idp: true, browserScope: 'session' });
  const rp = stack.rp.a;
  const { idp } = stack;
  const cluster = await startIdp();
  const gw = await stack.gateway({ config: gatewayConfig(idp, cluster) });
  // As a cluster makes them: no scope.
  const pod = (sub, namespace, claims = {}) => cluster.token(sub, {
    aud: [AUDIENCE], scope: undefined, 'kubernetes.io': { namespace, serviceaccount: { name: 'claude', uid: '5c1b' } }, ...claims,
  });
  const CLAUDE = 'system:serviceaccount:agents:claude';
  const session = async token => {
    const client = gw.client(token);
    await client.initialize();
    return client;
  };
  const [alice, claude, namesake] = await Promise.all([session(idp.token('alice-id')), session(pod(CLAUDE, 'agents')), session(pod('alice-id', 'agents'))]);

  // ---- a person and a pod, each with the passkeys of their profile. The cluster's `alice-id` has the pods', not alice's.
  assert.equal((await pressLogin(alice, rp, 'alice', CREATE)).status, 'Passkey created for alice');
  assert.equal((await pressLogin(claude, rp, 'agents', CREATE)).status, 'Passkey created for agents');
  for (const [client, username] of [[alice, 'alice'], [claude, 'agents'], [namesake, 'agents']]) {
    assert.equal((await pressLogin(client, rp, username, SIGN_IN)).status, `Signed in as ${username}`);
    assertVerifiedAssertion(rp, rp.authentications.at(-1), { username });
  }
  const verified = () => rp.authentications.filter(a => a.ok).length;
  const before = verified();
  assert.doesNotMatch((await pressLogin(namesake, rp, 'alice', SIGN_IN)).status, /^Signed in/);
  assert.equal(verified(), before);

  // ---- nor is a session shared by two subjects of the same name.
  const send = async (token, sessionId) => {
    const headers = { authorization: `Bearer ${token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...(sessionId && { 'mcp-session-id': sessionId }) };
    const message = sessionId ? { method: 'ping' } : { method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'e2e', version: '1' } } };
    const res = await fetch(gw.url, { method: 'POST', headers, body: JSON.stringify({ jsonrpc: '2.0', id: 1, ...message }) });
    await res.text();
    return res.status;
  };
  assert.equal(await send(idp.token('alice-id'), alice.sessionId), 200);
  assert.equal(await send(pod('alice-id', 'agents'), alice.sessionId), 404);
  assert.equal(await send(idp.token('alice-id'), namesake.sessionId), 404);

  // ---- what one issuer says is worth nothing at the other. No refusal starts a session.
  const inAgents = { 'kubernetes.io': { namespace: 'agents' } };
  for (const [what, token, status, outcome, principal] of [
    ["the cluster signs with the provider's name", pod('alice-id', 'agents', { iss: idp.issuer, aud: 'mcp-gateway', scope: 'mcp_passless' }), 401, 'bad_signature'],
    ["the provider signs with the cluster's name", idp.token(CLAUDE, { iss: cluster.issuer, aud: [AUDIENCE], ...inAgents }), 401, 'bad_signature'],
    ["the provider's audience and scope at the cluster", pod('alice-id', 'agents', { aud: ['mcp-gateway'], scope: 'mcp_passless' }), 401, 'wrong_audience'],
    ["the cluster's audience at the provider", idp.token('alice-id', { aud: [AUDIENCE] }), 401, 'wrong_audience'],
    ["the cluster's claims at the provider", idp.token('bob-id', inAgents), 403, 'unassigned_subject', 'oidc:idp:bob-id'],
    ["the provider's user at the cluster", pod('alice-id', 'default'), 403, 'unassigned_subject', 'oidc:cluster:alice-id'],
    ['a pod of another namespace', pod('system:serviceaccount:default:claude', 'default'), 403, 'unassigned_subject', 'oidc:cluster:system:serviceaccount:default:claude'],
    ['a token that is also for the cluster itself', pod(CLAUDE, 'agents', { aud: [AUDIENCE, 'https://kubernetes.default.svc'] }), 401, 'other_audience'],
  ]) {
    for (const sessionId of [undefined, alice.sessionId, claude.sessionId]) {
      assert.equal(await send(token, sessionId), status, what);
      const last = gw.audit().at(-1);
      assert.equal(last.outcome, outcome, what);
      if (principal) assert.equal(last.token_id, principal, what);
    }
  }

  // ---- both audits tell the namesakes apart.
  const signed = policyEvents(auditEvents(await stack.daemon.audit()), 'operation.terminal').filter(e => e.result === 'success');
  assert.deepEqual(signed.map(e => `${e.external_principal} ${e.action}`), [
    'oidc:idp:alice-id register', `oidc:cluster:${CLAUDE} register`,
    'oidc:idp:alice-id authenticate', `oidc:cluster:${CLAUDE} authenticate`, 'oidc:cluster:alice-id authenticate',
  ]);
  cluster.close();
});
