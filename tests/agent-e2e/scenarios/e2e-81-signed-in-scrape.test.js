'use strict';
const http = require('node:http');
const https = require('node:https');

const { scenario, assert } = require('../lib/scenario');
const { toolText } = require('../lib/adapters');
const { snapshotRef, snapshotStatus, pressLogin } = require('../lib/gateway');
const { auditEvents, waitFor } = require('../lib/helpers');
const { HttpStatusError } = require('../lib/mcp-client');

// ADR 0015 "Session delegation and Firecrawl": `passless_scrape` through the gateway. The agent signs in with a passkey in
// the managed browser; the wrapper then hands that session's cookie to Firecrawl's REST API with the scrape. Firecrawl is
// a stand-in that really fetches the page from the RP with the headers it is given, so "the private page came back" is
// proof that the session works. Judged by what the stand-in and the RP received, and by the absence of the cookie from
// everything the agent or an operator's log sees.
//   listed    without `--with-access-tool`, because `[agents.firecrawl]` is configured
//   refused   before the sign-in; at a site outside `sites`; at a loopback URL (by the gateway): nothing reaches Firecrawl
//   signed in the private page as text, the cookie only at Firecrawl, `zeroDataRetention` asked for
const TOOL = 'passless_scrape';

/** A stand-in for Firecrawl's `POST /v2/scrape` in front of `rps` (by host). */
async function startFirecrawl(rps) {
  const calls = [];
  const page = (url, headers) => new Promise((resolve, reject) => {
    const u = new URL(url);
    const rp = rps.find(r => r.host === u.host);
    https.get({ host: '127.0.0.1', port: rp.port, path: u.pathname, headers: { ...headers, host: u.host }, rejectUnauthorized: false }, res => {
      let text = ''; res.on('data', d => { text += d; }); res.on('end', () => resolve({ status: res.statusCode, text }));
    }).on('error', reject);
  });
  const server = http.createServer(async (req, res) => {
    let raw = ''; for await (const chunk of req) raw += chunk;
    const body = JSON.parse(raw);
    calls.push({ path: req.url, auth: req.headers.authorization, body });
    const { status, text } = await page(body.url, body.headers);
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ success: true, data: { markdown: `${text}\n${body.headers.Cookie}`, metadata: { url: body.url, title: 'Account', statusCode: status } } }));
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  return { calls, url: `http://127.0.0.1:${server.address().port}`, stop: () => { server.closeAllConnections(); server.close(); } };
}

scenario({ id: 'E2E-81', exposeModes: ['port', 'pipe'], relay: true, title: 'passless_scrape: a page behind a passkey sign-in is read through Firecrawl, and the agent never sees the session', ci: true, timeoutMs: 240000 }, async ctx => {
  const rps = [];
  const firecrawl = await startFirecrawl(rps);
  try {
    const stack = await ctx.stack({
      rps: { a: { host: 'rp-a.test', sessions: true }, b: { host: 'rp-b.test', sessions: true } },
      profiles: { remote: { mode: 'same-user', rules: ['rp-a.test', 'rp-b.test'].map(rp => ({ rp, authenticate: 'allow', register: 'allow' })) } },
      agents: { firecrawl: { url: firecrawl.url, sites: ['rp-a.test'] } },
    });
    rps.push(stack.rp.a, stack.rp.b);
    const rp = stack.rp.a;
    const gw = await stack.gateway({ tokens: [{ id: 'agent1', profile: 'remote' }] });
    const client = gw.client(gw.tokens.agent1);
    await client.initialize();
    const tools = await client.listTools();
    const names = tools.map(t => t.name);
    assert.ok(names.includes(TOOL), `listed when configured: ${names.join(', ')}`);
    assert.ok(!names.includes('passless_request_access'), 'the access tool stays opt-in');
    const scrape = url => client.callTool(TOOL, { url }, 60000);

    await client.callTool('browser_navigate', { url: `${rp.origin}/login` }, 120000);
    const early = await scrape(`${rp.origin}/private`);
    assert.equal(early.isError, true);
    assert.match(toolText(early), /no session at rp-a\.test.*sign in/i, toolText(early));

    // Register, then sign in: the RP sets its HttpOnly session cookie on the verified assertion.
    const click = async (button, done) => {
      let page = toolText(await client.callTool('browser_snapshot', {}));
      const click = tools.find(t => t.name === 'browser_click').inputSchema.properties;
      const key = 'target' in click ? 'target' : 'ref';
      await client.callTool('browser_type', { element: 'Username', [key]: snapshotRef(page, 'textbox', 'Username'), text: 'alice' });
      await client.callTool('browser_click', { element: button, [key]: snapshotRef(page, 'button', button) });
      await waitFor(done, async () => {
        page = toolText(await client.callTool('browser_snapshot', {}));
        return snapshotStatus(page) === done;
      }, { timeoutMs: 45000, intervalMs: 500 });
    };
    await click('Create passkey', 'Passkey created for alice');
    await client.callTool('browser_navigate', { url: `${rp.origin}/login` }, 60000);
    await click('Sign in with passkey', 'Signed in as alice');
    assert.equal(rp.sessions.size, 1, 'the RP opened one session');
    const [sid] = rp.sessions.keys();

    for (const url of [`${stack.rp.b.origin}/private`, 'https://rp-a.test.evil.test/', 'http://rp-a.test/private']) {
      assert.equal((await scrape(url)).isError, true, url);
    }
    await assert.rejects(scrape('https://127.0.0.1/'), /not allowed/, 'the gateway refuses local URLs');
    assert.equal(firecrawl.calls.length, 0, 'no refused call reached Firecrawl');

    const res = await scrape(`${rp.origin}/private`);
    const text = toolText(res);
    assert.ok(!res.isError, text);
    assert.match(text, /^URL: https:\/\/rp-a\.test\/private\nTitle: Account\nStatus: 200\n\n/);
    assert.match(text, /Private page of alice/, text);
    assert.equal(firecrawl.calls.length, 1);
    const [{ path, body }] = firecrawl.calls;
    assert.equal(path, '/v2/scrape');
    assert.equal(body.headers.Cookie, `sid=${sid}`, 'Firecrawl got the session cookie');
    assert.equal(body.zeroDataRetention, true);
    // The stand-in echoed the cookie into the page text.
    assert.match(text, /sid=\[redacted\]/, text);
    for (const [where, seen] of [['the result', JSON.stringify(res)], ['the gateway log', gw.log()], ['the gateway audit', gw.auditText()]]) {
      assert.ok(!seen.includes(sid), `the session is not in ${where}`);
    }
    const audited = gw.audit().filter(e => e.tool === TOOL).map(e => e.outcome);
    assert.equal(audited.at(-1), 'ok', JSON.stringify(audited));
    if (stack.exposeOf('remote') === 'pipe') {
      const records = auditEvents(await stack.daemon.audit()).filter(e => e.kind === 'browser_cookies.read');
      assert.ok(records.some(e => e.outcome === 'granted' && e.host === 'rp-a.test' && e.profile_id === 'remote'), JSON.stringify(records));
      assert.ok(records.every(e => e.host === 'rp-a.test'), 'the wrapper asks for no other site');
      assert.ok(!JSON.stringify(await stack.daemon.audit()).includes(sid), 'the session is not in the daemon audit');
    }
    assert.match(gw.log(), /profile 'remote': reading a page of rp-a\.test through Firecrawl/, 'the use of the session is logged');
  } finally {
    firecrawl.stop();
  }
});

// Two people in one daemon and gateway, each with a token, a profile and a store of their own. alice may sign in at both
// sites, bob at rp-b only; the operator lists both for Firecrawl. While alice has a session at each, bob's scrape
//   rp-b   finds no session: his own browser has none, and alice's is not used
//   rp-a   is refused, although the operator lists the site and alice may use it
//   rp-b   is refused with alice's session ID and his own token
// and nothing of it reaches Firecrawl. Once bob has signed in, each one's scrape sends their own cookie and returns their
// own page.
scenario({ id: 'E2E-81/cross-user', title: 'passless_scrape: a user never reads a page with another user\'s session, nor at a site that only the other\'s profile allows', ci: true, timeoutMs: 240000 }, async ctx => {
  const rps = [];
  const firecrawl = await startFirecrawl(rps);
  try {
    const person = hosts => ({ mode: 'same-user', ownStore: true, rules: hosts.map(rp => ({ rp, authenticate: 'allow', register: 'allow' })) });
    const stack = await ctx.stack({
      rps: { a: { host: 'rp-a.test', sessions: true }, b: { host: 'rp-b.test', sessions: true } },
      profiles: { alice: person(['rp-a.test', 'rp-b.test']), bob: person(['rp-b.test']) },
      agentsOnly: true,
      notify: false,
      agents: { firecrawl: { url: firecrawl.url, sites: ['rp-a.test', 'rp-b.test'] } },
    });
    const { a, b } = stack.rp;
    rps.push(a, b);
    const gw = await stack.gateway({ tokens: ['alice', 'bob'].map(id => ({ id, profile: id })) });
    const alice = gw.client(gw.tokens.alice);
    const bob = gw.client(gw.tokens.bob);
    await alice.initialize();
    await bob.initialize();
    const scrape = (client, rp) => client.callTool(TOOL, { url: `${rp.origin}/private` }, 60000);
    /** Sign `user` in at `rp` with a new passkey; the session cookie the site gave. */
    const signIn = async (client, rp, user) => {
      const known = new Set(rp.sessions.keys());
      assert.equal((await pressLogin(client, rp, user, 'Create passkey')).status, `Passkey created for ${user}`);
      assert.equal((await pressLogin(client, rp, user, 'Sign in with passkey')).status, `Signed in as ${user}`);
      const opened = [...rp.sessions.keys()].filter(sid => !known.has(sid));
      assert.equal(opened.length, 1, `${rp.host} opened one session for ${user}`);
      return opened[0];
    };

    await signIn(alice, a, 'alice');
    const aliceSid = await signIn(alice, b, 'alice');

    // bob's browser runs and shows the site, so what is missing is his session there.
    const shown = await bob.callTool('browser_navigate', { url: `${b.origin}/login` }, 120000);
    assert.ok(!shown.isError, toolText(shown));
    assert.match(toolText(await bob.callTool('browser_snapshot', {})), /Passkey sign-in/);
    const none = await scrape(bob, b);
    assert.equal(none.isError, true, toolText(none));
    assert.match(toolText(none), /no session at rp-b\.test/, toolText(none));
    const notHis = await scrape(bob, a);
    assert.equal(notHis.isError, true, toolText(notHis));
    assert.match(toolText(notHis), /the profile's rules do not let it sign in at rp-a\.test/, toolText(notHis));
    const hijack = gw.client(gw.tokens.bob);
    hijack.sessionId = alice.sessionId;
    await assert.rejects(scrape(hijack, b), e => e instanceof HttpStatusError && e.status === 404, 'alice\'s session ID is of no use to bob');
    assert.equal(firecrawl.calls.length, 0, 'nothing of bob\'s reached Firecrawl');

    const bobSid = await signIn(bob, b, 'bob');
    for (const [client, user, sid, otherSid] of [[bob, 'bob', bobSid, aliceSid], [alice, 'alice', aliceSid, bobSid]]) {
      const res = await scrape(client, b);
      const text = toolText(res);
      assert.ok(!res.isError, text);
      assert.match(text, new RegExp(`Private page of ${user}`), text);
      const { Cookie } = firecrawl.calls.at(-1).body.headers;
      assert.equal(Cookie, `sid=${sid}`, `${user}'s own cookie`);
      assert.ok(!JSON.stringify(res).includes(otherSid));
    }
    // The site only alice may use is still refused to bob now that he has a session of his own elsewhere.
    assert.equal((await scrape(bob, a)).isError, true);
    assert.equal(firecrawl.calls.length, 2, 'one call each');
  } finally {
    firecrawl.stop();
  }
});
