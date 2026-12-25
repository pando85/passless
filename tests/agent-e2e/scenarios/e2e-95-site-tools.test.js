'use strict';
const { scenario, assert } = require('../lib/scenario');
const { toolText } = require('../lib/adapters');

// `--with-site-tools` of both MCP servers: the tool is there only with the flag, and says what the rules of the caller's own
// profile mean in this daemon, which is agents-only: a `request` rule has nobody to ask.
const LIST_SITES = 'passless_list_sites';
const profiles = {
  agent: {
    mode: 'same-user',
    rules: [
      { rp: 'rp-a.test', authenticate: 'allow', register: 'allow' },
      { rp: 'rp-b.test', authenticate: 'deny', register: 'deny' },
      { rp: 'rp-c.test', authenticate: 'request', register: 'deny' },
    ],
  },
  other: { mode: 'same-user', rules: [{ rp: 'rp-other.test', authenticate: 'allow', register: 'deny' }] },
};

for (const kind of ['playwright', 'chrome-devtools']) {
  scenario({ id: `E2E-95/${kind}`, exposeModes: ['port', 'pipe'], relay: true, title: `agent mcp ${kind} --with-site-tools: passless_list_sites says where the profile may sign in`, ci: true, timeoutMs: 240000 }, async ctx => {
    const stack = await ctx.stack({ rps: { a: { host: 'rp-a.test' } }, profiles, agentsOnly: true, notify: false });
    const off = stack.adapter(kind, { profile: 'agent' });
    await off.client.initialize();
    const plain = (await off.client.listTools()).map(t => t.name);
    assert.ok(!plain.includes(LIST_SITES), `the tool is opt-in: ${plain.join(', ')}`);
    off.client.close();

    const mcp = stack.adapter(kind, { profile: 'agent', flags: ['--with-site-tools'] });
    await mcp.client.initialize();
    const names = (await mcp.client.listTools()).map(t => t.name);
    assert.deepEqual(names, [...plain, LIST_SITES], 'the server\'s own tools are unchanged');

    const listed = await mcp.client.callTool(LIST_SITES, {});
    assert.ok(!listed.isError, toolText(listed));
    const { note, ...sites } = JSON.parse(toolText(listed));
    assert.deepEqual(sites, {
      sites: [{ site: 'rp-a.test', sign_in: 'allowed' }],
      not_allowed: ['rp-b.test', 'rp-c.test'],
      other_sites: 'not_allowed',
      more_exist: false,
    });
    assert.match(note, /only at the sites listed/);
    assert.ok(!toolText(listed).includes('rp-other.test'), 'nothing about another profile');
    const refused = await mcp.client.callTool(LIST_SITES, { profile: 'other' });
    assert.equal(refused.isError, true, 'nobody can ask for another profile');
  });
}
