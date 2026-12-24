'use strict';
// The agent of contrib/raa/smoke-sync.sh, which signs in with what the user's computers sent.
//
//   node drive-sync.js signin          alice's agent signs in as alice; exits with 1 if it cannot
//   node drive-sync.js accounts        the accounts that it sees at the relying party
//   MCP_URL, USERS, RP_ORIGIN, KANIDM_* as in drive-oidc.js

const { Agent } = require('./drive-oidc');

async function main() {
  const agent = new Agent('alice');
  await agent.open();
  if (process.argv[2] === 'signin') {
    const status = await agent.press('Sign in with a passkey', 'alice');
    console.log(status);
    if (status !== 'Signed in as alice') process.exitCode = 1;
  } else {
    console.log(await agent.call('passless_list_accounts', { rp_id: new URL(process.env.RP_ORIGIN).hostname }));
  }
  await agent.end();
}

main().catch(err => { console.error(err.message); process.exit(1); });
