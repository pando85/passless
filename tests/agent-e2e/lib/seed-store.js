'use strict';
// AGENT_E2E_SEED=store: `stack.seedHuman` without the human device, for a PC where this user cannot open it.
// `seed-passkey` (cmd/passless/examples) writes a passkey into the human store with the daemon's own storage code, and the
// test site verifies its registration. The daemon reads the store when it starts, so it is restarted.
// Not covered: a registration by a browser on the human device, and the daemon's CTAP path behind it.

const { execFileSync } = require('node:child_process');

const { ensureBuilt } = require('./build');

const SEED = process.env.AGENT_E2E_SEED || 'device';
if (!['device', 'store'].includes(SEED)) throw new Error(`AGENT_E2E_SEED=${SEED}: must be device or store`);

async function seedStore(stack, rp, username) {
  const what = `seeding ${username}@${rp.host} in the store`;
  if (!stack.daemon.hidraw) throw new Error(`${what}: this daemon has no human device: ${stack.daemon.hidrawError}`);
  if ([stack.browsers, stack.adapters, stack.pipeAgents, stack.gateways].some(open => open.length)) {
    throw new Error(`${what}: the daemon has to restart, but the scenario already uses it (humanDevice: true?)`);
  }
  const options = await rp.registerOptions({ username });
  const userId = Buffer.from(options.user.id, 'base64url').toString('hex');
  const made = JSON.parse(execFileSync(ensureBuilt().seedPasskey, [stack.env.dirs.store, rp.rpID, userId, username], { encoding: 'utf8' }));
  const id = Buffer.from(made.id, 'hex').toString('base64url');
  const clientData = { type: 'webauthn.create', challenge: options.challenge, origin: rp.origin, crossOrigin: false };
  const verified = await rp.registerVerify({
    response: {
      id, rawId: id, type: 'public-key', clientExtensionResults: {},
      response: {
        clientDataJSON: Buffer.from(JSON.stringify(clientData)).toString('base64url'),
        attestationObject: Buffer.from(made.attestationObject, 'hex').toString('base64url'),
        transports: ['usb'],
      },
    },
  });
  if (!verified.ok) throw new Error(`${what} failed: ${JSON.stringify(verified)}`);
  await stack.restartDaemon(stack.profiles);
  return { ...verified, username };
}

module.exports = { SEED, seedStore };
