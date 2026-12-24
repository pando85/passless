'use strict';
// Locate or build the binaries under test.
//   AGENT_E2E_PASSLESS_BIN / AGENT_E2E_NOTIFY_DOUBLE_BIN / AGENT_E2E_GATEWAY_BIN
//                                                          use these paths as-is (no build when all three are set)
//   AGENT_E2E_NO_BUILD=1                                   fail instead of building
//   AGENT_E2E_TEST_DNS_LIB                               use this build of lib/test-dns.c (otherwise `cc` builds it, also with the above)
//   AGENT_E2E_SEED=store                                   also build the helper that seeds without the human device; with
//                                                          the paths above it is `examples/seed-passkey` next to passless
// Otherwise `cargo build` runs once with `--features agent` into a dedicated target dir
// (<repo>/target/agent-e2e-bin), so concurrent builds with other feature sets cannot replace the
// binary. The debug build is required: PASSLESS_E2E_AUTO_ACCEPT_* are debug-only.

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const { HARNESS_ROOT, REPO_ROOT, BIN_TARGET_DIR } = require('./paths');

let cached = null;

/** Build lib/test-dns.c, the library that answers the gateway's lookups of `.test` names. */
function buildTestDns() {
  const lib = path.join(BIN_TARGET_DIR, 'debug', 'libtest-dns.so');
  const partial = `${lib}.${process.pid}`;
  fs.mkdirSync(path.dirname(lib), { recursive: true });
  const r = spawnSync('cc', ['-shared', '-fPIC', '-O1', '-Wall', '-Werror', '-o', partial, path.join(HARNESS_ROOT, 'lib', 'test-dns.c'), '-ldl'], { stdio: 'inherit' });
  if (r.status !== 0) throw new Error(`cc lib/test-dns.c failed (${r.error ? r.error.message : `exit ${r.status}`})`);
  fs.renameSync(partial, lib);
  return lib;
}

function ensureBuilt() {
  if (cached) return cached;
  const dir = path.join(BIN_TARGET_DIR, 'debug');
  const bins = {
    passless: process.env.AGENT_E2E_PASSLESS_BIN || path.join(dir, 'passless'),
    signProxy: process.env.AGENT_E2E_PASSLESS_BIN
      ? path.join(path.dirname(process.env.AGENT_E2E_PASSLESS_BIN), 'sign-proxy') : path.join(dir, 'sign-proxy'),
    notifyDouble: process.env.AGENT_E2E_NOTIFY_DOUBLE_BIN || path.join(dir, 'notify-double'),
    // tools/raa-gateway: the remote MCP gateway in front of `passless agent mcp playwright` (E2E-68 to 71).
    gateway: process.env.AGENT_E2E_GATEWAY_BIN || path.join(dir, 'raa-gateway'),
  };
  const seedsStore = process.env.AGENT_E2E_SEED === 'store';
  if (seedsStore) bins.seedPasskey = path.join(path.dirname(bins.passless), 'examples', 'seed-passkey');
  const explicit = process.env.AGENT_E2E_PASSLESS_BIN && process.env.AGENT_E2E_NOTIFY_DOUBLE_BIN && process.env.AGENT_E2E_GATEWAY_BIN;
  if (!explicit && process.env.AGENT_E2E_NO_BUILD !== '1') {
    const env = { ...process.env, CARGO_TARGET_DIR: BIN_TARGET_DIR };
    // Two invocations: `--features agent` must not be applied to (or unify with) other packages.
    const builds = [['-p', 'passless-rs', '--features', 'agent', '--bin', 'passless', '--bin', 'sign-proxy'], ['-p', 'notify-double', '-p', 'raa-gateway']];
    if (seedsStore) builds.push(['-p', 'passless-rs', '--features', 'agent', '--example', 'seed-passkey']);
    for (const args of builds) {
      const r = spawnSync('cargo', ['build', '-q', ...args], { cwd: REPO_ROOT, stdio: 'inherit', env });
      if (r.status !== 0) throw new Error(`cargo build ${args.join(' ')} failed (exit ${r.status})`);
    }
  }
  bins.testDns = process.env.AGENT_E2E_TEST_DNS_LIB || buildTestDns();
  for (const [k, p] of Object.entries(bins)) {
    if (!fs.existsSync(p)) throw new Error(`missing ${k} binary at ${p}`);
  }
  cached = bins;
  return bins;
}

module.exports = { ensureBuilt };

if (require.main === module) {
  const b = ensureBuilt();
  // Machine-readable for run.sh: KEY=value lines.
  console.log(`AGENT_E2E_PASSLESS_BIN=${b.passless}`);
  console.log(`AGENT_E2E_NOTIFY_DOUBLE_BIN=${b.notifyDouble}`);
  console.log(`AGENT_E2E_GATEWAY_BIN=${b.gateway}`);
  console.log(`AGENT_E2E_TEST_DNS_LIB=${b.testDns}`);
}
