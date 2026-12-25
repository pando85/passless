'use strict';
// Proves the run did not touch the real user's Passless config/state/store or browser native-messaging
// dirs. `node lib/guard.js snapshot <file>` before, `node lib/guard.js verify <file>` after.
// (Plain ~/.config/chromium is deliberately not fingerprinted: a browser the user is running changes
// it constantly. Only the directory where Passless installs its native-messaging manifest is.)

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const home = os.userInfo().homedir;
const uid = os.userInfo().uid;
const { execFileSync } = require('node:child_process');

const running = name => { try { return execFileSync('pgrep', ['-x', name], { encoding: 'utf8' }).trim().length > 0; } catch { return false; } };

// Always fingerprinted.
const PASSWORD_STORE = path.join(home, '.password-store');
const ALWAYS = [
  path.join(home, '.config', 'passless'), path.join(home, '.local', 'state', 'passless'),
  path.join(home, '.local', 'share', 'passless'), PASSWORD_STORE,
  // Every Chrome-family config dir a native-messaging manifest could land in. The daemon writes it only into the
  // managed profile; nothing may write into the browser's own config dir (watched to prove it).
  ...['chromium', 'google-chrome', 'google-chrome-beta', 'google-chrome-unstable', 'google-chrome-for-testing']
    .map(d => path.join(home, '.config', d, 'NativeMessagingHosts')),
  path.join(home, '.cache', 'ms-playwright'),
];
// Only when nothing else legitimately changes them: a running real passless owns /run/user/UID/passless and
// /agent; a running Chromium owns its profile files.
function watchList() {
  const list = [...ALWAYS];
  if (!running('passless')) list.push(`/run/user/${uid}/passless`, `/run/user/${uid}/agent`);
  if (!running('chromium')) list.push(path.join(home, '.config', 'chromium', 'Default'), path.join(home, '.config', 'chromium', 'Local State'));
  return list;
}
const WATCH = watchList();

function fingerprint(p) {
  if (!fs.existsSync(p)) return 'absent';
  let n = 0; let newest = 0;
  const walk = d => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const f = path.join(d, e.name);
      try { const st = fs.lstatSync(f); n++; newest = Math.max(newest, st.mtimeMs); if (e.isDirectory()) walk(f); } catch { /* raced */ }
    }
  };
  try {
    const st = fs.lstatSync(p);
    if (!st.isDirectory()) return `file:${st.size}:${Math.round(st.mtimeMs)}`; // e.g. "Local State"
    walk(p);
  } catch { return 'unreadable'; }
  return `${n}:${Math.round(newest)}`;
}

// What `git fetch` writes in `.git`, also when it packs the refs: a running real passless fetches before it reads the
// store. The refs of the store itself and the content of the index are compared below. A `.lock` is a file in the making.
const FETCHED = /^(FETCH_HEAD|ORIG_HEAD|index|packed-refs|info\/refs|gc\.(log|pid)|(objects|refs|logs\/refs\/remotes)(\/.*)?|.*\.lock)$/;

// The fingerprint of a password store: every entry, and of its git repository all but what a fetch writes.
function fingerprintStore(store) {
  if (!fs.existsSync(store)) return 'absent';
  const hash = crypto.createHash('sha256');
  const add = (...values) => hash.update(`${JSON.stringify(values)}\n`);
  const walk = (dir, name, inGit) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const file = path.join(dir, e.name);
      const inside = path.join(name, e.name);
      if (inGit ? FETCHED.test(inside) : inside === '.git') continue;
      const st = fs.lstatSync(file, { throwIfNoEntry: false });
      if (!st) { add(inside, 'gone'); continue; }
      // The time of a directory in `.git` changes with every lock file in it.
      add(inside, st.mode, e.isDirectory() && inGit ? null : [st.size, st.mtimeMs]);
      if (e.isDirectory()) walk(file, inside, inGit);
    }
  };
  walk(store, '', false);
  const git = path.join(store, '.git');
  if (fs.existsSync(git)) {
    if (fs.lstatSync(git).isDirectory()) walk(git, '', true); else add(fs.readFileSync(git, 'utf8'));
    const ask = (...args) => execFileSync('git', ['-C', store, ...args], {
      encoding: 'utf8', maxBuffer: 1 << 28, stdio: ['ignore', 'pipe', 'ignore'], env: { PATH: process.env.PATH, HOME: home, GIT_OPTIONAL_LOCKS: '0' },
    });
    add(ask('ls-files', '--stage'));
    add(ask('for-each-ref').split('\n').filter(line => !line.includes('\trefs/remotes/')));
  }
  return hash.digest('hex');
}

module.exports = { fingerprintStore };
if (require.main !== module) return;

const [cmd, file] = process.argv.slice(2);
const now = Object.fromEntries(WATCH.concat(cmd === 'verify' ? [...ALWAYS, `/run/user/${uid}/passless`, `/run/user/${uid}/agent`, path.join(home, '.config', 'chromium', 'Default'), path.join(home, '.config', 'chromium', 'Local State')] : []).map(p => [p, p === PASSWORD_STORE ? fingerprintStore(p) : fingerprint(p)]));
if (cmd === 'snapshot') { fs.writeFileSync(file, JSON.stringify(now)); process.exit(0); }
if (cmd === 'verify') {
  const before = JSON.parse(fs.readFileSync(file, 'utf8'));
  // Only compare paths that were watched at snapshot time (a real passless/chromium may have started since).
  const changed = Object.keys(before).filter(p => p in now && before[p] !== now[p]);
  if (changed.length) { console.error(`HERMETICITY VIOLATION: changed during the run: ${changed.join(', ')}`); process.exit(1); }
  console.log('hermeticity guard: real user config/state/store untouched');
  process.exit(0);
}
console.error('usage: guard.js snapshot|verify <file>'); process.exit(2);
