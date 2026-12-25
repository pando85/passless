'use strict';
// The guard of the user's password store (lib/guard.js): a fetch by a running real passless is no change, all else is.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const { fingerprintStore } = require('../lib/guard');

const git = (dir, ...args) => execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', ...args], {
  encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], env: { PATH: process.env.PATH, HOME: dir, GIT_CONFIG_NOSYSTEM: '1' },
});
const commit = (dir, name) => { fs.writeFileSync(path.join(dir, name), name); git(dir, 'add', name); git(dir, 'commit', '-qm', name); };

test('the guard ignores a fetch in the password store and sees every other change', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pl-guard-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const other = path.join(root, 'other');
  const store = path.join(root, 'store');
  fs.mkdirSync(other);
  git(other, 'init', '-q', '-b', 'main');
  commit(other, 'a.gpg');
  git(root, 'clone', '-q', other, store);
  git(store, 'branch', 'side');

  let before = fingerprintStore(store);
  const same = what => assert.equal(fingerprintStore(store), before, what);
  const differs = what => { const now = fingerprintStore(store); assert.notEqual(now, before, what); before = now; };

  same('nothing happened');
  commit(other, 'b.gpg');
  git(store, 'fetch', '-q');
  assert.notEqual(git(store, 'rev-parse', 'origin/main'), git(store, 'rev-parse', 'main'), 'the fetch got a commit');
  same('a fetch');
  git(store, 'pack-refs', '--all');
  same('packed refs');
  git(store, 'update-index', '--force-write-index');
  same('the index written again');

  git(store, 'update-ref', 'refs/heads/side', 'origin/main');
  differs('a branch');
  git(store, 'symbolic-ref', 'HEAD', 'refs/heads/side');
  differs('HEAD');
  git(store, 'rm', '-q', '--cached', 'a.gpg');
  differs('the index');
  git(store, 'config', 'a.b', 'c');
  differs('the configuration');
  const entry = path.join(store, 'a.gpg');
  const { atime, mtime } = fs.statSync(entry);
  fs.writeFileSync(entry, 'longer than before');
  fs.utimesSync(entry, atime, mtime);
  differs('the content of an entry with its old time');
  fs.mkdirSync(path.join(store, 'dir'));
  differs('a new directory');
  fs.rmSync(entry);
  differs('an entry that is gone');
  assert.equal(fingerprintStore(path.join(root, 'none')), 'absent');
});
