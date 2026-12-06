'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { waitForDevToolsPort } = require('../lib/browser');

test('DevToolsActivePort polling requires a complete valid port', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pl-cdp-port-'));
  const file = path.join(dir, 'DevToolsActivePort');
  let timer;
  try {
    for (const invalid of ['', '123', '0\n', '65536\n', 'abc\n']) {
      fs.writeFileSync(file, invalid);
      assert.equal(await waitForDevToolsPort(file, 0, () => false), null);
    }
    fs.writeFileSync(file, '');
    const pending = waitForDevToolsPort(file, 2000, () => false);
    timer = setTimeout(() => fs.writeFileSync(file, '43210\n/devtools/browser/test\n'), 25);
    assert.equal(await pending, 43210);
    assert.equal(await waitForDevToolsPort(file, 1000, () => true), null);
  } finally {
    clearTimeout(timer);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
