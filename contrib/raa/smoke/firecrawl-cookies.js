'use strict';
// For smoke-firecrawl.sh: which hosts receive the cookies of a page that Firecrawl's renderer opens.
// Serves app.smoke.test and cdn.smoke.test (https and http), has the renderer open pages of the first,
// and checks what each request carried.
//
//   node firecrawl-cookies.js <tls-key> <tls-cert>

const assert = require('node:assert');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');

const RENDERER = 'http://firecrawl-playwright:3000';
const APP = 'https://app.smoke.test';
const CDN = 'https://cdn.smoke.test';
const COOKIES = 'sid=session; __Host-csrf=host; __Secure-id=secure';

const pages = {
  '/a/b/page': `<p>page</p><img src="${CDN}/image"><script>fetch('/api/data')</script>`,
  '/landed': '<p>landed</p>',
};
const redirects = {
  '/to-sibling': `${CDN}/landed`,
  '/to-http': 'http://app.smoke.test/landed',
  '/to-self': '/landed',
};

let seen = {};
const handler = scheme => (req, res) => {
  seen[`${scheme}://${req.headers.host}${req.url}`] = req.headers.cookie || '';
  if (redirects[req.url]) {
    res.writeHead(302, { location: redirects[req.url] });
    return res.end();
  }
  res.writeHead(200, { 'content-type': 'text/html' });
  return res.end(pages[req.url] || '');
};

async function scrape(path) {
  seen = {};
  const response = await fetch(`${RENDERER}/scrape`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      url: APP + path,
      wait_after_load: 500,
      headers: { Cookie: COOKIES },
      skip_tls_verification: true,
    }),
  });
  assert.equal(response.status, 200, await response.text());
  return seen;
}

function expect(requests, url, cookies) {
  assert.ok(url in requests, `${url} was not requested, only: ${Object.keys(requests)}`);
  const sorted = text => text.split('; ').sort().join('; ');
  assert.equal(sorted(requests[url]), sorted(cookies), `cookies sent to ${url}`);
  console.log(`ok: ${url} got ${cookies ? 'the cookies' : 'none'}`);
}

async function main() {
  const [key, cert] = process.argv.slice(2).map(file => fs.readFileSync(file));
  await new Promise(done => https.createServer({ key, cert }, handler('https')).listen(443, done));
  await new Promise(done => http.createServer(handler('http')).listen(80, done));

  for (let tries = 0; ; tries++) {
    const ready = await fetch(`${RENDERER}/health`).then(r => r.ok, () => false);
    if (ready) break;
    assert.ok(tries < 60, 'the renderer did not start');
    await new Promise(done => setTimeout(done, 500));
  }

  let requests = await scrape('/a/b/page');
  expect(requests, `${APP}/a/b/page`, COOKIES);
  expect(requests, `${APP}/api/data`, COOKIES);
  expect(requests, `${CDN}/image`, '');

  requests = await scrape('/to-self');
  expect(requests, `${APP}/landed`, COOKIES);
  requests = await scrape('/to-sibling');
  expect(requests, `${CDN}/landed`, '');
  requests = await scrape('/to-http');
  expect(requests, 'http://app.smoke.test/landed', '');
}

main().then(
  () => process.exit(0),
  error => {
    console.error(`FAIL: ${error.message}`);
    process.exit(1);
  },
);
