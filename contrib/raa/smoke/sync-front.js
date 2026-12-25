'use strict';
// The TLS proxy between a user's computer and the RAA pods in charts/passless-raa/tests/ha-gate.sh, part `sync`. It takes
// each request to the pod that the test names, and breaks connections as a bad network does. It prints a line for each
// request: METHOD PATH POD STATUS, and `lost`, `held` or `late` for what these do:
//
//   node sync-front.js                  listens on 8443, with /tls/tls.key and /tls/tls.crt
//   node sync-front.js to HOST          from now on, all requests go there
//   node sync-front.js lose HOST        the next sending goes there, but its answer never comes back
//   node sync-front.js hold             the next sending is kept here, and the connection breaks. Later ones break too
//   node sync-front.js release HOST     what was kept goes there now, and sendings work again

const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');

const CONTROL = 8444;
let to;
let next;       // {what: 'lose' | 'hold', host}
let held;

/** Resolves to the answer of the pod, `{status, headers, body}`. */
function ask(host, { method, url, headers, body }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host, port: 8080, method, path: url, headers, agent: false, timeout: 20000 }, res => {
      const parts = [];
      res.on('data', part => parts.push(part));
      res.on('error', reject);
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(parts) }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end(body);
  });
}

async function forward(request, host, note = '') {
  const what = `${request.method} ${request.url} ${host}`;
  try {
    const answer = await ask(host, request);
    console.log(`${what} ${answer.status}${note}`);
    return answer;
  } catch (err) {
    console.log(`${what} ${err.code || err.message}${note}`);
    return undefined;
  }
}

async function serve(req, res) {
  const parts = [];
  for await (const part of req) parts.push(part);
  const request = { method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(parts) };
  let answer;
  if (request.method === 'PUT' && held) {
    console.log(`PUT ${request.url} - - broken`);
  } else if (request.method === 'PUT' && next?.what === 'hold') {
    held = request;
    next = undefined;
    console.log(`PUT ${request.url} - - held`);
  } else if (request.method === 'PUT' && next) {
    const { host } = next;
    next = undefined;
    await forward(request, host, ' lost');
  } else {
    answer = await forward(request, to);
  }
  if (!answer) return req.socket.destroy();
  res.writeHead(answer.status, answer.headers);
  return res.end(answer.body);
}

async function control(what, host) {
  if (what === 'to') to = host;
  else if (what === 'release') {
    const request = held;
    held = undefined;
    await forward(request, host, ' late');
  } else next = { what, host };
}

if (process.argv.length > 2) {
  fetch(`http://127.0.0.1:${CONTROL}/${process.argv.slice(2).join('/')}`).then(res => process.exit(res.ok ? 0 : 1));
} else {
  const files = { key: fs.readFileSync('/tls/tls.key'), cert: fs.readFileSync('/tls/tls.crt') };
  const failed = res => err => { console.log(`error: ${err.stack}`); res.destroy(); };
  https.createServer(files, (req, res) => { serve(req, res).catch(failed(res)); }).listen(8443);
  http.createServer((req, res) => {
    control(...req.url.slice(1).split('/')).then(() => res.end(), failed(res));
  }).listen(CONTROL, '127.0.0.1');
}
