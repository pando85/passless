'use strict';
// A site for egress.js that is on the "Internet" and on a private network at the same time. It counts whatever
// comes to its private address, which no browser of a slot may reach, and answers DNS for names that change.
//
//   node egress-server.js PUBLIC_ADDRESS PRIVATE_ADDRESS TLS_KEY TLS_CHAIN

const dgram = require('node:dgram');
const fs = require('node:fs');
const http = require('node:http');
const http2 = require('node:http2');
const { createHash } = require('node:crypto');

const [PUBLIC, PRIVATE, key, chain] = process.argv.slice(2);
const DOWNLOAD = Buffer.alloc(32 << 20, 'passless');

/** What came to the private address, as "protocol port". */
const reached = [];
/** Whether somebody asked DNS for a name that no page connects to. */
let leaked = false;
const isPrivate = address => address.replace('::ffff:', '') === PRIVATE;

function answer(req, res) {
  const url = new URL(req.url, 'https://open.test');
  const send = (type, body) => { res.writeHead(200, { 'content-type': type }); res.end(body); };
  switch (url.pathname) {
    case '/':
      return send('text/html', fs.readFileSync(`${__dirname}/egress.html`));
    case '/reached':
      return send('text/html', `<p>reached: ${[...reached, ...(leaked ? ['dns'] : [])].join(', ') || 'nothing'}.</p>`);
    case '/redirect':
      res.writeHead(302, { location: url.searchParams.get('to') });
      return res.end();
    case '/download':
      return send('application/octet-stream', DOWNLOAD);
    case '/upload': {
      const hash = createHash('sha256');
      req.on('data', part => hash.update(part));
      return req.on('end', () => send('text/plain', hash.digest('hex')));
    }
    default:
      return send('text/plain', 'here');
  }
}

/** A WebSocket that says "hello" and stays open. */
function upgrade(req, socket) {
  const accept = createHash('sha1').update(`${req.headers['sec-websocket-key']}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`);
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
    + `Sec-WebSocket-Accept: ${accept.digest('base64')}\r\n\r\n`);
  socket.write(Buffer.from([0x81, 5, ...Buffer.from('hello')]));
  socket.on('error', () => {});
}

const tls = { key: fs.readFileSync(key), cert: fs.readFileSync(chain), allowHTTP1: true };
for (const [server, port] of [[http.createServer(answer), 8080], [http2.createSecureServer(tls, answer), 8443]]) {
  server.on('upgrade', upgrade);
  server.on('connection', socket => { if (isPrivate(socket.localAddress)) reached.push(`tcp ${port}`); });
  server.listen(port, '0.0.0.0');
}
// STUN, TURN and QUIC. Bound to the private address, since a UDP socket does not say where a packet went.
for (const port of [3478, 8443]) {
  dgram.createSocket('udp4').on('message', () => reached.push(`udp ${port}`)).bind(port, PRIVATE);
}

// `rebind.test` has another address with every question, `mixed.test` has both.
let questions = 0;
const dns = dgram.createSocket('udp4');
dns.on('message', (question, from) => {
  let end = 12;
  const labels = [];
  while (question[end]) {
    labels.push(question.toString('latin1', end + 1, end + 1 + question[end]).toLowerCase());
    end += 1 + question[end];
  }
  const name = labels.join('.');
  if (name === 'leak.test') leaked = true;
  const isA = question.readUInt16BE(end + 1) === 1;
  let addresses = [];
  if (isA && name === 'rebind.test') addresses = [[PUBLIC, PRIVATE][questions++ % 2]];
  if (isA && name === 'mixed.test') addresses = [PUBLIC, PRIVATE];
  const known = ['rebind.test', 'mixed.test'].includes(name);
  const head = Buffer.from([0x81, known ? 0x80 : 0x83, 0, 1, 0, addresses.length, 0, 0, 0, 0]);
  const records = addresses.map(ip => Buffer.from([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, ...ip.split('.').map(Number)]));
  dns.send(Buffer.concat([question.subarray(0, 2), head, question.subarray(12, end + 5), ...records]), from.port, from.address);
}).bind(53, PUBLIC, () => console.log('ready'));
