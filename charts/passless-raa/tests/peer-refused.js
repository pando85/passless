// Runs in a RAA pod: what another one answers on port 8443 to callers who are not one of the pods, or have no token.
//   node -e "$(cat peer-refused.js)" ADDRESS NAME <"{cert, key}" of another CA, as JSON
const fs = require('node:fs');
const https = require('node:https');

const [host, servername] = process.argv.slice(1);
const files = '/etc/raa-gateway-peers';
const [cert, key, ca] = ['tls.crt', 'tls.key', 'ca.crt'].map(name => fs.readFileSync(`${files}/${name}`));
const other = JSON.parse(fs.readFileSync(0, 'utf8'));

const ask = (tls, path, headers) => new Promise(resolve => {
  const req = https.request({ host, port: 8443, servername, ca, path, method: 'POST', headers, agent: false, ...tls }, res => {
    res.resume();
    resolve(String(res.statusCode));
  });
  req.on('error', err => resolve(err.code || err.message));
  req.end('{"jsonrpc":"2.0","id":1,"method":"initialize"}');
});

(async () => {
  const path = '/peer/v1/mcp';
  const type = {
    'content-type': 'application/json', accept: 'application/json, text/event-stream', 'x-raa-client-address': '192.0.2.1',
  };
  const cases = [
    ['without a certificate', {}, path, type, /^ERR_SSL|^ECONNRESET/],
    ['with one of another CA', other, path, type, /^ERR_SSL|^ECONNRESET/],
    ['one of the pods without a token', { cert, key }, path, type, /^401$/],
    ['one of the pods with a wrong token', { cert, key }, path, { ...type, authorization: 'Bearer x' }, /^401$/],
    ['one of the pods, at the path of the agents', { cert, key }, '/mcp', type, /^404$/],
  ];
  for (const [who, tls, where, headers, expected] of cases) {
    const answer = await ask(tls, where, headers);
    console.log(`${who}: ${answer}`);
    if (!expected.test(answer)) process.exitCode = 1;
  }
})();
