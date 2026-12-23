'use strict';
// A stand-in for Firecrawl's `POST /v2/scrape` in the Helm chart's end-to-end test: it wants an API key and
// reads the page with the headers it is given, so getting the private page back proves the session works.
//
//   FIRECRAWL_API_KEY=... NODE_EXTRA_CA_CERTS=site-ca.pem node firecrawl.js   (port 3002)

const http = require('node:http');

const key = process.env.FIRECRAWL_API_KEY;
if (!key) throw new Error('FIRECRAWL_API_KEY is not set');

http.createServer(async (req, res) => {
  const answer = (status, body) => {
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body));
  };
  try {
    if (req.method !== 'POST' || req.url !== '/v2/scrape') return answer(404, { success: false, error: 'not found' });
    if (req.headers.authorization !== `Bearer ${key}`) return answer(401, { success: false, error: 'wrong API key' });
    let raw = '';
    for await (const chunk of req) raw += chunk;
    const { url, headers } = JSON.parse(raw);
    const page = await fetch(url, { headers, redirect: 'manual' });
    return answer(200, { success: true, data: { markdown: await page.text(), metadata: { url, statusCode: page.status } } });
  } catch (err) {
    return answer(500, { success: false, error: String(err.cause || err) });
  }
}).listen(3002, '0.0.0.0', () => console.log('firecrawl stand-in on 0.0.0.0:3002'));
for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => process.exit(0));
