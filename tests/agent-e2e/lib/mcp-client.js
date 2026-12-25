'use strict';
// Minimal MCP clients (initialize, tools/list, tools/call):
// - McpClient: stdio, newline-delimited JSON-RPC 2.0. Enough to drive `@playwright/mcp` against a running browser
//   (`--cdp-endpoint`), the way agents do.
// - HttpMcpClient: Streamable HTTP, request/response subset (what `tools/raa-gateway` serves): `POST /mcp` with
//   `Authorization: Bearer`, the `Mcp-Session-Id` header the server returned on `initialize`, and `DELETE /mcp`.

const path = require('node:path');
const { spawn } = require('node:child_process');

const { HARNESS_ROOT } = require('./paths');

const PROTOCOL_VERSION = '2025-06-18';
const STATELESS_VERSION = '2026-07-28';

class McpClient {
  constructor(child) {
    this.child = child;
    this.nextId = 1;
    this.pending = new Map();
    this.stderr = '';
    this.buf = '';
    child.stdout.on('data', d => this._onData(d));
    child.stderr.on('data', d => { if (this.stderr.length < 20000) this.stderr += d; });
    child.once('exit', (code, sig) => {
      for (const { reject } of this.pending.values()) reject(new Error(`MCP server exited (${code ?? sig}): ${this.stderr.slice(-400)}`));
      this.pending.clear();
    });
  }

  /** @param {{command:string,args?:string[],env?:object,cwd?:string}} o */
  static start({ command, args = [], env, cwd }) {
    if (!env) throw new Error('McpClient.start requires an explicit env (never inherit process.env: it would leak the real HOME/XDG)');
    const child = spawn(command, args, { env, cwd, stdio: ['pipe', 'pipe', 'pipe'], detached: true });
    return new McpClient(child);
  }

  _onData(chunk) {
    this.buf += chunk.toString('utf8');
    let i;
    while ((i = this.buf.indexOf('\n')) >= 0) {
      const line = this.buf.slice(0, i).trim();
      this.buf = this.buf.slice(i + 1);
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { continue; } // non-protocol noise on stdout
      if (msg.id !== undefined && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(Object.assign(new Error(msg.error.message || 'MCP error'), { rpc: msg.error })); else resolve(msg.result);
      }
    }
  }

  _send(obj) { this.child.stdin.write(JSON.stringify(obj) + '\n'); }

  request(method, params, timeoutMs = 60000) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => { this.pending.delete(id); reject(new Error(`MCP ${method} timed out after ${timeoutMs}ms: ${this.stderr.slice(-300)}`)); }, timeoutMs);
      this.pending.set(id, { resolve: v => { clearTimeout(t); resolve(v); }, reject: e => { clearTimeout(t); reject(e); } });
      this._send({ jsonrpc: '2.0', id, method, params });
    });
  }

  notify(method, params) { this._send({ jsonrpc: '2.0', method, params }); }

  async initialize() {
    const res = await this.request('initialize', { protocolVersion: PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: 'passless-agent-e2e', version: '0.0.0' } });
    this.notify('notifications/initialized', {});
    return res;
  }
  async listTools() { return (await this.request('tools/list', {})).tools; }
  callTool(name, args = {}, timeoutMs = 90000) { return this.request('tools/call', { name, arguments: args }, timeoutMs); }

  close() {
    try { this.child.stdin.end(); } catch { /* closed */ }
    try { process.kill(-this.child.pid, 'SIGKILL'); } catch { /* gone */ }
  }
}

/** An HTTP-level failure of HttpMcpClient (not a JSON-RPC error): `status`, `headers` and `body` of the response. */
class HttpStatusError extends Error {}

/**
 * MCP over Streamable HTTP, request/response subset: every request is one `POST` answered with `application/json` (the
 * gateway has no server-initiated stream, so no SSE parsing). The same request/initialize/listTools/callTool surface as
 * McpClient; a JSON-RPC error rejects with `err.rpc`, any HTTP status other than 200/202 with an HttpStatusError.
 */
class HttpMcpClient {
  /** @param {{url: string, token?: string|null}} o  `url` is the MCP endpoint (`http://127.0.0.1:P/mcp`) */
  constructor({ url, token = null }) {
    this.url = url;
    this.token = token;
    this.sessionId = null;
    this.nextId = 1;
  }

  headers(extra = {}) {
    const h = { 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'mcp-protocol-version': PROTOCOL_VERSION };
    if (this.token) h.authorization = `Bearer ${this.token}`;
    if (this.sessionId) h['mcp-session-id'] = this.sessionId;
    return { ...h, ...extra };
  }

  /**
   * One raw HTTP exchange, never throws on a status: {status, headers, text, json}. `o.headers` overrides the defaults
   * (a header set to undefined is dropped), `o.body` is sent as JSON.
   */
  async raw(method, { body, headers = {}, timeoutMs = 60000 } = {}) {
    const merged = Object.fromEntries(Object.entries(this.headers(headers)).filter(([, v]) => v !== undefined && v !== null));
    const res = await fetch(this.url, {
      method, headers: merged, body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { /* not JSON */ }
    return { status: res.status, headers: res.headers, text, json };
  }

  async request(method, params, timeoutMs = 60000) {
    const id = this.nextId++;
    const res = await this.raw('POST', { body: { jsonrpc: '2.0', id, method, params }, timeoutMs });
    if (res.status !== 200) {
      throw Object.assign(new HttpStatusError(`MCP ${method}: HTTP ${res.status}: ${res.text.slice(0, 300)}`), { status: res.status, headers: res.headers, body: res.text });
    }
    if (method === 'initialize') this.sessionId = res.headers.get('mcp-session-id');
    const msg = res.json;
    if (!msg || msg.id !== id) throw new Error(`MCP ${method}: not the response to request ${id}: ${res.text.slice(0, 300)}`);
    if (msg.error) throw Object.assign(new Error(msg.error.message || 'MCP error'), { rpc: msg.error });
    return msg.result;
  }

  async notify(method, params) {
    const res = await this.raw('POST', { body: { jsonrpc: '2.0', method, params } });
    if (res.status !== 202) throw Object.assign(new HttpStatusError(`MCP ${method}: HTTP ${res.status}: ${res.text.slice(0, 300)}`), { status: res.status });
  }

  async initialize() {
    const res = await this.request('initialize', { protocolVersion: PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: 'passless-agent-e2e', version: '0.0.0' } }, 120000);
    if (!this.sessionId) throw new Error('initialize returned no Mcp-Session-Id header');
    await this.notify('notifications/initialized', {});
    return res;
  }
  async listTools() { return (await this.request('tools/list', {})).tools; }
  callTool(name, args = {}, timeoutMs = 90000) { return this.request('tools/call', { name, arguments: args }, timeoutMs); }

  /** End the session (`DELETE /mcp`): returns the HTTP status (204 when the session was ended). */
  async close() {
    if (!this.sessionId) return null;
    const res = await this.raw('DELETE', { timeoutMs: 60000 });
    return res.status;
  }
}

/** The revision without sessions: no `initialize`, and each request says what it is, in `_meta` and in its headers. */
class StatelessMcpClient extends HttpMcpClient {
  async request(method, params, timeoutMs = 60000) {
    const id = this.nextId++;
    const meta = 'io.modelcontextprotocol/';
    const _meta = { [`${meta}protocolVersion`]: STATELESS_VERSION, [`${meta}clientInfo`]: { name: 'passless-agent-e2e', version: '0.0.0' }, [`${meta}clientCapabilities`]: {} };
    const headers = { 'mcp-protocol-version': STATELESS_VERSION, 'mcp-method': method, 'mcp-name': params.name };
    const res = await this.raw('POST', { body: { jsonrpc: '2.0', id, method, params: { ...params, _meta } }, headers, timeoutMs });
    if (res.json?.error) throw Object.assign(new Error(res.json.error.message), { rpc: res.json.error, status: res.status });
    if (res.status !== 200 || res.json?.id !== id) throw Object.assign(new HttpStatusError(`MCP ${method}: HTTP ${res.status}: ${res.text.slice(0, 300)}`), { status: res.status });
    if (res.json.result.resultType !== 'complete') throw new Error(`MCP ${method}: no resultType: ${res.text.slice(0, 300)}`);
    return res.json.result;
  }
}

/** Command line for the pinned local `@playwright/mcp` (see package.json / package-lock.json). */
function playwrightMcpCommand({ cdpUrl, extraArgs = [] }) {
  return { command: process.execPath, args: [path.join(HARNESS_ROOT, 'node_modules', '@playwright', 'mcp', 'cli.js'), '--cdp-endpoint', cdpUrl, ...extraArgs] };
}

module.exports = { McpClient, HttpMcpClient, StatelessMcpClient, HttpStatusError, playwrightMcpCommand };
