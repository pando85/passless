'use strict';
// An agent of drive-oidc.js whose client speaks MCP 2026-07-28, which has no sessions: the agent opens a browser with a
// tool, and names it in every call (docs/raa/architecture.md, "How an agent names its browser").

const { Agent, send } = require('./drive-oidc');

const VERSION = '2026-07-28';
const OPEN = 'passless_open_browser';

class Stateless extends Agent {
  async post({ params = {}, ...message }) {
    const _meta = {
      'io.modelcontextprotocol/protocolVersion': VERSION,
      'io.modelcontextprotocol/clientInfo': { name: 'raa-smoke', version: '0' },
      'io.modelcontextprotocol/clientCapabilities': {},
    };
    return send(await this.token(), { ...message, params: { ...params, _meta } }, undefined, this.url, {
      'mcp-protocol-version': VERSION,
      'mcp-method': message.method,
      ...(params.name && { 'mcp-name': params.name }),
    });
  }

  /** `session` is the handle of the browser, which begins with its gateway's address too; null: the call names none. */
  call(name, args = {}, session = this.session) {
    return super.call(name, { ...args, ...(session && { browser: session }) });
  }

  async openBrowser() {
    this.session = await super.call(OPEN);
  }

  async open() {
    const { result: { supportedVersions } } = await this.request({ id: 'discover', method: 'server/discover' });
    if (!supportedVersions.includes(VERSION)) throw new Error(`the gateway speaks only ${supportedVersions}`);
    const { result: { tools } } = await this.request({ id: 'tools', method: 'tools/list' });
    const wrong = tools.filter(tool => (tool.name === OPEN) === !!tool.inputSchema.required?.includes('browser'));
    if (wrong.length || !tools.some(tool => tool.name === OPEN)) throw new Error(`the tools: ${JSON.stringify(tools)}`);
    await this.openBrowser();
    await this.navigate();
  }

  /** There is nothing to end: the gateway closes the browser when nobody has used it for a while. */
  async end() {
    return { ok: true };
  }
}

module.exports = { Stateless };
