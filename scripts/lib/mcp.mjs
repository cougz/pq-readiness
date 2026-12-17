// Minimal MCP client for the Cloudflare API MCP server (Streamable HTTP, JSON-RPC 2.0).
// Uses only fetch, so the same code runs in Node 18+ and in Workers. The skill's CLI and the
// Worker both call the server through this file, which keeps the collection path identical.

export const MCP_URL = 'https://mcp.cloudflare.com/mcp';
const PROTOCOL = '2025-06-18';

async function readRpc(res, id) {
  const type = res.headers.get('content-type') || '';
  const text = await res.text();
  if (!res.ok) {
    const err = new Error(`MCP HTTP ${res.status}: ${text.slice(0, 300)}`);
    err.status = res.status;
    err.wwwAuthenticate = res.headers.get('www-authenticate');
    throw err;
  }
  if (!text) return null;
  const messages = [];
  if (type.includes('text/event-stream')) {
    for (const block of text.split(/\r?\n\r?\n/)) {
      const data = block.split(/\r?\n/).filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trimStart()).join('\n');
      if (data) { try { messages.push(JSON.parse(data)); } catch {} }
    }
  } else {
    const j = JSON.parse(text);
    messages.push(...(Array.isArray(j) ? j : [j]));
  }
  const msg = messages.find((m) => m && m.id === id) || messages.find((m) => m && (m.result || m.error));
  if (!msg) throw new Error('MCP: no response for request ' + id);
  if (msg.error) throw new Error(`MCP error ${msg.error.code}: ${msg.error.message}`);
  return msg.result;
}

export class McpClient {
  constructor({ token, url = MCP_URL, fetchImpl = fetch, clientName = 'pqc-readiness-assessment' }) {
    this.token = token;
    this.url = url;
    this.fetch = (...args) => fetchImpl(...args); // unbound fetch throws Illegal invocation in Workers
    this.clientName = clientName;
    this.session = null;
    this.nextId = 1;
  }

  headers() {
    const h = {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      authorization: 'Bearer ' + this.token,
      'mcp-protocol-version': PROTOCOL,
    };
    if (this.session) h['mcp-session-id'] = this.session;
    return h;
  }

  async rpc(method, params) {
    const id = this.nextId++;
    const res = await this.fetch(this.url, { method: 'POST', headers: this.headers(), body: JSON.stringify({ jsonrpc: '2.0', id, method, params }) });
    const sid = res.headers.get('mcp-session-id');
    if (sid) this.session = sid;
    return readRpc(res, id);
  }

  async notify(method, params) {
    await this.fetch(this.url, { method: 'POST', headers: this.headers(), body: JSON.stringify({ jsonrpc: '2.0', method, ...(params ? { params } : {}) }) });
  }

  async connect() {
    if (this.ready) return this;
    await this.rpc('initialize', { protocolVersion: PROTOCOL, capabilities: {}, clientInfo: { name: this.clientName, version: '1.0.0' } });
    await this.notify('notifications/initialized');
    this.ready = true;
    return this;
  }

  // Calls a tool and returns its text content joined. Throws when the tool reports isError.
  async callTool(name, args) {
    await this.connect();
    const r = await this.rpc('tools/call', { name, arguments: args });
    const text = (r && r.content || []).filter((c) => c.type === 'text').map((c) => c.text).join('\n');
    if (r && r.isError) {
      const err = new Error(`MCP tool ${name} failed: ${text.slice(0, 400)}`);
      err.toolText = text;
      throw err;
    }
    return text;
  }

  // Runs a Code Mode function on the server and returns the parsed JSON result.
  async execute(code, accountId) {
    const args = { code };
    if (accountId) args.account_id = accountId;
    const text = await this.callTool('execute', args);
    if (/--- TRUNCATED ---/.test(text)) {
      const err = new Error('MCP result truncated');
      err.truncated = true;
      throw err;
    }
    try { return JSON.parse(text); } catch {
      const m = text.match(/[\[{][\s\S]*[\]}]/);
      if (m) return JSON.parse(m[0]);
      throw new Error('MCP execute returned no JSON: ' + text.slice(0, 200));
    }
  }

  async listTools() {
    await this.connect();
    return (await this.rpc('tools/list', {})).tools;
  }
}
