#!/usr/bin/env node
// PQ readiness assessment, end to end from the command line. Runs the same code as the Worker at
// your hosted Worker: the same collector on the same MCP server, the same rules,
// the same renderer. Node 18 or later, no packages.
//
//   node scripts/assess.mjs login                          sign in with Cloudflare (read scopes only)
//   node scripts/assess.mjs accounts                       list the accounts the sign-in can read
//   node scripts/assess.mjs collect <dir> --account <id> [--zones a.com,b.com] [--hours 24]
//   node scripts/assess.mjs evaluate <dir> [--lang en|de] [--customer "Example AG"] [--prepared-by "Partner GmbH"] [--tests-complete]
//       reads origin-*.txt (output of scripts/origin-test.sh) and ipsec-<tunnel>.txt (IKE status of the device) from <dir>.
//       --tests-complete states that the origin tests cover every target, also those that Workers and load balancers reach
//   node scripts/assess.mjs narrate <dir>                  optional AI summary (Workers AI, see SKILL.md)
//   node scripts/assess.mjs run <dir> --account <id> [...] collect, evaluate, narrate if configured, render
//
// Credentials: CLOUDFLARE_API_TOKEN (a read-only API token) wins; otherwise the token from `login`,
// kept in ~/.config/pqc-readiness-assessment/oauth.json (mode 600), never inside the skill folder.

import fs from 'fs';
import os from 'os';
import path from 'path';
import http from 'http';
import { spawn } from 'child_process';
import { fileURLToPath } from 'url';
import { McpClient } from './lib/mcp.mjs';
import { collectAll } from './lib/collector.mjs';
import { registerClient, pkcePair, randomString, authorizeUrl, exchangeCode, refresh } from './lib/oauth.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CONF_DIR = path.join(os.homedir(), '.config', 'pqc-readiness-assessment');
const CONF = path.join(CONF_DIR, 'oauth.json');
const PORT = 8976;
const REDIRECT = `http://127.0.0.1:${PORT}/callback`;

const argv = process.argv.slice(2);
const cmd = argv[0];
const pos = argv.filter((a, i) => i > 0 && !a.startsWith('--') && !(argv[i - 1] || '').startsWith('--'));
const opt = (name, dflt) => { const i = argv.indexOf('--' + name); return i > 0 ? argv[i + 1] : dflt; };
const die = (m) => { console.error(m); process.exit(1); };

const saveConf = (c) => { fs.mkdirSync(CONF_DIR, { recursive: true, mode: 0o700 }); fs.writeFileSync(CONF, JSON.stringify(c, null, 1), { mode: 0o600 }); };
const loadConf = () => { try { return JSON.parse(fs.readFileSync(CONF, 'utf8')); } catch { return null; } };

async function token() {
  if (process.env.CLOUDFLARE_API_TOKEN) return process.env.CLOUDFLARE_API_TOKEN;
  const c = loadConf();
  if (!c || !c.accessToken) die('No credentials. Run `node scripts/assess.mjs login` or set CLOUDFLARE_API_TOKEN.');
  if (c.expiresAt && c.expiresAt - Date.now() < 60_000) {
    if (!c.refreshToken) die('The sign-in expired. Run `node scripts/assess.mjs login` again.');
    Object.assign(c, await refresh({ clientId: c.clientId, refreshToken: c.refreshToken }));
    saveConf(c);
  }
  return c.accessToken;
}

function openBrowser(url) {
  const bin = process.platform === 'darwin' ? 'open' : process.platform === 'win32' ? 'explorer' : 'xdg-open';
  try { spawn(bin, [url], { stdio: 'ignore', detached: true }).unref(); } catch {}
}

async function login() {
  let c = loadConf() || {};
  // Fallback when the browser can't reach the local callback: paste the address of the failed page.
  const pasted = opt('callback');
  if (pasted) {
    const u = new URL(pasted);
    if (!c.pending || u.searchParams.get('state') !== c.pending.state) die('This callback does not belong to the last `login`. Run `login` again.');
    const t = await exchangeCode({ clientId: c.clientId, redirectUri: REDIRECT, code: u.searchParams.get('code'), verifier: c.pending.verifier });
    delete c.pending;
    saveConf({ ...c, ...t });
    console.log('Signed in. Granted scopes: ' + (t.scope || '(not reported)'));
    return;
  }
  if (!c.clientId || c.redirectUri !== REDIRECT) c = { ...(await registerClient({ redirectUri: REDIRECT, clientName: 'PQ readiness assessment (CLI)' })) };
  const { verifier, challenge } = await pkcePair();
  const state = randomString(16);
  saveConf({ ...c, pending: { state, verifier } });
  const url = authorizeUrl({ clientId: c.clientId, redirectUri: REDIRECT, state, challenge });
  const code = new Promise((resolve, reject) => {
    const srv = http.createServer((req, res) => {
      const u = new URL(req.url, REDIRECT);
      if (u.pathname !== '/callback') { res.writeHead(404).end(); return; }
      const ok = u.searchParams.get('state') === state && u.searchParams.get('code');
      res.writeHead(ok ? 200 : 400, { 'content-type': 'text/html' }).end(ok ? '<p style="font:16px system-ui">Signed in. You can close this tab.</p>' : '<p>Sign-in failed.</p>');
      srv.close();
      ok ? resolve(u.searchParams.get('code')) : reject(new Error(u.searchParams.get('error_description') || u.searchParams.get('error') || 'state mismatch'));
    }).listen(PORT, '127.0.0.1');
    setTimeout(() => { srv.close(); reject(new Error('Timed out after 5 minutes')); }, 300_000).unref();
  });
  console.error('Opening the Cloudflare sign-in in your browser. If it does not open, visit:\n' + url);
  console.error('If the browser then shows an error page on 127.0.0.1, copy its address and run:\n  node scripts/assess.mjs login --callback "<address>"');
  openBrowser(url);
  const t = await exchangeCode({ clientId: c.clientId, redirectUri: REDIRECT, code: await code, verifier });
  saveConf({ ...c, ...t });
  console.log('Signed in. Granted scopes: ' + (t.scope || '(not reported)'));
}

async function accounts() {
  const mcp = new McpClient({ token: await token() });
  const r = await mcp.execute('async () => { const r = await cloudflare.request({ method: "GET", path: "/accounts", query: { per_page: 50 } }); return r.result.map((a) => ({ id: a.id, name: a.name, type: a.type })); }');
  for (const a of r) console.log(a.id + '  ' + a.name);
}

async function collect(dir) {
  const accountId = opt('account');
  if (!accountId) die('--account <32-hex account ID> is required');
  fs.mkdirSync(dir, { recursive: true });
  const zoneNames = (opt('zones', '') || '').split(',').map((s) => s.trim()).filter(Boolean);
  const source = fs.readFileSync(path.join(HERE, 'collect.js'), 'utf8');
  const mcp = new McpClient({ token: await token() });
  const { collection } = await collectAll(mcp, source, {
    accountId, zoneNames, hours: Number(opt('hours', 24)),
    onBatch: (b, i) => fs.writeFileSync(path.join(dir, `collect-${i}.json`), JSON.stringify(b, null, 1)),
    onProgress: (p) => console.error(`collected ${p.done} of ${p.total} zones`),
  });
  fs.writeFileSync(path.join(dir, 'collection.json'), JSON.stringify(collection, null, 1));
  console.log(`COLLECTED ${collection.zones.length} zones, ${collection.stats.ok} reads, ${collection.stats.denied} denied -> ${path.join(dir, 'collection.json')}`);
  return collection;
}

async function main() {
  if (cmd === 'login') return login();
  if (cmd === 'accounts') return accounts();
  const dir = pos[0];
  if (!dir) die('Usage: see the header of scripts/assess.mjs');
  if (cmd === 'collect') return collect(dir);
  const pipeline = await import('./lib/pipeline-node.mjs');
  if (cmd === 'evaluate') return pipeline.evaluateDir(dir, { lang: opt('lang'), customer: opt('customer'), preparedBy: opt('prepared-by'), accessRoute: opt('route'), prev: opt('prev'), originTestsComplete: argv.includes('--tests-complete') });
  if (cmd === 'narrate') return pipeline.narrateDir(dir);
  if (cmd === 'run') {
    await collect(dir);
    await pipeline.evaluateDir(dir, { lang: opt('lang'), customer: opt('customer'), preparedBy: opt('prepared-by'), accessRoute: opt('route'), prev: opt('prev'), originTestsComplete: argv.includes('--tests-complete') });
    if (process.env.WORKERS_AI_ACCOUNT_ID) await pipeline.narrateDir(dir);
    return pipeline.renderDir(dir, { pdf: argv.includes('--pdf'), png: argv.includes('--png') });
  }
  die('Unknown command ' + cmd);
}

main().catch((e) => die(String(e && e.stack || e)));
