// End-to-end test against `wrangler dev` (DEV_EMAIL set in .dev.vars), then a parity check: the CLI
// pipeline run on the collection the Worker stored must give the same report and the same HTML.
//   node test-local.mjs [base]          token from CLOUDFLARE_API_TOKEN or the CLI login (scripts/assess.mjs login)
import fs from 'fs';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';
import { evaluate } from '../scripts/lib/evaluate.mjs';
import { renderHtml, renderMarkdown } from '../scripts/lib/render.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BASE = process.argv[2] || 'http://localhost:8787';
const token = process.env.CLOUDFLARE_API_TOKEN || JSON.parse(fs.readFileSync(path.join(os.homedir(), '.config/pqc-readiness-assessment/oauth.json'), 'utf8')).accessToken;
let cookie = '';
const call = async (p, o = {}) => {
  const r = await fetch(BASE + p, { ...o, redirect: 'manual', headers: { origin: BASE, 'content-type': 'application/json', cookie, ...(o.headers || {}) } });
  const sc = r.headers.get('set-cookie'); if (sc) cookie = sc.split(';')[0];
  const t = await r.text(); let j; try { j = JSON.parse(t); } catch { j = t; }
  if (!r.ok && r.status !== 202) throw new Error(`${p} ${r.status} ${t.slice(0, 300)}`);
  return j;
};
const ok = (c, m) => { if (!c) { console.error('FAIL ' + m); process.exitCode = 1; } else console.log('ok   ' + m); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const home = await fetch(BASE + '/').then((r) => r.text());
ok(home.includes('Connect an account'), 'start page renders');
ok((await call('/api/session')).connected === false, 'no session before connecting');
const bad = await fetch(BASE + '/api/runs', { method: 'POST', headers: { origin: 'https://evil.example', 'content-type': 'application/json' }, body: '{}' });
ok(bad.status === 403 || bad.status === 401, 'cross-site POST refused');
await call('/auth/token', { method: 'POST', body: JSON.stringify({ token }) });
ok((await call('/api/session')).connected === true, 'token connects');
const { accounts } = await call('/api/accounts');
const acc = accounts.find((a) => a.id === (process.env.ACCOUNT_ID || '')) || accounts[0];
ok(!!acc, 'accounts listed: ' + accounts.length);
const { zones } = await call('/api/zones?account=' + acc.id);
ok(zones.length > 0, 'zones listed: ' + zones.map((z) => z.name).join(', '));
const opts = { lang: process.env.LANG_REPORT || 'en', customer: 'Example AG', preparedBy: 'Example Partner' };
const start = (extra) => call('/api/runs', { method: 'POST', body: JSON.stringify({ accountId: acc.id, zones: zones.map((z) => z.name), ...opts, ...extra }) });
const refused = async (extra) => { try { await start(extra); return false; } catch (e) { return / 400 /.test(e.message); } };
ok(await refused({ originTests: 'hello' }) && await refused({ ipsecProofs: 'hello' }) && await refused({ originTests: 'x'.repeat(200001) }), 'unusable test output refused');
// Example output, not a real origin. It shows that supplied tests reach the report.
const originTests = 'Origin PQ test  target=api.partner.example:443  sni=api.partner.example  date=2026-12-22T09:00:00Z\nClassical groups accepted:      yes\nRESULT: PASS, the origin negotiates X25519MLKEM768\n';
const { id } = await start({ originTests });
ok(/^[A-Za-z0-9_-]{24}$/.test(id), 'run started ' + id);
let s;
for (let i = 0; i < 120; i++) {
  s = await call('/api/runs/' + id);
  process.stdout.write(`\r     ${s.state} ${s.step} ${s.zonesDone ?? ''}/${s.zonesTotal ?? ''}      `);
  if (s.state === 'done' || s.state === 'failed') break;
  await sleep(3000);
}
console.log();
ok(s.state === 'done', 'run finished: ' + JSON.stringify(s).slice(0, 300));
if (s.state !== 'done') process.exit(1);
const list = (await call('/api/reports')).reports;
ok(list.some((r) => r.id === id), 'report listed under My reports');
const html = await fetch(`${BASE}/r/${id}`, { headers: { cookie } }).then((r) => r.text());
const report = await call(`/r/${id}/report.json`);
const collection = await call(`/r/${id}/collection.json`);
ok(html.includes('id="wrapped-deck"'), 'report page has the slides view');

ok(report.findings.some((f) => f.id === 'O7' && /api\.partner\.example/.test(f.finding)), 'supplied origin test is in the report');
ok(collection.evidence.originTests.length === 1, 'supplied origin test is stored with the collection');

// Parity: same collection, same options, CLI modules.
const cli = evaluate(collection, { ...opts, accessRoute: 'token' });
const strip = (r) => { const { summary, summarySource, narration, templateSummary, ...rest } = r; return JSON.stringify(rest); };
ok(strip(cli) === strip(report), 'CLI evaluate gives the same report (apart from the AI summary)');
ok((report.templateSummary || report.summary) === cli.summary, 'template summary identical');
const cliHtml = renderHtml({ ...cli, summary: report.summary, summarySource: report.summarySource, narration: report.narration, templateSummary: report.templateSummary },
  { css: fs.readFileSync(path.join(HERE, '../scripts/report.css'), 'utf8'), checksMd: fs.readFileSync(path.join(HERE, '../references/checks.md'), 'utf8'), links: { json: `/r/${id}/report.json`, retest: `/?retest=${acc.id}&prev=${id}` } });
ok(cliHtml === html, 'CLI render gives byte-identical HTML');
const mdW = await fetch(`${BASE}/r/${id}/report.md`, { headers: { cookie } }).then((r) => r.text());
ok((await fetch(`${BASE}/r/${id}/report.md?download`, { headers: { cookie } })).headers.get('content-disposition')?.includes('.md'), 'Markdown download header');
ok(mdW === renderMarkdown({ ...cli, summary: report.summary, summarySource: report.summarySource }, { checksMd: fs.readFileSync(path.join(HERE, '../references/checks.md'), 'utf8') }), 'Markdown export identical');
console.log('summary (' + report.summarySource + '): ' + report.summary);
fs.mkdirSync('/tmp/opencode/pq-worker-run', { recursive: true });
fs.writeFileSync('/tmp/opencode/pq-worker-run/report.html', html);
await call('/api/logout', { method: 'POST', body: '{}' });
ok((await call('/api/session')).connected === false, 'logout clears the session');
