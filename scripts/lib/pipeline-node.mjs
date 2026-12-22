// Node side of the pipeline for scripts/assess.mjs: reads and writes the files in a report folder and calls
// the same pure modules the Worker uses (evaluate, narrate, render).
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { evaluate } from './evaluate.mjs';
import { splitOriginTests, splitIpsecProofs } from './evidence.mjs';
import { narrate, answerText, MODEL } from './narrate.mjs';
import { renderHtml, renderMarkdown, validateReport } from './render.mjs';
import { findChrome, chromeShot } from './chrome-node.mjs';

const SKILL = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const read = (f) => fs.readFileSync(f, 'utf8');
const readJson = (f) => JSON.parse(read(f));
const writeJson = (f, o) => fs.writeFileSync(f, JSON.stringify(o, null, 1) + '\n');

export function evaluateDir(dir, opts = {}) {
  const collection = readJson(path.join(dir, 'collection.json'));
  // Origin tests run with OpenSSL outside the collector, one origin-<host>.txt per origin (see SKILL.md).
  // The IKE status of a third-party IPsec device goes into ipsec-<tunnel>.txt.
  const texts = (re) => fs.readdirSync(dir).filter((f) => re.test(f)).sort().map((f) => ({ name: f.replace(/^[a-z]+-|\.txt$/g, ''), text: read(path.join(dir, f)) }));
  const originTests = texts(/^origin-.+\.txt$/).flatMap((f) => { const all = splitOriginTests(f.text); return all.length ? all.map((x) => ({ ...x, name: f.name })) : [f]; });
  const ipsecProofs = texts(/^ipsec-.+\.txt$/).flatMap((f) => { const all = splitIpsecProofs(f.text); return all.length ? all : [f]; });
  const supplied = originTests.length || ipsecProofs.length || opts.originTestsComplete ? { originTests, ipsecProofs } : {};
  let previousReport = opts.previousReport || null;
  if (!previousReport && opts.prev) {
    previousReport = readJson(opts.prev);
  } else if (!previousReport) {
    // Auto-detect the most recent prior report for the same accountId in sibling report folders.
    const parent = path.dirname(path.resolve(dir));
    const self = path.basename(path.resolve(dir));
    try {
      const cands = fs.readdirSync(parent)
        .filter((d) => d !== self)
        .map((d) => path.join(parent, d, 'report.json'))
        .filter((f) => fs.existsSync(f))
        .map((f) => { try { return readJson(f); } catch { return null; } })
        .filter((r) => r && r.meta && r.meta.accountId === collection.accountId && r.meta.collectedAt < collection.collectedAt)
        .sort((a, b) => String(b.meta.collectedAt).localeCompare(String(a.meta.collectedAt)));
      if (cands.length) previousReport = cands[0];
    } catch {}
  }
  const clean = Object.fromEntries(Object.entries(opts).filter(([k, v]) => k !== 'prev' && v !== undefined && v !== null));
  const report = evaluate(collection, { ...clean, ...supplied, previousReport });
  writeJson(path.join(dir, 'report.json'), report);
  const f = report.facts;
  console.log(`EVALUATED ${f.score === null ? 'n/a' : f.score} of 100, ${f.label}, evidence for ${f.verifiedCount} of ${f.scoredCount} areas, ${report.findings.length} findings -> ${path.join(dir, 'report.json')}`);
  return report;
}

// Workers AI through the REST API. Needs WORKERS_AI_ACCOUNT_ID and WORKERS_AI_TOKEN (Workers AI Read).
// This account pays for the model; it does not need to be the assessed account.
export function restRunner({ accountId = process.env.WORKERS_AI_ACCOUNT_ID, token = process.env.WORKERS_AI_TOKEN } = {}) {
  if (!accountId || !token) throw new Error('Set WORKERS_AI_ACCOUNT_ID and WORKERS_AI_TOKEN to use the AI summary.');
  return async ({ model = MODEL, ...input }) => {
    const r = await fetch(`https://api.cloudflare.com/client/v4/accounts/${accountId}/ai/run/${model}`, {
      method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: JSON.stringify(input),
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || j.success === false) throw new Error(`Workers AI ${r.status} ${JSON.stringify(j.errors || j).slice(0, 300)}`);
    return answerText(j);
  };
}

export async function narrateDir(dir, { run } = {}) {
  const file = path.join(dir, 'report.json');
  const report = readJson(file);
  const out = await narrate(report, { run: run || restRunner(), promptMd: read(path.join(SKILL, 'references', 'narrate-prompt.md')) });
  writeJson(file, out);
  if (out.summarySource === 'ai') console.log('NARRATED AI summary accepted');
  else console.log('NARRATED AI summary rejected, template kept: ' + JSON.stringify((out.narration.attempts || []).map((a) => a.error || a.problems)));
  return out;
}

export function renderDir(dir, { pdf = false, png = false } = {}) {
  const report = readJson(path.join(dir, 'report.json'));
  const checksMd = read(path.join(SKILL, 'references', 'checks.md'));
  const v = validateReport(report, checksMd);
  v.warnings.forEach((w) => console.log('WARN  ' + w));
  v.errors.forEach((e) => console.error('ERROR ' + e));
  if (v.errors.length) { process.exitCode = 2; return null; }
  const html = renderHtml(report, { css: read(path.join(SKILL, 'scripts', 'report.css')), checksMd });
  const out = path.join(dir, 'report.html');
  fs.writeFileSync(out, html);
  console.log('HTML  ' + out);
  fs.writeFileSync(path.join(dir, 'report.md'), renderMarkdown(report, { checksMd }));
  console.log('MD    ' + path.join(dir, 'report.md'));
  if (pdf || png) {
    const chrome = findChrome();
    if (!chrome) { console.error('ERROR Chrome or Chromium not found. Set CHROME=/path/to/chrome, or open the HTML and print it.'); process.exitCode = 3; return out; }
    if (pdf) chromeShot(chrome, out, { pdf: path.join(dir, 'report.pdf') });
    if (png) chromeShot(chrome, out, { png: path.join(dir, 'report.png'), query: '?onepager=1', size: '1100,1250' });
  }
  return out;
}
