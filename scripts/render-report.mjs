#!/usr/bin/env node
/**
 * Renders a PQ readiness report from report.json into one self-contained HTML page (no remote assets),
 * and optionally a PDF and a PNG preview through headless Chrome. Validates the report first.
 * The page is an animated deck; the last scene exports it and opens the one-pager (A4). Printing prints the one-pager.
 *
 *   node render-report.mjs <report.json> [--out report.html] [--pdf] [--png] [--check]
 *
 * Always writes report.md next to the HTML (the same report as Markdown, for agents).
 * --check   validate only, write nothing
 * --pdf     also write report.pdf (A4 one-pager) with Chrome or Chromium (set CHROME=/path if not found)
 * --png     also write report.png (the one-pager) and report-slides.png (every scene) for a visual check
 *
 * Exit codes: 0 ok, 1 usage, 2 validation errors, 3 Chrome not found or failed.
 * The format of report.json is described in references/report-template.md; examples/example-report.json is a full example.
 */
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { renderHtml, renderMarkdown, validateReport } from './lib/render.mjs';
import { findChrome, chromeShot } from './lib/chrome-node.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SKILL = path.join(HERE, '..');
const args = process.argv.slice(2);
const input = args.find((a) => a.endsWith('.json'));
if (!input) { console.error('usage: node render-report.mjs <report.json> [--out report.html] [--pdf] [--png] [--check]'); process.exit(1); }
const opt = (n) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : null; };
const has = (n) => args.includes(n);
const out = opt('--out') || input.replace(/\.json$/, '.html');

let R;
try { R = JSON.parse(fs.readFileSync(input, 'utf8')); } catch (e) { console.error('ERROR cannot read ' + input + ': ' + e.message); process.exit(2); }
const checksMd = fs.readFileSync(path.join(SKILL, 'references', 'checks.md'), 'utf8');
const css = fs.readFileSync(path.join(HERE, 'report.css'), 'utf8');

const v = validateReport(R, checksMd);
v.warnings.forEach((w) => console.log('WARN  ' + w));
v.errors.forEach((e) => console.error('ERROR ' + e));
console.log(`SCORE ${v.score === null ? 'n/a' : v.score} of 100, ${v.label}, evidence for ${v.verifiedCount} of ${v.scoredCount} areas, ${v.infoCount} Info, ${(R.findings || []).length} findings`);
if (v.errors.length) process.exit(2);
if (has('--check')) process.exit(0);

const html = renderHtml(R, { css, checksMd });
fs.writeFileSync(out, html);
const slideCount = (html.match(/"type":"(?:stack|score|zones|cards|plan|details|outro)"/g) || []).length;
console.log('HTML  ' + path.resolve(out));
const mdOut = out.replace(/\.html?$/, '') + '.md';
fs.writeFileSync(mdOut, renderMarkdown(R, { checksMd }));
console.log('MD    ' + path.resolve(mdOut));

if (has('--pdf') || has('--png')) {
  const chrome = findChrome();
  if (!chrome) { console.error('ERROR Chrome or Chromium not found. Set CHROME=/path/to/chrome, or open the HTML and print it to PDF.'); process.exit(3); }
  const base = out.replace(/\.html?$/, '');
  if (has('--pdf')) process.exitCode = chromeShot(chrome, out, { pdf: base + '.pdf' }) || process.exitCode;
  if (has('--png')) {
    process.exitCode = chromeShot(chrome, out, { png: base + '.png', query: '?onepager=1', size: '1100,1250' }) || process.exitCode;
    process.exitCode = chromeShot(chrome, out, { png: base + '-slides.png', query: '?shots=1', size: `1440,${900 * Math.max(1, slideCount)}` }) || process.exitCode;
  }
}
