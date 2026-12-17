// Headless Chrome helpers for the CLI (PDF and PNG). Node only.
import fs from 'fs';
import os from 'os';
import path from 'path';
import { execFileSync, spawnSync } from 'child_process';
import { pathToFileURL } from 'url';

export function findChrome() {
  const cands = [process.env.CHROME, 'google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'microsoft-edge', 'msedge',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/Applications/Chromium.app/Contents/MacOS/Chromium',
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe'].filter(Boolean);
  return cands.find((c) => { try { if (c.includes('/') || c.includes('\\')) return fs.existsSync(c); execFileSync(process.platform === 'win32' ? 'where' : 'which', [c], { stdio: 'ignore' }); return true; } catch { return false; } }) || null;
}

// Returns 0 on success, 3 on failure.
export function chromeShot(chrome, htmlFile, { pdf, png, query = '', size = '1280,5200' }) {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-report-'));
  const file = pdf || png;
  fs.rmSync(file, { force: true });
  const base = ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', `--user-data-dir=${profile}`, '--hide-scrollbars', '--virtual-time-budget=4000'];
  const extra = pdf ? ['--no-pdf-header-footer', `--print-to-pdf=${pdf}`] : [`--window-size=${size}`, `--screenshot=${png}`];
  const r = spawnSync(chrome, [...base, ...extra, pathToFileURL(path.resolve(htmlFile)).href + query], { encoding: 'utf8', timeout: 90000 });
  fs.rmSync(profile, { recursive: true, force: true });
  if (!fs.existsSync(file)) { console.error('ERROR Chrome did not write ' + file + ' ' + (r.stderr || '').slice(0, 300)); return 3; }
  console.log((pdf ? 'PDF   ' : 'PNG   ') + path.resolve(file));
  return 0;
}
