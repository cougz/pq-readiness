// Optional AI summary. The rules engine has decided everything; the model only rewords the summary from
// the finished facts. Fixed prompt (references/narrate-prompt.md), temperature 0, fixed seed, no reasoning,
// a lint on the answer and the template summary as the fallback. Runs in Node and in Workers: the caller
// passes `run(input)` (env.AI.run in the Worker, the Workers AI REST API in the CLI).

export const MODEL = '@cf/deepseek-ai/deepseek-v4.1-flash-1214';
export const PROMPT_VERSION = '2026-12-22b';
const SEED = 1214;
const LABELS = {
  en: { 'Ready': 'ready', 'Mostly ready': 'mostly ready', 'Partly ready': 'partly ready', 'Not ready': 'not ready', 'Not fully verified': 'not fully verified' },
  de: { 'Ready': 'bereit', 'Mostly ready': 'weitgehend bereit', 'Partly ready': 'teilweise bereit', 'Not ready': 'nicht bereit', 'Not fully verified': 'nicht vollständig belegt' },
};

export function systemPrompt(promptMd, lang) {
  const m = new RegExp(`## System \\(${lang}\\)\\n([\\s\\S]*?)(?=\\n## |$)`).exec(String(promptMd || ''));
  if (!m) throw new Error(`narrate-prompt.md has no "## System (${lang})" section`);
  return m[1].trim();
}

// The only data the model sees. Everything in it is already in the report.
export function narrationInput(R) {
  const f = R.facts || {};
  const area = (a) => ({ area: a.name || a.id, status: a.status, stat: a.stat });
  const of = (s) => (R.findings || []).filter((x) => x.status === s);
  const main = [...of('Red'), ...of('Amber'), ...of('Unverified')];
  return {
    customer: R.meta.customer,
    score: f.score,
    label: LABELS[R.meta.lang === 'de' ? 'de' : 'en'][f.label] || f.label,
    ...(typeof f.verifiedCount === 'number' ? { areasWithEvidence: f.verifiedCount, areasScored: f.scoredCount } : {}),
    zones: R.meta.zoneCount,
    windowHours: R.meta.windowHours,
    visitorPostQuantumShare: f.overallVisitorPq,
    areas: (R.areas || []).map(area),
    alreadyWorks: (R.inPlace || []).slice(0, 4),
    mainFindings: main.slice(0, 3).map((x) => ({ id: x.id, status: x.status, finding: x.finding })),
    week: (R.actions && R.actions.week || []).map((a) => a.text),
    ...(R.delta ? {
      attempt: R.delta.runNumber,
      previousScore: R.delta.previousScore,
      scoreDelta: R.delta.scoreDelta,
      scoreChangeAbs: typeof R.delta.scoreDelta === 'number' ? Math.abs(R.delta.scoreDelta) : null,
      resolvedFindings: R.delta.resolved,
      stillOpenFindings: R.delta.stillOpen,
      newFindings: R.delta.newFindings,
      causesOfDrop: R.delta.scoreDelta < 0 ? R.delta.causes || [] : [],
      rulesChanged: !!R.delta.rulesChanged,
    } : {}),
    templateSummary: R.templateSummary || R.summary,
  };
}

const NUM = /(?<![\w.,])\d+(?:[.,]\d+)?(?![\w])/g;
const numbers = (s) => (String(s).match(NUM) || []).map((n) => n.replace(',', '.'));
const MONTHS = /^(Jan|Feb|Mar|Mär|Apr|May|Mai|Jun|Jul|Aug|Sep|Oct|Okt|Nov|Dec|Dez)$/;

export function sentences(text) {
  const words = String(text).trim().split(/\s+/);
  let n = 0;
  words.forEach((w, i) => {
    if (!/[.!?]$/.test(w)) return;
    const next = words[i + 1];
    if (next === undefined) { n++; return; }
    if (/^\d+\.$/.test(w) || MONTHS.test(w.replace(/\.$/, '')) || /^(z|d|u|bzw|ca|e|i)\.[a-z]?\.?$/i.test(w)) return;
    if (/^[A-ZÄÖÜ`\d]/.test(next)) n++;
  });
  return n;
}

// Returns a list of problems; empty means the answer can replace the template summary.
export function lintSummary(text, R, input = narrationInput(R)) {
  const p = [];
  const s = String(text || '').trim();
  if (!s) return ['empty answer'];
  if (/[\u2012-\u2015]|\s-\s|--/.test(s)) p.push('uses a dash');
  if (/[:;()[\]{}]/.test(s.replace(/`[^`]*`/g, '').replace(/\b[0-9a-f]*::[0-9a-f:]*/gi, ''))) p.push('uses a colon, semicolon or bracket');
  if (/[*#_>|]|^\s*[-+]\s/m.test(s.replace(/`[^`]*`/g, ''))) p.push('uses Markdown');
  if (/\n/.test(s)) p.push('more than one paragraph');
  const n = sentences(s);
  if (n < 3 || n > 5) p.push(`has ${n} sentences, needs 3 to 5`);
  const words = s.split(/\s+/).length;
  if (words > 120) p.push(`has ${words} words, needs at most 110`);
  if (typeof input.score === 'number' && !new RegExp(`(?<!\\d)${input.score}(?!\\d)`).test(s)) p.push('does not give the score');
  if (input.label && !s.toLowerCase().includes(String(input.label).toLowerCase())) p.push(`does not give the label "${input.label}"`);
  if (input.customer && !s.includes(input.customer)) p.push('does not name the customer');
  if (/\b(RSA|ECC|elliptic|elliptische)\b[^.]*\b(broken|gebrochen|geknackt)\b/i.test(s)) p.push('says a classical algorithm is broken');
  if (/\b(guarantee|garantier|compliant|compliance|konform|fully protected|vollständig geschützt|quantum[- ]proof)/i.test(s.replace(/compliance (mode|requirement)|Compliance-(Modus|Anforderung)/gi, ''))) p.push('promises compliance or protection');
  const missing = (input.causesOfDrop || []).slice(0, 3).filter((id) => !new RegExp(`\\b${id}\\b`).test(s));
  if (missing.length) p.push(`does not name the findings behind the lower score: ${missing.join(', ')}`);
  if (input.rulesChanged && !/\b(rules?|Regeln?|Regelversion)\b/i.test(s)) p.push('does not say that the earlier report used other rules');
  if (input.areasWithEvidence < input.areasScored && !/evidence|Beleg|belegt/i.test(s)) p.push('does not say that evidence is missing for some areas');
  const known = new Set(numbers(JSON.stringify(input)).concat(numbers(JSON.stringify(R))));
  const unknown = numbers(s).filter((x) => !known.has(x));
  if (unknown.length) p.push('uses numbers that are not in the report: ' + [...new Set(unknown)].join(', '));
  return p;
}

async function sha256(text) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

// run({ messages, ...options }) must resolve to the model's text answer.
// Returns a new report object; the input is not changed.
export async function narrate(report, { run, promptMd, model = MODEL }) {
  const R = JSON.parse(JSON.stringify(report));
  if (!R.templateSummary) R.templateSummary = R.summary;
  const lang = R.meta.lang === 'de' ? 'de' : 'en';
  const input = narrationInput(R);
  const system = systemPrompt(promptMd, lang);
  const user = JSON.stringify(input, null, 1);
  const key = await sha256([model, PROMPT_VERSION, SEED, system, user].join('\n'));
  const base = { model, promptVersion: PROMPT_VERSION, seed: SEED, inputHash: key };
  if (R.narration && R.narration.inputHash === key && R.summarySource === 'ai') return R;

  const messages = [{ role: 'system', content: system }, { role: 'user', content: user }];
  const attempts = [];
  for (let i = 0; i < 2; i++) {
    let text = '';
    try {
      text = String(await run({ model, messages, temperature: 0, seed: SEED, max_completion_tokens: 400, reasoning_effort: 'none' }) || '').trim().replace(/^"|"$/g, '');
    } catch (e) {
      attempts.push({ error: String(e && e.message || e).slice(0, 300) });
      break;
    }
    const problems = lintSummary(text, R, input);
    attempts.push({ text, problems });
    if (!problems.length) {
      R.summary = text;
      R.summarySource = 'ai';
      R.narration = { ...base, attempts: attempts.length };
      return R;
    }
    messages.push({ role: 'assistant', content: text }, { role: 'user', content: (lang === 'de' ? 'Bitte korrigieren Sie: ' : 'Please fix these problems. ') + problems.join('. ') + '.' });
  }
  R.summary = R.templateSummary;
  R.summarySource = 'template';
  R.narration = { ...base, fallback: true, attempts };
  return R;
}

// Pulls the text out of a Workers AI answer (OpenAI shape or the older { response } shape).
export function answerText(out) {
  if (!out) return '';
  if (typeof out === 'string') return out;
  if (out.result) return answerText(out.result);
  if (Array.isArray(out.choices) && out.choices[0]) return (out.choices[0].message && out.choices[0].message.content) || out.choices[0].text || '';
  return out.response || '';
}
