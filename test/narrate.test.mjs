import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { narrate, narrationInput, lintSummary, systemPrompt } from '../scripts/lib/narrate.mjs';
import { zone, account, collection, run, classical } from './fixtures.mjs';

const promptMd = fs.readFileSync(new URL('../references/narrate-prompt.md', import.meta.url), 'utf8');
const before = { ...run(collection()) };
before.meta = { ...before.meta, rulesVersion: '2026-12-17' };
const R = run(collection([zone({ analytics: classical() })], account({ ipsecTunnels: [{ name: 'branch-1', applianceSite: false }] })), { previousReport: before });

test('the model sees the evidence, the causes of a drop and the rules change', () => {
  const i = narrationInput(R);
  assert.ok(i.areasWithEvidence < i.areasScored);
  assert.ok(i.causesOfDrop.includes('O3'));
  assert.equal(i.rulesChanged, true);
  for (const lang of ['en', 'de']) for (const k of ['areasWithEvidence', 'causesOfDrop', 'rulesChanged']) assert.match(systemPrompt(promptMd, lang), new RegExp(k));
});

test('a summary that hides the cause, the rules change or missing evidence is refused', async () => {
  const bare = `Example AG scores ${R.facts.score} of 100 and its label is ${narrationInput(R).label}. Visitors are fine. Start with the origin test.`;
  const problems = lintSummary(bare, R).join('. ');
  assert.match(problems, /O3/);
  assert.match(problems, /other rules/);
  assert.match(problems, /evidence is missing/);
  const good = bare.replace('Visitors are fine.', `The score fell from 100 because of ${narrationInput(R).causesOfDrop.slice(0, 3).join(' and ')}, and the earlier report used other rules. Evidence is missing for the origins.`);
  assert.deepEqual(lintSummary(good, R), []);
  const out = await narrate(R, { run: async () => bare, promptMd });
  assert.equal(out.summarySource, 'template');
  assert.equal((await narrate(R, { run: async () => good, promptMd })).summary, good);
});
