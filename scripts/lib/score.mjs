// Scoring from references/report-template.md. Shared by the rules engine, the validator and the renderer.

export const RULES_VERSION = '2026-12-22';
export const STATUS = ['Red', 'Amber', 'Unverified', 'Green', 'Info', 'Not checked'];
// Order in which findings are listed.
export const RANK = { Red: 0, Amber: 1, Unverified: 2, Green: 3, Info: 4, 'Not checked': 5 };
export const AREA_OF = { G: 0, V: 1, C: 2, O: 3, A: 4, Z: 5, L: 6, D: 7 };
export const areaOfId = (id) => AREA_OF[String(id || '?')[0]];

const POINTS = { Green: 10, Amber: 5, Red: 0 };
// Areas 4 and 7 only carry information. In the others, missing data stays in the total.
const SCORED = [1, 2, 3, 5, 6];
export const isUnverified = (a) => a.status === 'Unverified' || (a.status === 'Not checked' && SCORED.includes(a.id));
// Unverified counts like the worst result it can have: 0 for a failed read, 5 for something that nobody tested yet.
// A flat 5 for both would raise the score whenever a read that hides a Red fails.
export const areaPoints = (a) => (!a ? null : isUnverified(a) ? (typeof a.points === 'number' ? a.points : 0) : a.status in POINTS ? POINTS[a.status] : null);

// The status of an area from its checks. An open check decides the area only if it can be worse than what is known.
export function areaResult(checks) {
  const has = (s) => checks.some((c) => c.status === s);
  const open = checks.filter((c) => c.status === 'Unverified');
  const known = ['Red', 'Amber', 'Green'].find(has);
  // An Amber check can also wait for a result. `open` keeps the area from counting as complete, `worst` and `best` set the range.
  const waiting = checks.filter((c) => c.status === 'Amber' && c.open), ambers = checks.filter((c) => c.status === 'Amber');
  const rest = open.length + waiting.length ? { openChecks: open.length + waiting.length } : {};
  if (known === 'Red') return { status: 'Red', ...rest };
  if (open.some((c) => c.worst === 'Red')) return { status: 'Unverified', points: 0, maxPoints: known ? POINTS[known] : 10, ...rest };
  if (known === 'Amber') return { status: 'Amber', ...rest, ...(ambers.some((c) => c.worst === 'Red') ? { minPoints: 0 } : {}), ...(ambers.every((c) => c.best === 'Green') ? { maxPoints: 10 } : {}) };
  if (open.length) return { status: 'Unverified', points: 5, maxPoints: 10, ...rest };
  return { status: known || (checks.length ? 'Info' : 'Not checked') };
}

export function computeScore(areas, scoring = {}) {
  const list = (areas || []).filter((a) => a.id >= 1 && a.id <= 7);
  const scored = list.filter((a) => areaPoints(a) !== null);
  const of = (s) => scored.filter((a) => a.status === s);
  const total = (f) => (scored.length ? Math.round((scored.reduce((s, a) => s + f(a), 0) / (scored.length * 10)) * 100) : null);
  const score = total(areaPoints);
  const reds = of('Red'), ambers = of('Amber'), greens = of('Green'), open = scored.filter(isUnverified);
  const inPath = (a) => a.id === 1 || a.id === 3;
  // An unread setting can hide a Red.
  const blind = open.filter((a) => areaPoints(a) === 0);
  const redInPath = reds.some(inPath);
  let label;
  if (redInPath && scoring.redCoversMostTraffic !== false) label = 'Not ready';
  else if (!scored.length || blind.some(inPath)) label = 'Not fully verified';
  else if (reds.length) label = 'Partly ready';
  else if (blind.length || open.length * 2 >= scored.length) label = 'Not fully verified';
  else if (!open.length && !scored.some((a) => a.openChecks) && ambers.length <= 1 && score >= 75) label = 'Ready';
  else label = greens.length * 2 >= scored.length ? 'Mostly ready' : 'Partly ready';
  return {
    score, label,
    minScore: total((a) => (isUnverified(a) ? 0 : a.minPoints ?? areaPoints(a))), maxScore: total((a) => (isUnverified(a) ? a.maxPoints ?? 10 : a.maxPoints ?? areaPoints(a))),
    scoredCount: scored.length, verifiedCount: scored.length - open.length, unverifiedCount: open.length,
    infoCount: list.filter((a) => a.status === 'Info').length,
    needsTrafficFlag: redInPath && typeof scoring.redCoversMostTraffic !== 'boolean',
  };
}

// A stored report keeps the score and label of the rules that wrote its text.
export function reportScore(R) {
  const now = computeScore(R.areas, R.scoring || {});
  const f = R.facts || {};
  if (!R.meta || !R.meta.rulesVersion || R.meta.rulesVersion === RULES_VERSION || !f.label) return now;
  // Reports before 2026-12-22 don't say how much evidence they had.
  const known = typeof f.verifiedCount === 'number';
  return { ...now, score: f.score ?? null, label: f.label, minScore: f.minScore ?? null, maxScore: f.maxScore ?? null, verifiedCount: known ? f.verifiedCount : null, unverifiedCount: known ? f.unverifiedCount || 0 : 0, scoredCount: f.scoredCount ?? now.scoredCount };
}
