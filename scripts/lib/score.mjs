// Scoring from references/report-template.md. Shared by the rules engine, the validator and the renderer.

export const RULES_VERSION = '2026-12-22';
export const STATUS = ['Red', 'Amber', 'Unverified', 'Green', 'Info', 'Not checked'];
// Order in which findings are listed.
export const RANK = { Red: 0, Amber: 1, Unverified: 2, Green: 3, Info: 4, 'Not checked': 5 };
// Order in which a check decides its area. Unverified comes before Amber, because an area that lacks
// evidence can hide a Red.
export const AREA_RANK = { Red: 0, Unverified: 1, Amber: 2, Green: 3 };
export const AREA_OF = { G: 0, V: 1, C: 2, O: 3, A: 4, Z: 5, L: 6, D: 7 };
export const areaOfId = (id) => AREA_OF[String(id || '?')[0]];
export const worstStatus = (list) => list.filter((s) => s in AREA_RANK).sort((a, b) => AREA_RANK[a] - AREA_RANK[b])[0] || null;

const POINTS = { Green: 10, Amber: 5, Unverified: 0, Red: 0 };
// An unverified check counts like the worst result it can have, so a failed read can never raise the score.
// The rules engine writes that value to `points`, and the best possible value to `maxPoints`.
export const areaPoints = (a) => (a && a.status in POINTS ? (a.status === 'Unverified' && typeof a.points === 'number' ? a.points : POINTS[a.status]) : null);
export function areaResult(checks) {
  const status = worstStatus(checks.map((c) => c.status)) || (checks.length ? 'Info' : 'Not checked');
  if (status !== 'Unverified') return { status };
  const known = checks.filter((c) => c.status !== 'Unverified' && c.status in POINTS).map((c) => POINTS[c.status]);
  const open = checks.filter((c) => c.status === 'Unverified').map((c) => POINTS[c.worst || 'Amber']);
  return { status, points: Math.min(...known, ...open), maxPoints: Math.min(10, ...known) };
}

export function computeScore(areas, scoring = {}) {
  const list = (areas || []).filter((a) => a.id >= 1 && a.id <= 7);
  const scored = list.filter((a) => a.status in POINTS);
  const of = (s) => scored.filter((a) => a.status === s);
  const percent = (points) => (scored.length ? Math.round((points / (scored.length * 10)) * 100) : null);
  const points = scored.reduce((s, a) => s + areaPoints(a), 0);
  const reds = of('Red'), open = of('Unverified'), greens = of('Green');
  const inPath = (a) => a.id === 1 || a.id === 3;
  const redInPath = reds.some(inPath);
  let label;
  if (redInPath && scoring.redCoversMostTraffic !== false) label = 'Not ready';
  // No level without evidence for visitors and origins, or while an unread setting can hide a Red.
  else if (!scored.length || open.some(inPath)) label = 'Not confirmed';
  else if (reds.length) label = 'Partly ready';
  else if (open.some((a) => areaPoints(a) === 0)) label = 'Not confirmed';
  else if (greens.length === scored.length) label = 'Ready';
  else label = greens.length * 2 >= scored.length ? 'Mostly ready' : 'Partly ready';
  return {
    score: percent(points), label, maxScore: percent(points + open.reduce((s, a) => s + (a.maxPoints ?? 10) - areaPoints(a), 0)),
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
  return { ...now, score: f.score ?? null, label: f.label };
}
