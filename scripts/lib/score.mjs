// Scoring from references/report-template.md. Shared by the rules engine, the validator and the renderer.

export const STATUS = ['Red', 'Amber', 'Green', 'Info', 'Not checked'];
export const RANK = { Red: 0, Amber: 1, Green: 2, Info: 3, 'Not checked': 4 };
export const AREA_OF = { G: 0, V: 1, C: 2, O: 3, A: 4, Z: 5, L: 6, D: 7 };
export const areaOfId = (id) => AREA_OF[String(id || '?')[0]];

export function computeScore(areas, scoring = {}) {
  const list = (areas || []).filter((a) => a.id >= 1 && a.id <= 7);
  const scored = list.filter((a) => ['Green', 'Amber', 'Red'].includes(a.status));
  const pts = { Green: 10, Amber: 5, Red: 0 };
  const score = scored.length ? Math.round((scored.reduce((s, a) => s + pts[a.status], 0) / (scored.length * 10)) * 100) : null;
  const infoCount = list.filter((a) => a.status === 'Info').length;
  const reds = scored.filter((a) => a.status === 'Red');
  const ambers = scored.filter((a) => a.status === 'Amber');
  let label;
  let needsTrafficFlag = false;
  if (reds.some((a) => a.id === 1 || a.id === 3)) {
    needsTrafficFlag = typeof scoring.redCoversMostTraffic !== 'boolean';
    label = scoring.redCoversMostTraffic === false ? 'Partly ready' : 'Not ready';
  } else if (reds.length) label = 'Partly ready';
  else label = ambers.length <= 1 ? 'Ready' : 'Mostly ready';
  return { score, label, scoredCount: scored.length, infoCount, needsTrafficFlag };
}
