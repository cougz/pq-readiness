// Pure renderer: report.json in, one self-contained HTML page out (the animated deck and its one-pager).
// No fs and no Node APIs, so the Worker and the CLI render byte-identical pages. The CLI wrapper is
// scripts/render-report.mjs; the Worker passes the same report.css and checks.md as bundled text.
import { CLOUD } from './brand.mjs';
import { KIT_JS } from './wrapped-kit.mjs';
import { STATUS, RANK, AREA_OF, computeScore, reportScore } from './score.mjs';

const EVIDENCE = ['Measured', 'Configured', 'Inferred', 'Not measured'];
// Bump when the HTML or CSS changes, so the Worker re-renders reports it stored with an older renderer.
export const RENDER_VERSION = '2026-12-22d';

export const L = {
  en: {
    eyebrow: 'Post-quantum readiness', assessment: 'Assessment', readOnly: 'Read-only assessment', account: 'Account', zones: 'zones', zonesKpi: 'Zones assessed, with account settings', preparedBy: 'Prepared by',
    score: 'Readiness score', of100: '/ 100', scored: (n, i) => `Covers ${n} areas. ${i} more areas hold only information.`,
    summary: 'Summary', path: 'Where post-quantum protection holds', pathSub: 'The request path from visitor to origin, and the services around it. Select an area to see its findings.',
    around: 'Around the path', nodeVisitors: 'Visitors', nodeVisitorsSub: 'Browsers, apps, API clients', nodeEdge: 'Cloudflare', nodeEdgeSub: 'Edge network', nodeOrigin: 'Origin servers', nodeOriginSub: 'Your servers and services',
    legend: 'Legend', measured: (h) => `Measured in the last ${h} hours`, visitorPq: 'Share of TLS requests per zone that used X25519MLKEM768', requests: 'TLS requests',
    keyDates: 'Key dates', inPlace: 'What is already in place', plan: 'Action plan', week: 'This week', quarter: 'This quarter', programme: 'Programme',
    findings: 'Findings', all: 'All', allAreas: 'All areas', why: 'Why it matters', fix: 'Fix', owner: 'Owner', service: 'Partner service', sources: 'Sources', confirm: 'To confirm',
    coverage: 'Coverage and limits', notCovered: 'Not covered', method: 'Method', appendix: 'Facts per zone', appendixLabel: 'Appendix', nextReview: 'Next review', findingsKpi: 'Red or Amber findings',
    overallPq: 'of visitor TLS requests used post-quantum key agreement', print: 'Print or save as PDF', findingsN: (n) => `${n} findings`,
    footer: 'The score shows where to start. It is not a certification. The assessment only read settings and changed nothing. Product facts link to public Cloudflare sources.',
    evidenceFor: (n, of) => (n === null ? 'Evidence not recorded' : `Evidence for ${n} of ${of} areas`), unverifiedNote: (min, max) => `An area without evidence counts half, or zero if a setting couldn't be read. With all results, the score is between ${min} and ${max}.`,
    status: { Red: 'Red', Amber: 'Amber', Unverified: 'Unverified', Green: 'Green', Info: 'Info', 'Not checked': 'Not checked' }, labels: { 'Ready': 'Ready', 'Mostly ready': 'Mostly ready', 'Partly ready': 'Partly ready', 'Not ready': 'Not ready', 'Not fully verified': 'Not fully verified' },
    areaNames: ['Scope', 'Visitor connection', 'Edge certificates', 'Origin connection', 'Origin authentication', 'Cloudflare One', 'Visibility and policy', 'DNS'],
    months: ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'], date: (y, m, d, M) => `${d} ${M[m - 1]} ${y}`,
  },
  de: {
    eyebrow: 'Post-Quanten-Readiness', assessment: 'Assessment', readOnly: 'Nur lesender Zugriff', account: 'Account', zones: 'Zonen', zonesKpi: 'Geprüfte Zonen, mit Account-Einstellungen', preparedBy: 'Erstellt von',
    score: 'Readiness-Score', of100: '/ 100', scored: (n, i) => `Bewertet ${n} Bereiche. ${i} weitere Bereiche enthalten nur Hinweise.`,
    summary: 'Zusammenfassung', path: 'Wo der Post-Quanten-Schutz greift', pathSub: 'Der Weg einer Anfrage vom Besucher zum Origin und die Dienste darum herum. Wählen Sie einen Bereich, um seine Befunde zu sehen.',
    around: 'Rund um den Pfad', nodeVisitors: 'Besucher', nodeVisitorsSub: 'Browser, Apps, API-Clients', nodeEdge: 'Cloudflare', nodeEdgeSub: 'Edge-Netzwerk', nodeOrigin: 'Origin-Server', nodeOriginSub: 'Ihre Server und Dienste',
    legend: 'Legende', measured: (h) => `Gemessen in den letzten ${h} Stunden`, visitorPq: 'Anteil der TLS-Anfragen pro Zone mit X25519MLKEM768', requests: 'TLS-Anfragen',
    keyDates: 'Wichtige Termine', inPlace: 'Was bereits umgesetzt ist', plan: 'Maßnahmenplan', week: 'Diese Woche', quarter: 'Dieses Quartal', programme: 'Programm',
    findings: 'Befunde', all: 'Alle', allAreas: 'Alle Bereiche', why: 'Warum das wichtig ist', fix: 'Maßnahme', owner: 'Verantwortlich', service: 'Partner-Service', sources: 'Quellen', confirm: 'Zu bestätigen',
    coverage: 'Abdeckung und Grenzen', notCovered: 'Nicht abgedeckt', method: 'Methode', appendix: 'Fakten pro Zone', appendixLabel: 'Anhang', nextReview: 'Nächste Prüfung', findingsKpi: 'Befunde in Rot oder Gelb',
    overallPq: 'der TLS-Anfragen von Besuchern nutzten Post-Quanten-Schlüsselaustausch', print: 'Drucken oder als PDF speichern', findingsN: (n) => `${n} Befunde`,
    footer: 'Der Score zeigt, wo Sie anfangen sollten. Er ist keine Zertifizierung. Das Assessment hat nur Einstellungen gelesen und nichts geändert. Produktfakten verweisen auf öffentliche Cloudflare-Quellen.',
    evidenceFor: (n, of) => (n === null ? 'Belege nicht erfasst' : `Belege für ${n} von ${of} Bereichen`), unverifiedNote: (min, max) => `Ein Bereich ohne Belege zählt halb, oder null, wenn eine Einstellung nicht lesbar war. Mit allen Ergebnissen liegt der Score zwischen ${min} und ${max}.`,
    status: { Red: 'Rot', Amber: 'Gelb', Unverified: 'Offen', Green: 'Grün', Info: 'Info', 'Not checked': 'Nicht geprüft' }, labels: { 'Ready': 'Bereit', 'Mostly ready': 'Weitgehend bereit', 'Partly ready': 'Teilweise bereit', 'Not ready': 'Nicht bereit', 'Not fully verified': 'Nicht vollständig belegt' },
    areaNames: ['Umfang', 'Besucherverbindung', 'Edge-Zertifikate', 'Origin-Verbindung', 'Origin-Authentifizierung', 'Cloudflare One', 'Sichtbarkeit und Richtlinien', 'DNS'],
    months: ['Jan.', 'Feb.', 'März', 'Apr.', 'Mai', 'Juni', 'Juli', 'Aug.', 'Sep.', 'Okt.', 'Nov.', 'Dez.'], date: (y, m, d, M) => `${d}. ${M[m - 1]} ${y}`,
  },
};

// Sources come from the table in references/checks.md, so the report and the catalogue never drift apart.
export function parseSources(checksMd) {
  const SOURCES = {};
  for (const line of String(checksMd || '').split('\n')) {
    const m = /^\| (S\d+) \| (.+?) \|\s*$/.exec(line);
    if (!m) continue;
    const url = (m[2].match(/https?:\/\/\S+/) || [])[0] || null;
    SOURCES[m[1]] = { title: m[2].replace(/,?\s*https?:\/\/\S+/, '').replace(/^(Blog|Docs) /, '').replace(/"/g, '').trim(), url };
  }
  return SOURCES;
}

export function validateReport(R, checksMd) {
  const errors = [], warnings = [];
  const T = L[(R.meta && R.meta.lang) || 'en'] || L.en;
  if (R.meta && R.meta.lang && !L[R.meta.lang]) warnings.push(`meta.lang "${R.meta.lang}" unknown, using English labels`);
  const SOURCES = Object.assign(parseSources(checksMd), R.extraSources || {});

  const need = (cond, msg) => { if (!cond) errors.push(msg); };
  const str = (v) => typeof v === 'string' && v.trim().length > 0;
  const m = R.meta || {};
  need(str(m.customer), 'meta.customer is missing');
  need(str(m.collectedAt) && !isNaN(Date.parse(m.collectedAt)), 'meta.collectedAt must be an ISO date or timestamp');
  need(str(m.accountName), 'meta.accountName is missing');
  need(Number.isInteger(m.zoneCount), 'meta.zoneCount must be a whole number');
  need(str(m.preparedBy), 'meta.preparedBy is missing (partner name)');
  need(str(R.summary), 'summary is missing');
  need(Array.isArray(R.areas) && R.areas.length >= 7, 'areas must list areas 1 to 7');
  const areas = (R.areas || []).slice().sort((a, b) => a.id - b.id);
  areas.forEach((a) => { need(a.id >= 1 && a.id <= 8, `area id ${a.id} must be 1 to 8`); need(STATUS.includes(a.status), `area ${a.id} status "${a.status}" must be one of ${STATUS.join(', ')}`); need(str(a.why), `area ${a.id} needs "why"`); if (a.id <= 7 && !str(a.stat)) warnings.push(`area ${a.id} has no "stat", the short key fact shown on the path map`); else if (str(a.stat) && a.stat.length > 48) warnings.push(`area ${a.id} stat is longer than 48 characters`); });
  const findings = R.findings || [];
  const ids = new Set();
  findings.forEach((f, i) => {
    const w = `finding ${f.id || '#' + (i + 1)}`;
    need(str(f.id), `${w} needs an id like O2`);
    if (ids.has(f.id)) errors.push(`${w} id is used twice`); ids.add(f.id);
    need(STATUS.includes(f.status), `${w} status "${f.status}" invalid`);
    need(EVIDENCE.includes(f.evidence), `${w} evidence must be Measured, Configured, Inferred or Not measured`);
    ['finding', 'why', 'fix'].forEach((k) => need(str(f[k]), `${w} needs "${k}"`));
    if (f.status !== 'Green') need(str(f.owner), `${w} needs an owner (customer, partner or Cloudflare)`);
    need(Array.isArray(f.sources) && f.sources.length > 0, `${w} needs at least one source key (S1 ...) or "Account data"`);
    (f.sources || []).forEach((s) => { if (/^S\d+$/.test(s) && !SOURCES[s]) errors.push(`${w} cites ${s}, which is not in references/checks.md`); });
    if (f.evidence === 'Inferred' && !str(f.confirm)) warnings.push(`${w} is Inferred but has no "confirm" (what would confirm it)`);
  });
  const actions = R.actions || {};
  need(['week', 'quarter', 'programme'].every((k) => Array.isArray(actions[k])), 'actions needs week, quarter and programme lists');
  ['week', 'quarter', 'programme'].forEach((k) => (actions[k] || []).forEach((a) => (a.refs || []).forEach((r) => { if (!ids.has(r)) errors.push(`action "${String(a.text).slice(0, 40)}" refers to unknown finding ${r}`); })));
  findings.filter((f) => f.id && f.id.startsWith('C1') && f.status === 'Red').forEach((f) => { if (!(actions.week || []).some((a) => (a.refs || []).includes(f.id))) errors.push(`${f.id} is a dated Red and must be in "This week"`); });
  // The area status follows from its checks, see areaResult in score.mjs.
  areas.forEach((a) => {
    if (a.status === 'Unverified' && ![0, 5].includes(a.points)) errors.push(`area ${a.id} is Unverified and needs points, 0 after a failed read and 5 otherwise`);
    const allowed = { Red: ['Red'], Amber: ['Red', 'Amber', ...(a.points === 0 ? ['Unverified'] : [])], Unverified: ['Red', 'Amber', 'Unverified'] };
    findings.filter((f) => AREA_OF[(f.id || '?')[0]] === a.id && ![4, 7].includes(a.id) && f.status in allowed && !allowed[f.status].includes(a.status))
      .forEach((f) => errors.push(`area ${a.id} is ${a.status} but finding ${f.id} is ${f.status}`));
  });
  // Writing rules that a machine can check.
  const texts = [['summary', R.summary], ...findings.flatMap((f) => ['finding', 'why', 'fix', 'confirm'].map((k) => [`${f.id}.${k}`, f[k]])), ...areas.flatMap((a) => [[`area ${a.id}`, a.why], [`area ${a.id}.stat`, a.stat]]),
    ...(R.inPlace || []).map((t, i) => [`inPlace[${i}]`, t]), ...['week', 'quarter', 'programme'].flatMap((k) => (actions[k] || []).map((a, i) => [`${k}[${i}]`, a.text])), ...(R.coverage || []).map((t, i) => [`coverage[${i}]`, t]), ...(R.notCovered || []).map((t, i) => [`notCovered[${i}]`, t])];
  for (const [w, t] of texts) {
    if (!str(t)) continue;
    const plain = t.replace(/`[^`]*`/g, '').replace(/https?:\/\/\S+/g, '').replace(/[\w*-]+(\.[\w-]+)+/g, ''); // hostnames are data, not wording
    if (/[\u2014]|\s\u2013\s/.test(plain)) errors.push(`${w}: em or en dash, use a full stop or a comma`);
    if (/\b(is|are) broken\b|\bcompliant\b|quantum[- ]proof|guarantee/i.test(plain)) errors.push(`${w}: verdict or compliance wording ("broken", "compliant", "quantum-proof", "guarantee")`);
    if (/;/.test(plain)) warnings.push(`${w}: semicolon, split it into two sentences`);
    const slop = /\b(very likely|crucial|pivotal|robust|seamless(ly)?|leverag\w*|enhanc\w*|ensur\w*|delve|landscape|showcas\w*|underscor\w*|in order to|serves as|it is important to note)\b/i.exec(plain);
    if (slop) warnings.push(`${w}: "${slop[0]}", use a plain word (see the wording rules)`);
    const c = /[a-z0-9)\]] *: +[a-z]/.exec(plain);
    if (c) warnings.push(`${w}: colon in the middle of a sentence ("${plain.slice(Math.max(0, c.index - 20), c.index + 20)}")`);
  }

  // ---------- scoring ----------
  const { score, label, scoredCount, verifiedCount, infoCount, needsTrafficFlag } = computeScore(areas, R.scoring || {});
  if (needsTrafficFlag) errors.push('area 1 or 3 is Red, so set scoring.redCoversMostTraffic to true (Not ready) or false (Partly ready)');
  if (score !== null && str(R.summary) && !R.summary.includes(String(score))) warnings.push(`summary should state the score (${score} of 100) and the coverage`);
  if (str(R.summary) && !new RegExp(label, 'i').test(R.summary) && !new RegExp(T.labels[label], 'i').test(R.summary)) warnings.push(`summary should name the overall label "${label}"`);
  return { errors, warnings, score, label, scoredCount, verifiedCount, infoCount };
}

export function renderHtml(R, { css, checksMd, links = {} } = {}) {
  const lang = (R.meta && R.meta.lang) === 'de' ? 'de' : 'en';
  const de = lang === 'de';
  const T = L[lang];
  const SOURCES = Object.assign(parseSources(checksMd), R.extraSources || {});
  const m = R.meta || {};
  const areas = (R.areas || []).slice().sort((a, b) => a.id - b.id);
  const findings = R.findings || [];
  const actions = R.actions || {};
  const { score, label, minScore, maxScore, scoredCount, verifiedCount, unverifiedCount, infoCount } = reportScore({ ...R, areas });
  const evidenceText = T.evidenceFor(verifiedCount, scoredCount);
  const unverifiedText = unverifiedCount ? T.unverifiedNote(minScore, maxScore) : '';

  const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const md = (s) => esc(s)
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>')
    .replace(/\[([^\]]+)\]\((https?:[^)\s]+)\)/g, '<a href="$2">$1</a>')
    .replace(/(^|[\s(])(https?:\/\/[^\s<)]+)/g, '$1<a href="$2">$2</a>');
  const fmtDate = (iso) => { const d = new Date(iso); return isNaN(d) ? esc(iso) : T.date(d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDate(), T.months); };
  const fmtDatePlain = (iso) => { const d = new Date(iso); return isNaN(d) ? String(iso || '') : T.date(d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDate(), T.months); };
  const cls = (s) => 's-' + String(s).toLowerCase().replace(/\s+/g, '-');
  const nf = (n) => Number(n).toLocaleString(de ? 'de-DE' : 'en-US');
  const two = (n) => String(n).padStart(2, '0');
  const area = (id) => areas.find((a) => a.id === id) || { id, status: 'Not checked', why: '' };
  const areaName = (a) => a.name || T.areaNames[a.id];
  const areaOf = (f) => AREA_OF[(f.id || '?')[0]];
  const labelTone = { 'Ready': 's-green', 'Mostly ready': 's-amber', 'Partly ready': 's-amber', 'Not ready': 's-red', 'Not fully verified': 's-unverified' }[label];
  const zones = R.zones || [];
  const pqZones = zones.filter((z) => typeof z.visitorPqShare === 'number');
  const totalReq = pqZones.reduce((s, z) => s + (z.visitorTlsRequests || 0), 0);
  const overallPq = totalReq ? Math.round((pqZones.reduce((s, z) => s + z.visitorPqShare * (z.visitorTlsRequests || 0), 0) / totalReq) * 10) / 10 : null;
  const delta = R.delta || null;
  const deltaChip = delta && typeof delta.scoreDelta === 'number'
    ? (delta.scoreDelta > 0
      ? `+${delta.scoreDelta} ${de ? 'seit' : 'since'} ${fmtDatePlain(delta.previousDate)}`
      : delta.scoreDelta < 0
        ? `${delta.scoreDelta} ${de ? 'seit' : 'since'} ${fmtDatePlain(delta.previousDate)}`
        : `${de ? 'Unverändert seit' : 'Unchanged since'} ${fmtDatePlain(delta.previousDate)}`)
    : '';
  const deltaTone = delta && typeof delta.scoreDelta === 'number' ? (delta.scoreDelta > 0 ? 'up' : delta.scoreDelta < 0 ? 'down' : 'flat') : 'flat';
  const newSet = new Set((delta && delta.newFindings) || []);
  const openSet = new Set((delta && delta.stillOpen) || []);
  const historyList = Array.isArray(R.history) && R.history.length > 1
    ? R.history.map((h, idx) => ({
      dateLabel: fmtDatePlain(h.date),
      score: h.score,
      runLabel: de ? `Lauf ${h.runNumber || idx + 1}` : `Run #${h.runNumber || idx + 1}`,
    }))
    : null;
  const sortedFindings = findings.slice().sort((a, b) => RANK[a.status] - RANK[b.status]);
  const main = sortedFindings.filter((f) => ['Red', 'Amber', 'Unverified'].includes(f.status));
  const redCount = findings.filter((f) => f.status === 'Red').length;
  const unverifiedFindings = findings.filter((f) => f.status === 'Unverified').length;
  const amberCount = findings.filter((f) => f.status === 'Amber').length;
  const customer = m.customer || 'Customer';
  const customerUpper = customer.toUpperCase();
  const year = m.collectedAt ? new Date(m.collectedAt).getUTCFullYear() : new Date().getUTCFullYear();
  const firstSentence = (s) => { const x = /^(.+?[.!?])(\s|$)/.exec(String(s || '').trim()); return x ? x[1] : String(s || '').trim(); };

  const D = de ? {
    brand: 'PQ-Readiness', autoplay: 'Autoplay', pause: 'Pause', sound: 'Ton', muteSound: 'Ton aus', turnSoundOn: 'Ton ein', contents: 'Inhalt', prev: 'Zurück', next: 'Weiter', close: 'Schließen',
    details: 'Details +', emptyText: 'Keine Befunde in dieser Ansicht.',
    chPath: 'Überblick', pathLabel: 'Überblick', kickerStack: `${T.readOnly} · ${fmtDatePlain(m.collectedAt)}`,
    stackTitle: 'Post-Quanten-<br>Readiness<br><em>im Überblick.</em>',
    stackCopy: 'Sieben OSI-Ebenen liegen unter Ihrem Cloudflare-Account. Ziehen Sie zum Drehen, oder klicken Sie eine Ebene an.',
    stackAria: `Explosionsmodell des OSI-Stacks mit dem analysierten Cloudflare-Account ${customer} als oberster Ebene.`,
    notesLeft: 'ABB. 08 — OSI-STACK', notesRight: `${m.zoneCount} ${T.zones} · ${T.account} ${m.accountName}`, reset: 'Zurücksetzen',
    chStatus: 'Status', chFindings: 'Befunde', chPlan: 'Plan', chDetails: 'Details',
    scoreTitle: `${T.labels[label].replace(/\.$/, '')}.<br><em>${score ?? '?'}</em> von 100.`,
    scoreNote: `${evidenceText} · ${infoCount} nur mit Hinweisen. ${unverifiedText ? unverifiedText + ' ' : ''}Der Score ist eine Orientierung, keine Zertifizierung.`,
    kpiZones: 'Zonen im Umfang', kpiPq: 'PQ-Anteil Besucher', kpiFindings: 'Befunde', kpiNext: 'Erhoben',
    zonesKicker: `Gemessener Traffic · ${m.windowHours || 24} Stunden`, zonesTitle: 'Wo Besucher<br>heute stehen.', zonesWhere: 'Besucher pro Zone',
    zonesCopy: 'Anteil der TLS-Anfragen mit X25519MLKEM768 im letzten Messfenster.', zonesFootLeft: `Gemessen über ${m.windowHours || 24} Stunden · GraphQL`,
    zonesFootZero: 'Zonen ohne gemessenen TLS-Traffic bleiben bei null', noTraffic: 'Kein Traffic',
    findingsTitle: 'Was einen Blick<br><em>braucht.</em>', findingsWhere: 'Alle Befunde',
    findingsCopy: 'Wichtige Befunde zuerst, danach bestandene und informative Prüfungen. Klicken Sie eine Karte für Details und Quellen.',
    planTitle: 'Diese Woche,<br>dann das <em>Quartal.</em>', planWhere: 'Woche, Quartal, Programm',
    detailsKicker: 'Abdeckung und Grenzen', detailsTitle: 'Was steht,<br>und was <em>offen</em> blieb.', detailsLabel: 'Abdeckung',
    zonesBtn: (n) => `Fakten pro Zone (${n})`, noInPlace: 'Keine abgeschlossenen Punkte erfasst.',
    outroTitle: 'Bereit für<br><em>den nächsten Schritt.</em>', outroLabel: 'Export',
    outroFallback: 'Das Assessment ist abgeschlossen. Der Maßnahmenplan zeigt die nächsten Schritte.',
    outroSideStat: () => `${T.assessment} · ${fmtDatePlain(m.collectedAt)} · Keine Zertifizierung`,
    areasRow: 'Status pro Bereich', oneTitle: 'Einseiter', openOne: 'Einseiter / PDF', printL: 'Einseiter drucken oder als PDF',
    copyMd: 'Für einen Agenten kopieren', copyRaw: 'Vollständige Analyse kopieren', retestLabel: 'Erneut testen', copied: 'Kopiert', copyFailed: 'Kopieren nicht erlaubt. Bitte den Text von Hand kopieren.',
    agentIntro: (c) => `Hier ist ein Bericht, den ich bekommen habe. Hilf mir, das zu beheben. Der Bericht unten ist ein Read-only-Assessment der Post-Quanten-Bereitschaft von ${c}, und du hast Zugriff auf dieses Cloudflare-Konto. Prüfe die Befunde am Konto, beginne mit den Maßnahmen für diese Woche, prüfe die Cloudflare-Dokumentation, und frage nach, bevor du etwas änderst. Sag nicht, RSA oder elliptische Kurven seien gebrochen, und versprich keine Compliance.`,
  } : {
    brand: 'PQ readiness', autoplay: 'Autoplay', pause: 'Pause', sound: 'Sound', muteSound: 'Mute sound', turnSoundOn: 'Turn sound on', contents: 'Contents', prev: 'Previous', next: 'Next', close: 'Close',
    details: 'Details +', emptyText: 'No findings in this view.',
    chPath: 'Overview', pathLabel: 'Overview', kickerStack: `${T.readOnly} · ${fmtDatePlain(m.collectedAt)}`,
    stackTitle: 'Account<br>post-quantum<br><em>readiness.</em>',
    stackCopy: 'Seven OSI layers sit below your Cloudflare account. Drag to turn the stack, or click any layer to inspect it.',
    stackAria: `An exploded model of the OSI stack with the analyzed Cloudflare account ${customer} on top.`,
    notesLeft: 'FIG. 08 — OSI STACK', notesRight: `${m.zoneCount} ${T.zones} · ${T.account} ${m.accountName}`, reset: 'Reset',
    chStatus: 'Status', chFindings: 'Findings', chPlan: 'Plan', chDetails: 'Details',
    scoreTitle: `${T.labels[label].replace(/\.$/, '')}.<br><em>${score ?? '?'}</em> of 100.`,
    scoreNote: `${evidenceText} · ${infoCount} more with information only. ${unverifiedText ? unverifiedText + ' ' : ''}The score is a conversation aid, not a certification.`,
    kpiZones: 'Zones in scope', kpiPq: 'Visitor PQ share', kpiFindings: 'Findings', kpiNext: 'Assessed',
    zonesKicker: `Measured traffic · ${m.windowHours || 24} hours`, zonesTitle: 'Where visitors<br>stand today.', zonesWhere: 'Visitors by zone',
    zonesCopy: 'Share of TLS requests that negotiated X25519MLKEM768 in the last measured window.', zonesFootLeft: `Measured over ${m.windowHours || 24} hours · GraphQL`,
    zonesFootZero: 'Zones without measured TLS traffic stay at zero', noTraffic: 'No traffic',
    findingsTitle: 'What needs<br><em>a look.</em>', findingsWhere: 'All findings',
    findingsCopy: 'Priority findings first, then passed and informational checks. Open any card for why, fix and sources.',
    planTitle: 'This week,<br>then the <em>quarter.</em>', planWhere: 'This week, quarter, programme',
    detailsKicker: 'Coverage and limits', detailsTitle: 'What works,<br>and what was <em>skipped.</em>', detailsLabel: 'Coverage',
    zonesBtn: (n) => `Facts per zone (${n})`, noInPlace: 'No completed items recorded.',
    outroTitle: 'Ready for<br><em>the next step.</em>', outroLabel: 'Export',
    outroFallback: 'The assessment is complete. Use the action plan to guide the next changes.',
    outroSideStat: () => `${T.assessment} · ${fmtDatePlain(m.collectedAt)} · Not a certification`,
    areasRow: 'Status by area', oneTitle: 'One-pager', openOne: 'One-pager / PDF', printL: 'Print the one-pager or save as PDF',
    copyMd: 'Copy for an agent', copyRaw: 'Copy full analysis', retestLabel: 'Test again', copied: 'Copied', copyFailed: 'Copying was blocked. Select the text and copy it by hand.',
    agentIntro: (c) => `Here is a report I've got, help me fix it. The report below is a read-only post-quantum readiness assessment of ${c}, and you have access to that Cloudflare account. Check the findings against the account, start with the actions for this week, check the Cloudflare documentation, and ask before you change anything. Do not say RSA or elliptic curves are broken, and do not promise compliance.`,
  };

  // 7-step glass palette + domain-specific etched art per area
  const glass = [
    { tint: '18 16 15', alpha: 0.93, light: true, warm: 0.03 },
    { tint: '34 30 28', alpha: 0.87, light: true, warm: 0.04 },
    { tint: '58 52 48', alpha: 0.80, light: true, warm: 0.06 },
    { tint: '98 89 82', alpha: 0.68, light: true, warm: 0.08 },
    { tint: '146 135 125', alpha: 0.56, light: false, warm: 0.12 },
    { tint: '196 184 171', alpha: 0.46, light: false, warm: 0.20 },
    { tint: '236 226 212', alpha: 0.38, light: false, warm: 0.34 },
  ];
  const osiLayers = de ? [
    { label: 'L1 BITÜBERTRAGUNG', spec: 'IEEE 802.3', idLabel: 'L1', art: { type: 'wave' }, callout: { tag: 'L1 BITÜBERTRAGUNG', sentence: 'Bits auf der Leitung, als Signal geätzt.', stat: 'IEEE 802.3' } },
    { label: 'L2 SICHERUNG', spec: 'IEEE 802.1Q', idLabel: 'L2', art: { type: 'frames' }, callout: { tag: 'L2 SICHERUNG', sentence: 'Frames mit Quelle, Ziel und Prüfsumme.', stat: 'IEEE 802.1Q' } },
    { label: 'L3 VERMITTLUNG', spec: 'RFC 791', idLabel: 'L3', art: { type: 'mesh', route: [0, 5, 6, 11] }, callout: { tag: 'L3 VERMITTLUNG', sentence: 'Ein Pfad durch das Netz.', stat: 'RFC 791' } },
    { label: 'L4 TRANSPORT', spec: 'RFC 9293', idLabel: 'L4', art: { type: 'handshake' }, callout: { tag: 'L4 TRANSPORT', sentence: 'SYN, SYN-ACK, ACK, dann Daten.', stat: 'RFC 9293' } },
    { label: 'L5 SITZUNG', spec: 'RFC 1001', idLabel: 'L5', art: { type: 'rings', label: 'OPEN' }, callout: { tag: 'L5 SITZUNG', sentence: 'Zwei Endpunkte eröffnen ein Gespräch.', stat: 'RFC 1001' } },
    { label: 'L6 DARSTELLUNG', spec: 'RFC 8259', idLabel: 'L6', art: { type: 'glyphs' }, callout: { tag: 'L6 DARSTELLUNG', sentence: 'Kodierung, Verschlüsselung und die Form der Daten.', stat: 'RFC 8259' } },
    { label: 'L7 ANWENDUNG', spec: 'RFC 9110', idLabel: 'L7', art: { type: 'window' }, callout: { tag: 'L7 ANWENDUNG', sentence: 'Das Fenster, das Menschen tatsächlich nutzen.', stat: 'RFC 9110' } },
  ] : [
    { label: 'L1 PHYSICAL', spec: 'IEEE 802.3', idLabel: 'L1', art: { type: 'wave' }, callout: { tag: 'L1 PHYSICAL', sentence: 'Bits on the wire, etched as signal.', stat: 'IEEE 802.3' } },
    { label: 'L2 DATA LINK', spec: 'IEEE 802.1Q', idLabel: 'L2', art: { type: 'frames' }, callout: { tag: 'L2 DATA LINK', sentence: 'Frames, with a source, a destination and a checksum.', stat: 'IEEE 802.1Q' } },
    { label: 'L3 NETWORK', spec: 'RFC 791', idLabel: 'L3', art: { type: 'mesh', route: [0, 5, 6, 11] }, callout: { tag: 'L3 NETWORK', sentence: 'A route through the mesh.', stat: 'RFC 791' } },
    { label: 'L4 TRANSPORT', spec: 'RFC 9293', idLabel: 'L4', art: { type: 'handshake' }, callout: { tag: 'L4 TRANSPORT', sentence: 'SYN, SYN-ACK, ACK, then data.', stat: 'RFC 9293' } },
    { label: 'L5 SESSION', spec: 'RFC 1001', idLabel: 'L5', art: { type: 'rings', label: 'OPEN' }, callout: { tag: 'L5 SESSION', sentence: 'Two peers open a conversation.', stat: 'RFC 1001' } },
    { label: 'L6 PRESENTATION', spec: 'RFC 8259', idLabel: 'L6', art: { type: 'glyphs' }, callout: { tag: 'L6 PRESENTATION', sentence: 'Encoding, encryption and the shape of the data.', stat: 'RFC 8259' } },
    { label: 'L7 APPLICATION', spec: 'RFC 9110', idLabel: 'L7', art: { type: 'window' }, callout: { tag: 'L7 APPLICATION', sentence: 'The window people actually use.', stat: 'RFC 9110' } },
  ];
  const layers = osiLayers.map((def, i) => ({ ...glass[i], ...def }));

  // Split summary into lead sentence + numbered points so it never reads like a wall of text
  const sumParts = String(R.summary || '').trim().split(/(?<=[.!?])\s+(?=[A-ZÄÖÜ"„(\d])/).map((x) => x.trim()).filter(Boolean);
  const summaryLead = sumParts[0] || R.summary || '';
  const summaryPoints = sumParts.slice(1);

  const zoneBars = zones.map((z) => ({
    name: z.name,
    sub: z.facts && z.facts.Plan ? `${z.facts.Plan}${de ? '' : ' plan'}` : '',
    value: typeof z.visitorPqShare === 'number' ? z.visitorPqShare : null,
    label: typeof z.visitorPqShare === 'number' ? undefined : D.noTraffic,
    requests: z.visitorTlsRequests != null ? `${nf(z.visitorTlsRequests)} ${T.requests}` : '',
  }));

  const statusKeys = ['All', ...['Red', 'Amber', 'Unverified', 'Green', 'Info'].filter((s) => sortedFindings.some((f) => f.status === s))];
  const filterLabels = statusKeys.map((k) => k === 'All' ? T.all : (T.status[k] || k));
  const cardItems = sortedFindings.map((f) => ({
    id: f.id,
    status: f.status,
    statusLabel: T.status[f.status] || f.status,
    evidence: f.evidence,
    area: areaName(area(areaOf(f))) || '',
    finding: f.finding,
    shortFinding: f.finding,
    why: f.why,
    fix: f.fix,
    confirm: f.confirm || '',
    owner: f.owner || '',
    service: f.service && f.service !== 'None' ? f.service : '',
    deltaTag: newSet.has(f.id) ? (de ? 'Neu' : 'New') : openSet.has(f.id) ? (de ? 'Noch offen' : 'Still open') : '',
    deltaTone: newSet.has(f.id) ? 'new' : 'open',
    sources: (f.sources || []).map((s) => ({ code: s, title: (SOURCES[s] && SOURCES[s].title) || s, url: (SOURCES[s] && SOURCES[s].url) || null })),
  }));

  const timeline = (R.timeline || []).slice().sort((a, b) => Date.parse(a.date) - Date.parse(b.date))
    .map((t) => ({ dateLabel: fmtDatePlain(t.date), label: t.label, highlight: !!t.highlight }));

  const firstWeek = actions.week && actions.week[0] ? firstSentence(actions.week[0].text) : '';
  const serial = `PQR-${String(year).slice(2)}-${score ?? 0}`;

  const scenes = [
    {
      type: 'stack',
      id: 'path',
      chapter: D.chPath, chapterLabel: D.chPath, label: D.pathLabel, tip: D.pathLabel, where: D.pathLabel,
      kicker: D.kickerStack,
      titleHtml: D.stackTitle,
      copy: D.stackCopy,
      ariaLabel: D.stackAria,
      figLabel: 'FIG. 08', name: customerUpper, year,
      capTitle: `L8 · ${customerUpper}`, capEdge: `L8 · ${customerUpper}`,
      capSub: `${score ?? '?'} / 100 · ${(T.labels[label] || label).toUpperCase()}`,
      capId: 'L8', serial, resetLabel: D.reset,
      callout: {
        tag: `L8 · ${customerUpper}`,
        sentence: label === 'Not fully verified' ? (de ? 'Die Bereitschaft ist nicht vollständig belegt.' : 'The readiness is not fully verified.') : `${T.labels[label] || label}${de ? ' für Post-Quanten-Verschlüsselung.' : ' for post-quantum encryption.'}`,
        stat: `${score ?? '?'} ${de ? 'von' : 'of'} 100 · ${evidenceText}`,
      },
      notes: { left: D.notesLeft, right: D.notesRight },
      layers,
    },
    {
      type: 'score',
      id: 'score',
      chapter: D.chStatus, chapterLabel: D.chStatus, chapterNum: '01',
      label: T.score, tip: T.score, where: T.labels[label] || T.score,
      kicker: T.score,
      titleHtml: D.scoreTitle,
      summaryLead,
      summaryPoints,
      score: score ?? 0, outOf: 100, outOfLabel: `${de ? 'von 100' : 'of 100'} · ${evidenceText}`,
      label: T.labels[label] || label,
      labelStatus: { 'Ready': 'Green', 'Not ready': 'Red', 'Not fully verified': 'Unverified' }[label] || 'Amber',
      deltaChip,
      deltaTone,
      kpis: [
        { label: D.kpiZones, value: String(m.zoneCount ?? zones.length) },
        { label: D.kpiPq, value: overallPq != null ? `${overallPq}%` : 'n/a' },
        { label: D.kpiFindings, chips: [{ status: 'Red', text: `${redCount} ${T.status.Red}` }, { status: 'Amber', text: `${amberCount} ${T.status.Amber}` }, { status: 'Unverified', text: `${unverifiedFindings} ${T.status.Unverified}` }] },
        { label: D.kpiNext, value: fmtDatePlain(m.collectedAt) },
      ],
      note: D.scoreNote,
    },
    ...(zoneBars.length ? [{
      type: 'zones',
      id: 'zones',
      chapter: D.chStatus,
      label: D.zonesWhere, tip: D.zonesWhere, where: D.zonesWhere,
      kicker: D.zonesKicker,
      titleHtml: D.zonesTitle,
      copy: D.zonesCopy,
      zones: zoneBars,
      footLeft: D.zonesFootLeft,
      footRight: zoneBars.some((z) => z.value === null || z.value === 0) ? D.zonesFootZero : '',
    }] : []),
    {
      type: 'cards',
      id: 'findings',
      chapter: D.chFindings, chapterLabel: D.chFindings, chapterNum: '02',
      label: T.findings, tip: T.findings, where: D.findingsWhere,
      kicker: T.findings,
      titleHtml: D.findingsTitle,
      copy: D.findingsCopy,
      filters: filterLabels,
      filterKeys: statusKeys,
      items: cardItems,
      emptyText: D.emptyText,
    },
    {
      type: 'plan',
      id: 'plan',
      chapter: D.chPlan, chapterLabel: D.chPlan, chapterNum: '03',
      label: T.plan, tip: T.plan, where: D.planWhere,
      kicker: T.plan,
      titleHtml: D.planTitle,
      columns: [
        { title: T.week, items: actions.week || [] },
        { title: T.quarter, items: actions.quarter || [] },
        { title: T.programme, items: actions.programme || [] },
      ],
      timeline,
    },
    {
      type: 'details',
      id: 'details',
      chapter: D.chDetails, chapterLabel: D.chDetails, chapterNum: '04',
      label: D.detailsLabel, tip: D.detailsLabel, where: D.detailsKicker,
      kicker: D.detailsKicker,
      titleHtml: D.detailsTitle,
      inPlaceTitle: T.inPlace,
      inPlace: R.inPlace || [],
      noInPlace: D.noInPlace,
      coverageTitle: T.coverage,
      coverage: R.coverage || [],
      notCoveredTitle: T.notCovered,
      notCovered: R.notCovered || [],
      methodTitle: T.method,
      method: Array.isArray(R.method) ? R.method : (R.method ? [R.method] : []),
      zonesCount: zones.length,
      zonesBtnLabel: D.zonesBtn(zones.length),
    },
    {
      type: 'outro',
      id: 'thanks',
      chapter: D.chDetails,
      label: D.outroLabel, tip: D.outroLabel, where: D.outroLabel,
      kicker: `${T.readOnly} · ${fmtDatePlain(m.collectedAt)}`,
      titleHtml: D.outroTitle,
      copy: firstWeek ? (de ? `Die wichtigsten Schritte liegen vor. Erster Schritt diese Woche: ${firstWeek}` : `The stack is ready for the next move. First step this week: ${firstWeek}`) : D.outroFallback,
      export: { copyMd: D.copyMd, copyRaw: D.copyRaw, copied: D.copied, openOne: D.openOne, retest: links.retest || '', retestLabel: D.retestLabel },
      history: historyList,
      side: {
        tag: `L8 · ${customerUpper}`,
        sentence: `${T.preparedBy} ${m.preparedBy}.`,
        stat: D.outroSideStat(),
      },
    },
  ];

  const spec = {
    title: `${customer} · ${T.eyebrow} ${year}`,
    lang,
    brand: { name: 'Post Quantum Readiness Check', sub: 'PARTNER ENGINEERING EMEA' },
    sound: false,
    autoplay: 16,
    ui: {
      autoplay: D.autoplay, pause: D.pause, sound: D.sound, muteSound: D.muteSound, turnSoundOn: D.turnSoundOn,
      contents: D.contents, prev: D.prev, next: D.next, close: D.close,
      details: D.details, why: T.why, fix: T.fix, confirm: T.confirm, sources: T.sources, all: T.all,
      emptyText: D.emptyText, zonesTitle: T.appendix,
    },
    scenes,
  };

  // Zone appendix table HTML (shown inside the Facts per zone dialog on Details scene)
  let zonesTableHtml = '';
  if (zones.length) {
    const rows = []; zones.forEach((z) => Object.keys(z.facts || {}).forEach((k) => { if (!rows.includes(k)) rows.push(k); }));
    zonesTableHtml = `<table class="ws-ztbl"><thead><tr><th></th>${zones.map((z) => `<th>${esc(z.name)}</th>`).join('')}</tr></thead><tbody>${rows.map((r) => `<tr><th>${esc(r)}</th>${zones.map((z) => `<td>${md((z.facts || {})[r] ?? '')}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
  }

  // One-pager: the whole report on one A4 page, for printing and for the last scene.
  const opTiles = [1, 2, 3, 4, 5, 6, 7].map((id) => { const a = area(id); return `<div class="op-tile ${cls(a.status)}"><span class="op-n">${two(id)}</span><span class="op-st">${esc(T.status[a.status])}</span><b>${esc(areaName(a))}</b><span>${esc(a.stat || '')}</span></div>`; }).join('');
  const opWeek = (actions.week || []).map((a) => `<li>${md(a.text)}</li>`).join('') || `<li>${esc(de ? 'Diese Woche ist nichts fällig.' : 'Nothing is due this week.')}</li>`;
  // Unverified findings go next to the week list, without the fix, so the page stays one A4 page.
  const opCard = (f, fix) => `<div class="op-f ${cls(f.status)}"><div class="op-fh"><b>${esc(f.id)}</b><span>${esc(T.status[f.status])}</span><em>${md(f.finding)}</em></div>${fix ? `<p><b>${esc(T.fix)}</b> ${md(f.fix)}</p>` : ''}</div>`;
  const opCards = (list, max, fix) => list.slice(0, max).map((f) => opCard(f, fix)).join('') + (list.length > max ? `<p>${esc(de ? `Weitere ${list.length - max} stehen im vollständigen Bericht.` : `${list.length - max} more in the full report.`)}</p>` : '');
  const opOpen = main.filter((f) => f.status === 'Unverified');
  const opMain = opCards(main.filter((f) => f.status !== 'Unverified'), 7, true) || `<p>${esc(de ? 'Keine vorrangigen Befunde' : 'No priority findings')}</p>`;
  const onepager = `<div class="onepager-wrap" id="onepager" hidden><div class="op-tools"><span class="cap-k">${esc(D.oneTitle)}</span><button type="button" class="pill" data-print-one>⎙ ${esc(D.printL)}</button><button type="button" class="pill" data-close-one>${esc(D.close)}</button></div>
  <article class="onepager">
    <header class="op-head"><div class="op-brand">${CLOUD}<span>${esc(T.eyebrow)}</span></div><div class="op-score"><span class="op-num">${score ?? '?'}</span><small>/ 100</small><span class="rd-label ${labelTone}">${esc(T.labels[label])}</span><span class="op-ev">${esc(evidenceText)}</span></div></header>
    <div class="op-title"><h1>${esc(customer)}</h1><p>${esc(T.assessment)} ${fmtDate(m.collectedAt)} · ${esc(T.account)} ${esc(m.accountName)} · ${m.zoneCount} ${esc(T.zones)} · ${esc(T.preparedBy)} ${esc(m.preparedBy)}</p></div>
    <section class="op-sec"><span class="cap-k">${esc(T.summary)}</span><p class="op-sum">${md(R.summary)}</p></section>
    <section class="op-sec"><span class="cap-k">${esc(D.areasRow)}</span><div class="op-tiles">${opTiles}</div></section>
    <div class="op-cols"><section class="op-sec"><span class="cap-k">${esc(T.week)}</span><ol class="op-week">${opWeek}</ol>${opOpen.length ? `<div class="op-open"><span class="cap-k">${esc(de ? 'Noch nicht belegt' : 'Evidence still missing')}</span><div class="op-fs">${opCards(opOpen, 6, false)}</div></div>` : ''}</section>
    <section class="op-sec"><span class="cap-k">${esc(de ? 'Vorrangige Befunde' : 'Priority findings')}</span><div class="op-fs">${opMain}</div></section></div>
    <footer class="op-foot">${esc(unverifiedText ? unverifiedText + ' ' : '')}${esc(T.footer)}${overallPq !== null ? ` · ${esc(T.overallPq)} ${overallPq}%` : ''}</footer>
  </article></div>`;

  const mdText = renderMarkdown(R, { checksMd });
  const iconSvg = CLOUD.replace('<svg ', '<svg xmlns="http://www.w3.org/2000/svg" ').replace(/class="a"/, 'fill="#FF5F08"').replace(/class="b"/, 'fill="#FF9910"');
  return `<!doctype html>
<html lang="${esc(lang)}">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>${esc(T.eyebrow)} · ${esc(customer)}</title>
<link rel="icon" href="data:image/svg+xml,${encodeURIComponent(iconSvg)}">
<style>${css}</style></head>
<body>
<div id="wrapped-deck"></div>
${onepager}
<script type="application/json" id="report-md" data-intro="${esc(D.agentIntro(customer))}" data-failed="${esc(D.copyFailed)}">${JSON.stringify(mdText).replace(/</g, '\\u003c')}</script>
<script type="application/json" id="zones-table-html">${JSON.stringify(zonesTableHtml).replace(/</g, '\\u003c')}</script>
<script>window.__WRAPPED_SPEC__=${JSON.stringify(spec, (k, v) => (typeof v === 'string' ? v.replace(/`/g, '') : v)).replace(/</g, '\\u003c')};</script>
<script>${KIT_JS}</script>
</body></html>`;
}

// Markdown export of the same report, for pasting into agents, tickets or mails. Pure, like renderHtml.
const MD_L = {
  en: {
    title: (c) => `Post-quantum readiness of ${c}`,
    intro: (v, d) => `Read-only assessment of Cloudflare settings, collected on ${d}. Rules version ${v}. Code set every status, the score, the findings and the actions. Only the summary may be written by AI.`,
    aiSummary: 'The summary was written by AI from the finished report and checked by a lint.', area: 'Area', status: 'Status', result: 'Result', reason: 'Reason',
    zone: 'Zone', share: 'Post-quantum share', date: 'Date', event: 'Event', evidence: 'Evidence', zonesL: 'Zones', ownerL: 'Owner', refs: (r) => (r.length > 1 ? 'findings ' : 'finding ') + r.join(', '), byArea: 'Status by area',
    window: 'Analytics window', hours: (h) => `${h} hours`, plan: 'Plan', collected: 'Collected', overall: 'Visitor post-quantum share overall',
  },
  de: {
    title: (c) => `Post-Quanten-Readiness von ${c}`,
    intro: (v, d) => `Assessment der Cloudflare-Einstellungen mit nur lesendem Zugriff, erhoben am ${d}. Regelversion ${v}. Code hat jeden Status, den Score, die Befunde und die Maßnahmen festgelegt. Nur die Zusammenfassung darf von einer KI stammen.`,
    aiSummary: 'Die Zusammenfassung hat eine KI aus dem fertigen Bericht geschrieben, ein Lint hat sie geprüft.', area: 'Bereich', status: 'Status', result: 'Ergebnis', reason: 'Begründung',
    zone: 'Zone', share: 'Post-Quanten-Anteil', date: 'Datum', event: 'Ereignis', evidence: 'Evidenz', zonesL: 'Zonen', ownerL: 'Verantwortlich', refs: (r) => (r.length > 1 ? 'Befunde ' : 'Befund ') + r.join(', '), byArea: 'Status pro Bereich',
    window: 'Analysezeitraum', hours: (h) => `${h} Stunden`, plan: 'Plan', collected: 'Erhoben', overall: 'Post-Quanten-Anteil der Besucher insgesamt',
  },
};

export function renderMarkdown(R, { checksMd } = {}) {
  const lang = (R.meta && R.meta.lang) === 'de' ? 'de' : 'en';
  const T = L[lang], M = MD_L[lang];
  const SOURCES = Object.assign(parseSources(checksMd), R.extraSources || {});
  const m = R.meta || {};
  const areas = (R.areas || []).slice().sort((a, b) => a.id - b.id);
  const findings = (R.findings || []).slice().sort((a, b) => RANK[a.status] - RANK[b.status] || String(a.id).localeCompare(String(b.id)));
  const { score, label, minScore, maxScore, scoredCount, verifiedCount, unverifiedCount } = reportScore({ ...R, areas });
  const nf = (n) => Number(n).toLocaleString(lang === 'de' ? 'de-DE' : 'en-US');
  const date = (iso) => { const d = new Date(iso); return isNaN(d) ? String(iso) : T.date(d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDate(), T.months); };
  const cell = (s) => String(s ?? '').replace(/\|/g, '\\|').replace(/\s*\n\s*/g, ' ');
  const table = (head, rows) => [`| ${head.map(cell).join(' | ')} |`, `|${head.map(() => '---').join('|')}|`, ...rows.map((r) => `| ${r.map(cell).join(' | ')} |`)].join('\n');
  const areaName = (a) => a.name || T.areaNames[a.id];
  const src = (s) => (SOURCES[s] && SOURCES[s].url ? `[${s}](${SOURCES[s].url})` : s);
  const out = [];
  const add = (...parts) => parts.forEach((x) => out.push(x, ''));

  add(`# ${M.title(m.customer)}`);
  add(`> ${M.intro(m.rulesVersion || 'n/a', date(m.collectedAt))}`);
  add([
    `- **${T.score}** ${score === null ? 'n/a' : score} / 100, ${T.labels[label] || label}. ${T.evidenceFor(verifiedCount, scoredCount)}.${unverifiedCount ? ' ' + T.unverifiedNote(minScore, maxScore) : ''}`,
    `- **${T.account}** ${m.accountName}${m.plan ? ` (${m.plan})` : ''}, ${m.zoneCount} ${T.zones}`,
    `- **${M.collected}** ${date(m.collectedAt)}, ${M.window} ${M.hours(m.windowHours || 24)}`,
    R.delta ? `- **${lang === 'de' ? 'Lauf' : 'Attempt'}** #${R.delta.runNumber} (${R.delta.scoreDelta >= 0 ? '+' : ''}${R.delta.scoreDelta} ${lang === 'de' ? 'gegenüber' : 'vs'} ${date(R.delta.previousDate)}${R.delta.resolved.length ? `, ${lang === 'de' ? 'behoben' : 'resolved'}: ${R.delta.resolved.join(', ')}` : ''}${R.delta.scoreDelta < 0 && (R.delta.causes || []).length ? `, ${lang === 'de' ? 'Ursache' : 'cause'}: ${R.delta.causes.join(', ')}` : ''}${R.delta.rulesChanged ? `, ${lang === 'de' ? 'andere Regelversion' : 'different rules version'}: ${R.delta.previousRules || 'n/a'}` : ''})` : null,
    `- **${T.preparedBy}** ${m.preparedBy}`,
    R.facts && typeof R.facts.overallVisitorPq === 'number' ? `- **${M.overall}** ${R.facts.overallVisitorPq}%` : null,
  ].filter(Boolean).join('\n'));

  add(`## ${T.summary}`, R.summary + (R.summarySource === 'ai' ? `\n\n_${M.aiSummary}_` : ''));

  add(`## ${M.byArea}`, table(['#', M.area, M.status, M.result, M.reason], areas.filter((a) => a.id > 0).map((a) => [a.id, areaName(a), T.status[a.status] || a.status, a.stat || '', a.why || ''])));

  const pq = (R.zones || []).filter((z) => typeof z.visitorPqShare === 'number');
  if (pq.length) add(`## ${T.measured(m.windowHours || 24)}`, table([M.zone, M.share, T.requests], pq.map((z) => [z.name, `${z.visitorPqShare}%`, z.visitorTlsRequests != null ? nf(z.visitorTlsRequests) : ''])));

  if ((R.inPlace || []).length) add(`## ${T.inPlace}`, R.inPlace.map((t) => `- ${t}`).join('\n'));

  const acts = R.actions || {};
  const tier = (k) => (acts[k] || []).length ? `### ${T[k]}\n\n${acts[k].map((a, i) => `${i + 1}. ${a.text}${(a.refs || []).length ? ` (${M.refs(a.refs)})` : ''}`).join('\n')}` : null;
  add(`## ${T.plan}`, ['week', 'quarter', 'programme'].map(tier).filter(Boolean).join('\n\n'));

  const tl = (R.timeline || []).slice().sort((a, b) => Date.parse(a.date) - Date.parse(b.date));
  if (tl.length) add(`## ${T.keyDates}`, table([M.date, M.event], tl.map((t) => [date(t.date), t.label])));

  add(`## ${T.findings}`);
  for (const f of findings) {
    const a = areas.find((x) => x.id === AREA_OF[String(f.id)[0]]);
    add(`### ${f.id} · ${T.status[f.status] || f.status}${a ? ` · ${areaName(a)}` : ''}`,
      [
        f.finding,
        '',
        `- **${M.evidence}** ${f.evidence}`,
        (f.zones && f.zones.length) ? `- **${M.zonesL}** ${Array.isArray(f.zones) ? f.zones.join(', ') : f.zones}` : null,
        `- **${T.why}** ${f.why}`,
        `- **${T.fix}** ${f.fix}`,
        f.owner ? `- **${M.ownerL}** ${f.owner}` : null,
        f.confirm ? `- **${T.confirm}** ${f.confirm}` : null,
        f.service && f.service !== 'None' ? `- **${T.service}** ${f.service}` : null,
        (f.sources || []).length ? `- **${T.sources}** ${f.sources.map(src).join(', ')}` : null,
      ].filter((x) => x !== null).join('\n'));
  }

  if ((R.coverage || []).length) add(`## ${T.coverage}`, R.coverage.map((t) => `- ${t}`).join('\n'));
  if ((R.notCovered || []).length) add(`### ${T.notCovered}`, R.notCovered.map((t) => `- ${t}`).join('\n'));
  const method = Array.isArray(R.method) ? R.method : R.method ? [R.method] : [];
  if (method.length) add(`## ${T.method}`, method.join('\n\n'));

  const zones = R.zones || [];
  if (zones.length) {
    const rows = []; zones.forEach((z) => Object.keys(z.facts || {}).forEach((k) => { if (!rows.includes(k)) rows.push(k); }));
    add(`## ${T.appendix}`, table(['', ...zones.map((z) => z.name)], rows.map((r) => [r, ...zones.map((z) => (z.facts || {})[r] ?? '')])));
  }

  const used = [...new Set(findings.flatMap((f) => f.sources || []).concat(R.methodSources || []))].filter((s) => SOURCES[s]).sort((a, b) => +a.slice(1) - +b.slice(1));
  if (used.length) add(`## ${T.sources}`, used.map((s) => `- ${s}. ${SOURCES[s].title}${SOURCES[s].url ? `, ${SOURCES[s].url}` : ''}`).join('\n'));

  add(`---`, `_${T.footer}_`);
  return out.join('\n').replace(/\n{3,}/g, '\n\n').trim() + '\n';
}
