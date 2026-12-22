// Rules engine: turns the merged collector output into report.json, deterministically.
// Every rule here implements a row of references/checks.md. The same input always gives the same
// statuses, findings, actions and text, in the Worker and in the CLI. Only the optional AI summary
// (lib/narrate.mjs) may reword the summary afterwards.
// A status follows from evidence. A check without evidence is Unverified, never Green and never left out.

import { computeScore, areaResult, areaPoints, areaOfId as areaOf, RANK, RULES_VERSION } from './score.mjs';
import { mergeEvidence, parseOriginTest, parseIpsecProof, latestTests } from './evidence.mjs';

export { RULES_VERSION, parseOriginTest };
const DEADLINE_MANAGED = '2027-01-15';
const DEADLINE_WINDOWS = '2027-02-23';
const DEADLINE_BROWSERS = '2027-03-15';
const CLOUDFLARED_PQ_DEFAULT = [2026, 5, 0];
const APPLIANCE_PQ = [2026, 2, 0];

const isErr = (v) => typeof v === 'string' && /^(NO_PERMISSION|NOT_FOUND|NOT_AVAILABLE|NOT_ENTITLED|ERROR|PARSE_ERROR)/.test(v);
// No answer, in contrast to a product that isn't in use (NOT_FOUND, NOT_ENTITLED, NOT_AVAILABLE).
const unread = (v) => v === undefined || v === null || (typeof v === 'string' && /^(NO_PERMISSION|ERROR|PARSE_ERROR)/.test(v));
const ok = (v) => v !== undefined && v !== null && !isErr(v);
const arr = (v) => (Array.isArray(v) ? v : []);
const sum = (xs) => xs.reduce((a, b) => a + b, 0);
const uniq = (xs) => [...new Set(xs)];
const verCmp = (a, b) => { for (let i = 0; i < 3; i++) { const d = (a[i] || 0) - (b[i] || 0); if (d) return d; } return 0; };
const parseVer = (s) => String(s).split('.').map((n) => parseInt(n, 10) || 0);
const isPQ = (g) => /MLKEM/i.test(g);
const isDraftGroup = (g) => /Kyber/i.test(g);
const isEnterprise = (plan) => /enterprise/i.test(plan || '');
const addDays = (iso, n) => { const d = new Date(iso.slice(0, 10) + 'T00:00:00Z'); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10); };

// ---------- language ----------
function lang(code) {
  const de = code === 'de';
  const nf = (n) => Number(n).toLocaleString(de ? 'de-DE' : 'en-US');
  const pct = (n) => (de ? String(n).replace('.', ',') + ' %' : n + '%');
  const MON = de ? ['Jan.', 'Feb.', 'März', 'Apr.', 'Mai', 'Juni', 'Juli', 'Aug.', 'Sep.', 'Okt.', 'Nov.', 'Dez.'] : ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const date = (iso) => { const [y, m, d] = iso.slice(0, 10).split('-').map(Number); return de ? `${d}. ${MON[m - 1]} ${y}` : `${d} ${MON[m - 1]} ${y}`; };
  const list = (xs) => { xs = xs.map(String); if (xs.length <= 1) return xs.join(''); return xs.slice(0, -1).join(', ') + (de ? ' und ' : ' and ') + xs[xs.length - 1]; };
  const words = de ? ['null', 'eine', 'zwei', 'drei', 'vier', 'fünf', 'sechs', 'sieben', 'acht', 'neun', 'zehn'] : ['no', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten'];
  const word = (n) => (n <= 10 ? words[n] : nf(n));
  return { de, nf, pct, date, list, word, t: (en, d) => (de ? d : en) };
}

// ---------- parsing helpers for collector strings ----------
const parseRadar = (s) => { const m = /^(\S+) (\S+) pq=(true|false) bugs=(.*)$/.exec(s); return m ? { host: m[1], kex: m[2], pq: m[3] === 'true', bugs: m[4] === 'none' ? [] : m[4].split(',') } : { host: String(s).split(' ')[0], skip: true, reason: String(s).split(' ')[1] }; };
const parseTunnel = (s) => { const m = /^(.*) (\S+) conns=(\d+) versions=(.*)$/.exec(s); return m ? { name: m[1], status: m[2], conns: +m[3], versions: m[4] ? m[4].split(',').filter(Boolean) : [] } : null; };
const parseProfile = (s) => { const parts = String(s).split(':'); const disabled = parts[parts.length - 1] === 'disabled'; if (disabled) parts.pop(); const proto = parts.pop(); return { name: parts.join(':'), proto, disabled }; };
const parseHostLine = (s) => { const m = /^(\S+) (\S+) (\d+) \[(\w+)\]$/.exec(s); return m ? { host: m[1], group: m[2], n: +m[3], cls: m[4] } : null; };
const parseGroups = (xs) => arr(xs).map((s) => { const i = s.lastIndexOf(':'); return { g: s.slice(0, i), n: +s.slice(i + 1) }; });
// TLS 1.3 suites (AEAD-*, TLS_*) name no key exchange, so they are neither ECDHE nor static RSA.
const cipherIsStaticRsa = (c) => !/ECDHE|^AEAD-|^TLS_/i.test(c);
const hostOf = (h) => String(h || '').toLowerCase().replace(/:\d+$/, '').replace(/\.$/, '');
const covers = (record, h) => { const a = hostOf(record), b = hostOf(h); return a === b || (a.startsWith('*.') && b.endsWith(a.slice(1))); };
const CF_TARGET = /(^|\.)(cdn\.cloudflare\.net|cfargotunnel\.com|workers\.dev|pages\.dev|r2\.dev|r2\.cloudflarestorage\.com|cloudflare\.com|cloudflareaccess\.com)$/i;
const more = (xs, n) => (xs.length > n ? xs.slice(0, n) : xs);

// ---------- the engine ----------
export function evaluate(collection, opts = {}) {
  const L = lang(opts.lang === 'de' ? 'de' : 'en');
  const { t, nf, pct, date, list, word } = L;
  const asOf = (opts.asOf || collection.collectedAt || new Date().toISOString()).slice(0, 10);
  const hours = (collection.zones.find((z) => z.analytics && z.analytics.hours) || {}).analytics?.hours || 24;
  const acct = collection.accountLevel || {};
  // A zone whose analytics couldn't be read has { error }, whatever shape the collection used.
  const allZones = (collection.zones || []).map((z) => (z.analytics && typeof z.analytics === 'object' ? z : { ...z, analytics: { error: String(z.analytics || 'missing') } }));
  const zones = allZones.filter((z) => z.status === 'active' && !z.paused);
  const outZones = allZones.filter((z) => !(z.status === 'active' && !z.paused));
  const zn = (zs) => list(zs.map((z) => z.name));
  const checks = []; // {area, id, status, worst?, finding?, inPlace?, action?}; worst is what an Unverified check can hide
  const coverage = [];
  const add = (c) => { checks.push(c); return c; };
  const evidence = mergeEvidence(collection.evidence, opts, arr(acct.ipsecTunnels).map((x) => String(x.name)));
  // "a, b and 3 more"
  const some = (xs, n = 6) => (xs.length > n ? list([...more(xs, n), t(`${nf(xs.length - n)} more`, `${nf(xs.length - n)} weitere`)]) : list(xs));

  // Reads that failed. Each scored area gets one Unverified finding that names them, so a missing
  // permission is visible and costs points instead of hiding a problem.
  const gaps = { 1: [], 2: [], 3: [], 5: [] };
  // Settings that are missing for the same zones share one mention of these zones.
  const gapList = (g) => {
    const by = new Map();
    for (const x of g) { const k = x.zones.map((z) => z.name).join(); by.set(k, [...(by.get(k) || []), x]); }
    return [...by.values()].map((xs) => list(xs.map((x) => x.what)) + (xs[0].zones.length ? t(' on ', ' auf ') + zn(xs[0].zones) : '')).join(t(', and ', ', sowie '));
  };
  // "Every zone" only if the setting was read on every zone, otherwise the names of the zones.
  const isAll = (zs) => zs.length === zones.length;
  const gap = (area, en, deText, permission, zs) => gaps[area].push({ what: t(en, deText), permission, zones: zs || [] });
  const gapIf = (area, en, deText, permission, test) => { const zs = zones.filter(test); if (zs.length) gap(area, en, deText, permission, zs); };
  const addGaps = (area, id, service) => {
    const g = gaps[area];
    if (!g.length) return;
    const perms = uniq(g.map((x) => x.permission));
    add({ area, id, status: 'Unverified', worst: 'Red', finding: {
      evidence: 'Not measured', zones: uniq(g.flatMap((x) => x.zones)).map((z) => z.name),
      finding: t(`The assessment couldn't read ${gapList(g)}.`, `Das Assessment konnte ${gapList(g)} nicht lesen.`),
      why: t('These settings can hold a problem that the report doesn\'t show. The area counts as unverified until they are read.', 'Diese Einstellungen können ein Problem enthalten, das der Bericht nicht zeigt. Der Bereich gilt als nicht belegt, bis sie gelesen sind.'),
      fix: t(`Repeat the assessment with ${list(perms.map((x) => '`' + x + '`'))}.`, `Wiederholen Sie das Assessment mit ${list(perms.map((x) => '`' + x + '`'))}.`),
      owner: 'customer', service, sources: ['Account data'],
      action: { tier: 'week', text: t(`Repeat the assessment with ${list(perms.map((x) => '`' + x + '`'))}, so that ${id} can be checked.`, `Wiederholen Sie das Assessment mit ${list(perms.map((x) => '`' + x + '`'))}, damit ${id} geprüft werden kann.`) } } });
  };
  const gapWhy = (area) => (gaps[area].length ? t(`The assessment couldn't read ${gapList(gaps[area])}.`, `Das Assessment konnte ${gapList(gaps[area])} nicht lesen.`) : '');

  // Scope (G1)
  for (const z of outZones) coverage.push(z.paused
    ? t(`${z.name} is paused. Cloudflare doesn't proxy or scan it, so the report leaves it out.`, `${z.name} ist pausiert. Cloudflare leitet die Zone nicht weiter und prüft sie nicht, deshalb fehlt sie im Bericht.`)
    : t(`${z.name} has the status ${z.status} and isn't live on Cloudflare yet, so the report leaves it out.`, `${z.name} hat den Status ${z.status} und ist noch nicht auf Cloudflare aktiv, deshalb fehlt sie im Bericht.`));

  // ===== Area 1. Visitor connection =====
  const withSettings = zones.filter((z) => ok(z.settings));
  const lacks = (z, ...keys) => unread(z.settings) || (ok(z.settings) && keys.some((k) => unread(z.settings[k])));
  const tls13Off = withSettings.filter((z) => !lacks(z, 'tls_1_3') && !['on', 'zrt'].includes(z.settings.tls_1_3));
  const withTraffic = zones.filter((z) => z.analytics && typeof z.analytics.visitorPqShare === 'number' && z.analytics.visitorTlsRequests > 0);
  const totalVisitorTls = sum(withTraffic.map((z) => z.analytics.visitorTlsRequests));
  const radar = zones.flatMap((z) => arr(z.radar).map(parseRadar));
  const radarTested = radar.filter((r) => !r.skip);
  const radarNoPq = radarTested.filter((r) => !r.pq);
  const radarBugs = radarTested.filter((r) => r.bugs.length);

  if (withSettings.length) {
    if (tls13Off.length) add({ area: 1, id: 'V1', status: 'Red', finding: {
      evidence: 'Configured', zones: tls13Off.map((z) => z.name),
      finding: t(`TLS 1.3 is off on ${zn(tls13Off)}.`, `TLS 1.3 ist auf ${zn(tls13Off)} ausgeschaltet.`),
      why: t('Post-quantum key agreement needs TLS 1.3. No visitor of these zones gets it.', 'Post-Quanten-Schlüsselaustausch braucht TLS 1.3. Kein Besucher dieser Zonen bekommt ihn.'),
      fix: t('Turn on TLS 1.3 under SSL/TLS, Edge Certificates.', 'Schalten Sie TLS 1.3 unter SSL/TLS, Edge-Zertifikate ein.'),
      owner: 'customer', service: 'Edge certificate migration', sources: ['S2'],
      action: { tier: 'week', lead: t('Turning it on is the first step.', 'Das Einschalten ist der erste Schritt.'), text: t(`Turn on TLS 1.3 on ${zn(tls13Off)}.`, `Schalten Sie TLS 1.3 auf ${zn(tls13Off)} ein.`) } } });
    else {
      const on = withSettings.filter((z) => !lacks(z, 'tls_1_3'));
      if (on.length) add({ area: 1, id: 'V1', status: 'Green', inPlace: !isAll(on) ? t(`TLS 1.3 is on for ${zn(on)}.`, `TLS 1.3 ist für ${zn(on)} eingeschaltet.`)
        : on.every((z) => z.settings.ech === 'on') ? t(`Every zone supports TLS 1.3 and Encrypted Client Hello.`, `Jede Zone unterstützt TLS 1.3 und Encrypted Client Hello.`)
        : t(`Every zone supports TLS 1.3, which post-quantum key agreement needs.`, `Jede Zone unterstützt TLS 1.3, die Voraussetzung für Post-Quanten-Schlüsselaustausch.`) });
    }
  }
  // V3 old TLS, V4 draft Kyber. Blocked requests and bots are not clients that anyone can update.
  const clientSplit = (o) => (o && typeof o.total === 'number' ? { ...o, rest: Math.max(0, o.total - o.blocked - o.automated) } : null);
  const splitSum = (zs, key) => {
    const xs = zs.map((z) => clientSplit(z.analytics[key]));
    return xs.length && xs.every(Boolean) ? Object.fromEntries(['total', 'blocked', 'automated', 'rest'].map((k) => [k, sum(xs.map((x) => x[k]))])) : null;
  };
  const splitText = (o) => (o ? t(` Cloudflare blocked or challenged ${nf(o.blocked)} of ${nf(o.total)} requests${o.automated ? `, and ${nf(o.automated)} more came from bots` : ''}.`, ` Cloudflare hat ${nf(o.blocked)} von ${nf(o.total)} Anfragen blockiert oder geprüft${o.automated ? `, ${nf(o.automated)} weitere kamen von Bots` : ''}.`)
    : t(' The data doesn\'t show how many of these requests came from blocked traffic or bots.', ' Die Daten zeigen nicht, wie viele dieser Anfragen von blockiertem Verkehr oder Bots kamen.'));
  const splitFix = (o) => (!o ? t('First check in Security Analytics whether these requests come from blocked bots. Update only clients that you know.', 'Prüfen Sie zuerst in Security Analytics, ob diese Anfragen von blockierten Bots stammen. Aktualisieren Sie nur Clients, die Sie kennen.')
    : o.rest ? t(o.rest === 1 ? 'Find the client behind the remaining request by its user agent and update it.' : `Find the clients behind the other ${nf(o.rest)} requests by their user agent and update them.`, o.rest === 1 ? 'Finden Sie den Client hinter der übrigen Anfrage über seinen User-Agent und aktualisieren Sie ihn.' : `Finden Sie die Clients hinter den übrigen ${nf(o.rest)} Anfragen über ihren User-Agent und aktualisieren Sie sie.`)
      : t('No client needs an update.', 'Kein Client braucht ein Update.'));
  const legacy = withTraffic.filter((z) => z.analytics.visitorTls12OrOlderShare > 0 || arr(z.analytics.legacyTlsHosts).length || (z.analytics.oldTlsClients || {}).total);
  if (legacy.length) {
    const o = splitSum(legacy, 'oldTlsClients');
    const hostBits = legacy.flatMap((z) => arr((z.analytics.oldTlsClients || {}).hosts || z.analytics.legacyTlsHosts).slice(0, 3).map((h) => { const [host, proto, n] = h.split(' '); return t(`${host} received ${nf(n)} ${proto.replace('TLSv', 'TLS ')} requests`, `${nf(n)} Anfragen mit ${proto.replace('TLSv', 'TLS ')} auf ${host}`); }));
    add({ area: 1, id: 'V3', status: 'Info', finding: {
      evidence: 'Measured', zones: legacy.map((z) => z.name),
      finding: (hostBits.length ? t(`In the last ${hours} hours, ${list(hostBits)}.`, `In den letzten ${hours} Stunden kamen ${list(hostBits)} an.`) : t(`Some visitors of ${zn(legacy)} still use TLS 1.2 or older.`, `Einige Besucher von ${zn(legacy)} nutzen noch TLS 1.2 oder älter.`)) + splitText(o),
      why: t('Clients on TLS 1.2 or older can\'t use post-quantum key agreement. They would also fail if the minimum TLS version moved to 1.3.', 'Clients mit TLS 1.2 oder älter können keinen Post-Quanten-Schlüsselaustausch nutzen. Sie würden auch scheitern, wenn die Mindestversion auf TLS 1.3 steigt.'),
      fix: splitFix(o),
      owner: 'customer', service: 'Visibility setup', sources: ['S10', 'S28'],
      action: !o || o.rest ? { tier: 'quarter', text: o ? t(`Find and update the clients behind ${nf(o.rest)} ${o.rest === 1 ? 'request' : 'requests'} with TLS 1.2 or older on ${zn(legacy)}.`, `Finden und aktualisieren Sie die Clients hinter ${nf(o.rest)} ${o.rest === 1 ? 'Anfrage' : 'Anfragen'} mit TLS 1.2 oder älter auf ${zn(legacy)}.`) : t(`Check whether the TLS 1.2 requests on ${zn(legacy)} come from real clients or from blocked bots.`, `Prüfen Sie, ob die TLS-1.2-Anfragen auf ${zn(legacy)} von echten Clients oder von blockierten Bots kommen.`) } : null } });
  }
  const kyber = withTraffic.filter((z) => z.analytics.visitorDraftKyberRequests > 0);
  if (kyber.length) {
    const o = splitSum(kyber, 'draftKyberClients');
    const n = o ? o.total : sum(kyber.map((z) => z.analytics.visitorDraftKyberRequests));
    add({ area: 1, id: 'V4', status: 'Info', finding: {
      evidence: 'Measured', zones: kyber.map((z) => z.name),
      finding: t(`${nf(n)} requests used X25519Kyber768Draft00, the draft version of the post-quantum group.`, `${nf(n)} Anfragen nutzten X25519Kyber768Draft00, die Entwurfsversion der Post-Quanten-Gruppe.`) + splitText(o),
      why: t('Software that sends this group is old. The standard group is X25519MLKEM768.', 'Software, die diese Gruppe sendet, ist alt. Die Standardgruppe ist X25519MLKEM768.'),
      fix: splitFix(o),
      owner: 'customer', service: 'None', sources: ['S21', 'S28'] } });
  }
  // V5 minimum TLS
  const lowMin = withSettings.filter((z) => ['1.0', '1.1'].includes(z.settings.min_tls_version));
  const hostLow = zones.flatMap((z) => arr(z.hostnameTlsOverrides && z.hostnameTlsOverrides.minTls).filter((h) => /=1\.[01]$/.test(h)));
  if (lowMin.length || hostLow.length) add({ area: 1, id: 'V5', status: 'Amber', finding: {
    evidence: 'Configured', zones: lowMin.map((z) => z.name),
    finding: lowMin.length ? t(`${zn(lowMin)} still ${lowMin.length === 1 ? 'accepts' : 'accept'} TLS 1.0 or 1.1.`, `${zn(lowMin)} ${lowMin.length === 1 ? 'akzeptiert' : 'akzeptieren'} noch TLS 1.0 oder 1.1.`) : t(`Hostname settings allow TLS 1.0 or 1.1 on ${list(hostLow.map((h) => h.split('=')[0]))}.`, `Hostname-Einstellungen erlauben TLS 1.0 oder 1.1 auf ${list(hostLow.map((h) => h.split('=')[0]))}.`),
    why: t('This isn\'t a post-quantum gap. BSI TR-02102-2 recommends only TLS 1.2 and 1.3.', 'Das ist keine Post-Quanten-Lücke. BSI TR-02102-2 empfiehlt nur TLS 1.2 und 1.3.'),
    fix: t('Raise the minimum TLS version to 1.2 under SSL/TLS, Edge Certificates, after you checked the clients in V3.', 'Heben Sie die Mindestversion unter SSL/TLS, Edge-Zertifikate auf 1.2 an, nachdem Sie die Clients aus V3 geprüft haben.'),
    owner: 'customer', service: 'Edge certificate migration', sources: ['S18', 'S22'],
    action: { tier: 'quarter', text: t('Raise the minimum TLS version to 1.2 where it is lower.', 'Heben Sie die TLS-Mindestversion dort auf 1.2 an, wo sie niedriger ist.') } } });
  else if (withSettings.length) add({ area: 1, id: 'V5', status: 'Green' });
  // V6 ciphers. Suites for TLS 1.2 matter only where TLS 1.2 is allowed. An empty list means the
  // Cloudflare default, which includes static RSA.
  const hostMin = (z) => arr(z.hostnameTlsOverrides && z.hostnameTlsOverrides.minTls).map((h) => { const i = h.lastIndexOf('='); return { host: h.slice(0, i), min: h.slice(i + 1) }; });
  const hostCiphers = (z) => arr(z.hostnameTlsOverrides && z.hostnameTlsOverrides.ciphers).map((h) => { const i = h.indexOf('='); let v = []; try { v = arr(JSON.parse(h.slice(i + 1))); } catch { v = []; } return { host: h.slice(0, i), list: v }; });
  const allowsTls12 = (z) => z.settings.min_tls_version !== '1.3' || hostMin(z).some((h) => h.min !== '1.3');
  const hostAllowsTls12 = (z, host) => ((hostMin(z).find((h) => h.host === host) || {}).min || z.settings.min_tls_version) !== '1.3';
  const customCiphers = withSettings.filter((z) => arr(z.settings.ciphers).length);
  const rsaCustom = customCiphers.filter((z) => allowsTls12(z) && z.settings.ciphers.some(cipherIsStaticRsa));
  const rsaDefault = withSettings.filter((z) => !lacks(z, 'ciphers') && allowsTls12(z) && !arr(z.settings.ciphers).length);
  const rsaHosts = withSettings.flatMap((z) => hostCiphers(z).filter((h) => h.list.some(cipherIsStaticRsa) && hostAllowsTls12(z, h.host)).map((h) => ({ ...h, zone: z.name })));
  const rsaZones = withSettings.filter((z) => rsaCustom.includes(z) || rsaDefault.includes(z) || rsaHosts.some((h) => h.zone === z.name));
  const rsaChosen = rsaZones.filter((z) => rsaCustom.includes(z) || rsaHosts.some((h) => h.zone === z.name));
  const noForwardSecrecy = t('Static RSA key exchange has no forward secrecy. It affects only clients on TLS 1.2 and doesn\'t change TLS 1.3 key agreement.', 'Statischer RSA-Schlüsselaustausch hat keine Forward Secrecy. Das betrifft nur Clients mit TLS 1.2 und ändert am Schlüsselaustausch mit TLS 1.3 nichts.');
  const cipherFix = t('Set the cipher suites to Modern or Compatible, which needs Advanced Certificate Manager. Where no client needs TLS 1.2, a minimum TLS version of 1.3 has the same effect.', 'Stellen Sie die Cipher-Suites auf Modern oder Compatible, dafür brauchen Sie Advanced Certificate Manager. Wo kein Client TLS 1.2 braucht, wirkt TLS 1.3 als Mindestversion genauso.');
  if (rsaChosen.length) add({ area: 1, id: 'V6', status: 'Amber', finding: {
    evidence: 'Configured', zones: rsaChosen.map((z) => z.name),
    finding: [
      rsaCustom.length ? t(`The TLS 1.2 cipher list on ${zn(rsaCustom)} includes suites with static RSA key exchange.`, `Die TLS-1.2-Cipher-Liste auf ${zn(rsaCustom)} enthält Suites mit statischem RSA-Schlüsselaustausch.`) : '',
      rsaHosts.length ? t(`Hostname settings add static RSA suites on ${some(rsaHosts.map((h) => h.host))}.`, `Hostname-Einstellungen erlauben statische RSA-Suites auf ${some(rsaHosts.map((h) => h.host))}.`) : '',
    ].filter(Boolean).join(' '),
    why: noForwardSecrecy, fix: cipherFix,
    owner: 'customer', service: 'Edge certificate migration', sources: ['S18', 'S27'],
    action: { tier: 'quarter', text: t(`Remove the static RSA cipher suites on ${zn(rsaChosen)}.`, `Entfernen Sie die statischen RSA-Cipher-Suites auf ${zn(rsaChosen)}.`) } } });
  // The default list is Cloudflare's choice, not a setting that someone made.
  if (rsaDefault.length) add({ area: 1, id: rsaChosen.length ? 'V6b' : 'V6', status: 'Info', finding: {
    evidence: 'Configured', zones: rsaDefault.map((z) => z.name),
    finding: t(`${zn(rsaDefault)} ${rsaDefault.length === 1 ? 'uses' : 'use'} Cloudflare's default cipher list, which includes suites with static RSA key exchange for TLS 1.2.`, `${zn(rsaDefault)} ${rsaDefault.length === 1 ? 'nutzt' : 'nutzen'} die Standard-Cipher-Liste von Cloudflare. Sie enthält für TLS 1.2 Suites mit statischem RSA-Schlüsselaustausch.`),
    why: noForwardSecrecy, fix: cipherFix,
    owner: 'customer', service: 'Edge certificate migration', sources: ['S18', 'S27'] } });
  if (!rsaZones.length && withSettings.some((z) => !lacks(z, 'min_tls_version', 'ciphers'))) add({ area: 1, id: 'V6', status: 'Green' });
  const tlsRead = withSettings.filter((z) => !lacks(z, 'min_tls_version', 'ciphers') && z.hostnameTlsOverrides && !unread(z.hostnameTlsOverrides.minTls) && !unread(z.hostnameTlsOverrides.ciphers));
  if (!lowMin.length && !hostLow.length && tlsRead.length) checks.push({ area: 1, id: 'V5x', status: 'Green', inPlace: !isAll(tlsRead)
    ? t(`${zn(tlsRead)} ${tlsRead.length === 1 ? 'accepts' : 'accept'} no TLS 1.0 or 1.1.`, `${zn(tlsRead)} ${tlsRead.length === 1 ? 'akzeptiert' : 'akzeptieren'} kein TLS 1.0 oder 1.1.`)
    : !rsaZones.length
    ? t('No zone accepts TLS 1.0 or 1.1, and no zone offers static RSA key exchange.', 'Keine Zone akzeptiert TLS 1.0 oder 1.1, und keine Zone bietet statischen RSA-Schlüsselaustausch an.')
    : t('No zone accepts TLS 1.0 or 1.1.', 'Keine Zone akzeptiert TLS 1.0 oder 1.1.') });
  // V7 Radar
  if (radarNoPq.length) add({ area: 1, id: 'V7', status: 'Red', finding: {
    evidence: 'Measured', zones: uniq(zones.filter((z) => arr(z.radar).some((r) => radarNoPq.some((x) => r.startsWith(x.host + ' ')))).map((z) => z.name)),
    finding: t(`The Radar test found no post-quantum key agreement on ${list(radarNoPq.map((r) => r.host))}.`, `Der Radar-Test fand keinen Post-Quanten-Schlüsselaustausch auf ${list(radarNoPq.map((r) => r.host))}.`),
    why: t('These hostnames are proxied, so the Cloudflare edge should offer X25519MLKEM768. A hostname setting or a device in front changes the handshake.', 'Diese Hostnamen laufen über den Proxy, also sollte die Cloudflare-Edge X25519MLKEM768 anbieten. Eine Hostname-Einstellung oder ein vorgeschaltetes Gerät verändert den Handshake.'),
    fix: t('Check TLS 1.3 and the hostname TLS settings for these names.', 'Prüfen Sie TLS 1.3 und die TLS-Einstellungen dieser Hostnamen.'),
    owner: 'customer', service: 'Edge certificate migration', sources: ['S11'],
    action: { tier: 'week', text: t(`Find out why ${list(radarNoPq.map((r) => r.host))} don't offer post-quantum key agreement.`, `Klären Sie, warum ${list(radarNoPq.map((r) => r.host))} keinen Post-Quanten-Schlüsselaustausch anbieten.`) } } });
  else if (radarBugs.length) add({ area: 1, id: 'V7', status: 'Amber', finding: {
    evidence: 'Measured', zones: [],
    finding: t(`The Radar test reported ClientHello problems on ${list(radarBugs.map((r) => `${r.host} (${r.bugs.join(', ')})`))}.`, `Der Radar-Test meldete ClientHello-Probleme auf ${list(radarBugs.map((r) => `${r.host} (${r.bugs.join(', ')})`))}.`),
    why: t('A device in front of the hostname mishandles large or split ClientHello messages, which post-quantum key shares cause.', 'Ein Gerät vor dem Hostnamen verarbeitet große oder geteilte ClientHello-Nachrichten falsch, wie sie Post-Quanten-Schlüssel erzeugen.'),
    fix: t('Find the device in front, for example a WAF appliance or load balancer, and update it.', 'Finden Sie das vorgeschaltete Gerät, etwa eine WAF-Appliance oder einen Load Balancer, und aktualisieren Sie es.'),
    owner: 'customer', service: 'Origin PQ upgrade', sources: ['S11'],
    action: { tier: 'quarter', text: t('Update the devices that mishandle large ClientHello messages.', 'Aktualisieren Sie die Geräte, die große ClientHello-Nachrichten falsch verarbeiten.') } } });
  else if (radarTested.length) add({ area: 1, id: 'V7', status: 'Green' });
  // Something has to show that the edge answers with post-quantum key agreement, a Radar test or real traffic.
  const radarRefused = zones.filter((z) => arr(z.radar).some((x) => /^\S+ NO_PERMISSION/.test(x)));
  const edgeUnseen = zones.filter((z) => !radarRefused.includes(z) && ok(z.dns) && z.dns.proxiedWeb > 0 && !arr(z.radar).map(parseRadar).some((x) => !x.skip) && !(withTraffic.includes(z) && z.analytics.visitorPqShare > 0));
  if (radarRefused.length) gap(1, 'the Radar post-quantum test', 'den Post-Quanten-Test von Radar', 'User Details Read', radarRefused);
  if (edgeUnseen.length) add({ area: 1, id: 'V7u', status: 'Unverified', worst: 'Red', finding: {
    evidence: 'Not measured', zones: edgeUnseen.map((z) => z.name),
    finding: t(`No Radar test and no traffic shows post-quantum key agreement on ${zn(edgeUnseen)}.`, `Weder ein Radar-Test noch gemessener Verkehr zeigt Post-Quanten-Schlüsselaustausch auf ${zn(edgeUnseen)}.`),
    why: t('The settings allow it, but nothing measured confirms it.', 'Die Einstellungen erlauben ihn, aber keine Messung bestätigt ihn.'),
    fix: t('Test one public hostname per zone on the Radar post-quantum page.', 'Testen Sie einen öffentlichen Hostnamen pro Zone auf der Post-Quanten-Seite von Radar.'),
    owner: 'partner', service: 'PQ readiness assessment', sources: ['S11'],
    action: { tier: 'quarter', text: t(`Test a public hostname of ${zn(edgeUnseen)} with Radar.`, `Testen Sie einen öffentlichen Hostnamen von ${zn(edgeUnseen)} mit Radar.`) } } });
  gapIf(1, 'the visitor TLS settings', 'die TLS-Einstellungen für Besucher', 'Zone Settings Read', (z) => lacks(z, 'tls_1_3', 'min_tls_version', 'ciphers'));
  gapIf(1, 'the hostname TLS settings', 'die TLS-Einstellungen pro Hostname', 'SSL and Certificates Read', (z) => !z.hostnameTlsOverrides || unread(z.hostnameTlsOverrides.minTls) || unread(z.hostnameTlsOverrides.ciphers));
  gapIf(1, 'the DNS records', 'die DNS-Einträge', 'DNS Read', (z) => unread(z.dns));
  gapIf(1, 'all DNS records', 'alle DNS-Einträge', 'DNS Read', (z) => ok(z.dns) && z.dns.partial);
  addGaps(1, 'V0', 'PQ readiness assessment');
  // V8 hygiene
  const hstsOff = withSettings.filter((z) => z.settings.hsts === 'off' && (z.dns && ok(z.dns) ? z.dns.proxiedWeb > 0 : true));
  const specApps = zones.filter((z) => arr(z.spectrum).length);
  if (specApps.length) add({ area: 1, id: 'V9', status: 'Info', finding: {
      evidence: 'Configured', zones: specApps.map((z) => z.name),
      finding: t(`${nf(sum(specApps.map((z) => z.spectrum.length)))} Spectrum applications are configured on ${zn(specApps)}.`, `${nf(sum(specApps.map((z) => z.spectrum.length)))} Spectrum-Anwendungen sind auf ${zn(specApps)} eingerichtet.`),
      why: t('HTTPS Spectrum applications use the CDN TLS stack and follow zone TLS settings. TCP Spectrum applications terminate TLS separately from zone settings.', 'HTTPS-Spectrum-Anwendungen nutzen den CDN-TLS-Stack und folgen den Zonen-TLS-Einstellungen. TCP-Spectrum-Anwendungen terminieren TLS getrennt von den Zonen-Einstellungen.'),
      fix: t('Verify TCP Spectrum endpoints with a handshake test if they terminate TLS.', 'Prüfen Sie TCP-Spectrum-Endpunkte mit einem Handshake-Test, falls sie TLS terminieren.'),
      owner: 'customer', service: 'None', sources: ['S2'] } });
  if (hstsOff.length) add({ area: 1, id: 'V8', status: 'Info', finding: {
    evidence: 'Configured', zones: hstsOff.map((z) => z.name),
    finding: t(`HSTS is off on ${zn(hstsOff)}.`, `HSTS ist auf ${zn(hstsOff)} ausgeschaltet.`),
    why: t('This isn\'t a post-quantum issue. Without HSTS, an attacker can downgrade a first visit to HTTP.', 'Das ist kein Post-Quanten-Thema. Ohne HSTS kann ein Angreifer den ersten Besuch auf HTTP herabstufen.'),
    fix: t('Decide whether to turn on HSTS under SSL/TLS, Edge Certificates.', 'Entscheiden Sie, ob Sie HSTS unter SSL/TLS, Edge-Zertifikate einschalten.'),
    owner: 'customer', service: 'None', sources: ['S18'] } });

  // ===== Area 2. Edge certificates =====
  const certZones = zones.filter((z) => ok(z.edgeCerts));
  const ecdsa256 = certZones.filter((z) => z.edgeCerts.activeEcdsaSha256 > 0);
  const n256 = sum(ecdsa256.map((z) => z.edgeCerts.activeEcdsaSha256));
  const uploaded = zones.flatMap((z) => arr(ok(z.customCerts) ? z.customCerts : []).filter((c) => c.status === 'active' || !c.status).map((c) => ({ ...c, zone: z.name })));
  const keylessZones = zones.filter((z) => ok(z.keyless) && z.keyless.length);
  const insightP256 = ok(acct.securityInsights) ? sum(Object.entries(acct.securityInsights.relevant || {}).filter(([k]) => /tls_ecdsa_p256/.test(k)).map(([, v]) => v)) : 0;

  const up256 = uploaded.filter((c) => !c.keyless && c.signature === 'ECDSAWithSHA256');
  const upGts = up256.some((c) => /google|\bGTS\b/i.test(c.issuer || ''));
  if (up256.length) add({ area: 2, id: 'C1', status: 'Red', dated: true, finding: {
    evidence: 'Inferred', zones: uniq(up256.map((c) => c.zone)),
    finding: t(`${word(up256.length)[0].toUpperCase() + word(up256.length).slice(1)} uploaded ${up256.length === 1 ? 'certificate uses' : 'certificates use'} ECDSAWithSHA256, which points to a P-256 issuing CA. ${up256.length === 1 ? 'It covers' : 'They cover'} ${list(uniq(up256.flatMap((c) => c.hosts || [])).slice(0, 6))}.`,
      `${up256.length === 1 ? 'Ein hochgeladenes Zertifikat nutzt' : `${up256.length} hochgeladene Zertifikate nutzen`} ECDSAWithSHA256, was auf eine P-256-CA hindeutet. ${up256.length === 1 ? 'Es gilt' : 'Sie gelten'} für ${list(uniq(up256.flatMap((c) => c.hosts || [])).slice(0, 6))}.`),
    why: t(`Windows distrusts P-256 CA certificates from ${date(DEADLINE_WINDOWS)}, and Chrome, Apple and Edge from ${date(DEADLINE_BROWSERS)}. Cloudflare reissues only the certificates it manages.`, `Windows misstraut P-256-CA-Zertifikaten ab dem ${date(DEADLINE_WINDOWS)}, Chrome, Apple und Edge ab dem ${date(DEADLINE_BROWSERS)}. Cloudflare stellt nur die selbst verwalteten Zertifikate neu aus.`)
      + (upGts ? t(' Google Trust Services also plans to revoke its P-256 issuing CAs and asks for replacement as soon as possible.', ' Google Trust Services plant außerdem, seine ausstellenden P-256-CAs zu widerrufen, und bittet um schnellen Ersatz.') : ''),
    fix: t(`Replace each certificate with one from a P-384 or RSA chain, or move to a Cloudflare-managed certificate, before ${date(DEADLINE_WINDOWS)}.`, `Ersetzen Sie jedes Zertifikat vor dem ${date(DEADLINE_WINDOWS)} durch eines aus einer P-384- oder RSA-Kette, oder wechseln Sie zu einem von Cloudflare verwalteten Zertifikat.`),
    confirm: t('Run `scripts/origin-test.sh <hostname> <hostname>`. It prints the key type of every certificate in the chain.', 'Führen Sie `scripts/origin-test.sh <hostname> <hostname>` aus. Es zeigt den Schlüsseltyp jedes Zertifikats der Kette.'),
    owner: 'customer', service: 'Edge certificate migration', sources: upGts ? ['S1', 'S29'] : ['S1'],
    action: { tier: 'week', lead: t(`Replacing them before ${date(DEADLINE_WINDOWS)} is the first step.`, `Der erste Schritt ist, sie vor dem ${date(DEADLINE_WINDOWS)} zu ersetzen.`), text: t(`Replace the ${up256.length} uploaded P-256 chain ${up256.length === 1 ? 'certificate' : 'certificates'} before ${date(DEADLINE_WINDOWS)}.`, `Ersetzen Sie ${up256.length === 1 ? 'das hochgeladene Zertifikat' : `die ${up256.length} hochgeladenen Zertifikate`} mit P-256-Kette vor dem ${date(DEADLINE_WINDOWS)}.`) } } });
  else if (uploaded.length) add({ area: 2, id: 'C1', status: 'Green', inPlace: t(`The ${uploaded.length} uploaded ${uploaded.length === 1 ? 'certificate uses' : 'certificates use'} a chain that the P-256 distrust doesn't affect.`, `Die ${uploaded.length} hochgeladenen Zertifikate nutzen eine Kette, die das P-256-Misstrauen nicht betrifft.`) });

  if (n256) {
    const after = asOf >= DEADLINE_MANAGED;
    add({ area: 2, id: 'C2', status: after ? 'Red' : 'Info', finding: {
      evidence: 'Inferred', zones: ecdsa256.map((z) => z.name),
      finding: t(`${nf(n256)} active managed certificates use ECDSAWithSHA256${ecdsa256.length > 1 ? ', ' + list(ecdsa256.map((z) => `${nf(z.edgeCerts.activeEcdsaSha256)} on ${z.name}`)) : ' on ' + ecdsa256[0].name}. This signature points to a P-256 issuing CA.${insightP256 ? ` Security Center reports the insight \`tls_ecdsa_p256\` ${insightP256} times, which fits.` : ''}`,
        `${nf(n256)} aktive verwaltete Zertifikate nutzen ECDSAWithSHA256${ecdsa256.length > 1 ? ', ' + list(ecdsa256.map((z) => `${nf(z.edgeCerts.activeEcdsaSha256)} auf ${z.name}`)) : ' auf ' + ecdsa256[0].name}. Diese Signatur deutet auf eine P-256-CA hin.${insightP256 ? ` Security Center meldet die Erkenntnis \`tls_ecdsa_p256\` ${insightP256}-mal, was dazu passt.` : ''}`),
      why: after
        ? t(`Cloudflare planned to reissue managed certificates on P-384 by ${date(DEADLINE_MANAGED)}, and these still use the old signature. Windows distrusts P-256 CA certificates from ${date(DEADLINE_WINDOWS)}.`, `Cloudflare plante, verwaltete Zertifikate bis zum ${date(DEADLINE_MANAGED)} auf P-384 neu auszustellen, und diese nutzen noch die alte Signatur. Windows misstraut P-256-CA-Zertifikaten ab dem ${date(DEADLINE_WINDOWS)}.`)
        : t(`Windows distrusts P-256 CA certificates from ${date(DEADLINE_WINDOWS)}, and Chrome, Apple and Edge from ${date(DEADLINE_BROWSERS)}. Cloudflare plans to reissue managed certificates on P-384 by ${date(DEADLINE_MANAGED)}.`, `Windows misstraut P-256-CA-Zertifikaten ab dem ${date(DEADLINE_WINDOWS)}, Chrome, Apple und Edge ab dem ${date(DEADLINE_BROWSERS)}. Cloudflare plant, verwaltete Zertifikate bis zum ${date(DEADLINE_MANAGED)} auf P-384 neu auszustellen.`),
      fix: after
        ? t('Open a case with Cloudflare support and name the zones.', 'Eröffnen Sie einen Fall beim Cloudflare-Support und nennen Sie die Zonen.')
        : t(`No action now. After ${date(DEADLINE_MANAGED)}, rerun the assessment and confirm that only ECDSAWithSHA384 and RSA certificates remain.`, `Jetzt nichts zu tun. Wiederholen Sie das Assessment nach dem ${date(DEADLINE_MANAGED)} und prüfen Sie, dass nur noch ECDSAWithSHA384- und RSA-Zertifikate aktiv sind.`),
      confirm: t('A chain test shows the key type of the issuing CA.', 'Ein Kettentest zeigt den Schlüsseltyp der ausstellenden CA.'),
      owner: after ? 'Cloudflare' : 'partner', service: 'PQ readiness assessment', sources: ['S1'],
      action: after
        ? { tier: 'week', text: t('Ask Cloudflare support why the managed certificates still use ECDSAWithSHA256.', 'Fragen Sie den Cloudflare-Support, warum die verwalteten Zertifikate noch ECDSAWithSHA256 nutzen.') }
        : { tier: 'quarter', text: t(`After ${date(DEADLINE_MANAGED)}, rerun the assessment and confirm that the managed certificates use P-384.`, `Wiederholen Sie das Assessment nach dem ${date(DEADLINE_MANAGED)} und prüfen Sie, dass die verwalteten Zertifikate P-384 nutzen.`) } } });
  } else if (certZones.length) add({ area: 2, id: 'C2', status: 'Green', inPlace: isAll(certZones) ? t('The managed edge certificates already use P-384 or RSA chains.', 'Die verwalteten Edge-Zertifikate nutzen bereits P-384- oder RSA-Ketten.') : t(`The managed edge certificates on ${zn(certZones)} already use P-384 or RSA chains.`, `Die verwalteten Edge-Zertifikate auf ${zn(certZones)} nutzen bereits P-384- oder RSA-Ketten.`) });

  if (keylessZones.length) {
    const rsaKeyless = uploaded.filter((c) => c.keyless && /RSA/i.test(c.signature || ''));
    add({ area: 2, id: 'C3', status: rsaKeyless.length ? 'Red' : 'Info', finding: {
      evidence: 'Configured', zones: keylessZones.map((z) => z.name),
      finding: rsaKeyless.length ? t(`${rsaKeyless.length} Keyless SSL ${rsaKeyless.length === 1 ? 'certificate uses' : 'certificates use'} RSA.`, `${rsaKeyless.length} Keyless-SSL-Zertifikate nutzen RSA.`) : t(`${zn(keylessZones)} ${keylessZones.length === 1 ? 'uses' : 'use'} Keyless SSL with ECDSA certificates.`, `${zn(keylessZones)} ${keylessZones.length === 1 ? 'nutzt' : 'nutzen'} Keyless SSL mit ECDSA-Zertifikaten.`),
      why: rsaKeyless.length ? t('Keyless SSL with RSA negotiates at most TLS 1.2, so these hostnames get no post-quantum key agreement.', 'Keyless SSL mit RSA handelt höchstens TLS 1.2 aus, daher bekommen diese Hostnamen keinen Post-Quanten-Schlüsselaustausch.') : t('Keyless SSL with ECDSA supports TLS 1.3. The chain rules of C1 apply.', 'Keyless SSL mit ECDSA unterstützt TLS 1.3. Für die Kette gelten die Regeln aus C1.'),
      fix: rsaKeyless.length ? t('Move the Keyless certificates to ECDSA on a P-384 or other non-P-256 chain.', 'Stellen Sie die Keyless-Zertifikate auf ECDSA mit einer P-384- oder anderen Nicht-P-256-Kette um.') : t('No action needed.', 'Keine Maßnahme nötig.'),
      owner: 'customer', service: 'Edge certificate migration', sources: ['S8'],
      action: rsaKeyless.length ? { tier: 'week', text: t('Move the RSA Keyless SSL certificates to ECDSA.', 'Stellen Sie die RSA-Keyless-SSL-Zertifikate auf ECDSA um.') } : null } });
  }
  const upRead = zones.filter((z) => !unread(z.customCerts) && !unread(z.keyless));
  if (!uploaded.length && !keylessZones.length && upRead.length) checks.push({ area: 2, id: 'C1x', status: 'Info', inPlace: !isAll(upRead) ? t(`${zn(upRead)} ${upRead.length === 1 ? 'has' : 'have'} no uploaded or Keyless certificates.`, `${zn(upRead)} ${upRead.length === 1 ? 'hat' : 'haben'} keine hochgeladenen oder Keyless-Zertifikate.`) : t('The zones have no uploaded or Keyless certificates, so the 2027 browser deadlines require no action there.', 'Die Zonen haben keine hochgeladenen oder Keyless-Zertifikate, daher erfordern die Browser-Fristen 2027 dort keine Maßnahme.') });
  // C4 custom hostnames
  const chZones = zones.filter((z) => ok(z.customHostnames) && z.customHostnames.count > 0);
  const chDenied = zones.filter((z) => isErr(z.customHostnames));
  if (chZones.some((z) => z.customHostnames.customCert > 0)) add({ area: 2, id: 'C4', status: 'Amber', finding: {
    evidence: 'Configured', zones: chZones.map((z) => z.name),
    finding: t(`${sum(chZones.map((z) => z.customHostnames.customCert))} custom hostnames use certificates that the SaaS customers uploaded.`, `${sum(chZones.map((z) => z.customHostnames.customCert))} Custom Hostnames nutzen Zertifikate, die die SaaS-Kunden hochgeladen haben.`),
    why: t('Cloudflare doesn\'t reissue these certificates. A P-256 chain fails in browsers from 2027.', 'Cloudflare stellt diese Zertifikate nicht neu aus. Eine P-256-Kette scheitert ab 2027 in Browsern.'),
    fix: t('Check each uploaded custom hostname certificate as described in C1.', 'Prüfen Sie jedes hochgeladene Custom-Hostname-Zertifikat wie in C1 beschrieben.'),
    owner: 'customer', service: 'Edge certificate migration', sources: ['S1'],
    action: { tier: 'quarter', text: t('Check the certificates that SaaS customers uploaded for their custom hostnames.', 'Prüfen Sie die Zertifikate, die SaaS-Kunden für ihre Custom Hostnames hochgeladen haben.') } } });
  // Older collections don't tell a missing permission from a product that isn't in use. Custom certificates
  // need the same permission, so an answer there means that the product isn't in use.
  const chUnsure = chDenied.filter((z) => z.customHostnames === 'NO_PERMISSION_OR_NOT_ENTITLED' && !unread(z.customCerts));
  if (chUnsure.length) coverage.push(t(`Custom hostnames weren't checked on ${zn(chUnsure)}. Other certificate reads worked, so Cloudflare for SaaS probably isn't in use there.`, `Custom Hostnames wurden auf ${zn(chUnsure)} nicht geprüft. Andere Zertifikatsabfragen waren erfolgreich, daher wird Cloudflare for SaaS dort wahrscheinlich nicht genutzt.`));
  gapIf(2, 'the managed certificates', 'die verwalteten Zertifikate', 'SSL and Certificates Read', (z) => unread(z.edgeCerts) || z.edgeCerts.partial);
  gapIf(2, 'the uploaded certificates', 'die hochgeladenen Zertifikate', 'SSL and Certificates Read', (z) => unread(z.customCerts) || z.customCertsPartial);
  gapIf(2, 'the Keyless SSL certificates', 'die Keyless-SSL-Zertifikate', 'SSL and Certificates Read', (z) => unread(z.keyless));
  gapIf(2, 'the custom hostnames', 'die Custom Hostnames', 'SSL and Certificates Read', (z) => unread(z.customHostnames) && !chUnsure.includes(z));
  addGaps(2, 'C0', 'PQ readiness assessment');
  // C6 client certificates
  const mtls = zones.filter((z) => ok(z.clientMtlsCerts) && z.clientMtlsCerts.count > 0);
  if (mtls.length) {
    // The signature belongs to the issuing CA. Only the certificate itself shows the client's key.
    const keyed = mtls.every((z) => z.clientMtlsCerts.keys);
    const keys = {};
    if (keyed) for (const z of mtls) for (const [k, n] of Object.entries(z.clientMtlsCerts.keys)) keys[k] = (keys[k] || 0) + n;
    const names = Object.keys(keys).filter((k) => k !== 'unknown').sort();
    const shortRsa = names.filter((k) => /^RSA (\d+)$/.test(k) && +k.slice(4) < 3000);
    const total = sum(mtls.map((z) => z.clientMtlsCerts.count));
    add({ area: 2, id: 'C6', status: 'Info', finding: {
      evidence: keyed && !keys.unknown ? 'Configured' : 'Not measured', zones: mtls.map((z) => z.name),
      finding: t(`${zn(mtls)} ${mtls.length === 1 ? 'has' : 'have'} ${nf(total)} active mTLS client ${total === 1 ? 'certificate' : 'certificates'}.`, `${zn(mtls)} ${mtls.length === 1 ? 'hat' : 'haben'} ${nf(total)} ${total === 1 ? 'aktives mTLS-Client-Zertifikat' : 'aktive mTLS-Client-Zertifikate'}.`)
        + (names.length ? t(` The client keys are ${list(names.map((k) => `${k} (${nf(keys[k])})`))}.`, ` Die Client-Schlüssel sind ${list(names.map((k) => `${k} (${nf(keys[k])})`))}.`) : '')
        + (keyed && !keys.unknown ? '' : t(' The data doesn\'t show the key type of every certificate.', ' Die Daten zeigen nicht bei jedem Zertifikat den Schlüsseltyp.')),
      why: shortRsa.length ? t('Client certificates are classical today. BSI TR-02102-1 recommends at least 3000 bits for RSA in new systems.', 'Client-Zertifikate sind heute klassisch. BSI TR-02102-1 empfiehlt für RSA in neuen Systemen mindestens 3000 Bit.')
        : t('Client certificates are classical today. They prove who the client is and don\'t change the key agreement.', 'Client-Zertifikate sind heute klassisch. Sie belegen, wer der Client ist, und ändern den Schlüsselaustausch nicht.'),
      fix: shortRsa.length ? t('At the next rotation, issue the client certificates with ECDSA P-384 from your own CSR.', 'Stellen Sie die Client-Zertifikate bei der nächsten Rotation mit ECDSA P-384 aus einer eigenen CSR aus.')
        : t('Add the client certificates to the crypto inventory. No change is needed now.', 'Nehmen Sie die Client-Zertifikate in das Krypto-Inventar auf. Jetzt ist keine Änderung nötig.'),
      owner: 'customer', service: 'Edge certificate migration', sources: ['S13'],
      action: shortRsa.length ? { tier: 'programme', text: t(`Replace the ${list(shortRsa)} client keys at the next rotation, for example with ECDSA P-384.`, `Ersetzen Sie die Client-Schlüssel mit ${list(shortRsa)} bei der nächsten Rotation, zum Beispiel durch ECDSA P-384.`) } : null } });
  }

  // ===== Area 3. Origin connection =====
  const dnsZones = zones.filter((z) => ok(z.dns));
  const cnt = (z, k) => (ok(z.dns) && z.dns.counts && z.dns.counts[k]) || 0;
  const classTotal = (k) => sum(dnsZones.map((z) => cnt(z, k)));
  const direct = classTotal('direct'), otherZone = classTotal('otherZone'), privateIp = classTotal('privateIp');
  const tunnelRecs = classTotal('tunnel'), originless = classTotal('originless'), product = classTotal('cloudflareProduct');
  const directZones = dnsZones.filter((z) => cnt(z, 'direct') + cnt(z, 'otherZone') > 0);
  // A _domainconnect record is a DNS helper for a DNS provider, not a website origin. Traffic to it proves nothing either way.
  const isDomainConnect = (h) => /^_domainconnect(\.|$)/i.test(hostOf(h));
  const rawOriginHosts = zones.flatMap((z) => (z.analytics && !z.analytics.error) ? [
    ...arr(z.analytics.originNoneHosts), ...arr(z.analytics.originClassicalHosts), ...arr(z.analytics.originDraftHosts),
  ].map(parseHostLine).filter(Boolean).map((h) => ({ ...h, zone: z.name })) : []);
  const originHosts = rawOriginHosts.filter((h) => !isDomainConnect(h.host));
  const pqOriginHosts = uniq(zones.flatMap((z) => arr(z.analytics && z.analytics.originPqHosts))).filter((h) => !isDomainConnect(h));
  const notPqHosts = new Set(originHosts.map((h) => h.zone + ' ' + hostOf(h.host)));
  const pqHosts = zones.flatMap((z) => arr(z.analytics && z.analytics.originPqHosts).map((h) => ({ zone: z.name, host: h }))).filter((h) => !isDomainConnect(h.host) && !notPqHosts.has(h.zone + ' ' + hostOf(h.host)));
  const workerZones = dnsZones.filter((z) => cnt(z, 'originless') > 0 || (typeof z.workerRoutes === 'number' && z.workerRoutes > 0));

  // Origin tests. A test against a proxied hostname reaches the Cloudflare edge, so it says nothing about the origin.
  const record = (x) => { const [name, , content] = x.split(' '); return { name: name.toLowerCase(), content: String(content || '').toLowerCase().replace(/\.$/, '') }; };
  const allTests = latestTests(evidence.originTests.map((o) => parseOriginTest(o.name, o.text)));
  const listedRecords = dnsZones.flatMap((z) => arr(z.dns.directOrigins).map((x) => ({ ...record(x), zone: z.name })));
  // Collections before 2026-12-22 list a CNAME to another proxied record with the name of that record.
  const finalContent = (d) => { let c = d.content; for (let i = 0; i < 8; i++) { const n = listedRecords.find((x) => x.name === c); if (!n || n.content === c) break; c = n.content; } return c; };
  const directRecords = listedRecords.map((d) => ({ ...d, content: finalContent(d) }));
  const otherZoneRecords = dnsZones.flatMap((z) => arr(z.dns.otherZone).map((x) => ({ ...record(x), zone: z.name })));
  const privateRecords = dnsZones.flatMap((z) => arr(z.dns.privateIp).map((x) => ({ ...record(x), zone: z.name })));
  const proxiedNames = [...directRecords, ...otherZoneRecords, ...privateRecords].map((x) => x.name).concat(radar.map((x) => x.host), dnsZones.flatMap((z) => arr(z.dns.cloudflareNames).map((n) => n.toLowerCase())));
  // Without the full list of names, a hostname of the zone may be one that Cloudflare proxies.
  const namesCut = (z) => !Array.isArray(z.dns && z.dns.cloudflareNames) || z.dns.cloudflareNames.length < cnt(z, 'tunnel') + cnt(z, 'originless') + cnt(z, 'cloudflareProduct');
  // The closest record decides, as in DNS. An exact name comes before a wildcard, and a longer wildcard before a shorter one.
  const closest = (h, names) => names.filter((n) => covers(n, h)).sort((a, b) => (b === h) - (a === h) || b.length - a.length)[0];
  // A DNS-only name that ends at Cloudflare, also through other DNS-only names, doesn't reach an origin directly.
  const dnsOnlyMap = new Map(dnsZones.flatMap((z) => arr(z.dns.dnsOnlyWeb).map((x) => x.split(' ')).map((x) => [x[0].toLowerCase(), hostOf(x[2])])));
  const dnsOnlyFor = (h) => { const n = closest(h, [...dnsOnlyMap.keys()]), p = closest(h, proxiedNames); return n && (!p || n === p || closest(h, [n, p]) === n) ? n : undefined; };
  const isProxied = (h) => !dnsOnlyFor(h) && !!closest(h, proxiedNames);
  const endsAtCloudflare = (n) => { let c = dnsOnlyMap.get(n); for (let i = 0; i < 8 && dnsOnlyFor(c); i++) c = dnsOnlyMap.get(dnsOnlyFor(c)); return CF_TARGET.test(c) || isProxied(c); };
  const reachesOrigin = (h) => !!dnsOnlyFor(h) && !endsAtCloudflare(dnsOnlyFor(h));
  const zoneOf = (h) => zones.filter((z) => h === z.name || h.endsWith('.' + z.name)).sort((a, b) => b.name.length - a.name.length)[0];
  const inZones = (h) => !!zoneOf(h);
  const isRecordContent = (o) => directRecords.some((d) => d.content === o.addr);
  const isEdgeTest = (o) => CF_TARGET.test(o.addr) || (!(reachesOrigin(o.addr) && (dnsOnlyFor(o.addr) === o.addr || !namesCut(zoneOf(o.addr)))) && (!!dnsOnlyFor(o.addr) || isProxied(o.addr) || (inZones(o.addr) && (!isRecordContent(o) || namesCut(zoneOf(o.addr))))));
  const edgeTests = allTests.filter(isEdgeTest);
  const tests = allTests.filter((o) => !isEdgeTest(o) && ['PASS', 'FAIL'].includes(o.result));
  const unusableTests = allTests.filter((o) => !['PASS', 'FAIL'].includes(o.result));
  // The statement that the tests cover every target counts only if there are tests and all of them are usable.
  const complete = evidence.originTestsComplete && tests.length > 0 && !edgeTests.length && !unusableTests.length;
  // Cloudflare connects to port 443, unless an Origin Rule or the visitor's port changes it.
  const portMatters = (zone) => !zones.some((z) => z.name === zone && z.rules && z.rules.http_request_origin && typeof z.rules.http_request_origin === 'object' && arr(z.rules.http_request_origin.relevant).length);
  // The closest record decides, so a test or a measured host never counts for a wildcard that another record overrides.
  const wildcardHosts = new Map(zones.flatMap((z) => arr(z.analytics && z.analytics.wildcardHosts).map((x) => { const [h, w] = x.split(' '); return [z.name + ' ' + hostOf(h), w.toLowerCase()]; })));
  const belongsTo = (d, h) => { const n = hostOf(h); return n === d.name || (d.name.startsWith('*.') && covers(d.name, n) && wildcardHosts.get(d.zone + ' ' + n) === d.name); };
  // Without the mapping, a classical host still counts against the wildcard, but no measured host counts for it.
  const mayBelongTo = (d, h) => { const n = hostOf(h); return !isDomainConnect(n) && (belongsTo(d, n) || (d.name.startsWith('*.') && covers(d.name, n) && !wildcardHosts.has(d.zone + ' ' + n) && !directRecords.some((x) => x.name === n))); };
  const testsOf = (d) => tests.filter((o) => o.addr === d.content && covers(d.name, o.sni) && (o.sni === d.name || !directRecords.some((x) => x.name === o.sni)) && (o.port === 443 || !portMatters(d.zone)));
  const otherTests = tests.filter((o) => !directRecords.some((d) => testsOf(d).includes(o)));

  // What is known about each direct origin. "supports" answers whether the origin can do it, which decides pqh.
  const targets = directRecords.map((d) => {
    const own = testsOf(d);
    const seen = originHosts.filter((h) => h.zone === d.zone && ['direct', 'otherZone', 'notInDns'].includes(h.cls) && mayBelongTo(d, h.host));
    const passed = own.some((o) => o.result === 'PASS'), failed = own.some((o) => o.result === 'FAIL');
    const measuredPq = !seen.length && pqHosts.some((h) => h.zone === d.zone && belongsTo(d, h.host));
    const classicalSeen = seen.some((h) => !isDraftGroup(h.group));
    return { ...d, passed, failed, measuredPq, seen: seen.length > 0,
      supports: failed ? 'no' : passed || measuredPq ? 'yes' : classicalSeen ? 'no' : 'unknown',
      verified: failed || passed || measuredPq || seen.length > 0 };
  });
  // The collector lists at most 40 direct records per zone.
  const unlisted = (z) => Math.max(0, cnt(z, 'direct') - arr(z.dns && z.dns.directOrigins).length);
  const untested = targets.filter((d) => !d.verified);
  const untestedCount = untested.length + sum(dnsZones.map(unlisted));

  // Paths that lead to targets the account data doesn't list.
  const lbs = zones.filter((z) => ok(z.loadBalancers) && z.loadBalancers.length);
  const spec = zones.filter((z) => ok(z.spectrum) && z.spectrum.length);
  const originRules = zones.filter((z) => z.rules && ok(z.rules.http_request_origin) && typeof z.rules.http_request_origin === 'object' && arr(z.rules.http_request_origin.relevant).some((x) => x.enabled !== false));
  const chOrigins = zones.filter((z) => ok(z.customHostnames) && z.customHostnames.customOriginServer > 0);
  // A record that leads to another zone or a private address needs its own result, whatever else was tested.
  const sniTest = (d) => otherTests.find((o) => o.sni === d.name);
  const otherZoneOpen = (z) => Math.max(0, cnt(z, 'otherZone') - otherZoneRecords.filter((d) => d.zone === z.name && (sniTest(d) || pqHosts.some((h) => h.zone === z.name && belongsTo(d, h.host)))).length);
  const privateOpen = (z) => Math.max(0, cnt(z, 'privateIp') - privateRecords.filter((d) => d.zone === z.name && sniTest(d)).length);
  const pageOrigins = zones.filter((z) => arr(z.pageRuleOrigins).length);
  const hasOtherPath = (z) => lbs.includes(z) || pageOrigins.includes(z) || spec.includes(z) || originRules.includes(z) || chOrigins.includes(z) || otherZoneOpen(z) > 0 || privateOpen(z) > 0;

  // Worker destinations. The analytics name the hosts that each script called in the last 7 days.
  const W = acct.workers && typeof acct.workers === 'object' ? acct.workers : {};
  const wPairs = (x) => (Array.isArray(x) ? x.map((y) => y.split(' ')) : null);
  const wCalls = wPairs(W.calls), wDomains = wPairs(W.domains);
  // A call to a listed proxied hostname of these zones goes to a record that O3 already covers. A wildcard match isn't enough,
  // because a DNS-only record, a delegated subdomain or a record that isn't listed can answer instead.
  const callsOf = (scripts) => uniq((wCalls || []).filter(([script]) => scripts.includes(script)).map((x) => x[1])).filter((h) => !inZones(h) || !proxiedNames.includes(h)).map((host) => {
    // The Cloudflare edge always offers X25519MLKEM768, so a failed test didn't reach it and counts.
    const own = [...otherTests, ...edgeTests.filter((o) => o.result === 'FAIL')].filter((o) => o.addr === host && o.sni === host && o.port === 443), radarSays = (W.tests || {})[host];
    return { host, state: own.some((o) => o.result === 'FAIL') ? 'fail' : own.length || radarSays === 'pass' ? 'pass' : radarSays === 'fail' ? 'fail' : 'open', unread: !own.length && unread(radarSays) };
  });
  const workerInfo = new Map(workerZones.map((z) => {
    const routed = Array.isArray(z.workerScripts) ? z.workerScripts : z.workerRoutes === 0 ? [] : null;
    const scripts = uniq([...arr(routed), ...(wDomains || []).filter(([zone]) => zone === z.name).map((x) => x[1])]);
    const hosts = callsOf(scripts);
    return [z, { scripts, hosts, silent: scripts.filter((x) => !arr(W.active).includes(x) && !(wCalls || []).some(([y]) => y === x)), 
      unread: !!W.cut || scripts.length >= 50 || !wCalls || !wDomains || !routed || hosts.some((h) => h.unread) }];
  }));
  const workerHosts = (z, state) => (workerInfo.has(z) ? workerInfo.get(z).hosts.filter((h) => h.state === state).map((h) => h.host) : []);
  // The statement that the supplied tests cover every target closes the Workers without traffic. It closes no known host and no failed read.
  const workerOpen = (z) => workerInfo.has(z) && (workerHosts(z, 'open').length > 0 || workerInfo.get(z).unread || (!complete && workerInfo.get(z).silent.length > 0));
  // Scripts without a route or custom domain, for example behind a service binding. Another Worker may call them.
  const linked = uniq([...workerInfo.values()].flatMap((w) => w.scripts));
  const loose = wCalls ? callsOf(uniq(wCalls.map((x) => x[0])).filter((x) => !linked.includes(x))) : [];
  const looseHosts = (state) => loose.filter((h) => h.state === state).map((h) => h.host);
  const workerTargets = (z) => workerOpen(z) || (workerInfo.has(z) && workerInfo.get(z).hosts.length > 0);
  const knownWorkerHosts = uniq([...[...workerInfo.values()].flatMap((w) => w.hosts), ...loose].map((h) => h.host));
  const openPathZones = zones.filter((z) => workerOpen(z) || otherZoneOpen(z) > 0 || privateOpen(z) > 0 || (!complete && hasOtherPath(z)));

  // O1 encryption mode
  const modeOf = (z) => ok(z.settings) ? z.settings.ssl : null;
  const weakModeDirect = directZones.filter((z) => ['off', 'flexible'].includes(modeOf(z)));
  const fullDirect = directZones.filter((z) => modeOf(z) === 'full');
  const fullNoDirect = withSettings.filter((z) => modeOf(z) === 'full' && !directZones.includes(z) && ok(z.dns) && z.dns.proxiedWeb > 0);
  if (weakModeDirect.length) add({ area: 3, id: 'O1', status: 'Red', finding: {
    evidence: 'Configured', zones: weakModeDirect.map((z) => z.name),
    finding: t(`${zn(weakModeDirect)} ${weakModeDirect.length === 1 ? 'uses' : 'use'} the encryption mode ${list(uniq(weakModeDirect.map((z) => z.settings.ssl === 'off' ? 'Off' : 'Flexible')))} with direct origins.`, `${zn(weakModeDirect)} ${weakModeDirect.length === 1 ? 'nutzt' : 'nutzen'} den Verschlüsselungsmodus ${list(uniq(weakModeDirect.map((z) => z.settings.ssl === 'off' ? 'Off' : 'Flexible')))} mit direkten Origins.`),
    why: t('Cloudflare connects to these origins without TLS, so there is no key agreement at all.', 'Cloudflare verbindet sich ohne TLS mit diesen Origins, es gibt also gar keinen Schlüsselaustausch.'),
    fix: t('Give each origin a valid certificate, then switch to Full (strict) under SSL/TLS, Overview.', 'Geben Sie jedem Origin ein gültiges Zertifikat und wechseln Sie dann unter SSL/TLS, Übersicht zu Full (strict).'),
    owner: 'customer', service: 'Origin PQ upgrade', sources: ['S17'],
    action: { tier: 'week', text: t(`Move ${zn(weakModeDirect)} to Full (strict).`, `Stellen Sie ${zn(weakModeDirect)} auf Full (strict) um.`) } } });
  if (fullDirect.length) add({ area: 3, id: weakModeDirect.length ? 'O1b' : 'O1', status: 'Amber', finding: {
    evidence: 'Configured', zones: fullDirect.map((z) => z.name),
    finding: t(`${zn(fullDirect)} ${fullDirect.length === 1 ? 'uses' : 'use'} the encryption mode Full with direct origins.`, `${zn(fullDirect)} ${fullDirect.length === 1 ? 'nutzt' : 'nutzen'} den Verschlüsselungsmodus Full mit direkten Origins.`),
    why: t('Full doesn\'t check the origin certificate. Post-quantum key agreement then protects recorded traffic, but not against someone who impersonates the origin.', 'Full prüft das Origin-Zertifikat nicht. Post-Quanten-Schlüsselaustausch schützt dann aufgezeichneten Verkehr, aber nicht vor jemandem, der sich als Origin ausgibt.'),
    fix: t('Switch to Full (strict) under SSL/TLS, Overview once each origin has a valid certificate.', 'Wechseln Sie unter SSL/TLS, Übersicht zu Full (strict), sobald jeder Origin ein gültiges Zertifikat hat.'),
    owner: 'customer', service: 'Origin PQ upgrade', sources: ['S17'],
    action: { tier: 'quarter', text: t(`Move ${zn(fullDirect)} to Full (strict).`, `Stellen Sie ${zn(fullDirect)} auf Full (strict) um.`) } } });
  if (!weakModeDirect.length && !fullDirect.length && fullNoDirect.length) add({ area: 3, id: 'O1', status: 'Info', finding: {
    evidence: 'Configured', zones: fullNoDirect.map((z) => z.name),
    finding: t(`${zn(fullNoDirect)} ${fullNoDirect.length === 1 ? 'uses' : 'use'} the encryption mode Full instead of Full (strict). ${fullNoDirect.length === 1 ? 'The zone has no' : fullNoDirect.length === 2 ? 'Neither zone has a' : 'None of them has a'} direct origin.`, `${zn(fullNoDirect)} ${fullNoDirect.length === 1 ? 'nutzt' : 'nutzen'} den Verschlüsselungsmodus Full statt Full (strict). ${fullNoDirect.length === 1 ? 'Die Zone hat keinen' : 'Keine der Zonen hat einen'} direkten Origin.`),
    why: t('Full doesn\'t check the origin certificate. This has no effect today, but a new external origin would inherit the mode.', 'Full prüft das Origin-Zertifikat nicht. Heute hat das keine Wirkung, aber ein neuer externer Origin würde den Modus übernehmen.'),
    fix: t('Switch to Full (strict) before you add an external origin.', 'Wechseln Sie zu Full (strict), bevor Sie einen externen Origin hinzufügen.'),
    owner: 'customer', service: 'Origin PQ upgrade', sources: ['S17'],
    action: { tier: 'quarter', text: t(`Switch ${zn(fullNoDirect)} to Full (strict).`, `Stellen Sie ${zn(fullNoDirect)} auf Full (strict) um.`) } } });
  // Page Rules and Configuration Rules can override the mode for single hostnames.
  const overrides = zones.flatMap((z) => {
    const names = [...arr(z.dns && z.dns.directOrigins), ...arr(z.dns && z.dns.otherZone)].map((x) => record(x).name);
    const glob = (g) => new RegExp('^' + g.toLowerCase().replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$');
    // A wildcard record and a pattern overlap if either one covers the other.
    const hits = (patterns) => (patterns ? names.filter((n) => patterns.some((g) => glob(g).test(n.replace(/^\*/, 'x')) || (n.startsWith('*.') && g.toLowerCase().endsWith(n.slice(1))))) : names);
    const pages = arr(z.pageRuleTlsOverrides).map((x) => ({ mode: (/\bssl="(\w+)"/.exec(x) || [])[1], label: x.split(' ')[0], hosts: hits([x.split(' ')[0].replace(/^[a-z*]+:\/\//i, '').split('/')[0].replace(/:\d+$/, '')]) }));
    // Only expressions that name exact hostnames narrow a rule. Every other expression may reach all hostnames.
    const hostsIn = (x) => {
      const text = String(x.expr || ''), quoted = [];
      if (x.exprCut || text.length >= 160) return null;
      const e = text.replace(/"((?:[^"\\]|\\.)*)"/g, (_, q) => { quoted.push(q); return 'Q'; });
      const term = String.raw`[()\s]*http\.host\s*(?:eq\s|==|in\s*\{)[\sQ]+\}?[()\s]*`;
      const only = new RegExp(`^${term}(?:(?:\\bor\\b|\\|\\|)${term})*$`).test(e);
      const first = new RegExp(`^${term}(?:\\band\\b|&&)`).test(e) && !/\bor\b|\bxor\b|\bnot\b|\|\||\^\^|!/.test(e);
      return only ? quoted : first ? quoted.slice(0, (new RegExp(`^${term}`).exec(e)[0].match(/Q/g) || []).length) : null;
    };
    const cfg = z.rules && z.rules.http_config_settings;
    const configs = arr(cfg && typeof cfg === 'object' && cfg.relevant).filter((x) => x.enabled !== false).map((x) => ({ mode: x.ssl || (/"ssl":"(\w+)"/.exec(x.params || '') || [])[1], label: x.desc || 'Configuration Rule', hosts: hits(hostsIn(x)) }));
    return [...pages, ...configs].filter((x) => x.mode && x.hosts.length).map((x) => ({ ...x, zone: z.name }));
  });
  const weakOver = overrides.filter((x) => ['off', 'flexible'].includes(x.mode));
  const fullOver = overrides.filter((x) => x.mode === 'full' && !fullDirect.some((z) => z.name === x.zone) && !weakModeDirect.some((z) => z.name === x.zone));
  const overText = (xs) => some(xs.map((x) => t(`\`${x.label}\` on ${x.zone} sets ${x.mode === 'off' ? 'Off' : x.mode === 'full' ? 'Full' : 'Flexible'} for ${some(x.hosts, 3)}`, `\`${x.label}\` auf ${x.zone} setzt ${x.mode === 'off' ? 'Off' : x.mode === 'full' ? 'Full' : 'Flexible'} für ${some(x.hosts, 3)}`)), 4);
  if (weakOver.length) add({ area: 3, id: 'O1r', status: 'Amber', finding: {
    evidence: 'Configured', zones: uniq(weakOver.map((x) => x.zone)),
    finding: t(`Rules override the encryption mode of the zone. The rule ${overText(weakOver)}.`, `Regeln überschreiben den Verschlüsselungsmodus der Zone. Die Regel ${overText(weakOver)}.`),
    why: t('With this setting, Cloudflare connects to these origins without TLS. Then there is no key agreement at all.', 'Mit dieser Einstellung verbindet sich Cloudflare ohne TLS mit diesen Origins. Dann gibt es gar keinen Schlüsselaustausch.'),
    fix: t('Give each origin a valid certificate, then remove the override or set it to Full (strict).', 'Geben Sie jedem Origin ein gültiges Zertifikat und entfernen Sie dann die Regel oder setzen Sie sie auf Full (strict).'),
    owner: 'customer', service: 'Origin PQ upgrade', sources: ['S17'],
    action: { tier: 'week', text: t(`Remove the rules that turn off TLS to the origins of ${list(uniq(weakOver.map((x) => x.zone)))}.`, `Entfernen Sie die Regeln, die TLS zu den Origins von ${list(uniq(weakOver.map((x) => x.zone)))} ausschalten.`) } } });
  if (fullOver.length) add({ area: 3, id: 'O1p', status: 'Amber', finding: {
    evidence: 'Configured', zones: uniq(fullOver.map((x) => x.zone)),
    finding: t(`Rules override the encryption mode of the zone. The rule ${overText(fullOver)}.`, `Regeln überschreiben den Verschlüsselungsmodus der Zone. Die Regel ${overText(fullOver)}.`),
    why: t('Full doesn\'t check the origin certificate, so someone could impersonate these origins.', 'Full prüft das Origin-Zertifikat nicht, daher könnte sich jemand als einer dieser Origins ausgeben.'),
    fix: t('Remove the override or set it to Full (strict) once each origin has a valid certificate.', 'Entfernen Sie die Regel oder setzen Sie sie auf Full (strict), sobald jeder Origin ein gültiges Zertifikat hat.'),
    owner: 'customer', service: 'Origin PQ upgrade', sources: ['S17'],
    action: { tier: 'quarter', text: t(`Set the encryption mode rules on ${list(uniq(fullOver.map((x) => x.zone)))} to Full (strict).`, `Setzen Sie die Regeln zum Verschlüsselungsmodus auf ${list(uniq(fullOver.map((x) => x.zone)))} auf Full (strict).`) } } });
  if (directZones.length && directZones.every((z) => ['strict', 'origin_pull'].includes(modeOf(z))) && !weakOver.length && !fullOver.length) add({ area: 3, id: 'O1x', status: 'Green' });

  // O2 Automatic key exchange
  const kexZones = zones.filter((z) => typeof z.autoOriginKex === 'boolean' && ok(z.dns) && z.dns.proxiedWeb > 0);
  const kexOffEnt = kexZones.filter((z) => z.autoOriginKex === false && isEnterprise(z.plan));
  const kexOffOther = kexZones.filter((z) => z.autoOriginKex === false && !isEnterprise(z.plan));
  const measuredPqZone = (z) => pqHosts.some((h) => h.zone === z.name) || parseGroups(z.analytics && z.analytics.originGroups).some((g) => isPQ(g.g));
  const requiresPq = (z) => Array.isArray(z.originComplianceModes) && z.originComplianceModes.includes('pqh');
  if (kexOffEnt.length) {
    const latent = !kexOffEnt.some((z) => cnt(z, 'direct') + cnt(z, 'otherZone') > 0 || workerTargets(z));
    add({ area: 3, id: 'O2', status: 'Amber', open: kexOffEnt.some((z) => (cnt(z, 'direct') + cnt(z, 'otherZone') > 0 || workerTargets(z)) && !measuredPqZone(z) && !requiresPq(z)), finding: {
      evidence: 'Configured', zones: kexOffEnt.map((z) => z.name),
      finding: t(`Automatic key exchange is off on ${zn(kexOffEnt)}. ${kexOffEnt.length === 1 ? 'It is an Enterprise zone.' : kexOffEnt.length === 2 ? 'Both are Enterprise zones.' : `All ${word(kexOffEnt.length)} are Enterprise zones.`}`, `Automatic Key Exchange ist auf ${zn(kexOffEnt)} ausgeschaltet. ${kexOffEnt.length === 1 ? 'Es ist eine Enterprise-Zone.' : `Alle sind Enterprise-Zonen.`}`),
      why: t(`With the setting off, Cloudflare doesn't scan the origins for post-quantum support. On Enterprise zones without a saved preference, Cloudflare then offers only classical key agreement to origins. Worker \`fetch()\` calls follow the same setting.${latent ? ' These zones have no direct origin today, so the gap shows only when one is added.' : ''}`, `Mit ausgeschalteter Einstellung prüft Cloudflare die Origins nicht auf Post-Quanten-Unterstützung. Auf Enterprise-Zonen ohne gespeicherte Präferenz bietet Cloudflare Origins dann nur klassischen Schlüsselaustausch an. Worker-\`fetch()\`-Aufrufe folgen derselben Einstellung.${latent ? ' Diese Zonen haben heute keinen direkten Origin, die Lücke zeigt sich erst, wenn einer dazukommt.' : ''}`),
      fix: t('Turn on Automatic key exchange in each zone under SSL/TLS, Overview, Configure. Cloudflare first tries a new preference on 1% of traffic and rolls it back if errors appear.', 'Schalten Sie Automatic Key Exchange in jeder Zone unter SSL/TLS, Übersicht, Konfigurieren ein. Cloudflare testet eine neue Präferenz zuerst mit 1 % des Verkehrs und nimmt sie bei Fehlern zurück.'),
      owner: 'customer', service: 'Origin PQ upgrade', sources: ['S3'],
      action: { tier: 'week', lead: t('Turning it on is the first step.', 'Das Einschalten ist der erste Schritt.'), text: t(`Turn on Automatic key exchange on ${zn(kexOffEnt)}.`, `Schalten Sie Automatic Key Exchange auf ${zn(kexOffEnt)} ein.`) } } });
  }
  if (kexOffOther.length) add({ area: 3, id: kexOffEnt.length ? 'O2b' : 'O2', status: 'Info', finding: {
    evidence: 'Configured', zones: kexOffOther.map((z) => z.name),
    finding: t(`Automatic key exchange is off on ${zn(kexOffOther)}, which ${kexOffOther.length === 1 ? 'is not an Enterprise zone' : 'are not Enterprise zones'}.`, `Automatic Key Exchange ist auf ${zn(kexOffOther)} ausgeschaltet, ${kexOffOther.length === 1 ? 'die keine Enterprise-Zone ist' : 'die keine Enterprise-Zonen sind'}.`),
    why: t('On Free, Pro and Business zones, Cloudflare already offers origins X25519MLKEM768 after an X25519 key share. With the scan, Cloudflare starts with the post-quantum key share where the origin supports it.', 'Auf Free-, Pro- und Business-Zonen bietet Cloudflare Origins bereits X25519MLKEM768 an, nach einem X25519-Schlüsselanteil. Mit dem Scan beginnt Cloudflare dort, wo der Origin es unterstützt, direkt mit dem Post-Quanten-Schlüsselanteil.'),
    fix: t('Turn on Automatic key exchange under SSL/TLS, Overview, Configure.', 'Schalten Sie Automatic Key Exchange unter SSL/TLS, Übersicht, Konfigurieren ein.'),
    owner: 'customer', service: 'Origin PQ upgrade', sources: ['S3'],
    action: { tier: 'quarter', text: t(`Turn on Automatic key exchange on ${zn(kexOffOther)}.`, `Schalten Sie Automatic Key Exchange auf ${zn(kexOffOther)} ein.`) } } });
  // The switch alone proves nothing. The scan skips Tunnel, Workers and private addresses, and an Enterprise zone
  // without a saved preference offers only classical groups to origins. The API doesn't show whether a preference exists.
  // Other plans always offer X25519MLKEM768, so there only targets without a result leave the check open.
  const offerKnown = (z) => !isEnterprise(z.plan) && !unlisted(z) && !openPathZones.includes(z) && targets.filter((d) => d.zone === z.name).every((d) => d.verified);
  const kexOn = zones.filter((z) => z.autoOriginKex === true && ok(z.dns));
  const hasDirect = (z) => cnt(z, 'direct') + cnt(z, 'otherZone') > 0;
  const kexTargets = kexOn.filter((z) => hasDirect(z) || workerTargets(z));
  const kexProven = kexTargets.filter((z) => requiresPq(z) || measuredPqZone(z) || offerKnown(z));
  const kexOpen = kexTargets.filter((z) => !kexProven.includes(z));
  const kexIdle = kexOn.filter((z) => !kexTargets.includes(z));
  if (kexOpen.length) {
    const noScan = kexOpen.filter((z) => !cnt(z, 'direct')), ent = kexOpen.filter((z) => isEnterprise(z.plan));
    add({ area: 3, id: kexOffEnt.length || kexOffOther.length ? 'O2u' : 'O2', status: 'Unverified', finding: {
      evidence: 'Not measured', zones: kexOpen.map((z) => z.name),
      finding: t(`Automatic key exchange is on for ${zn(kexOpen)}, but no measured connection to an origin there used X25519MLKEM768.`, `Automatic Key Exchange ist für ${zn(kexOpen)} eingeschaltet, aber keine gemessene Verbindung zu einem Origin nutzte dort X25519MLKEM768.`)
        + (noScan.length ? t(` ${zn(noScan)} ${noScan.length === 1 ? 'has' : 'have'} no public origin that the scan can test.`, ` ${zn(noScan)} ${noScan.length === 1 ? 'hat' : 'haben'} keinen öffentlichen Origin, den der Scan testen kann.`) : ''),
      why: t('The setting alone proves nothing. The scan skips Tunnel, Workers and private addresses, and the API doesn\'t show its result.', 'Die Einstellung allein belegt nichts. Der Scan lässt Tunnel, Workers und private Adressen aus, und die API zeigt sein Ergebnis nicht.')
        + (ent.length ? t(' Until Cloudflare saves a preference, an Enterprise zone offers only classical groups to origins, also for Worker `fetch()` calls.', ' Bis Cloudflare eine Präferenz speichert, bietet eine Enterprise-Zone Origins nur klassische Gruppen an, auch bei Worker-`fetch()`-Aufrufen.') : ''),
      fix: t('Keep the setting on where the zone has public origins. The first scan can take several weeks. Where the scan can\'t reach a target, test every target and then select the compliance requirement Post-quantum hybrid.', 'Lassen Sie die Einstellung dort an, wo die Zone öffentliche Origins hat. Der erste Scan kann mehrere Wochen dauern. Wo der Scan kein Ziel erreicht, testen Sie jedes Ziel und wählen Sie danach die Compliance-Anforderung Post-quantum hybrid.'),
      confirm: t('A request to an origin that shows `X25519MLKEM768` in `OriginTLSKeyExchangeGroup` confirms it.', 'Eine Anfrage an einen Origin, die in `OriginTLSKeyExchangeGroup` den Wert `X25519MLKEM768` zeigt, bestätigt es.'),
      owner: 'customer', service: 'Origin PQ upgrade', sources: ['S3', 'S10'],
      action: { tier: 'quarter', text: t(`Confirm that Cloudflare uses X25519MLKEM768 to the origins of ${zn(kexOpen)}.`, `Prüfen Sie, dass Cloudflare zu den Origins von ${zn(kexOpen)} X25519MLKEM768 nutzt.`) } } });
  }
  const kexShown = kexProven.filter(measuredPqZone), kexOther = kexProven.filter((z) => !kexShown.includes(z));
  if (kexProven.length || kexIdle.length) add({ area: 3, id: 'O2x', status: kexShown.length ? 'Green' : 'Info', inPlace: [
    kexShown.length ? t(`Automatic key exchange is on for ${zn(kexShown)}, and measured origin connections there used X25519MLKEM768.`, `Automatic Key Exchange ist für ${zn(kexShown)} eingeschaltet, und gemessene Origin-Verbindungen nutzten dort X25519MLKEM768.`) : '',
    kexOther.length ? t(`Cloudflare offers X25519MLKEM768 to the origins of ${zn(kexOther)}. Whether each origin supports it is a separate check.`, `Cloudflare bietet den Origins von ${zn(kexOther)} X25519MLKEM768 an. Ob jeder Origin es unterstützt, ist eine eigene Prüfung.`) : '',
    kexIdle.length ? t(`Automatic key exchange is on for ${zn(kexIdle)}, where the scan has no public origin to test.`, `Automatic Key Exchange ist für ${zn(kexIdle)} eingeschaltet, dort hat der Scan keinen öffentlichen Origin zum Testen.`) : '',
  ].filter(Boolean).join(' ') });

  // O3 measured origin groups
  const bad = (h) => ['direct', 'otherZone'].includes(h.cls);
  const noneDirect = originHosts.filter((h) => h.group === 'NONE' && bad(h));
  // A named group proves a TLS connection to an origin, whatever the DNS record says. The zone totals also show groups
  // of hosts that the cut host list doesn't name.
  const isNamed = (g) => !['NONE', 'UNK', '(empty)', ''].includes(g) && !isPQ(g);
  // `weak` marks a small remainder that sampled counts alone could explain. It keeps O4 Amber instead of Red.
  const unlistedHost = (z, g, n, weak = false) => ({ zone: z.name, host: `${z.name} (${t('host not listed', 'Host nicht gelistet')})`, group: g, n, cls: 'unlisted', weak });
  const measuredZones = zones.filter((z) => z.analytics && !z.analytics.error);
  // The zone totals show more requests for a group than the listed hosts explain. A host that was cut from the list,
  // or that a passed test cleared, still counts then.
  const unlistedGroups = measuredZones.flatMap((z) => {
    const totals = new Map();
    for (const x of parseGroups(z.analytics.originGroups)) if (isNamed(x.g)) totals.set(x.g, (totals.get(x.g) || 0) + x.n);
    const dc = (g) => sum(rawOriginHosts.filter((h) => h.zone === z.name && h.group === g && isDomainConnect(h.host)).map((h) => h.n));
    return [...totals].flatMap(([g, all]) => {
      const n = all - dc(g);
      if (n <= 0) return [];
      const listed = originHosts.filter((h) => h.zone === z.name && h.group === g);
      if (listed.length) {
        // Sampled counts differ slightly between queries. Only a cut list leaves hosts out that the totals can show.
        const cutList = z.analytics.originGroupCut === true || (z.analytics.originGroupCut === undefined && z.analytics.originHostsCut === true);
        if (!cutList) return [];
        const rest = n - sum(listed.map((h) => h.n));
        return rest > 0 ? [unlistedHost(z, g, rest, rest <= Math.max(1, n * 0.05))] : [];
      }
      return [unlistedHost(z, g, n)];
    });
  });
  const withGroup = [...originHosts.filter((h) => isNamed(h.group)), ...unlistedGroups];
  const classicalHosts = withGroup.filter((h) => !isDraftGroup(h.group));
  const draftHosts = withGroup.filter((h) => isDraftGroup(h.group));
  // Hosts without TLS beyond the query limit matter only where a direct origin or another path could be among them.
  // On a tunnel-only zone every request without TLS is expected to show NONE.
  const unlistedNone = measuredZones.filter((z) => z.analytics.originNoneOpen === true && (cnt(z, 'direct') + cnt(z, 'otherZone') > 0 || !ok(z.dns) || hasOtherPath(z))).map((z) => unlistedHost(z, 'NONE', 0));
  const noneUnknown = [...originHosts.filter((h) => h.group === 'NONE' && h.cls === 'notInDns'), ...unlistedNone];
  const noneExpected = originHosts.filter((h) => h.group === 'NONE' && ['tunnel', 'cloudflareProduct', 'originless', 'privateIp'].includes(h.cls));
  const noneTotal = sum(zones.flatMap((z) => parseGroups(z.analytics && z.analytics.originGroups).filter((g) => g.g === 'NONE').map((g) => g.n)));
  if (noneDirect.length) add({ area: 3, id: 'O3', status: 'Red', finding: {
    evidence: 'Measured', zones: uniq(noneDirect.map((h) => h.zone)),
    finding: t(`Requests to ${list(noneDirect.slice(0, 6).map((h) => h.host))} reached the origin with the key exchange group \`NONE\`.`, `Anfragen an ${list(noneDirect.slice(0, 6).map((h) => h.host))} erreichten den Origin mit der Gruppe \`NONE\`.`),
    why: t('`NONE` on a direct origin means plain HTTP or static RSA. That connection has no forward secrecy and no post-quantum protection.', '`NONE` bei einem direkten Origin bedeutet HTTP ohne TLS oder statisches RSA. Diese Verbindung hat weder Forward Secrecy noch Post-Quanten-Schutz.'),
    fix: t('Serve these origins over TLS 1.3 with a current TLS stack, or put them behind Cloudflare Tunnel. Then run the origin test.', 'Stellen Sie diese Origins auf TLS 1.3 mit einem aktuellen TLS-Stack um oder legen Sie sie hinter Cloudflare Tunnel. Führen Sie danach den Origin-Test aus.'),
    owner: 'customer', service: 'Origin PQ upgrade', sources: ['S10', 'S21'],
    action: { tier: 'week', text: t(`Move ${list(noneDirect.slice(0, 4).map((h) => h.host))} to TLS 1.3 or behind Tunnel.`, `Stellen Sie ${list(noneDirect.slice(0, 4).map((h) => h.host))} auf TLS 1.3 um oder legen Sie sie hinter Tunnel.`) } } });
  if (classicalHosts.length || noneUnknown.length) {
    const hs = [...classicalHosts, ...noneUnknown];
    add({ area: 3, id: noneDirect.length ? 'O3b' : 'O3', status: 'Amber', ...(unlistedNone.length ? { open: true, worst: 'Red' } : {}), finding: {
      evidence: 'Measured', zones: uniq(hs.map((h) => h.zone)),
      finding: t(`${list(hs.slice(0, 6).map((h) => `${h.host} (${h.group})`))} reached the origin with classical or unknown key agreement.`, `${list(hs.slice(0, 6).map((h) => `${h.host} (${h.group})`))} erreichten den Origin mit klassischem oder unbekanntem Schlüsselaustausch.`),
      why: t('The origin or a device in front of it doesn\'t negotiate X25519MLKEM768, or Automatic key exchange is off.', 'Der Origin oder ein Gerät davor handelt X25519MLKEM768 nicht aus, oder Automatic Key Exchange ist aus.'),
      fix: t('Upgrade the origin TLS stack, for example to OpenSSL 3.5 or later, Go 1.24 or later, or NGINX built with OpenSSL 3.5. Confirm with the origin test.', 'Aktualisieren Sie den TLS-Stack des Origins, etwa auf OpenSSL 3.5 oder neuer, Go 1.24 oder neuer oder NGINX mit OpenSSL 3.5. Bestätigen Sie es mit dem Origin-Test.'),
      owner: 'customer', service: 'Origin PQ upgrade', sources: ['S3', 'S10', 'S21'],
      action: { tier: 'quarter', text: t(`Upgrade the TLS stack of ${list(hs.slice(0, 4).map((h) => h.host))} and run the origin test.`, `Aktualisieren Sie den TLS-Stack von ${list(hs.slice(0, 4).map((h) => h.host))} und führen Sie den Origin-Test aus.`) } } });
  }
  // A passed origin test clears a host that was measured without the standard group.
  const cleared = (h) => tests.some((o) => o.result === 'PASS' && covers(h.host, o.sni) && (o.port === 443 || !portMatters(h.zone)));
  if (draftHosts.length) add({ area: 3, id: 'O3d', status: 'Amber', open: draftHosts.some((h) => !cleared(h)), finding: {
    evidence: 'Measured', zones: uniq(draftHosts.map((h) => h.zone)),
    finding: t(`${some(uniq(draftHosts.map((h) => h.host)))} reached the origin with X25519Kyber768Draft00, the draft version of the post-quantum group.`, `${some(uniq(draftHosts.map((h) => h.host)))} erreichten den Origin mit X25519Kyber768Draft00, der Entwurfsversion der Post-Quanten-Gruppe.`),
    why: t('The standard group is X25519MLKEM768. Software that supports only the draft is old, and vendors remove the draft.', 'Die Standardgruppe ist X25519MLKEM768. Software, die nur den Entwurf unterstützt, ist alt, und Hersteller entfernen den Entwurf.'),
    fix: t('Upgrade the origin TLS stack to a version that supports X25519MLKEM768, then run the origin test.', 'Aktualisieren Sie den TLS-Stack des Origins auf eine Version mit X25519MLKEM768 und führen Sie danach den Origin-Test aus.'),
    owner: 'customer', service: 'Origin PQ upgrade', sources: ['S3', 'S21'],
    action: { tier: 'quarter', text: t(`Upgrade ${some(uniq(draftHosts.map((h) => h.host)), 4)} from the draft group to X25519MLKEM768.`, `Stellen Sie ${some(uniq(draftHosts.map((h) => h.host)), 4)} von der Entwurfsgruppe auf X25519MLKEM768 um.`) } } });
  if (untestedCount) add({ area: 3, id: 'O3u', status: 'Unverified', finding: {
    evidence: 'Not measured', zones: uniq([...untested.map((d) => d.zone), ...dnsZones.filter(unlisted).map((z) => z.name)]),
    finding: t(`${nf(untestedCount)} of ${nf(direct)} direct origins ${untestedCount === 1 ? 'has' : 'have'} no measured key exchange group and no origin test${untested.length ? `, namely ${some(uniq(untested.map((d) => d.name)))}` : ''}.`, `Für ${nf(untestedCount)} von ${nf(direct)} direkten Origins gibt es weder eine gemessene Gruppe noch einen Origin-Test${untested.length ? `, und zwar für ${some(uniq(untested.map((d) => d.name)))}` : ''}.`),
    why: t('The analytics show `UNK` when the group is unknown or Cloudflare didn\'t connect to the origin, for example for a cached answer. That proves nothing about the origin.', 'Die Analysedaten zeigen `UNK`, wenn die Gruppe unbekannt ist oder Cloudflare den Origin nicht kontaktiert hat, etwa bei einer Antwort aus dem Cache. Das belegt nichts über den Origin.'),
    fix: t('Run `scripts/origin-test.sh <record content> <hostname>` for each origin and add the output to the next assessment.', 'Führen Sie `scripts/origin-test.sh <Inhalt des DNS-Eintrags> <Hostname>` für jeden Origin aus und geben Sie die Ausgabe beim nächsten Assessment an.'),
    owner: 'customer', service: 'Origin PQ upgrade', sources: ['S4', 'S10'],
    action: { tier: 'week', lead: t('Running the origin test is the first step.', 'Der erste Schritt ist der Origin-Test.'), text: t(`Run the origin test against the ${nf(untestedCount)} direct ${untestedCount === 1 ? 'origin' : 'origins'} without evidence.`, untestedCount === 1 ? 'Führen Sie den Origin-Test gegen den direkten Origin ohne Beleg aus.' : `Führen Sie den Origin-Test gegen die ${nf(untestedCount)} direkten Origins ohne Beleg aus.`) } } });
  if (!noneDirect.length && !classicalHosts.length && !draftHosts.length && !noneUnknown.length && noneExpected.length) add({ area: 3, id: 'O3', status: 'Info', finding: {
    evidence: 'Measured', zones: uniq(noneExpected.map((h) => h.zone)),
    finding: t(`${nf(noneTotal)} origin requests show the key exchange group \`NONE\`. All of them went to Tunnel, Worker or Cloudflare product hostnames. The other origin requests show \`UNK\`${pqOriginHosts.length ? ' or X25519MLKEM768' : ''}.`, `${nf(noneTotal)} Origin-Anfragen zeigen die Gruppe \`NONE\`. Alle gingen an Tunnel-, Worker- oder Cloudflare-Produkt-Hostnamen. Die übrigen Origin-Anfragen zeigen \`UNK\`${pqOriginHosts.length ? ' oder X25519MLKEM768' : ''}.`),
    why: t('`NONE` means static RSA or no TLS. Requests to these hostnames don\'t open a TLS connection from the zone to an origin, so `NONE` is expected. No direct origin is affected.', '`NONE` bedeutet statisches RSA oder kein TLS. Anfragen an diese Hostnamen öffnen keine TLS-Verbindung von der Zone zu einem Origin, `NONE` ist also zu erwarten. Kein direkter Origin ist betroffen.'),
    fix: t('No action needed.', 'Keine Maßnahme nötig.'),
    owner: 'none', service: 'None', sources: ['S10'] } });
  if (pqOriginHosts.length && !noneDirect.length && !classicalHosts.length && !draftHosts.length) add({ area: 3, id: 'O3x', status: 'Green', inPlace: t(`${list(pqOriginHosts.slice(0, 5))} reached ${pqOriginHosts.length === 1 ? 'its origin' : 'their origins'} with X25519MLKEM768.`, `${list(pqOriginHosts.slice(0, 5))} erreichten ${pqOriginHosts.length === 1 ? 'den Origin' : 'die Origins'} mit X25519MLKEM768.`) });

  // O4 compliance mode
  const pqh = zones.filter(requiresPq);
  const cmplRead = zones.filter((z) => Array.isArray(z.originComplianceModes));
  if (pqh.length) {
    // With pqh, a target without a hybrid group on TLS 1.3 fails. Red needs a target that is known to lack it.
    const failing = (z) => uniq([
      ...targets.filter((d) => d.zone === z.name && d.supports === 'no').map((d) => d.name),
...[...noneDirect, ...classicalHosts].filter((h) => !h.weak && h.zone === z.name && !cleared(h)).map((h) => hostOf(h.host)),
      ...workerHosts(z, 'fail'),
      // A failed test with an SNI of the account belongs to that zone. Any other one can belong to each zone with unlisted targets.
      ...otherTests.filter((o) => o.result === 'FAIL' && !knownWorkerHosts.includes(o.addr) && (zoneOf(o.sni) ? zoneOf(o.sni) === z : hasOtherPath(z) || workerInfo.has(z))).map((o) => o.addr),
    ]);
    const failZones = pqh.filter((z) => failing(z).length);
    const openZones = pqh.filter((z) => !failZones.includes(z) && (targets.some((d) => d.zone === z.name && d.supports === 'unknown') || (ok(z.dns) && unlisted(z) > 0) || openPathZones.includes(z) || (workerInfo.has(z) && workerInfo.get(z).scripts.length > 0 && loose.some((h) => h.state !== 'pass')) || [...draftHosts, ...noneUnknown].some((h) => h.zone === z.name && !cleared(h)) || [...classicalHosts, ...draftHosts].some((h) => h.weak && h.zone === z.name)));
    const clearZones = pqh.filter((z) => !failZones.includes(z) && !openZones.includes(z));
    if (failZones.length) add({ area: 3, id: 'O4', status: 'Red', finding: {
      evidence: 'Measured', zones: failZones.map((z) => z.name),
      finding: t(`${zn(failZones)} ${failZones.length === 1 ? 'requires' : 'require'} post-quantum key agreement to origins (compliance mode \`pqh\`), but ${some(uniq(failZones.flatMap(failing)))} ${uniq(failZones.flatMap(failing)).length === 1 ? 'doesn\'t' : 'don\'t'} support it.`, `${zn(failZones)} ${failZones.length === 1 ? 'verlangt' : 'verlangen'} Post-Quanten-Schlüsselaustausch zu Origins (Compliance-Modus \`pqh\`), aber ${some(uniq(failZones.flatMap(failing)))} ${uniq(failZones.flatMap(failing)).length === 1 ? 'unterstützt' : 'unterstützen'} ihn nicht.`),
      why: t('Cloudflare then offers only hybrid groups on TLS 1.3. A target without one can fail with error 525.', 'Cloudflare bietet dann auf TLS 1.3 nur hybride Gruppen an. Ein Ziel ohne solche Gruppe kann mit Fehler 525 scheitern.'),
      fix: t('Upgrade these targets, or clear `pqh` until they pass the origin test.', 'Aktualisieren Sie diese Ziele oder nehmen Sie `pqh` zurück, bis sie den Origin-Test bestehen.'),
      owner: 'customer', service: 'Origin PQ upgrade', sources: ['S3', 'S4'],
      action: { tier: 'week', text: t(`Upgrade ${some(uniq(failZones.flatMap(failing)), 4)}, or clear \`pqh\` on ${zn(failZones)} until the origin test passes.`, `Aktualisieren Sie ${some(uniq(failZones.flatMap(failing)), 4)} oder nehmen Sie \`pqh\` auf ${zn(failZones)} zurück, bis der Origin-Test bestanden ist.`) } } });
    if (openZones.length) add({ area: 3, id: failZones.length ? 'O4b' : 'O4', status: 'Amber', open: true, worst: 'Red', best: 'Green', finding: {
      evidence: 'Configured', zones: openZones.map((z) => z.name),
      finding: t(`${zn(openZones)} ${openZones.length === 1 ? 'requires' : 'require'} post-quantum key agreement to origins (compliance mode \`pqh\`), and some targets there have no test.`, `${zn(openZones)} ${openZones.length === 1 ? 'verlangt' : 'verlangen'} Post-Quanten-Schlüsselaustausch zu Origins (Compliance-Modus \`pqh\`), und einige Ziele dort sind nicht getestet.`),
      why: t('No target is known to fail. A target without a hybrid group on TLS 1.3 would fail with error 525.', 'Kein Ziel ist als fehlerhaft bekannt. Ein Ziel ohne hybride Gruppe auf TLS 1.3 würde mit Fehler 525 scheitern.'),
      fix: t('Keep `pqh` and run the origin test against every origin and every outside service that the Workers call. Watch for error 525 until then.', 'Lassen Sie `pqh` an und führen Sie den Origin-Test gegen jeden Origin und jeden externen Dienst aus, den die Workers aufrufen. Achten Sie bis dahin auf Fehler 525.'),
      owner: 'customer', service: 'Origin PQ upgrade', sources: ['S3', 'S4'],
      action: { tier: 'week', lead: t('Testing them is the first step.', 'Der erste Schritt ist, sie zu testen.'), text: t(`Run the origin test against every target of ${zn(openZones)}, because \`pqh\` is on.`, `Führen Sie den Origin-Test gegen jedes Ziel von ${zn(openZones)} aus, weil \`pqh\` eingeschaltet ist.`) } } });
    if (clearZones.length && !failZones.length && !openZones.length) {
      const proven = clearZones.some((z) => targets.some((d) => d.zone === z.name) || workerHosts(z, 'pass').length) || otherTests.length > 0;
      add({ area: 3, id: 'O4', status: proven ? 'Green' : 'Info', finding: {
        evidence: proven ? 'Measured' : 'Configured', zones: clearZones.map((z) => z.name),
        finding: t(`${zn(clearZones)} ${clearZones.length === 1 ? 'requires' : 'require'} post-quantum key agreement to origins (compliance mode \`pqh\`).`, `${zn(clearZones)} ${clearZones.length === 1 ? 'verlangt' : 'verlangen'} Post-Quanten-Schlüsselaustausch zu Origins (Compliance-Modus \`pqh\`).`) + (proven ? t(' Every known target supports it.', ' Jedes bekannte Ziel unterstützt ihn.') : t(' The assessment found no target there.', ' Das Assessment fand dort kein Ziel.')),
        why: t('Cloudflare offers only hybrid groups to origins on TLS 1.3.', 'Cloudflare bietet Origins auf TLS 1.3 nur hybride Gruppen an.'),
        fix: t('No action needed. Test every new origin before you add it.', 'Keine Maßnahme nötig. Testen Sie jeden neuen Origin, bevor Sie ihn hinzufügen.'),
        owner: 'customer', service: 'Origin PQ upgrade', sources: ['S3', 'S4'] } });
    }
  } else if (cmplRead.length === zones.length && zones.length) checks.push({ area: 3, id: 'O4x', status: 'Info', inPlace: t('No zone requires post-quantum key agreement to origins, so no origin fails for lack of it.', 'Keine Zone verlangt Post-Quanten-Schlüsselaustausch zu Origins, daher scheitert kein Origin, dem er fehlt.') });

  // O6 Worker destinations
  const wz = [...workerInfo.keys()].filter((z) => workerInfo.get(z).scripts.length || workerInfo.get(z).unread);
  if (wz.length || loose.some((h) => h.state !== 'pass')) {
    const all = (state) => uniq([...wz.flatMap((z) => workerHosts(z, state)), ...looseHosts(state)]);
    const failedHosts = all('fail'), openHosts = all('open'), passedHosts = all('pass');
    const count = uniq(wz.flatMap((z) => workerInfo.get(z).scripts)).length;
    const intro = !wz.length ? t('Some Workers of the account have no route or custom domain in these zones.', 'Einige Workers des Accounts haben keine Route und keine Custom Domain in diesen Zonen.') : count ? t(`${nf(count)} ${count === 1 ? 'Worker runs' : 'Workers run'} on ${zn(wz)}.`, `${nf(count)} ${count === 1 ? 'Worker läuft' : 'Workers laufen'} auf ${zn(wz)}.`) : t(`Workers run on ${zn(wz)}.`, `Auf ${zn(wz)} laufen Workers.`);
    const passText = passedHosts.length ? t(` ${nf(passedHosts.length)} outside ${passedHosts.length === 1 ? 'host' : 'hosts'} that they called in the last 7 days passed the test for X25519MLKEM768, namely ${some(passedHosts)}.`, ` ${nf(passedHosts.length)} externe ${passedHosts.length === 1 ? 'Host, den' : 'Hosts, die'} sie in den letzten 7 Tagen aufriefen, ${passedHosts.length === 1 ? 'hat' : 'haben'} den Test auf X25519MLKEM768 bestanden, und zwar ${some(passedHosts)}.`) : '';
    if (failedHosts.length) add({ area: 3, id: 'O6', status: 'Amber', finding: {
      evidence: 'Measured', zones: wz.filter((z) => workerHosts(z, 'fail').length).map((z) => z.name),
      finding: t(`Workers call ${some(failedHosts)}, and ${failedHosts.length === 1 ? 'this host doesn\'t' : 'these hosts don\'t'} support X25519MLKEM768.`, `Workers rufen ${some(failedHosts)} auf, und ${failedHosts.length === 1 ? 'dieser Host unterstützt' : 'diese Hosts unterstützen'} X25519MLKEM768 nicht.`),
      why: t('These calls get only classical key agreement. With `pqh`, a call to such a host can fail with error 525.', 'Diese Aufrufe bekommen nur klassischen Schlüsselaustausch. Mit `pqh` kann ein Aufruf an einen solchen Host mit Fehler 525 scheitern.'),
      fix: t('Ask the operator of each host for TLS 1.3 with X25519MLKEM768, then test again.', 'Fragen Sie den Betreiber jedes Hosts nach TLS 1.3 mit X25519MLKEM768 und testen Sie danach erneut.'),
      owner: 'customer', service: 'Origin PQ upgrade', sources: ['S3', 'S11'],
      action: { tier: 'quarter', text: t(`Ask the operators of ${some(failedHosts, 4)} for X25519MLKEM768.`, `Fragen Sie die Betreiber von ${some(failedHosts, 4)} nach X25519MLKEM768.`) } } });
    const wo = wz.filter(workerOpen);
    if (wo.length || looseHosts('open').length) {
      const silent = complete ? [] : uniq(wo.flatMap((z) => workerInfo.get(z).silent));
      const blindW = wo.some((z) => workerInfo.get(z).unread);
      add({ area: 3, id: failedHosts.length ? 'O6u' : 'O6', status: 'Unverified', finding: {
        evidence: 'Not measured', zones: wo.map((z) => z.name),
        finding: intro
          + (blindW ? (wCalls && !wDomains ? t(' The assessment couldn\'t read which Workers these are, so it doesn\'t know the outside hosts that they call.', ' Das Assessment konnte nicht lesen, welche Workers das sind, daher kennt es die externen Hosts nicht, die sie aufrufen.') : t(' The assessment couldn\'t read all outside hosts that they call.', ' Das Assessment konnte nicht alle externen Hosts lesen, die sie aufrufen.')) : '')
          + (openHosts.length ? t(` No test covers ${some(openHosts)}, which they called in the last 7 days.`, ` Für ${some(openHosts)} gibt es keinen Test, obwohl sie in den letzten 7 Tagen aufgerufen wurden.`) : '')
          + (silent.length && !blindW ? t(` ${some(silent)} had no recorded traffic in that time, so the destinations are unknown.`, ` ${some(silent)} ${silent.length === 1 ? 'hatte' : 'hatten'} in dieser Zeit keinen aufgezeichneten Verkehr, daher sind die Ziele unbekannt.`) : '') + passText,
        why: t('Automatic key exchange doesn\'t scan the hosts that Workers call. Worker `fetch()` calls follow the zone setting in O2.', 'Automatic Key Exchange prüft die Hosts nicht, die Workers aufrufen. Worker-`fetch()`-Aufrufe folgen der Zoneneinstellung aus O2.'),
        fix: (blindW && !wDomains ? t('Sign in again with `Workers Metadata Read-Only`, so that the assessment can list and test the hosts. ', 'Melden Sie sich mit `Workers Metadata Read-Only` erneut an, damit das Assessment die Hosts auflisten und testen kann. ') : '')
          + t('Run the origin test against each outside host without a result and add the output to the next assessment.', 'Führen Sie den Origin-Test gegen jeden externen Host ohne Ergebnis aus und geben Sie die Ausgabe beim nächsten Assessment an.'),
        owner: 'customer', service: 'Origin PQ upgrade', sources: ['S3', 'S11'],
        action: { tier: 'quarter', text: openHosts.length ? t(`Run the origin test against ${some(openHosts, 4)}, which the Workers call.`, `Führen Sie den Origin-Test gegen ${some(openHosts, 4)} aus, weil die Workers diese Hosts aufrufen.`) : t('List the outside hosts that the Workers call, and run the origin test against them.', 'Listen Sie die externen Hosts auf, die die Workers aufrufen, und führen Sie den Origin-Test dagegen aus.') } } });
    } else if (!failedHosts.length) add({ area: 3, id: 'O6', status: passedHosts.length ? 'Green' : 'Info', finding: {
      evidence: passedHosts.length || !complete ? 'Measured' : 'Configured', zones: wz.map((z) => z.name),
      finding: intro + (passText || (wz.some((z) => workerInfo.get(z).silent.length) ? t(' The person who ran the assessment states that the supplied tests cover every target.', ' Wer das Assessment ausgeführt hat, gibt an, dass die gelieferten Tests jedes Ziel abdecken.') : t(' They called no outside host in the last 7 days.', ' Sie riefen in den letzten 7 Tagen keinen externen Host auf.'))),
      why: t('Automatic key exchange doesn\'t scan the hosts that Workers call, so the test of each host is the evidence.', 'Automatic Key Exchange prüft die Hosts nicht, die Workers aufrufen, daher ist der Test jedes Hosts der Beleg.'),
      fix: t('No action needed. Test each new outside host before a Worker calls it.', 'Keine Maßnahme nötig. Testen Sie jeden neuen externen Host, bevor ein Worker ihn aufruft.'),
      owner: 'customer', service: 'Origin PQ upgrade', sources: ['S3', 'S11'] } });
  }

  // Without a Worker on these zones, an unread list can still hide a Worker behind a service binding or on a schedule.
  if (!wz.length && (!wCalls || W.cut)) add({ area: 3, id: 'O6a', status: 'Unverified', finding: {
    evidence: 'Not measured', zones: [],
    finding: t('The assessment couldn\'t read all outside hosts that the Workers of the account call.', 'Das Assessment konnte nicht alle externen Hosts lesen, die die Workers des Accounts aufrufen.'),
    why: t('A Worker without a route can also call a host that doesn\'t support X25519MLKEM768.', 'Auch ein Worker ohne Route kann einen Host aufrufen, der X25519MLKEM768 nicht unterstützt.'),
    fix: t('Repeat the assessment with `Account Analytics Read`.', 'Wiederholen Sie das Assessment mit `Account Analytics Read`.'),
    owner: 'customer', service: 'Origin PQ upgrade', sources: ['S3'],
    action: { tier: 'quarter', text: t('Repeat the assessment with `Account Analytics Read`, so that the hosts that Workers call can be checked.', 'Wiederholen Sie das Assessment mit `Account Analytics Read`, damit die von Workers aufgerufenen Hosts geprüft werden können.') } } });

  // O6p other paths that the scan can't see
  const parts = [];
  if (lbs.length) parts.push(t(`${nf(sum(lbs.map((z) => z.loadBalancers.length)))} load balancers send traffic to pool endpoints`, `${nf(sum(lbs.map((z) => z.loadBalancers.length)))} Load Balancer leiten Verkehr an Pool-Endpunkte`));
  if (spec.length) parts.push(t(`${nf(sum(spec.map((z) => z.spectrum.length)))} Spectrum applications forward traffic`, `${nf(sum(spec.map((z) => z.spectrum.length)))} Spectrum-Anwendungen leiten Verkehr weiter`));
  if (originRules.length) parts.push(t(`Origin Rules on ${zn(originRules)} change the origin, port or SNI`, `Origin Rules auf ${zn(originRules)} ändern Origin, Port oder SNI`));
  if (pageOrigins.length) parts.push(t(`Page Rules on ${zn(pageOrigins)} change the origin or the host name`, `Page Rules auf ${zn(pageOrigins)} ändern den Origin oder den Hostnamen`));
  if (chOrigins.length) parts.push(t('custom hostnames use their own origin servers', 'Custom Hostnames nutzen eigene Origin-Server'));
  const otherOpen = sum(dnsZones.map(otherZoneOpen));
  if (otherOpen) parts.push(t(`${nf(otherOpen)} ${otherOpen === 1 ? 'record points to an origin' : 'records point to origins'} in another zone`, `${nf(otherOpen)} ${otherOpen === 1 ? 'Eintrag zeigt auf einen Origin' : 'Einträge zeigen auf Origins'} in einer anderen Zone`));
  const privOpen = sum(dnsZones.map(privateOpen));
  if (privOpen) parts.push(t(`${nf(privOpen)} ${privOpen === 1 ? 'record points to a private address' : 'records point to private addresses'}`, `${nf(privOpen)} ${privOpen === 1 ? 'Eintrag zeigt auf eine private Adresse' : 'Einträge zeigen auf private Adressen'}`));
  if (parts.length) {
    const pathTests = otherTests.filter((o) => !knownWorkerHosts.includes(o.addr));
    const covered = complete && !otherOpen && !privOpen, failed = pathTests.some((o) => o.result === 'FAIL');
    const sentences = parts.map((p) => p[0].toUpperCase() + p.slice(1) + '.').join(' ');
    const zs = zones.filter(hasOtherPath).map((z) => z.name);
    if (covered) add({ area: 3, id: 'O6p', status: pathTests.length && !failed ? 'Green' : 'Info', finding: {
      evidence: pathTests.length ? 'Measured' : 'Configured', zones: zs,
      finding: sentences + (pathTests.length ? t(` The person who ran the assessment states that the ${nf(pathTests.length)} supplied ${pathTests.length === 1 ? 'test covers' : 'tests cover'} every target of these paths.`, ` Wer das Assessment ausgeführt hat, gibt an, dass die ${nf(pathTests.length)} gelieferten Tests jedes Ziel dieser Wege abdecken.`)
        : t(' The person who ran the assessment states that the supplied tests cover every target of these paths.', ' Wer das Assessment ausgeführt hat, gibt an, dass die gelieferten Tests jedes Ziel dieser Wege abdecken.')),
      why: t('Automatic key exchange doesn\'t scan these paths, so the tests are the only evidence.', 'Automatic Key Exchange prüft diese Wege nicht, daher sind die Tests der einzige Beleg.'),
      fix: failed ? t('Upgrade the targets that failed the origin test, see O7.', 'Aktualisieren Sie die Ziele, die den Origin-Test nicht bestanden haben, siehe O7.') : t('No action needed. Test each new target before you use it.', 'Keine Maßnahme nötig. Testen Sie jedes neue Ziel, bevor Sie es nutzen.'),
      owner: 'customer', service: 'Origin PQ upgrade', sources: ['S3', 'S4'] } });
    else add({ area: 3, id: 'O6p', status: 'Unverified', finding: {
      evidence: 'Not measured', zones: zs,
      finding: sentences,
      why: t('Automatic key exchange doesn\'t scan these paths, or scans them with a different SNI.', 'Automatic Key Exchange prüft diese Wege nicht oder mit einem anderen SNI.'),
      fix: t('List each pool endpoint and override target, and run the origin test against each one. Add the outputs to the next assessment and confirm that the list is complete.', 'Listen Sie jeden Pool-Endpunkt und jedes Override-Ziel auf und führen Sie den Origin-Test gegen jedes Ziel aus. Geben Sie die Ausgaben beim nächsten Assessment an und bestätigen Sie, dass die Liste vollständig ist.'),
      owner: 'customer', service: 'Origin PQ upgrade', sources: ['S3'],
      action: { tier: 'quarter', text: t('Run the origin test against every endpoint that the scan can\'t see.', 'Führen Sie den Origin-Test gegen jeden Endpunkt aus, den der Scan nicht sieht.') } } });
  }
  // O7 origin tests
  const named = (o) => t(`${o.target} (SNI ${o.sni})`, `${o.target} (SNI ${o.sni})`);
  const passed = tests.filter((o) => o.result === 'PASS'), failed = tests.filter((o) => o.result === 'FAIL');
  const pqOnly = passed.filter((o) => o.classical === 'no');
  if (passed.length) add({ area: 3, id: 'O7', status: 'Green', finding: {
    evidence: 'Measured', zones: [],
    finding: t(`The origin test negotiated X25519MLKEM768 with ${some(passed.map(named))}.`, `Der Origin-Test handelte X25519MLKEM768 mit ${some(passed.map(named))} aus.`) + (pqOnly.length ? t(` ${some(pqOnly.map((o) => o.target))} ${pqOnly.length === 1 ? 'accepts' : 'accept'} only post-quantum groups.`, ` ${some(pqOnly.map((o) => o.target))} ${pqOnly.length === 1 ? 'akzeptiert' : 'akzeptieren'} nur Post-Quanten-Gruppen.`) : ''),
    why: pqOnly.length ? t('Without Automatic key exchange, Cloudflare may start with a classical key share and get error 525.', 'Ohne Automatic Key Exchange beginnt Cloudflare eventuell mit einem klassischen Schlüsselanteil und erhält Fehler 525.') : t('These origins support post-quantum key agreement.', 'Diese Origins unterstützen Post-Quanten-Schlüsselaustausch.'),
    fix: pqOnly.length ? t('Keep Automatic key exchange on and watch for error 525.', 'Lassen Sie Automatic Key Exchange an und achten Sie auf Fehler 525.') : t('No action needed.', 'Keine Maßnahme nötig.'),
    owner: 'customer', service: 'Origin PQ upgrade', sources: ['S4'] } });
  if (failed.length) add({ area: 3, id: 'O7f', status: 'Amber', finding: {
    evidence: 'Measured', zones: [],
    finding: t(`The origin test didn't negotiate X25519MLKEM768 with ${some(failed.map((o) => named(o) + (o.preferred ? `, which picked ${o.preferred}` : '')))}.`, `Der Origin-Test handelte X25519MLKEM768 mit ${some(failed.map((o) => named(o) + (o.preferred ? `, Auswahl ${o.preferred}` : '')))} nicht aus.`),
    why: t('These origins get only classical key agreement from Cloudflare.', 'Diese Origins bekommen von Cloudflare nur klassischen Schlüsselaustausch.'),
    fix: t('Upgrade the origin TLS stack or the device in front of it, then repeat the test.', 'Aktualisieren Sie den TLS-Stack des Origins oder das Gerät davor und wiederholen Sie den Test.'),
    owner: 'customer', service: 'Origin PQ upgrade', sources: ['S4', 'S21'],
    action: { tier: 'quarter', text: t(`Upgrade the TLS stack of ${some(failed.map((o) => o.target), 4)}.`, `Aktualisieren Sie den TLS-Stack von ${some(failed.map((o) => o.target), 4)}.`) } } });
  if (targets.length && !untestedCount && targets.every((d) => d.supports === 'yes')) add({ area: 3, id: 'O3y', status: 'Green', inPlace: t(`X25519MLKEM768 has evidence for ${direct === 1 ? 'the only direct origin' : `all ${nf(direct)} direct origins`}, from traffic or from the origin test.`, `X25519MLKEM768 ist für ${direct === 1 ? 'den einzigen direkten Origin' : `alle ${nf(direct)} direkten Origins`} belegt, durch Verkehr oder durch den Origin-Test.`) });
  for (const o of allTests.filter((x) => !['PASS', 'FAIL'].includes(x.result))) coverage.push(t(`The origin test against ${o.target} gave ${o.result}, so it doesn't count. Rerun it from a network without TLS inspection that can reach the origin.`, `Der Origin-Test gegen ${o.target} ergab ${o.result} und zählt daher nicht. Wiederholen Sie ihn aus einem Netz ohne TLS-Inspektion, das den Origin erreicht.`));
  if (evidence.originTestsComplete && !complete) coverage.push(t('The statement that the origin tests cover every target doesn\'t count, because no test was supplied or some tests have no usable result.', 'Die Angabe, dass die Origin-Tests jedes Ziel abdecken, zählt nicht, weil kein Test vorliegt oder einige Tests kein verwertbares Ergebnis haben.'));
  if (edgeTests.length) coverage.push(t(`The origin test against ${some(edgeTests.map((o) => o.target))} reached the Cloudflare edge or a hostname that isn't a known origin, so it doesn't count. Use the content of the DNS record as the target.`, `Der Origin-Test gegen ${some(edgeTests.map((o) => o.target))} erreichte die Cloudflare-Edge oder einen Hostnamen, der kein bekannter Origin ist, und zählt daher nicht. Verwenden Sie den Inhalt des DNS-Eintrags als Ziel.`));
  if (!allTests.length) coverage.push(direct + otherZone
    ? t(`No origin test was supplied. Run \`scripts/origin-test.sh\` against the ${nf(direct + otherZone)} direct origins from a network that reaches them.`, `Es liegt kein Origin-Test vor. Führen Sie \`scripts/origin-test.sh\` gegen die ${nf(direct + otherZone)} direkten Origins aus einem Netz aus, das sie erreicht.`)
    : t('No origin test was supplied, and the zones have no direct origins.', 'Es liegt kein Origin-Test vor, und die Zonen haben keine direkten Origins.'));

  const hasTargets = (z) => !ok(z.dns) || cnt(z, 'direct') + cnt(z, 'otherZone') > 0 || workerZones.includes(z);
  const phase = (z, k) => (z.rules || {})[k];
  gapIf(3, 'the DNS records', 'die DNS-Einträge', 'DNS Read', (z) => unread(z.dns));
  gapIf(3, 'all DNS records', 'alle DNS-Einträge', 'DNS Read', (z) => ok(z.dns) && z.dns.partial);
  gapIf(3, 'the encryption mode', 'den Verschlüsselungsmodus', 'Zone Settings Read', (z) => hasTargets(z) && lacks(z, 'ssl'));
  gapIf(3, 'Automatic key exchange', 'Automatic Key Exchange', 'Zone Settings Read', (z) => hasTargets(z) && typeof z.autoOriginKex !== 'boolean');
  gapIf(3, 'the compliance mode', 'den Compliance-Modus', 'Zone Settings Read', (z) => hasTargets(z) && !Array.isArray(z.originComplianceModes));
  gapIf(3, 'the origin key exchange groups', 'die Gruppen zum Origin', 'Analytics Read', (z) => hasTargets(z) && !!z.analytics.error);
  gapIf(3, 'the rules that override the encryption mode', 'die Regeln zum Verschlüsselungsmodus', 'Config Settings Read', (z) => unread(z.pageRuleTlsOverrides) || (hasTargets(z) && unread(phase(z, 'http_config_settings'))));
  // The statement about the tests doesn't replace a failed read, because the read can show a problem.
  gapIf(3, 'the load balancers', 'die Load Balancer', 'Load Balancers Read', (z) => unread(z.loadBalancers));
  gapIf(3, 'the Spectrum applications', 'die Spectrum-Anwendungen', 'Zone Settings Read', (z) => unread(z.spectrum));
  gapIf(3, 'the Origin Rules', 'die Origin Rules', 'Origin Read', (z) => unread(phase(z, 'http_request_origin')));
  gapIf(3, 'the Worker routes', 'die Worker-Routen', 'Workers Routes Read', (z) => unread(z.workerRoutes));
  gapIf(3, 'the custom hostnames', 'die Custom Hostnames', 'SSL and Certificates Read', (z) => unread(z.customHostnames) && !chUnsure.includes(z));
  // If no host that any Worker of the account calls failed, the missing part can hide at most an open host, and O6 says so.
  const callsHideFail = !wCalls || !ok(W.tests) || W.cut || uniq(wCalls.map((x) => x[1])).some((h) => W.tests[h] === 'fail' || unread(W.tests[h]));
  if (callsHideFail) gapIf(3, 'the hosts that Workers call', 'die von Workers aufgerufenen Hosts', 'Workers Metadata Read-Only', (z) => workerInfo.has(z) && workerInfo.get(z).unread);
  addGaps(3, 'O0', 'PQ readiness assessment');
  const hostsCut = zones.filter((z) => z.analytics && z.analytics.originHostsCut);
  if (hostsCut.length) coverage.push(t(`The origin host list of ${zn(hostsCut)} is longer than the report can hold, so some hosts are missing.`, `Die Liste der Origin-Hosts von ${zn(hostsCut)} ist länger, als der Bericht aufnehmen kann, daher fehlen einige Hosts.`));

  // ===== Area 4. Origin authentication =====
  const aopOn = zones.filter((z) => z.aop && z.aop.zoneEnabled === true);
  const cotsZones = zones.filter((z) => ok(z.customOriginTrustStore) && z.customOriginTrustStore.length);
  const aopRead = zones.filter((z) => z.aop && typeof z.aop.zoneEnabled === 'boolean');
  if (aopRead.length) add({ area: 4, id: 'A1', status: 'Info', finding: {
    evidence: 'Configured', zones: aopOn.map((z) => z.name),
    finding: aopOn.length ? t(`Authenticated Origin Pulls is on for ${zn(aopOn)}.`, `Authenticated Origin Pulls ist für ${zn(aopOn)} eingeschaltet.`) : isAll(aopRead) ? t('Authenticated Origin Pulls is off on every zone.', 'Authenticated Origin Pulls ist auf keiner Zone eingeschaltet.') : t(`Authenticated Origin Pulls is off on ${zn(aopRead)}.`, `Authenticated Origin Pulls ist auf ${zn(aopRead)} ausgeschaltet.`),
    why: aopOn.length ? t('The origin can tell Cloudflare from anyone else by its client certificate. Cloudflare supports ML-DSA client certificates for this.', 'Der Origin erkennt Cloudflare am Client-Zertifikat. Cloudflare unterstützt dafür ML-DSA-Client-Zertifikate.') : direct + otherZone ? t('Without it, an origin can\'t tell Cloudflare from anyone else by TLS alone.', 'Ohne diese Funktion kann ein Origin Cloudflare allein per TLS nicht von anderen unterscheiden.') 
      : !isAll(dnsZones) ? t('The DNS records couldn\'t be read, so the assessment doesn\'t know whether these zones have direct origins.', 'Die DNS-Einträge konnten nicht gelesen werden, daher weiß das Assessment nicht, ob diese Zonen direkte Origins haben.')
      : t('All origins are Tunnel or Cloudflare products, so it isn\'t needed today.', 'Alle Origins sind Tunnel oder Cloudflare-Produkte, daher ist es heute nicht nötig.'),
    fix: direct + otherZone ? t('Plan Authenticated Origin Pulls with an ML-DSA client certificate in the post-quantum programme.', 'Planen Sie Authenticated Origin Pulls mit einem ML-DSA-Client-Zertifikat im Post-Quanten-Programm.') : t('No action needed.', 'Keine Maßnahme nötig.'),
    owner: 'customer', service: 'Crypto inventory and PQ roadmap', sources: ['S12'],
    action: direct + otherZone ? { tier: 'programme', text: t('Plan post-quantum origin authentication with ML-DSA certificates for Authenticated Origin Pulls and the Custom Origin Trust Store.', 'Planen Sie Post-Quanten-Origin-Authentifizierung mit ML-DSA-Zertifikaten für Authenticated Origin Pulls und den Custom Origin Trust Store.') } : null } });
  coverage.push(t('Origin CA certificates (check A3) weren\'t checked, because zone permissions can\'t read them.', 'Origin-CA-Zertifikate (Prüfung A3) wurden nicht geprüft, weil Zonenberechtigungen sie nicht lesen können.'));

  // ===== Area 5. Cloudflare One =====
  const tunnels = ok(acct.tunnels) ? acct.tunnels.map(parseTunnel).filter(Boolean) : null;
  if (tunnels && tunnels.length) {
    const live = tunnels.filter((x) => x.conns > 0);
    const noVersion = live.filter((x) => !x.versions.length);
    const old = live.filter((x) => x.versions.some((v) => verCmp(parseVer(v), CLOUDFLARED_PQ_DEFAULT) < 0));
    if (noVersion.length) gap(5, `the cloudflared version of ${some(noVersion.map((x) => x.name))}`, `die cloudflared-Version von ${some(noVersion.map((x) => x.name))}`, 'Cloudflare Tunnel Read');
    if (old.length) add({ area: 5, id: 'Z1', status: 'Amber', finding: {
      evidence: 'Configured', zones: [],
      finding: t(`${list(old.map((x) => `\`${x.name}\` runs cloudflared ${x.versions.join(', ')}`))}.`, `${list(old.map((x) => `\`${x.name}\` nutzt cloudflared ${x.versions.join(', ')}`))}.`),
      why: t('Versions before 2026.5.0 use post-quantum key agreement only over QUIC. The API doesn\'t show which protocol a connector uses.', 'Versionen vor 2026.5.0 nutzen Post-Quanten-Schlüsselaustausch nur über QUIC. Die API zeigt nicht, welches Protokoll ein Connector nutzt.'),
      fix: t('Upgrade cloudflared to 2026.5.0 or later.', 'Aktualisieren Sie cloudflared auf 2026.5.0 oder neuer.'),
      owner: 'customer', service: 'Cloudflare One hardening', sources: ['S5'],
      action: { tier: 'quarter', text: t('Upgrade cloudflared to 2026.5.0 or later on every connector.', 'Aktualisieren Sie cloudflared auf jedem Connector auf 2026.5.0 oder neuer.') } } });
    else if (live.length && !noVersion.length) add({ area: 5, id: 'Z1', status: 'Green', inPlace: t(`${live.length === 1 ? `The tunnel \`${live[0].name}\` runs` : `${word(live.length)[0].toUpperCase() + word(live.length).slice(1)} tunnels run`} cloudflared ${list(uniq(live.flatMap((x) => x.versions)))} with ${nf(sum(live.map((x) => x.conns)))} connections. This version uses post-quantum key agreement by default.`, `${live.length === 1 ? `Der Tunnel \`${live[0].name}\` nutzt` : `${live.length} Tunnel nutzen`} cloudflared ${list(uniq(live.flatMap((x) => x.versions)))} mit ${nf(sum(live.map((x) => x.conns)))} Verbindungen. Diese Version nutzt standardmäßig Post-Quanten-Schlüsselaustausch.`), finding: {
      evidence: 'Configured', zones: [],
      finding: t(`${list(live.map((x) => `The tunnel \`${x.name}\` is ${x.status}, with ${x.conns} connections on cloudflared ${x.versions.join(', ')}`))}.`, `${list(live.map((x) => `Der Tunnel \`${x.name}\` ist ${{ healthy: 'betriebsbereit', degraded: 'eingeschränkt', down: 'ausgefallen', inactive: 'inaktiv' }[x.status] || x.status}, mit ${x.conns} Verbindungen auf cloudflared ${x.versions.join(', ')}`))}.`),
      why: t('This version uses post-quantum key agreement by default over QUIC and HTTP/2, and falls back to classical key agreement if needed.', 'Diese Version nutzt standardmäßig Post-Quanten-Schlüsselaustausch über QUIC und HTTP/2 und fällt bei Bedarf auf klassischen Schlüsselaustausch zurück.'),
      fix: t('Upgrade to cloudflared 2026.12.2 or later and add `--pq` (or `--post-quantum`) to turn on ML-DSA-44 certificates in beta and remove the classical fallback.', 'Aktualisieren Sie auf cloudflared 2026.12.2 oder neuer und ergänzen Sie `--pq` (oder `--post-quantum`), um ML-DSA-44-Zertifikate in der Beta einzuschalten und den klassischen Rückfall abzuschalten.'),
      owner: 'customer', service: 'Cloudflare One hardening', sources: ['S5', 'S26'],
      action: { tier: 'quarter', text: t('Add `--pq` on cloudflared 2026.12.2+ to test ML-DSA-44 certificates in beta and remove the classical fallback.', 'Ergänzen Sie `--pq` ab cloudflared 2026.12.2+, um ML-DSA-44-Zertifikate in der Beta zu testen und den klassischen Rückfall abzuschalten.') } } });
  }
  const profiles = ok(acct.deviceProfiles) ? acct.deviceProfiles.map(parseProfile).filter((p) => !p.disabled) : null;
  const defProto = ok(acct.deviceDefaultProfile) ? acct.deviceDefaultProfile.tunnelProtocol : null;
  if (profiles || ok(acct.deviceDefaultProfile)) {
    const all = [...(profiles || []).map((p) => p.proto), ...(defProto ? [defProto] : [])];
    const wg = (profiles || []).filter((p) => p.proto === 'wireguard');
    const noProto = [...(profiles || []).filter((p) => !['masque', 'wireguard'].includes(p.proto)).map((p) => p.name), ...(ok(acct.deviceDefaultProfile) && !['masque', 'wireguard'].includes(defProto) ? [t('the default profile', 'das Standardprofil')] : [])];
    if (noProto.length) gap(5, `the tunnel protocol of ${some(noProto)}`, `das Tunnelprotokoll von ${some(noProto)}`, 'Zero Trust Read');
    if (wg.length || defProto === 'wireguard') add({ area: 5, id: 'Z2', status: 'Red', finding: {
      evidence: 'Configured', zones: [],
      finding: t(`${defProto === 'wireguard' ? 'The default device profile' : ''}${defProto === 'wireguard' && wg.length ? ' and ' : ''}${wg.length ? `${wg.length} device ${wg.length === 1 ? 'profile' : 'profiles'} (${list(wg.map((p) => p.name).slice(0, 5))})` : ''} use WireGuard.`, `${defProto === 'wireguard' ? 'Das Standard-Geräteprofil' : ''}${defProto === 'wireguard' && wg.length ? ' und ' : ''}${wg.length ? `${wg.length} Geräteprofile (${list(wg.map((p) => p.name).slice(0, 5))})` : ''} nutzen WireGuard.`),
      why: t('WireGuard in the Cloudflare One Client has no post-quantum key agreement. MASQUE has.', 'WireGuard im Cloudflare One Client hat keinen Post-Quanten-Schlüsselaustausch. MASQUE hat ihn.'),
      fix: t('Switch the device profiles to MASQUE under Team & Resources, Devices, Device profiles.', 'Stellen Sie die Geräteprofile unter Team & Resources, Geräte, Geräteprofile auf MASQUE um.'),
      owner: 'customer', service: 'Cloudflare One hardening', sources: ['S6', 'S15'],
      action: { tier: 'week', text: t('Switch the WireGuard device profiles to MASQUE.', 'Stellen Sie die WireGuard-Geräteprofile auf MASQUE um.') } } });
    else if (all.length && all.every((p) => p === 'masque') && !unread(acct.deviceProfiles) && !unread(acct.deviceDefaultProfile)) add({ area: 5, id: 'Z2', status: 'Green', inPlace: t('Every device profile uses MASQUE, the post-quantum tunnel protocol of the Cloudflare One Client.', 'Jedes Geräteprofil nutzt MASQUE, das Post-Quanten-Tunnelprotokoll des Cloudflare One Client.') });
  }
  const ipsec = ok(acct.ipsecTunnels) ? acct.ipsecTunnels : null;
  const gre = typeof acct.greTunnels === 'number' ? acct.greTunnels : 0;
  const proofs = evidence.ipsecProofs.map((p) => parseIpsecProof(p, arr(ipsec).map((x) => String(x.name))));
  const proofOf = (x) => proofs.filter((p) => p.tunnel.toLowerCase() === String(x.name).toLowerCase());
  // An IPsec tunnel is proven by the device's own IKE status or, for an appliance, by its software version.
  const ipsecState = (x) => {
    const own = proofOf(x);
    if (own.some((p) => p.result === 'FAIL')) return 'classical';
    if (own.length && own.every((p) => p.result === 'PASS')) return 'proven';
    if (!x.applianceSite) return 'open';
    const v = arr(x.applianceVersions).filter((y) => /^v?\d+\.\d+/.test(y));
    if (!v.length || v.length < arr(x.applianceVersions).length) return 'open';
    return v.every((y) => verCmp(parseVer(y.replace(/^v/, '')), APPLIANCE_PQ) >= 0) ? 'proven' : 'classical';
  };
  const ipsecBy = (state) => arr(ipsec).filter((x) => ipsecState(x) === state).map((x) => x.name).sort();
  const ipsecOpen = ipsecBy('open'), ipsecClassical = ipsecBy('classical'), ipsecProven = ipsecBy('proven');
  if (ipsecClassical.length) add({ area: 5, id: 'Z3c', status: 'Amber', finding: {
    evidence: 'Measured', zones: [],
    finding: t(`The IPsec ${ipsecClassical.length === 1 ? 'tunnel' : 'tunnels'} ${some(ipsecClassical)} ${ipsecClassical.length === 1 ? 'runs' : 'run'} without ML-KEM.`, `${ipsecClassical.length === 1 ? 'Der IPsec-Tunnel' : 'Die IPsec-Tunnel'} ${some(ipsecClassical)} ${ipsecClassical.length === 1 ? 'läuft' : 'laufen'} ohne ML-KEM.`),
    why: t('The device status shows an established tunnel with classical key agreement, or the appliance software is older than 2026.2.0.', 'Der Gerätestatus zeigt einen aufgebauten Tunnel mit klassischem Schlüsselaustausch, oder die Appliance-Software ist älter als 2026.2.0.'),
    fix: t('Update the device and add ML-KEM-768 with DH group 20 as an additional key exchange. Then repeat the check.', 'Aktualisieren Sie das Gerät und ergänzen Sie ML-KEM-768 mit DH-Gruppe 20 als zusätzlichen Schlüsselaustausch. Wiederholen Sie danach die Prüfung.'),
    owner: 'customer', service: 'Cloudflare One hardening', sources: ['S2', 'S16'],
    action: { tier: 'quarter', text: t(`Turn on ML-KEM for ${some(ipsecClassical, 4)}.`, `Schalten Sie ML-KEM für ${some(ipsecClassical, 4)} ein.`) } } });
  if (ipsecOpen.length) add({ area: 5, id: 'Z3', status: 'Unverified', finding: {
    evidence: 'Not measured', zones: [],
    finding: t(`Nothing shows which key agreement the IPsec ${ipsecOpen.length === 1 ? 'tunnel' : 'tunnels'} ${some(ipsecOpen)} ${ipsecOpen.length === 1 ? 'uses' : 'use'}. The API doesn't return it.`, `Kein Beleg zeigt, welchen Schlüsselaustausch ${ipsecOpen.length === 1 ? 'der IPsec-Tunnel' : 'die IPsec-Tunnel'} ${some(ipsecOpen)} ${ipsecOpen.length === 1 ? 'nutzt' : 'nutzen'}. Die API gibt ihn nicht aus.`),
    why: t('IPsec uses ML-KEM only when the branch device and its firmware support it.', 'IPsec nutzt ML-KEM nur, wenn das Filialgerät und seine Firmware es unterstützen.'),
    fix: t('Compare each device with Cloudflare\'s list of tested vendors. Then copy the status of the established IKE tunnel from the device and add it to the next assessment. It has to name ML-KEM-768 or ML-KEM-1024.', 'Vergleichen Sie jedes Gerät mit Cloudflares Liste getesteter Hersteller. Kopieren Sie dann den Status des aufgebauten IKE-Tunnels vom Gerät und geben Sie ihn beim nächsten Assessment an. Er muss ML-KEM-768 oder ML-KEM-1024 nennen.'),
    owner: 'customer', service: 'Cloudflare One hardening', sources: ['S2', 'S16'],
    action: { tier: 'quarter', text: t(`Collect the IKE status of ${some(ipsecOpen, 4)} and check that it shows ML-KEM.`, `Holen Sie den IKE-Status von ${some(ipsecOpen, 4)} ein und prüfen Sie, dass er ML-KEM zeigt.`) } } });
  if (ipsecProven.length && !ipsecOpen.length && !ipsecClassical.length) add({ area: 5, id: 'Z3', status: 'Green', inPlace: t(`Every IPsec tunnel has evidence of ML-KEM, from the device status or the appliance version. The tunnels are ${some(ipsecProven)}.`, `Für jeden IPsec-Tunnel ist ML-KEM belegt, durch den Gerätestatus oder die Appliance-Version. Die Tunnel sind ${some(ipsecProven)}.`) });
  const strayProofs = proofs.filter((p) => p.result === 'UNKNOWN' || !arr(ipsec).some((x) => proofOf(x).includes(p)));
  if (strayProofs.length) coverage.push(t(`The IPsec output for ${some(strayProofs.map((p) => p.tunnel))} doesn't count. It names no tunnel of the account, or it doesn't show an established tunnel with its key exchange.`, `Die IPsec-Ausgabe für ${some(strayProofs.map((p) => p.tunnel))} zählt nicht. Sie nennt keinen Tunnel des Accounts, oder sie zeigt keinen aufgebauten Tunnel mit seinem Schlüsselaustausch.`));
  if (gre > 0) add({ area: 5, id: 'Z3b', status: 'Amber', finding: {
    evidence: 'Configured', zones: [],
    finding: t(`The account has ${nf(gre)} GRE ${gre === 1 ? 'tunnel' : 'tunnels'}.`, `Der Account hat ${nf(gre)} GRE-Tunnel.`),
    why: t('GRE doesn\'t encrypt traffic at all.', 'GRE verschlüsselt Verkehr überhaupt nicht.'),
    fix: t('Move sensitive traffic to IPsec with ML-KEM or to the Cloudflare One Appliance.', 'Verlegen Sie sensiblen Verkehr auf IPsec mit ML-KEM oder auf die Cloudflare One Appliance.'),
    owner: 'customer', service: 'Cloudflare One hardening', sources: ['S2', 'S6'],
    action: { tier: 'quarter', text: t('Move sensitive branch traffic off GRE.', 'Verlegen Sie sensiblen Filialverkehr weg von GRE.') } } });
  if (ok(acct.gateway) && acct.gateway.tlsDecrypt) checks.push({ area: 5, id: 'Z4', status: 'Info', inPlace: acct.gateway.fipsTls
    ? t('Gateway TLS decryption is on in FIPS mode and still uses post-quantum key agreement on TLS 1.3.', 'Die Gateway-TLS-Entschlüsselung läuft im FIPS-Modus und nutzt weiter Post-Quanten-Schlüsselaustausch auf TLS 1.3.')
    : t('Gateway TLS decryption is on and uses post-quantum key agreement on TLS 1.3. FIPS mode would keep it.', 'Die Gateway-TLS-Entschlüsselung ist eingeschaltet und nutzt Post-Quanten-Schlüsselaustausch auf TLS 1.3. Der FIPS-Modus würde das beibehalten.') });
  const gwCa = ok(acct.accountMtlsCerts) ? acct.accountMtlsCerts.find((s) => /Gateway CA/i.test(s)) : null;
  if (gwCa) {
    const sig = (/ (\w+With\w+) /.exec(gwCa) || [])[1] || '?';
    const exp = (/expires=(\d{4}-\d{2}-\d{2})/.exec(gwCa) || [])[1];
    add({ area: 5, id: 'Z5', status: 'Info', finding: {
      evidence: 'Configured', zones: [],
      finding: t(`${/Cloudflare Managed/i.test(gwCa) ? 'Cloudflare manages the Gateway CA.' : 'The account uses its own Gateway CA.'} It uses ${sig}${exp ? ` and is valid until ${date(exp)}` : ''}.`, `${/Cloudflare Managed/i.test(gwCa) ? 'Cloudflare verwaltet die Gateway-CA.' : 'Der Account nutzt eine eigene Gateway-CA.'} Sie nutzt ${sig}${exp ? ` und gilt bis zum ${date(exp)}` : ''}.`),
      why: t('This is a private root on managed devices, outside the browser root programs. Cloudflare has announced no change for it.', 'Das ist eine private Root auf verwalteten Geräten, außerhalb der Root-Programme der Browser. Cloudflare hat dafür keine Änderung angekündigt.'),
      fix: t('Watch the Cloudflare changelog.', 'Verfolgen Sie das Cloudflare-Changelog.'),
      owner: 'partner', service: 'None', sources: ['S7'] } });
  }
  if (unread(acct.tunnels) || acct.tunnelsPartial) gap(5, 'the tunnels', 'die Tunnel', 'Cloudflare Tunnel Read');
  if (unread(acct.deviceProfiles) || unread(acct.deviceDefaultProfile)) gap(5, 'the device profiles', 'die Geräteprofile', 'Zero Trust Read');
  if (unread(acct.ipsecTunnels)) gap(5, 'the IPsec tunnels', 'die IPsec-Tunnel', 'Magic WAN Read');
  if (unread(acct.greTunnels)) gap(5, 'the GRE tunnels', 'die GRE-Tunnel', 'Magic WAN Read');
  addGaps(5, 'Z0', 'PQ readiness assessment');
  if (!checks.some((c) => c.area === 5)) checks.push({ area: 5, id: 'Z9', status: 'Info' });

  // ===== Area 6. Visibility =====
  const lpRead = zones.filter((z) => Array.isArray(z.logpush));
  const lpDenied = zones.filter((z) => isEnterprise(z.plan) && unread(z.logpush)); // Logpush for HTTP requests needs an Enterprise plan
  const httpJobs = lpRead.flatMap((z) => z.logpush.filter((j) => j.dataset === 'http_requests').map((j) => ({ ...j, zone: z.name })));
  if (httpJobs.length) {
    const missing = httpJobs.filter((j) => j.fieldsKnown && !(j.tlsFields.includes('ClientTLSKeyExchangeGroup') && j.tlsFields.includes('OriginTLSKeyExchangeGroup')));
    if (missing.length) add({ area: 6, id: 'L1', status: 'Amber', finding: {
      evidence: 'Configured', zones: uniq(missing.map((j) => j.zone)),
      finding: t(`${list(missing.map((j) => `The Logpush job \`${j.name}\` on ${j.zone} sends ${j.tlsFields.length ? list(j.tlsFields.map((f) => '`' + f + '`')) : 'no TLS fields'}`))}. ${missing.length === 1 ? 'It lacks' : 'They lack'} \`ClientTLSKeyExchangeGroup\` or \`OriginTLSKeyExchangeGroup\`.`, `${list(missing.map((j) => `Der Logpush-Job \`${j.name}\` auf ${j.zone} sendet ${j.tlsFields.length ? list(j.tlsFields.map((f) => '`' + f + '`')) : 'keine TLS-Felder'}`))}. Es fehlen \`ClientTLSKeyExchangeGroup\` oder \`OriginTLSKeyExchangeGroup\`.`),
      why: t('The SIEM can\'t show which requests used post-quantum key agreement.', 'Das SIEM kann nicht zeigen, welche Anfragen Post-Quanten-Schlüsselaustausch nutzten.'),
      fix: t('Add both fields, plus `ClientSSLProtocol`, to the job.', 'Ergänzen Sie beide Felder und `ClientSSLProtocol` im Job.'),
      owner: 'customer', service: 'Visibility setup', sources: ['S10'],
      action: { tier: 'week', lead: t('Adding both fields is the first step.', 'Der erste Schritt ist, beide Felder zu ergänzen.'), text: t('Add `ClientTLSKeyExchangeGroup` and `OriginTLSKeyExchangeGroup` to the Logpush jobs.', 'Ergänzen Sie `ClientTLSKeyExchangeGroup` und `OriginTLSKeyExchangeGroup` in den Logpush-Jobs.') } } });
    else if (!lpDenied.length && httpJobs.every((j) => j.fieldsKnown)) add({ area: 6, id: 'L1', status: 'Green', inPlace: t('The Logpush jobs send both key exchange fields, so the SIEM can prove post-quantum coverage per request.', 'Die Logpush-Jobs senden beide Felder zum Schlüsselaustausch, das SIEM kann den Post-Quanten-Anteil also pro Anfrage belegen.') });
  } else if (lpRead.length && !lpDenied.length) add({ area: 6, id: 'L1', status: 'Info', finding: {
    evidence: 'Configured', zones: [],
    finding: t('No zone has a Logpush job for HTTP requests.', 'Keine Zone hat einen Logpush-Job für HTTP-Anfragen.'),
    why: t('Without logs, only the dashboard analytics show the share of post-quantum requests.', 'Ohne Logs zeigt nur die Dashboard-Analyse den Anteil der Post-Quanten-Anfragen.'),
    fix: t('If you send logs to a SIEM, include `ClientTLSKeyExchangeGroup` and `OriginTLSKeyExchangeGroup`.', 'Wenn Sie Logs an ein SIEM senden, nehmen Sie `ClientTLSKeyExchangeGroup` und `OriginTLSKeyExchangeGroup` auf.'),
    owner: 'customer', service: 'Visibility setup', sources: ['S10'] } });
  // Reading Logpush jobs needs a write permission, so a read-only sign-in can't check them. The report says so
  // and never asks for that permission.
  const lpNoFields = httpJobs.filter((j) => !j.fieldsKnown);
  if (lpDenied.length || lpNoFields.length) add({ area: 6, id: 'L1u', status: 'Unverified', finding: {
    evidence: 'Not measured', zones: uniq([...lpDenied.map((z) => z.name), ...lpNoFields.map((j) => j.zone)]),
    finding: [
      lpDenied.length ? t(`The Logpush jobs of ${zn(lpDenied)} couldn't be checked with read access.`, `Die Logpush-Jobs von ${zn(lpDenied)} ließen sich mit Lesezugriff nicht prüfen.`) : '',
      lpNoFields.length ? t(`The Logpush ${lpNoFields.length === 1 ? 'job' : 'jobs'} ${some(lpNoFields.map((j) => `\`${j.name}\``))} ${lpNoFields.length === 1 ? 'doesn\'t' : 'don\'t'} show a field list.`, `${lpNoFields.length === 1 ? 'Der Logpush-Job' : 'Die Logpush-Jobs'} ${some(lpNoFields.map((j) => `\`${j.name}\``))} ${lpNoFields.length === 1 ? 'zeigt' : 'zeigen'} keine Feldliste.`) : '',
    ].filter(Boolean).join(' '),
    why: t('Cloudflare shows Logpush jobs only to access that may also change them. This assessment stays read-only and doesn\'t ask for that.', 'Cloudflare zeigt Logpush-Jobs nur einem Zugriff, der sie auch ändern darf. Dieses Assessment bleibt lesend und fragt nicht danach.'),
    fix: t('Open Logpush in the dashboard and check that each HTTP requests job sends `ClientTLSKeyExchangeGroup` and `OriginTLSKeyExchangeGroup`.', 'Öffnen Sie Logpush im Dashboard und prüfen Sie, dass jeder Job für HTTP-Anfragen `ClientTLSKeyExchangeGroup` und `OriginTLSKeyExchangeGroup` sendet.'),
    owner: 'customer', service: 'Visibility setup', sources: ['S10', 'S25'],
    action: { tier: 'quarter', text: t('Check in the dashboard that the Logpush jobs send both key exchange fields.', 'Prüfen Sie im Dashboard, dass die Logpush-Jobs beide Felder zum Schlüsselaustausch senden.') } } });
  const allRulesRead = zones.every((z) => ['http_request_firewall_custom', 'http_request_late_transform', 'http_request_transform'].every((k) => !unread((z.rules || {})[k])));
  const pqRules = zones.flatMap((z) => Object.values(z.rules || {}).filter((r) => r && typeof r === 'object' && Array.isArray(r.relevant)).flatMap((r) => r.relevant.filter((x) => /tls_client_key_exchange_group/.test(x.expr || '')).map((x) => ({ ...x, zone: z.name }))));
  const rulesRead = zones.some((z) => Object.values(z.rules || {}).some((r) => r === 'none' || (r && typeof r === 'object')));
  if (rulesRead) add({ area: 6, id: 'L2', status: 'Info', finding: {
    evidence: 'Configured', zones: uniq(pqRules.map((r) => r.zone)),
    finding: pqRules.length ? t(`${pqRules.length} ${pqRules.length === 1 ? 'rule uses' : 'rules use'} the field \`cf.tls_client_key_exchange_group\` on ${list(uniq(pqRules.map((r) => r.zone)))}.`, `${pqRules.length} ${pqRules.length === 1 ? 'Regel nutzt' : 'Regeln nutzen'} das Feld \`cf.tls_client_key_exchange_group\` auf ${list(uniq(pqRules.map((r) => r.zone)))}.`) : t(`${allRulesRead ? 'No rule uses' : 'No rule that the assessment could read uses'} the field \`cf.tls_client_key_exchange_group\`.`, `${allRulesRead ? 'Keine Regel nutzt' : 'Keine lesbare Regel nutzt'} das Feld \`cf.tls_client_key_exchange_group\`.`),
    why: t('A rule that logs this field on sensitive paths shows which visitors don\'t use post-quantum key agreement, without blocking them. Workers can read the same value as `request.cf.tlsClientKeyExchangeGroup`.', 'Eine Regel, die dieses Feld auf sensiblen Pfaden protokolliert, zeigt, welche Besucher keinen Post-Quanten-Schlüsselaustausch nutzen, ohne sie zu blockieren. Workers lesen denselben Wert als `request.cf.tlsClientKeyExchangeGroup`.'),
    fix: pqRules.length ? t('No action needed.', 'Keine Maßnahme nötig.') : t('Decide whether you want such a log rule.', 'Entscheiden Sie, ob Sie eine solche Log-Regel wollen.'),
    owner: 'customer', service: 'Visibility setup', sources: ['S9', 'S14'] } });

  // ===== Area 7. DNS =====
  const dnssecZones = zones.filter((z) => ok(z.dnssec));
  const signed = dnssecZones.filter((z) => z.dnssec.status === 'active');
  if (dnssecZones.length) {
    const algs = uniq(signed.map((z) => z.dnssec.algorithm));
    add({ area: 7, id: 'D1', status: 'Info', finding: {
      evidence: 'Configured', zones: signed.map((z) => z.name),
      finding: signed.length ? t(`${zn(signed)} ${signed.length === 1 ? 'signs' : 'sign'} with DNSSEC algorithm ${list(algs)}.${signed.length < dnssecZones.length ? ` ${zn(dnssecZones.filter((z) => !signed.includes(z)))} ${dnssecZones.length - signed.length === 1 ? 'has' : 'have'} DNSSEC off.` : ''}`, `${zn(signed)} ${signed.length === 1 ? 'signiert' : 'signieren'} mit DNSSEC-Algorithmus ${list(algs)}.${signed.length < dnssecZones.length ? ` Auf ${zn(dnssecZones.filter((z) => !signed.includes(z)))} ist DNSSEC aus.` : ''}`) : t('DNSSEC is off on every zone.', 'DNSSEC ist auf keiner Zone eingeschaltet.'),
      why: t('DNSSEC signatures are classical today. Algorithm 13 is ECDSA P-256 with SHA-256. The P-256 distrust in browsers concerns certificates, not DNSSEC.', 'DNSSEC-Signaturen sind heute klassisch. Algorithmus 13 ist ECDSA P-256 mit SHA-256. Das P-256-Misstrauen der Browser betrifft Zertifikate, nicht DNSSEC.'),
      fix: t('No action needed for post-quantum.', 'Für Post-Quanten keine Maßnahme nötig.'),
      owner: 'none', service: 'None', sources: ['S23'] } });
  }

  // ===== Areas from checks =====
  const result = Object.fromEntries([1, 2, 3, 4, 5, 6, 7].map((a) => [a, areaResult(checks.filter((c) => c.area === a))]));
  const st = Object.fromEntries(Object.entries(result).map(([a, x]) => [a, x.status]));

  // ===== area stat and why =====
  const shares = withTraffic.map((z) => z.analytics.visitorPqShare);
  const lo = Math.round(Math.min(...shares)), hi = Math.round(Math.max(...shares));
  const areas = [];
  {
    const why = [];
    if (tls13Off.length) why.push(t(`TLS 1.3 is off on ${zn(tls13Off)}.`, `TLS 1.3 ist auf ${zn(tls13Off)} aus.`));
    else if (withSettings.length && !zones.some((z) => lacks(z, 'tls_1_3'))) why.push(t('Every zone supports TLS 1.3.', 'Jede Zone unterstützt TLS 1.3.'));
    if (withTraffic.length) why.push(t(`In the last ${hours} hours, ${list(withTraffic.map((z) => `${pct(z.analytics.visitorPqShare)} of TLS requests on ${z.name}`))} used X25519MLKEM768.`, `In den letzten ${hours} Stunden nutzten ${list(withTraffic.map((z) => `${pct(z.analytics.visitorPqShare)} der TLS-Anfragen auf ${z.name}`))} X25519MLKEM768.`));
    if (radarTested.length) why.push(radarNoPq.length ? t(`Radar found no post-quantum support on ${radarNoPq.length} of ${radarTested.length} tested hostnames.`, `Radar fand auf ${radarNoPq.length} von ${radarTested.length} getesteten Hostnamen keine Post-Quanten-Unterstützung.`) : t(`Radar found post-quantum support on ${radarTested.length === 1 ? 'the hostname' : `all ${radarTested.length} hostnames`} it tested.`, `Radar fand Post-Quanten-Unterstützung auf ${radarTested.length === 1 ? 'dem getesteten Hostnamen' : `allen ${radarTested.length} getesteten Hostnamen`}.`));
    if (gapWhy(1)) why.push(gapWhy(1));
    if (edgeUnseen.length) why.push(t(`Nothing measured confirms post-quantum key agreement on ${zn(edgeUnseen)}.`, `Keine Messung bestätigt Post-Quanten-Schlüsselaustausch auf ${zn(edgeUnseen)}.`));
    const stat = gaps[1].length && !withSettings.length ? t('Visitor settings not readable', 'Besuchereinstellungen nicht lesbar')
      : tls13Off.length ? t(`TLS 1.3 off on ${tls13Off.length} ${tls13Off.length === 1 ? 'zone' : 'zones'}`, `TLS 1.3 aus auf ${tls13Off.length} ${tls13Off.length === 1 ? 'Zone' : 'Zonen'}`)
      : withTraffic.length ? (lo === hi ? t(`${pct(lo)} post-quantum`, `${pct(lo)} Post-Quanten`) : t(`${lo} to ${pct(hi)} post-quantum per zone`, `${lo} bis ${pct(hi)} Post-Quanten pro Zone`))
      : t('No visitor traffic measured', 'Kein Besucherverkehr gemessen');
    areas.push({ id: 1, ...result[1], stat, why: why.join(' ') || t('The visitor settings couldn\'t be read.', 'Die Besuchereinstellungen konnten nicht gelesen werden.') });
  }
  {
    const why = [];
    if (up256.length) why.push(t(`${up256.length} uploaded ${up256.length === 1 ? 'certificate' : 'certificates'} probably ${up256.length === 1 ? 'has' : 'have'} a P-256 CA and must be replaced before ${date(DEADLINE_WINDOWS)}.`, `${up256.length} hochgeladene Zertifikate haben wahrscheinlich eine P-256-CA und müssen vor dem ${date(DEADLINE_WINDOWS)} ersetzt werden.`));
    else if (!uploaded.length && !keylessZones.length && !gaps[2].length) why.push(t('The zones have no uploaded or Keyless certificates.', 'Die Zonen haben keine hochgeladenen oder Keyless-Zertifikate.'));
    if (n256) why.push(asOf < DEADLINE_MANAGED ? t(`Cloudflare plans to reissue the ${nf(n256)} managed ECDSAWithSHA256 certificates on P-384 by ${date(DEADLINE_MANAGED)}.`, `Cloudflare plant, die ${nf(n256)} verwalteten ECDSAWithSHA256-Zertifikate bis zum ${date(DEADLINE_MANAGED)} auf P-384 neu auszustellen.`) : t(`${nf(n256)} managed certificates still use ECDSAWithSHA256 after ${date(DEADLINE_MANAGED)}.`, `${nf(n256)} verwaltete Zertifikate nutzen nach dem ${date(DEADLINE_MANAGED)} noch ECDSAWithSHA256.`));
    else if (certZones.length) why.push(isAll(certZones) ? t('The managed certificates use P-384 or RSA chains.', 'Die verwalteten Zertifikate nutzen P-384- oder RSA-Ketten.') : t(`The managed certificates on ${zn(certZones)} use P-384 or RSA chains.`, `Die verwalteten Zertifikate auf ${zn(certZones)} nutzen P-384- oder RSA-Ketten.`));
    if (gapWhy(2)) why.push(gapWhy(2));
    const stat = up256.length ? t(`${up256.length} uploaded P-256 chain ${up256.length === 1 ? 'certificate' : 'certificates'}`, `${up256.length} hochgeladene P-256-Zertifikate`) : n256 ? (asOf < DEADLINE_MANAGED ? t(`${nf(n256)} certificates to reissue by ${date(DEADLINE_MANAGED).replace(/ \d{4}$/, '')}`, `${nf(n256)} Zertifikate neu bis ${date(DEADLINE_MANAGED).replace(/ \d{4}$/, '')}`) : t(`${nf(n256)} certificates still on P-256`, `${nf(n256)} Zertifikate noch P-256`)) : gaps[2].length ? t('Certificates not readable', 'Zertifikate nicht lesbar') : t('Managed certificates on P-384 or RSA', 'Verwaltete Zertifikate auf P-384 oder RSA');
    areas.push({ id: 2, ...result[2], stat, why: why.join(' ') || t('The certificates couldn\'t be read.', 'Die Zertifikate konnten nicht gelesen werden.') });
  }
  {
    const why = [];
    if (noneDirect.length) why.push(t(`${noneDirect.length} direct ${noneDirect.length === 1 ? 'origin gets' : 'origins get'} no TLS or static RSA.`, `${noneDirect.length} direkte Origins bekommen kein TLS oder statisches RSA.`));
    if (kexOffEnt.length) why.push(t(`Automatic key exchange is off on ${kexOffEnt.length === zones.filter((z) => isEnterprise(z.plan)).length && kexOffEnt.length > 1 ? `the ${word(kexOffEnt.length)} Enterprise zones` : zn(kexOffEnt)}.`, `Automatic Key Exchange ist auf ${zn(kexOffEnt)} aus.`));
    if (originless && kexOffEnt.length) why.push(t(`Outbound calls from ${nf(originless)} Worker hostnames follow this setting.`, `Ausgehende Aufrufe von ${nf(originless)} Worker-Hostnamen folgen dieser Einstellung.`));
    const dnsAll = isAll(dnsZones);
    if (dnsAll && !direct && !otherZone && (tunnelRecs || product || originless)) why.push(t('All proxied hostnames go to Cloudflare Tunnel, Workers or other Cloudflare products.', 'Alle Hostnamen hinter dem Proxy gehen an Cloudflare Tunnel, Workers oder andere Cloudflare-Produkte.'));
    else if (direct + otherZone) why.push(t(direct + otherZone === 1 ? 'One proxied record points to a direct origin.' : `${nf(direct + otherZone)} proxied records point to direct origins.`, direct + otherZone === 1 ? 'Ein Eintrag hinter dem Proxy zeigt auf einen direkten Origin.' : `${nf(direct + otherZone)} Einträge hinter dem Proxy zeigen auf direkte Origins.`));
    if (untestedCount) why.push(t(untestedCount === direct ? `There is no measurement and no test for ${direct === 1 ? 'it' : 'them'}.` : `${nf(untestedCount)} of them ${untestedCount === 1 ? 'has' : 'have'} no measurement and no test.`, untestedCount === direct ? 'Dafür gibt es weder eine Messung noch einen Test.' : `Für ${nf(untestedCount)} davon gibt es weder eine Messung noch einen Test.`));
    const workerFails = uniq([...[...workerInfo.keys()].flatMap((z) => workerHosts(z, 'fail')), ...looseHosts('fail')]);
    if (workerFails.length) why.push(t(`Workers call ${nf(workerFails.length)} outside ${workerFails.length === 1 ? 'host that doesn\'t' : 'hosts that don\'t'} support X25519MLKEM768.`, `Workers rufen ${nf(workerFails.length)} ${workerFails.length === 1 ? 'externen Host auf, der X25519MLKEM768 nicht unterstützt' : 'externe Hosts auf, die X25519MLKEM768 nicht unterstützen'}.`));
    if (openPathZones.length) why.push(t('Some origin paths, such as Worker calls or load balancer pools, have no test.', 'Einige Wege zum Origin, etwa Worker-Aufrufe oder Load-Balancer-Pools, sind nicht getestet.'));
    if (kexOpen.length) why.push(t('No measured connection to an origin used X25519MLKEM768.', 'Keine gemessene Verbindung zu einem Origin nutzte X25519MLKEM768.'));
    if (gapWhy(3)) why.push(gapWhy(3));
    const o4 = checks.find((c) => c.id === 'O4');
    const stat = noneDirect.length ? t(`${noneDirect.length} ${noneDirect.length === 1 ? 'origin' : 'origins'} without TLS or with RSA`, `${noneDirect.length} Origins ohne TLS oder mit RSA`)
      : weakModeDirect.length ? t('Origins without TLS', 'Origins ohne TLS')
      : o4 && o4.status === 'Red' ? t('PQ required, but an origin lacks it', 'PQ verlangt, aber ein Origin kann es nicht')
      : failed.length ? t(`${failed.length} ${failed.length === 1 ? 'origin' : 'origins'} failed the origin test`, `${failed.length} Origins ohne bestandenen Test`)
      : classicalHosts.length ? t(`${classicalHosts.length} ${classicalHosts.length === 1 ? 'origin' : 'origins'} without post-quantum`, `${classicalHosts.length} Origins ohne Post-Quanten`)
      : workerFails.length ? t(`${workerFails.length} Worker ${workerFails.length === 1 ? 'destination' : 'destinations'} without post-quantum`, `${workerFails.length} Worker-${workerFails.length === 1 ? 'Ziel' : 'Ziele'} ohne Post-Quanten`)
      : weakOver.length ? t('A rule turns off TLS to origins', 'Eine Regel schaltet TLS zu Origins aus')
      : draftHosts.length ? t(`${draftHosts.length} ${draftHosts.length === 1 ? 'origin' : 'origins'} on the draft group`, `${draftHosts.length} Origins mit der Entwurfsgruppe`)
      : kexOffEnt.length ? t(`Automatic key exchange off on ${kexOffEnt.length} ${kexOffEnt.length === 1 ? 'zone' : 'zones'}`, `Automatic Key Exchange aus auf ${kexOffEnt.length} ${kexOffEnt.length === 1 ? 'Zone' : 'Zonen'}`)
      : untestedCount ? t(`${nf(untestedCount)} of ${nf(direct)} direct origins untested`, `${nf(untestedCount)} von ${nf(direct)} Origins ungetestet`)
      : gaps[3].length ? t('Origin settings not readable', 'Origin-Einstellungen nicht lesbar')
      : openPathZones.length ? t('Origin paths without a test', 'Wege zum Origin ohne Test')
      : kexOpen.length ? t('No measured PQ connection to an origin', 'Keine PQ-Verbindung zum Origin gemessen')
      : direct ? t(`${nf(direct)} direct ${direct === 1 ? 'origin' : 'origins'} with evidence`, `${nf(direct)} direkte Origins belegt`)
      : otherTests.length ? t(`${otherTests.length} origin ${otherTests.length === 1 ? 'target' : 'targets'} tested`, `${otherTests.length} Origin-Ziele getestet`)
      : t('No direct origins', 'Keine direkten Origins');
    areas.push({ id: 3, ...result[3], stat, why: why.join(' ') || t('The origin settings couldn\'t be read.', 'Die Origin-Einstellungen konnten nicht gelesen werden.') });
  }
  {
    const why = [aopOn.length ? t(`Authenticated Origin Pulls is on for ${zn(aopOn)}.`, `Authenticated Origin Pulls ist für ${zn(aopOn)} an.`) : t('Authenticated Origin Pulls is off', 'Authenticated Origin Pulls ist aus')];
    if (!aopOn.length) why[0] += cotsZones.length || zones.some((z) => unread(z.customOriginTrustStore)) ? '.' : t(' and the Custom Origin Trust Store is empty.', ' und der Custom Origin Trust Store ist leer.');
    if (cotsZones.length) why.push(t(`${zn(cotsZones)} use the Custom Origin Trust Store.`, `${zn(cotsZones)} nutzen den Custom Origin Trust Store.`));
    const noOrigin = isAll(dnsZones) && !direct && !otherZone;
    if (noOrigin) why.push(t('All origins are Tunnel or Cloudflare products, so neither is needed today.', 'Alle Origins sind Tunnel oder Cloudflare-Produkte, daher ist beides heute nicht nötig.'));
    const stat = noOrigin ? t('Not needed for today\'s origins', 'Für heutige Origins nicht nötig') : aopOn.length ? t(`Origin Pulls on ${aopOn.length} ${aopOn.length === 1 ? 'zone' : 'zones'}`, `Origin Pulls auf ${aopOn.length} ${aopOn.length === 1 ? 'Zone' : 'Zonen'}`) : t('No origin authentication yet', 'Noch keine Origin-Authentifizierung');
    areas.push({ id: 4, ...result[4], stat, why: why.join(' ') });
  }
  {
    const why = [];
    const live = (tunnels || []).filter((x) => x.conns > 0);
    if (live.length) why.push(t(`${live.length === 1 ? 'The tunnel runs' : `${word(live.length)[0].toUpperCase() + word(live.length).slice(1)} tunnels run`} cloudflared ${list(uniq(live.flatMap((x) => x.versions)))}.`, `${live.length === 1 ? 'Der Tunnel nutzt' : `${live.length} Tunnel nutzen`} cloudflared ${list(uniq(live.flatMap((x) => x.versions)))}.`));
    const masqueAll = checks.some((c) => c.id === 'Z2' && c.status === 'Green');
    if (masqueAll) why.push(t('Every device profile uses MASQUE.', 'Jedes Geräteprofil nutzt MASQUE.'));
    const z2red = checks.some((c) => c.id === 'Z2' && c.status === 'Red');
    if (z2red) why.push(t('Some device profiles use WireGuard.', 'Einige Geräteprofile nutzen WireGuard.'));
    const nOpen = ipsecOpen.length, nClassical = ipsecClassical.length;
    if (nClassical) why.push(t(`${nClassical} IPsec ${nClassical === 1 ? 'tunnel runs' : 'tunnels run'} without ML-KEM.`, `${nClassical} IPsec-Tunnel ${nClassical === 1 ? 'läuft' : 'laufen'} ohne ML-KEM.`));
    if (nOpen) why.push(t(`Nothing shows the key agreement of ${nOpen} IPsec ${nOpen === 1 ? 'tunnel' : 'tunnels'}.`, `Für ${nOpen} IPsec-Tunnel ist der Schlüsselaustausch nicht belegt.`));
    if (gapWhy(5)) why.push(gapWhy(5));
    if (gre) why.push(t(`${nf(gre)} GRE ${gre === 1 ? 'tunnel carries' : 'tunnels carry'} unencrypted traffic.`, `${nf(gre)} GRE-Tunnel übertragen unverschlüsselt.`));
    const bitsEn = [masqueAll ? 'MASQUE everywhere' : z2red ? 'WireGuard profiles' : null, nClassical ? `${nClassical} IPsec without ML-KEM` : nOpen ? `${nOpen} IPsec ${nOpen === 1 ? 'tunnel' : 'tunnels'} to check` : gaps[5].length ? 'some settings not readable' : null].filter(Boolean);
    const bitsDe = [masqueAll ? 'Überall MASQUE' : z2red ? 'WireGuard-Profile' : null, nClassical ? `${nClassical} IPsec ohne ML-KEM` : nOpen ? `${nOpen} IPsec-Tunnel prüfen` : gaps[5].length ? 'teils nicht lesbar' : null].filter(Boolean);
    const bits = t(bitsEn, bitsDe).join(', ');
    const stat = (bits && bits[0].toUpperCase() + bits.slice(1)) || (live.length ? t(`${live.length} healthy ${live.length === 1 ? 'tunnel' : 'tunnels'}`, `${live.length} aktive Tunnel`) : t('Cloudflare One not in use', 'Cloudflare One nicht genutzt'));
    areas.push({ id: 5, ...result[5], stat, why: why.join(' ') || (st[5] === 'Not checked' ? t('The Cloudflare One settings couldn\'t be read.', 'Die Cloudflare-One-Einstellungen konnten nicht gelesen werden.') : t('The account has no tunnels, device profiles or IPsec tunnels.', 'Der Account hat keine Tunnel, Geräteprofile oder IPsec-Tunnel.')) });
  }
  {
    const l1 = checks.find((c) => c.id === 'L1'), l1u = checks.find((c) => c.id === 'L1u');
    const why = [l1 && l1.finding ? l1.finding.finding : l1 && l1.status === 'Green' ? l1.inPlace : '', l1u ? l1u.finding.finding : ''].filter(Boolean).join(' ');
    const pqR = pqRules.length ? t(` ${pqRules.length} ${pqRules.length === 1 ? 'rule uses' : 'rules use'} the key exchange field.`, ` ${pqRules.length} ${pqRules.length === 1 ? 'Regel nutzt' : 'Regeln nutzen'} das Feld zum Schlüsselaustausch.`) : allRulesRead ? t(' No rule uses the key exchange field yet.', ' Noch keine Regel nutzt das Feld zum Schlüsselaustausch.') : '';
    const stat = l1 && l1.status === 'Amber' ? t('Key exchange fields missing in Logpush', 'Felder fehlen in Logpush') : l1 && l1.status === 'Green' ? t('Both key exchange fields logged', 'Beide Felder werden geloggt') : l1u ? t('Logpush fields not verified', 'Logpush-Felder nicht belegt') : t('No HTTP request logs', 'Keine HTTP-Logs');
    areas.push({ id: 6, ...result[6], stat, why: ((why || '') + (rulesRead ? pqR : '')).trim() || t('The logging settings couldn\'t be read.', 'Die Logging-Einstellungen konnten nicht gelesen werden.') });
  }
  {
    const d1 = checks.find((c) => c.id === 'D1');
    areas.push({ id: 7, ...result[7], stat: dnssecZones.length ? t(`DNSSEC on ${signed.length} of ${dnssecZones.length} ${dnssecZones.length === 1 ? 'zone' : 'zones'}${isAll(dnssecZones) ? '' : ' read'}`, `DNSSEC auf ${signed.length} von ${dnssecZones.length} ${isAll(dnssecZones) ? '' : 'gelesenen '}Zonen`) : t('DNSSEC not readable', 'DNSSEC nicht lesbar'), why: d1 ? d1.finding.finding : t('DNSSEC couldn\'t be read.', 'DNSSEC konnte nicht gelesen werden.') });
  }

  // ===== findings, actions =====
  const findings = checks.filter((c) => c.finding).map((c) => {
    const f = { id: c.id, status: c.status, ...c.finding };
    delete f.action;
    if (!f.zones || !f.zones.length) delete f.zones;
    return f;
  });
  const byTier = { week: [], quarter: [], programme: [] };
  const tierOrder = (c) => (c.dated ? 0 : c.status === 'Red' ? 1 : c.status === 'Amber' ? 2 : c.status === 'Unverified' ? 3 : 4);
  checks.filter((c) => c.finding && c.finding.action).sort((a, b) => tierOrder(a) - tierOrder(b)).forEach((c) => byTier[c.finding.action.tier].push({ text: c.finding.action.text, refs: [c.id] }));
  byTier.programme.push({ text: t('Roll out post-quantum ML-DSA-44 certificates across all tunnel replicas on cloudflared 2026.12.2 or later once out of beta. Cloudflare plans them as the default in Feb 2027.', 'Rollen Sie Post-Quanten-Zertifikate mit ML-DSA-44 nach der Beta auf allen Tunnel-Replikaten ab cloudflared 2026.12.2 aus. Cloudflare plant sie ab Feb. 2027 als Standard.') });
  if (!tunnels || !tunnels.length) byTier.programme.pop();
  byTier.programme.push({ text: t('Check the systems outside Cloudflare, starting with the identity providers, the internal PKI and the TLS stack of each origin service. Start a crypto inventory.', 'Prüfen Sie die Systeme außerhalb von Cloudflare, zuerst die Identity Provider, die interne PKI und den TLS-Stack jedes Origin-Dienstes. Beginnen Sie ein Krypto-Inventar.') });

  // ===== meta, summary, timeline, coverage, method, zones =====
  const nextReview = asOf < '2027-01-15' ? '2027-01-18' : addDays(asOf, 90);
  const plans = uniq(zones.map((z) => String(z.plan || '').replace(/ Website$/, '')));
  const customer = opts.customer || (collection.account && collection.account.name) || 'Customer';
  const scoring = {};
  const redArea1 = st[1] === 'Red', redArea3 = st[3] === 'Red';
  if (redArea1 || redArea3) {
    // The share of the traffic that the Red findings affect. Without analytics on a zone with a Red, or without any traffic,
    // assume that the Red covers most of it. A failed read must not help.
    const redZones = (area, not) => zones.filter((z) => checks.some((c) => c.area === area && c.status === 'Red' && c.id !== not && c.finding && arr(c.finding.zones).includes(z.name)));
    const heavy = (zs) => zs.length > 0 && (!totalVisitorTls || zs.some((z) => !!z.analytics.error) || sum(zs.map((z) => z.analytics.visitorTlsRequests || 0)) / totalVisitorTls > 0.5);
    const originTotal = sum(zones.flatMap((z) => parseGroups(z.analytics && z.analytics.originGroups).filter((g) => g.g !== 'UNK').map((g) => g.n)));
    // O3 names single hosts, so their share of the origin requests counts instead of the whole zone.
    const redOrigin = originTotal ? sum(noneDirect.map((h) => h.n)) / originTotal : 0;
    scoring.redCoversMostTraffic = (redArea1 && heavy(redZones(1))) || (redArea3 && (redOrigin > 0.5 || heavy(redZones(3, 'O3')) || redZones(3).some((z) => !!z.analytics.error)));
  }
  const { score, label, minScore, maxScore, scoredCount, verifiedCount, unverifiedCount, infoCount } = computeScore(areas, scoring);
  const labelWord = { 'Ready': t('ready', 'bereit'), 'Mostly ready': t('mostly ready', 'weitgehend bereit'), 'Partly ready': t('partly ready', 'teilweise bereit'), 'Not ready': t('not ready', 'nicht bereit'), 'Not fully verified': t('not fully verified', 'nicht vollständig belegt') }[label];
  const overall = totalVisitorTls ? Math.round((sum(withTraffic.map((z) => z.analytics.visitorPqShare * z.analytics.visitorTlsRequests)) / totalVisitorTls) * 10) / 10 : null;
  const prev = opts.previousReport && opts.previousReport.meta && typeof opts.previousReport.meta.collectedAt === 'string' ? { ...opts.previousReport, findings: arr(opts.previousReport.findings).filter((f) => f && typeof f.id === 'string'), areas: arr(opts.previousReport.areas).filter(Boolean) } : null;
  let delta = null;
  let history = [{ date: collection.collectedAt, score, label, runNumber: 1 }];
  if (prev) {
    const prevScore = prev.facts && typeof prev.facts.score === 'number' ? prev.facts.score : null;
    const isOpen = (f) => ['Red', 'Amber', 'Unverified'].includes(f.status);
    const prevOpen = (prev.findings || []).filter(isOpen);
    const curOpen = findings.filter(isOpen);
    const prevBy = new Map(prevOpen.map((f) => [f.id, f])), curIds = new Set(curOpen.map((f) => f.id));
    const base = (id) => (/^[A-Z]\d+/.exec(id) || [id])[0];
    // A finding that disappeared because its area or check can no longer be read isn't resolved.
    const lostRead = (f) => gaps[areaOf(f.id)] && gaps[areaOf(f.id)].length > 0;
    // The suffix of an ID depends on the other findings, so an open finding with the same number means that it isn't resolved.
    const lostProof = (f) => curOpen.some((x) => base(x.id) === base(f.id));
    const gone = prevOpen.filter((f) => !curIds.has(f.id));
    // Other rules can drop a finding without any change in the account, so nothing counts as resolved then.
    const resolved = (prev.meta.rulesVersion || null) !== RULES_VERSION ? [] : gone.filter((f) => !lostRead(f) && !lostProof(f)).map((f) => f.id);
    const stillOpen = curOpen.filter((f) => prevBy.has(f.id)).map((f) => f.id);
    const newFindings = curOpen.filter((f) => !prevBy.has(f.id)).map((f) => f.id);
    const prevAreas = new Map((prev.areas || []).map((a) => [a.id, a]));
    const areaChanges = areas.filter((a) => prevAreas.has(a.id) && prevAreas.get(a.id).status !== a.status).map((a) => ({ id: a.id, from: prevAreas.get(a.id).status, to: a.status }));
    // The areas that lost points, and in them the findings that are new or got worse.
    const lost = new Set(areas.filter((a) => areaPoints(a) !== null && prevAreas.has(a.id) && areaPoints(a) < (areaPoints(prevAreas.get(a.id)) ?? 10)).map((a) => a.id));
    const causes = curOpen.filter((f) => lost.has(areaOf(f.id)) && (!prevBy.has(f.id) || RANK[f.status] < RANK[prevBy.get(f.id).status] || (f.status === 'Unverified' && prevBy.get(f.id).status === 'Amber')))
      .sort((a, b) => RANK[a.status] - RANK[b.status]).map((f) => f.id);
    const previousRules = prev.meta.rulesVersion || null;
    const scoreDelta = (typeof score === 'number' && typeof prevScore === 'number') ? score - prevScore : null;
    const prevHist = Array.isArray(prev.history) && prev.history.length
      ? prev.history
      : [{ date: prev.meta.collectedAt, score: prevScore, label: prev.facts && prev.facts.label, runNumber: (prev.delta && prev.delta.runNumber) || 1 }];
    const runNumber = prevHist.length + 1;
    history = [...prevHist, { date: collection.collectedAt, score, label, runNumber }];
    delta = {
      runNumber,
      previousDate: prev.meta.collectedAt,
      previousScore: prevScore,
      previousLabel: prev.facts && prev.facts.label,
      scoreDelta,
      resolved,
      stillOpen,
      newFindings,
      causes,
      areaChanges,
      previousRules,
      rulesChanged: previousRules !== RULES_VERSION,
    };
  }

  const gapNote = unverifiedCount ? t(` Evidence is missing for ${unverifiedCount} of the ${scoredCount} scored areas, so the score can be anywhere from ${minScore} to ${maxScore}.`, ` ${unverifiedCount === 1 ? 'Für einen' : `Für ${unverifiedCount}`} der ${scoredCount} bewerteten Bereiche fehlen Belege, daher kann der Score zwischen ${minScore} und ${maxScore} liegen.`) : '';
  const sum1 = (label === 'Not fully verified'
    ? t(`${customer} scores ${score ?? 'no score'} of 100, and its readiness for post-quantum encryption is ${labelWord}.`, `${customer} erreicht ${score ?? 'keinen Wert'} von 100 Punkten, und die Bereitschaft für Post-Quanten-Verschlüsselung ist ${labelWord}.`)
    : t(`${customer} scores ${score ?? 'no score'} of 100 and is ${labelWord} for post-quantum encryption.`, `${customer} erreicht ${score ?? 'keinen Wert'} von 100 Punkten und ist ${labelWord} für Post-Quanten-Verschlüsselung.`)) + gapNote;
  const sum2 = withTraffic.length
    ? (radarTested.length && !radarNoPq.length
      ? (lo === hi ? t(`Every tested hostname offers X25519MLKEM768, and ${pct(lo)} of TLS requests used it in the last ${hours} hours.`, `Jeder getestete Hostname bietet X25519MLKEM768 an, und ${pct(lo)} der TLS-Anfragen nutzten es in den letzten ${hours} Stunden.`)
        : t(`Every tested hostname offers X25519MLKEM768, and ${lo} to ${pct(hi)} of TLS requests per zone used it in the last ${hours} hours.`, `Jeder getestete Hostname bietet X25519MLKEM768 an, und ${lo} bis ${pct(hi)} der TLS-Anfragen pro Zone nutzten es in den letzten ${hours} Stunden.`))
      : t(`${pct(overall)} of TLS requests used X25519MLKEM768 in the last ${hours} hours.`, `${pct(overall)} der TLS-Anfragen nutzten in den letzten ${hours} Stunden X25519MLKEM768.`))
    : '';
  const firstWeek = checks.filter((c) => c.finding && c.finding.action && c.finding.action.tier === 'week').sort((a, b) => tierOrder(a) - tierOrder(b))[0];
  const sum3 = firstWeek ? firstWeek.finding.finding.split(/(?<=\.)\s/)[0] : '';
  const sum4 = firstWeek ? (firstWeek.finding.action.lead || t('This is the first step in the action plan.', 'Das ist der erste Schritt im Maßnahmenplan.')) : t('No action is due this week.', 'Diese Woche ist keine Maßnahme fällig.');
  const areaLabel = (id) => t(['', 'Visitor connection', 'Edge certificates', 'Origin connection', 'Origin authentication', 'Cloudflare One', 'Visibility and policy', 'DNS'], ['', 'Besucherverbindung', 'Edge-Zertifikate', 'Origin-Verbindung', 'Origin-Authentifizierung', 'Cloudflare One', 'Sichtbarkeit und Richtlinien', 'DNS'])[id];
  const causeText = delta ? uniq(delta.causes.map((id) => areaOf(id))).map((a) => t(`${list(delta.causes.filter((id) => areaOf(id) === a))} (${areaLabel(a)})`, `${list(delta.causes.filter((id) => areaOf(id) === a))} (${areaLabel(a)})`)) : [];
  const dropText = !delta ? '' : delta.causes.length ? t(`, because of ${some(causeText, 8)}`, `, wegen ${some(causeText, 8)}`)
    : delta.areaChanges.length ? t(`, because the status of ${list(delta.areaChanges.map((c) => areaLabel(c.id)))} changed`, `, weil sich der Status von ${list(delta.areaChanges.map((c) => areaLabel(c.id)))} geändert hat`) : '';
  const rulesText = delta && delta.rulesChanged ? t(` The earlier report used other rules (${delta.previousRules || 'no version'} instead of ${RULES_VERSION}), so the two scores aren't directly comparable.`, ` Der frühere Bericht nutzte andere Regeln (${delta.previousRules || 'ohne Version'} statt ${RULES_VERSION}), daher sind die beiden Werte nicht direkt vergleichbar.`) : '';
  const sumDelta = delta && typeof delta.scoreDelta === 'number'
    ? (delta.scoreDelta > 0
      ? t(` That is up ${delta.scoreDelta} points from ${delta.previousScore} on ${date(delta.previousDate.slice(0, 10))}${delta.resolved.length ? `, with ${list(delta.resolved)} resolved` : ''}.`, ` Das sind ${delta.scoreDelta} Punkte mehr als die ${delta.previousScore} Punkte vom ${date(delta.previousDate.slice(0, 10))}${delta.resolved.length ? `, nachdem ${list(delta.resolved)} behoben ${delta.resolved.length === 1 ? 'wurde' : 'wurden'}` : ''}.`)
      : delta.scoreDelta < 0
        ? t(` That is down ${Math.abs(delta.scoreDelta)} points from ${delta.previousScore} on ${date(delta.previousDate.slice(0, 10))}${dropText}.`, ` Das sind ${Math.abs(delta.scoreDelta)} Punkte weniger als die ${delta.previousScore} Punkte vom ${date(delta.previousDate.slice(0, 10))}${dropText}.`)
        : t(` The score is unchanged from ${date(delta.previousDate.slice(0, 10))}.`, ` Der Score ist unverändert gegenüber dem ${date(delta.previousDate.slice(0, 10))}.`))
    : '';
  const summary = [sum1 + sumDelta + rulesText, sum2, sum3, sum4].filter(Boolean).join(' ');

  const timeline = [
    { date: (collection.collectedAt || asOf).slice(0, 10), label: t('Data collected', 'Daten erhoben') },
    { date: DEADLINE_MANAGED, label: t('Cloudflare plans to reissue managed certificates on P-384', 'Cloudflare plant die Neuausstellung verwalteter Zertifikate auf P-384') },
    { date: nextReview, label: t('Rerun this assessment', 'Assessment wiederholen'), highlight: true },
    { date: DEADLINE_WINDOWS, label: t('Windows distrusts P-256 CA certificates', 'Windows misstraut P-256-CA-Zertifikaten') },
    { date: DEADLINE_BROWSERS, label: t('Chrome, Apple and Edge distrust P-256 CA certificates', 'Chrome, Apple und Edge misstrauen P-256-CA-Zertifikaten') },
  ].filter((x) => x.date >= asOf || x.label === t('Data collected', 'Daten erhoben')).sort((a, b) => a.date.localeCompare(b.date));

  coverage.push(t(`The analytics cover ${hours} hours.${zones.filter((z) => !withTraffic.includes(z)).length ? ` ${zn(zones.filter((z) => !withTraffic.includes(z)))} had no measured TLS traffic in that window.` : ''}`, `Die Analysedaten umfassen ${hours} Stunden.${zones.filter((z) => !withTraffic.includes(z)).length ? ` ${zn(zones.filter((z) => !withTraffic.includes(z)))} hatte in diesem Zeitraum keinen gemessenen TLS-Verkehr.` : ''}`));
  if (n256) coverage.push(t('The certificate signature only suggests the key type of the issuing CA (C2).', 'Die Zertifikatssignatur deutet den Schlüsseltyp der ausstellenden CA nur an (C2).'));
  const s = collection.stats || {};
  if (s.partial && s.partial.length) coverage.push(t(`Some reads stopped early, so their results are incomplete: ${s.partial.join(', ')}.`, `Einige Abfragen endeten vorzeitig, ihre Ergebnisse sind unvollständig: ${s.partial.join(', ')}.`));
  if (s.errorPaths && s.errorPaths.length) coverage.push(t(`${s.errorPaths.length} reads failed with an error.`, `${s.errorPaths.length} Abfragen schlugen fehl.`));

  const route = { oauth: t('The customer signed in with Cloudflare and granted read scopes only.', 'Der Kunde hat sich bei Cloudflare angemeldet und nur Leserechte erteilt.'), token: t('The customer provided a read-only API token.', 'Der Kunde hat ein API-Token mit reinen Leserechten bereitgestellt.'), agent: t('A partner engineer ran the collector through the Cloudflare API MCP server.', 'Ein Partner-Engineer hat den Collector über den Cloudflare-API-MCP-Server ausgeführt.') }[opts.accessRoute || 'agent'];
  const supplied = [allTests.length ? t(`${allTests.length} origin ${allTests.length === 1 ? 'test' : 'tests'}`, `${allTests.length} Origin-Tests`) : '', proofs.length ? t(`the IKE status of ${proofs.length} IPsec ${proofs.length === 1 ? 'tunnel' : 'tunnels'}`, `der IKE-Status von ${proofs.length} IPsec-Tunneln`) : ''].filter(Boolean);
  const method = [
    route,
    t(`The collector \`scripts/collect.js\`, version ${collection.collectorVersion}, ran ${collection.batches || 1} ${(collection.batches || 1) === 1 ? 'time' : 'times'} through the Cloudflare API MCP server and read ${zones.length} ${zones.length === 1 ? 'zone' : 'zones'} plus the account. It made ${nf(s.ok || 0)} successful reads. The API denied ${nf(s.denied || 0)} reads, found nothing for ${nf(s.notFound || 0)} and refused ${nf(s.notOnPlan || 0)} as not available on the plan. The rules version is ${RULES_VERSION}.`,
      `Der Collector \`scripts/collect.js\`, Version ${collection.collectorVersion}, lief ${collection.batches || 1}-mal über den Cloudflare-API-MCP-Server und las ${zones.length} Zonen und den Account. Er machte ${nf(s.ok || 0)} erfolgreiche Abfragen. Die API verweigerte ${nf(s.denied || 0)} Abfragen, fand für ${nf(s.notFound || 0)} nichts und lehnte ${nf(s.notOnPlan || 0)} als nicht im Plan enthalten ab. Die Regelversion ist ${RULES_VERSION}.`),
    ...(supplied.length ? [t(`The person who ran the assessment supplied ${list(supplied)}. The tool reads these outputs but can't check where they come from.`, `Wer das Assessment ausgeführt hat, hat Folgendes geliefert, ${list(supplied)}. Das Tool liest diese Ausgaben, kann ihre Herkunft aber nicht prüfen.`)] : []),
    t(`Visitor and origin key exchange groups come from the GraphQL dataset \`httpRequestsAdaptiveGroups\` for ${hours} hours.${radarTested.length ? ` The Radar test \`post_quantum/tls/support\` checked the ${radarTested.length} busiest proxied hostnames.` : ''}`, `Die Gruppen des Schlüsselaustauschs von Besuchern und Origins stammen aus dem GraphQL-Datensatz \`httpRequestsAdaptiveGroups\` für ${hours} Stunden.${radarTested.length ? ` Der Radar-Test \`post_quantum/tls/support\` prüfte die ${radarTested.length} meistgenutzten Hostnamen hinter dem Proxy.` : ''}`),
  ];

  const modeName = (z) => { const m = ok(z.settings) ? z.settings.ssl : null; const n = { strict: 'Full (strict)', full: 'Full', flexible: 'Flexible', off: 'Off', origin_pull: 'Strict (SSL-only origin pull)' }[m] || m || '?'; return z.sslAutomaticMode === 'auto' ? n + t(', set automatically', ', automatisch gesetzt') : n; };
  const F = (en, de) => t(en, de);
  const zoneRows = allZones.filter((z) => zones.includes(z)).map((z) => {
    const ss = ok(z.settings) ? z.settings : {};
    const ec = ok(z.edgeCerts) ? z.edgeCerts : null;
    const ca = ok(z.universalSsl) ? z.universalSsl.ca : '';
    const counts = ok(z.dns) ? Object.entries(z.dns.counts || {}).map(([k, v]) => `${v} ${{ tunnel: 'Tunnel', originless: 'Worker', cloudflareProduct: F('Cloudflare product', 'Cloudflare-Produkt'), direct: F('direct', 'direkt'), otherZone: F('other zone', 'andere Zone'), privateIp: F('private IP', 'private IP') }[k] || k}`).join(', ') : '?';
    const og = z.analytics && !z.analytics.error ? parseGroups(z.analytics.originGroups).map((g) => g.g).join(', ') || F('none', 'keine') : '?';
    const lp = Array.isArray(z.logpush) ? (z.logpush.filter((j) => j.dataset === 'http_requests').map((j) => j.tlsFields.map((f) => '`' + f + '`').join(', ') || F('no TLS fields', 'keine TLS-Felder')).join('; ') || F('no job', 'kein Job')) : F('not readable', 'nicht lesbar');
    return {
      name: z.name,
      ...(z.analytics && typeof z.analytics.visitorPqShare === 'number' ? { visitorPqShare: z.analytics.visitorPqShare, visitorTlsRequests: z.analytics.visitorTlsRequests } : {}),
      facts: {
        [F('Plan', 'Plan')]: String(z.plan || '').replace(/ Website$/, ''),
        [F('Encryption mode', 'Verschlüsselungsmodus')]: modeName(z),
        [F('Minimum TLS / TLS 1.3 / ECH', 'Mindest-TLS / TLS 1.3 / ECH')]: ok(z.settings) ? `${ss.min_tls_version ?? '?'} / ${ss.tls_1_3 === 'zrt' ? F('on with 0-RTT', 'an mit 0-RTT') : ss.tls_1_3 ?? '?'} / ${ss.ech ?? '?'}` : '?',
        [F('TLS 1.2 ciphers', 'TLS-1.2-Cipher')]: ok(z.settings) && !lacks(z, 'ciphers') ? (arr(ss.ciphers).length ? `${ss.ciphers.length} ${arr(ss.ciphers).some(cipherIsStaticRsa) ? F('incl. static RSA', 'inkl. statischem RSA') : 'ECDHE'}` : F('Cloudflare default, incl. static RSA', 'Cloudflare-Standard, inkl. statischem RSA')) : '?',
        [F('Automatic key exchange', 'Automatic Key Exchange')]: typeof z.autoOriginKex === 'boolean' ? (z.autoOriginKex ? F('on', 'an') : F('off', 'aus')) : '?',
        [F('Compliance mode', 'Compliance-Modus')]: Array.isArray(z.originComplianceModes) ? (z.originComplianceModes.join(', ') || F('none', 'keiner')) : '?',
        [F('Certificates (active)', 'Zertifikate (aktiv)')]: ec ? `${ca ? ca[0].toUpperCase() + ca.slice(1) + ' ' : ''}${ec.activeEcdsaSha256} ECDSAWithSHA256, ${ec.activeEcdsaSha384} ECDSAWithSHA384, ${ec.activeRsa} RSA` : '?',
        [F('Proxied web records', 'Web-Einträge hinter dem Proxy')]: counts || F('none', 'keine'),
        [F(`Origin groups (${hours} h)`, `Origin-Gruppen (${hours} h)`)]: og,
        [F('Logpush TLS fields', 'Logpush-TLS-Felder')]: lp,
        DNSSEC: ok(z.dnssec) ? (z.dnssec.status === 'active' ? z.dnssec.keyType || z.dnssec.algorithm : F('off', 'aus')) : '?',
        HSTS: ok(z.settings) && !lacks(z, 'hsts') ? (ss.hsts === 'off' ? F('off', 'aus') : ss.hsts.replace(/^on max_age=(\d+).*/, (m0, s0) => (+s0 >= 86400 ? `${Math.round(+s0 / 86400)} ${+s0 >= 172800 ? F('days', 'Tage') : F('day', 'Tag')}` : `${s0} s`))) : '?',
      },
    };
  });

  // What the check never looks at, in the same words in every report. Keep in step with checks.md and the README.
  const notCovered = [
    t('Snippets, Cloud Connector and other Cloudflare products that send traffic without the origin settings of the zone.', 'Snippets, Cloud Connector und andere Cloudflare-Produkte, die Verkehr ohne die Origin-Einstellungen der Zone senden.'),
    t('Origins, load balancer pools and other targets without measured traffic or a supplied origin test. The check never connects to an origin itself.', 'Origins, Load-Balancer-Pools und andere Ziele ohne gemessenen Verkehr oder gelieferten Origin-Test. Die Prüfung verbindet sich nie selbst mit einem Origin.'),
    t('Internal traffic such as service bindings, Durable Objects, queues and other Worker bindings, and hosts outside the last 7 days of Worker analytics.', 'Interner Verkehr wie Service Bindings, Durable Objects, Queues und andere Worker-Bindings sowie Hosts außerhalb der letzten 7 Tage der Worker-Analyse.'),
    t('The code and configuration of origins, Workers and client applications, and the private keys of certificates.', 'Code und Konfiguration von Origins, Workers und Client-Anwendungen sowie die privaten Schlüssel von Zertifikaten.'),
    t('Services outside Cloudflare, such as identity providers and internal PKI. This report does not include the questions for the customer. It is not an audit or a certification.', 'Dienste außerhalb von Cloudflare wie Identity Provider und interne PKI. Die Fragen an den Kunden sind nicht Teil dieses Berichts. Er ist kein Audit und keine Zertifizierung.'),
    t('Visitor connections to DNS-only hostnames. They don\'t pass through Cloudflare, so only their records are read.', 'Besucherverbindungen zu DNS-only-Hostnamen. Sie laufen nicht über Cloudflare, daher werden nur ihre Einträge gelesen.'),
    t('Edge checks of proxied hostnames beyond the 8 busiest per zone. Radar tests only those, though the analytics cover the traffic.', 'Rand-Prüfungen proxierter Hostnamen außer den 8 meistgenutzten pro Zone. Der Radar-Test prüft nur diese, die Analysedaten umfassen jedoch den Verkehr.'),
    t('Zones outside the selected scope and other accounts.', 'Zonen außerhalb des gewählten Umfangs und andere Accounts.'),
  ];

  const report = {
    meta: {
      lang: L.de ? 'de' : 'en', customer, accountName: (collection.account && collection.account.name) || collection.accountId,
      plan: plans.join(', '), zoneCount: zones.length, collectedAt: collection.collectedAt, preparedBy: opts.preparedBy || t('Cloudflare partner', 'Cloudflare-Partner'),
      windowHours: hours, nextReview, rulesVersion: RULES_VERSION, accountId: collection.accountId,
    },
    summary,
    summarySource: 'template',
    areas,
    inPlace: checks.filter((c) => c.inPlace).map((c) => c.inPlace),
    findings,
    actions: byTier,
    timeline,
    coverage,
    notCovered,
    method,
    methodSources: radarTested.length ? ['S11'] : [],
    ...(Object.keys(scoring).length ? { scoring } : {}),
    zones: zoneRows,
    facts: { score, label, minScore, maxScore, scoredCount, verifiedCount, unverifiedCount, infoCount, overallVisitorPq: overall, directOrigins: { total: direct, withEvidence: direct - untestedCount } },
    history,
    ...(delta ? { delta } : {}),
  };
  return report;
}
