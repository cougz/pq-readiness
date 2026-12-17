// Rules engine: turns the merged collector output into report.json, deterministically.
// Every rule here implements a row of references/checks.md. The same input always gives the same
// statuses, findings, actions and text, in the Worker and in the CLI. Only the optional AI summary
// (lib/narrate.mjs) may reword the summary afterwards.

import { computeScore, RANK } from './score.mjs';

export const RULES_VERSION = '2026-12-17';
const DEADLINE_MANAGED = '2027-01-15';
const DEADLINE_WINDOWS = '2027-02-23';
const DEADLINE_BROWSERS = '2027-03-15';
const CLOUDFLARED_PQ_DEFAULT = [2026, 5, 0];

const isErr = (v) => typeof v === 'string' && /^(NO_PERMISSION|NOT_FOUND|NOT_AVAILABLE|ERROR|PARSE_ERROR)/.test(v);
const ok = (v) => v !== undefined && v !== null && !isErr(v);
const arr = (v) => (Array.isArray(v) ? v : []);
const sum = (xs) => xs.reduce((a, b) => a + b, 0);
const uniq = (xs) => [...new Set(xs)];
const verCmp = (a, b) => { for (let i = 0; i < 3; i++) { const d = (a[i] || 0) - (b[i] || 0); if (d) return d; } return 0; };
const parseVer = (s) => String(s).split('.').map((n) => parseInt(n, 10) || 0);
const isPQ = (g) => /MLKEM/i.test(g);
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
const cipherIsStaticRsa = (c) => !/ECDHE/i.test(c);

export function parseOriginTest(name, text) {
  const t = String(text || '');
  const target = (/target=(\S+)/.exec(t) || [])[1] || name;
  const sni = (/sni=(\S+)/.exec(t) || [])[1] || '';
  const result = (/RESULT: (\w+)/.exec(t) || [])[1] || 'UNKNOWN';
  const classical = (/Classical groups accepted:\s+(yes|no)/.exec(t) || [])[1] || null;
  const tls12 = (/TLS 1\.2 accepted:\s+(yes|no)/.exec(t) || [])[1] || null;
  const preferred = ((/Preferred group \(PQ\+classical\):\s+(.*)/.exec(t) || [])[1] || '').trim();
  return { name, target, sni, result, classical, tls12, preferred };
}

// ---------- the engine ----------
export function evaluate(collection, opts = {}) {
  const L = lang(opts.lang === 'de' ? 'de' : 'en');
  const { t, nf, pct, date, list, word } = L;
  const asOf = (opts.asOf || collection.collectedAt || new Date().toISOString()).slice(0, 10);
  const hours = (collection.zones.find((z) => z.analytics && z.analytics.hours) || {}).analytics?.hours || 24;
  const acct = collection.accountLevel || {};
  const allZones = collection.zones || [];
  const zones = allZones.filter((z) => z.status === 'active' && !z.paused);
  const outZones = allZones.filter((z) => !(z.status === 'active' && !z.paused));
  const zn = (zs) => list(zs.map((z) => z.name));
  const checks = []; // {area, id, status, finding?, inPlace?, action?}
  const coverage = [];
  const add = (c) => { checks.push(c); return c; };

  // Scope (G1)
  for (const z of outZones) coverage.push(z.paused
    ? t(`${z.name} is paused. Cloudflare doesn't proxy or scan it, so the report leaves it out.`, `${z.name} ist pausiert. Cloudflare leitet die Zone nicht weiter und prüft sie nicht, deshalb fehlt sie im Bericht.`)
    : t(`${z.name} has the status ${z.status} and isn't live on Cloudflare yet, so the report leaves it out.`, `${z.name} hat den Status ${z.status} und ist noch nicht auf Cloudflare aktiv, deshalb fehlt sie im Bericht.`));

  // ===== Area 1. Visitor connection =====
  const withSettings = zones.filter((z) => ok(z.settings));
  const tls13Off = withSettings.filter((z) => !['on', 'zrt'].includes(z.settings.tls_1_3));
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
      const ech = withSettings.every((z) => z.settings.ech === 'on');
      add({ area: 1, id: 'V1', status: 'Green', inPlace: ech
        ? t(`Every zone supports TLS 1.3 and Encrypted Client Hello.`, `Jede Zone unterstützt TLS 1.3 und Encrypted Client Hello.`)
        : t(`Every zone supports TLS 1.3, which post-quantum key agreement needs.`, `Jede Zone unterstützt TLS 1.3, die Voraussetzung für Post-Quanten-Schlüsselaustausch.`) });
    }
  }
  // V3 old TLS
  const legacy = withTraffic.filter((z) => z.analytics.visitorTls12OrOlderShare > 0 || arr(z.analytics.legacyTlsHosts).length);
  if (legacy.length) {
    const hostBits = legacy.flatMap((z) => arr(z.analytics.legacyTlsHosts).slice(0, 3).map((h) => { const [host, proto, n] = h.split(' '); return t(`${host} received ${nf(n)} ${proto.replace('TLSv', 'TLS ')} requests`, `${nf(n)} Anfragen mit ${proto.replace('TLSv', 'TLS ')} auf ${host}`); }));
    add({ area: 1, id: 'V3', status: 'Info', finding: {
      evidence: 'Measured', zones: legacy.map((z) => z.name),
      finding: hostBits.length ? t(`In the last ${hours} hours, ${list(hostBits)}.`, `In den letzten ${hours} Stunden kamen ${list(hostBits)} an.`) : t(`Some visitors of ${zn(legacy)} still use TLS 1.2 or older.`, `Einige Besucher von ${zn(legacy)} nutzen noch TLS 1.2 oder älter.`),
      why: t('These clients can\'t use post-quantum key agreement. They would also fail if the minimum TLS version moved to 1.3.', 'Diese Clients können keinen Post-Quanten-Schlüsselaustausch nutzen. Sie würden auch scheitern, wenn die Mindestversion auf TLS 1.3 steigt.'),
      fix: t('Find the clients by their user agent and update them before you raise the minimum TLS version.', 'Finden Sie die Clients über ihren User-Agent und aktualisieren Sie sie, bevor Sie die Mindestversion anheben.'),
      owner: 'customer', service: 'Visibility setup', sources: ['S10'],
      action: { tier: 'quarter', text: t(`Find and update the clients that still use TLS 1.2 on ${zn(legacy)}.`, `Finden und aktualisieren Sie die Clients, die auf ${zn(legacy)} noch TLS 1.2 nutzen.`) } } });
  }
  // V4 draft Kyber
  const kyber = withTraffic.filter((z) => z.analytics.visitorDraftKyberRequests > 0);
  if (kyber.length) {
    const n = sum(kyber.map((z) => z.analytics.visitorDraftKyberRequests));
    add({ area: 1, id: 'V4', status: 'Info', finding: {
      evidence: 'Measured', zones: kyber.map((z) => z.name),
      finding: t(`${nf(n)} requests used X25519Kyber768Draft00, the draft version of the post-quantum group.`, `${nf(n)} Anfragen nutzten X25519Kyber768Draft00, die Entwurfsversion der Post-Quanten-Gruppe.`),
      why: t('These clients run old software. The standard group is X25519MLKEM768.', 'Diese Clients nutzen alte Software. Die Standardgruppe ist X25519MLKEM768.'),
      fix: t('Update the clients.', 'Aktualisieren Sie die Clients.'),
      owner: 'customer', service: 'None', sources: ['S21'] } });
  }
  // V5 minimum TLS
  const lowMin = withSettings.filter((z) => ['1.0', '1.1'].includes(z.settings.min_tls_version));
  const hostLow = zones.flatMap((z) => arr(z.hostnameTlsOverrides && z.hostnameTlsOverrides.minTls).filter((h) => /=1\.[01]$/.test(h)));
  if (lowMin.length || hostLow.length) add({ area: 1, id: 'V5', status: 'Amber', finding: {
    evidence: 'Configured', zones: lowMin.map((z) => z.name),
    finding: lowMin.length ? t(`${zn(lowMin)} still accept TLS 1.0 or 1.1.`, `${zn(lowMin)} akzeptieren noch TLS 1.0 oder 1.1.`) : t(`Hostname settings allow TLS 1.0 or 1.1 on ${list(hostLow.map((h) => h.split('=')[0]))}.`, `Hostname-Einstellungen erlauben TLS 1.0 oder 1.1 auf ${list(hostLow.map((h) => h.split('=')[0]))}.`),
    why: t('This isn\'t a post-quantum gap. BSI TR-02102-2 recommends only TLS 1.2 and 1.3.', 'Das ist keine Post-Quanten-Lücke. BSI TR-02102-2 empfiehlt nur TLS 1.2 und 1.3.'),
    fix: t('Raise the minimum TLS version to 1.2 under SSL/TLS, Edge Certificates, after you checked the clients in V3.', 'Heben Sie die Mindestversion unter SSL/TLS, Edge-Zertifikate auf 1.2 an, nachdem Sie die Clients aus V3 geprüft haben.'),
    owner: 'customer', service: 'Edge certificate migration', sources: ['S18', 'S22'],
    action: { tier: 'quarter', text: t('Raise the minimum TLS version to 1.2 where it is lower.', 'Heben Sie die TLS-Mindestversion dort auf 1.2 an, wo sie niedriger ist.') } } });
  else if (withSettings.length) add({ area: 1, id: 'V5', status: 'Green' });
  // V6 ciphers
  const rsaCiphers = withSettings.filter((z) => arr(z.settings.ciphers).some(cipherIsStaticRsa));
  const customCiphers = withSettings.filter((z) => arr(z.settings.ciphers).length);
  if (rsaCiphers.length) add({ area: 1, id: 'V6', status: 'Amber', finding: {
    evidence: 'Configured', zones: rsaCiphers.map((z) => z.name),
    finding: t(`The TLS 1.2 cipher list on ${zn(rsaCiphers)} includes suites with static RSA key exchange.`, `Die TLS-1.2-Cipher-Liste auf ${zn(rsaCiphers)} enthält Suites mit statischem RSA-Schlüsselaustausch.`),
    why: t('Static RSA key exchange has no forward secrecy. It doesn\'t change TLS 1.3 key agreement.', 'Statischer RSA-Schlüsselaustausch hat keine Forward Secrecy. Am Schlüsselaustausch mit TLS 1.3 ändert er nichts.'),
    fix: t('Remove the suites without ECDHE from the cipher list.', 'Entfernen Sie die Suites ohne ECDHE aus der Cipher-Liste.'),
    owner: 'customer', service: 'Edge certificate migration', sources: ['S18'],
    action: { tier: 'quarter', text: t(`Remove the static RSA cipher suites on ${zn(rsaCiphers)}.`, `Entfernen Sie die statischen RSA-Cipher-Suites auf ${zn(rsaCiphers)}.`) } } });
  else if (withSettings.length) add({ area: 1, id: 'V6', status: 'Green' });
  if (!lowMin.length && withSettings.length) checks.push({ area: 1, id: 'V5x', status: 'Green', inPlace: customCiphers.length && !rsaCiphers.length
    ? t(`No zone accepts TLS 1.0 or 1.1. On ${zn(customCiphers)}, TLS 1.2 offers only ECDHE ciphers and no static RSA.`, `Keine Zone akzeptiert TLS 1.0 oder 1.1. Auf ${zn(customCiphers)} bietet TLS 1.2 nur ECDHE-Cipher und kein statisches RSA an.`)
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
  if (up256.length) add({ area: 2, id: 'C1', status: 'Red', dated: true, finding: {
    evidence: 'Inferred', zones: uniq(up256.map((c) => c.zone)),
    finding: t(`${word(up256.length)[0].toUpperCase() + word(up256.length).slice(1)} uploaded ${up256.length === 1 ? 'certificate uses' : 'certificates use'} ECDSAWithSHA256, which points to a P-256 issuing CA. ${up256.length === 1 ? 'It covers' : 'They cover'} ${list(uniq(up256.flatMap((c) => c.hosts || [])).slice(0, 6))}.`,
      `${up256.length} hochgeladene ${up256.length === 1 ? 'Zertifikat nutzt' : 'Zertifikate nutzen'} ECDSAWithSHA256, was auf eine P-256-CA hindeutet. Sie gelten für ${list(uniq(up256.flatMap((c) => c.hosts || [])).slice(0, 6))}.`),
    why: t(`Windows distrusts P-256 CA certificates from ${date(DEADLINE_WINDOWS)}, and Chrome, Apple and Edge from ${date(DEADLINE_BROWSERS)}. Cloudflare reissues only the certificates it manages.`, `Windows misstraut P-256-CA-Zertifikaten ab dem ${date(DEADLINE_WINDOWS)}, Chrome, Apple und Edge ab dem ${date(DEADLINE_BROWSERS)}. Cloudflare stellt nur die selbst verwalteten Zertifikate neu aus.`),
    fix: t(`Replace each certificate with one from a P-384 or RSA chain, or move to a Cloudflare-managed certificate, before ${date(DEADLINE_WINDOWS)}.`, `Ersetzen Sie jedes Zertifikat vor dem ${date(DEADLINE_WINDOWS)} durch eines aus einer P-384- oder RSA-Kette, oder wechseln Sie zu einem von Cloudflare verwalteten Zertifikat.`),
    confirm: t('Run `scripts/origin-test.sh <hostname> <hostname>`. It prints the key type of every certificate in the chain.', 'Führen Sie `scripts/origin-test.sh <hostname> <hostname>` aus. Es zeigt den Schlüsseltyp jedes Zertifikats der Kette.'),
    owner: 'customer', service: 'Edge certificate migration', sources: ['S1'],
    action: { tier: 'week', lead: t(`Replacing them before ${date(DEADLINE_WINDOWS)} is the first step.`, `Der erste Schritt ist, sie vor dem ${date(DEADLINE_WINDOWS)} zu ersetzen.`), text: t(`Replace the ${up256.length} uploaded P-256 chain ${up256.length === 1 ? 'certificate' : 'certificates'} before ${date(DEADLINE_WINDOWS)}.`, `Ersetzen Sie die ${up256.length} hochgeladenen Zertifikate mit P-256-Kette vor dem ${date(DEADLINE_WINDOWS)}.`) } } });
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
  } else if (certZones.length) add({ area: 2, id: 'C2', status: 'Green', inPlace: t('The managed edge certificates already use P-384 or RSA chains.', 'Die verwalteten Edge-Zertifikate nutzen bereits P-384- oder RSA-Ketten.') });

  if (keylessZones.length) {
    const rsaKeyless = uploaded.filter((c) => c.keyless && /RSA/i.test(c.signature || ''));
    add({ area: 2, id: 'C3', status: rsaKeyless.length ? 'Red' : 'Info', finding: {
      evidence: 'Configured', zones: keylessZones.map((z) => z.name),
      finding: rsaKeyless.length ? t(`${rsaKeyless.length} Keyless SSL ${rsaKeyless.length === 1 ? 'certificate uses' : 'certificates use'} RSA.`, `${rsaKeyless.length} Keyless-SSL-Zertifikate nutzen RSA.`) : t(`${zn(keylessZones)} use Keyless SSL with ECDSA certificates.`, `${zn(keylessZones)} nutzen Keyless SSL mit ECDSA-Zertifikaten.`),
      why: rsaKeyless.length ? t('Keyless SSL with RSA negotiates at most TLS 1.2, so these hostnames get no post-quantum key agreement.', 'Keyless SSL mit RSA handelt höchstens TLS 1.2 aus, daher bekommen diese Hostnamen keinen Post-Quanten-Schlüsselaustausch.') : t('Keyless SSL with ECDSA supports TLS 1.3. The chain rules of C1 apply.', 'Keyless SSL mit ECDSA unterstützt TLS 1.3. Für die Kette gelten die Regeln aus C1.'),
      fix: rsaKeyless.length ? t('Move the Keyless certificates to ECDSA on a P-384 or other non-P-256 chain.', 'Stellen Sie die Keyless-Zertifikate auf ECDSA mit einer P-384- oder anderen Nicht-P-256-Kette um.') : t('No action needed.', 'Keine Maßnahme nötig.'),
      owner: 'customer', service: 'Edge certificate migration', sources: ['S8'],
      action: rsaKeyless.length ? { tier: 'week', text: t('Move the RSA Keyless SSL certificates to ECDSA.', 'Stellen Sie die RSA-Keyless-SSL-Zertifikate auf ECDSA um.') } : null } });
  }
  if (!uploaded.length && !keylessZones.length && zones.some((z) => ok(z.customCerts))) checks.push({ area: 2, id: 'C1x', status: 'Info', inPlace: t('The zones have no uploaded or Keyless certificates, so the 2027 browser deadlines need no work there.', 'Die Zonen haben keine hochgeladenen oder Keyless-Zertifikate, daher verlangen die Browser-Fristen 2027 dort keine Arbeit.') });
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
  if (chDenied.length) coverage.push(chDenied.length === zones.length
    ? t('Custom hostnames weren\'t checked. The API refused the read on every zone, either because Cloudflare for SaaS isn\'t in use or because the access lacks permission.', 'Custom Hostnames wurden nicht geprüft. Die API verweigerte den Zugriff auf jeder Zone, entweder weil Cloudflare for SaaS nicht genutzt wird oder weil die Berechtigung fehlt.')
    : t(`Custom hostnames on ${zn(chDenied)} weren't checked. Either Cloudflare for SaaS isn't in use or the access lacks permission.`, `Custom Hostnames auf ${zn(chDenied)} wurden nicht geprüft. Entweder wird Cloudflare for SaaS nicht genutzt oder die Berechtigung fehlt.`));
  // C6 client certificates
  const mtls = zones.filter((z) => ok(z.clientMtlsCerts) && z.clientMtlsCerts.count > 0);
  if (mtls.length) {
    const sigSet = uniq(mtls.flatMap((z) => Object.keys(z.clientMtlsCerts.signatures)));
    const sigs = mtls.length > 1 && sigSet.length === 1
      ? [t(`${mtls.length === 2 ? 'Both zones use' : 'All zones use'} ${sigSet[0]}`, `${mtls.length === 2 ? 'Beide Zonen nutzen' : 'Alle Zonen nutzen'} ${sigSet[0]}`)]
      : mtls.map((z) => `${z.name} ${t('uses', 'nutzt')} ${Object.keys(z.clientMtlsCerts.signatures).join(t(' and ', ' und '))}`);
    const anyRsa = mtls.some((z) => Object.keys(z.clientMtlsCerts.signatures).some((s) => /RSA/i.test(s)));
    add({ area: 2, id: 'C6', status: 'Info', finding: {
      evidence: anyRsa ? 'Inferred' : 'Configured', zones: mtls.map((z) => z.name),
      finding: t(`The zones issue ${nf(sum(mtls.map((z) => z.clientMtlsCerts.count)))} active mTLS client certificates. ${list(sigs)}.`, `Die Zonen haben ${nf(sum(mtls.map((z) => z.clientMtlsCerts.count)))} aktive mTLS-Client-Zertifikate. ${list(sigs)}.`),
      why: t('Client certificates are classical today. BSI TR-02102-1 recommends at least 3000 bits for RSA in new systems.', 'Client-Zertifikate sind heute klassisch. BSI TR-02102-1 empfiehlt für RSA in neuen Systemen mindestens 3000 Bit.'),
      fix: t('At the next rotation, issue the client certificates with ECDSA P-384 from your own CSR.', 'Stellen Sie die Client-Zertifikate bei der nächsten Rotation mit ECDSA P-384 aus einer eigenen CSR aus.'),
      ...(anyRsa ? { confirm: t('The API shows the signature, not the key size. Read the key size from one certificate.', 'Die API zeigt die Signatur, nicht die Schlüssellänge. Lesen Sie die Schlüssellänge aus einem Zertifikat.') } : {}),
      owner: 'customer', service: 'Edge certificate migration', sources: ['S13'],
      action: { tier: 'programme', text: t('Issue the mTLS client certificates with ECDSA P-384 at the next rotation.', 'Stellen Sie die mTLS-Client-Zertifikate bei der nächsten Rotation mit ECDSA P-384 aus.') } } });
  }

  // ===== Area 3. Origin connection =====
  const dnsZones = zones.filter((z) => ok(z.dns));
  const cnt = (z, k) => (ok(z.dns) && z.dns.counts && z.dns.counts[k]) || 0;
  const classTotal = (k) => sum(dnsZones.map((z) => cnt(z, k)));
  const direct = classTotal('direct'), otherZone = classTotal('otherZone'), privateIp = classTotal('privateIp');
  const tunnelRecs = classTotal('tunnel'), originless = classTotal('originless'), product = classTotal('cloudflareProduct');
  const directZones = dnsZones.filter((z) => cnt(z, 'direct') + cnt(z, 'otherZone') > 0);
  const originHosts = zones.flatMap((z) => (z.analytics && !z.analytics.error) ? [
    ...arr(z.analytics.originNoneHosts), ...arr(z.analytics.originClassicalHosts), ...arr(z.analytics.originDraftHosts),
  ].map(parseHostLine).filter(Boolean).map((h) => ({ ...h, zone: z.name })) : []);
  const pqOriginHosts = uniq(zones.flatMap((z) => arr(z.analytics && z.analytics.originPqHosts)));
  const tests = arr(opts.originTests).map((o) => parseOriginTest(o.name, o.text));

  // O1 encryption mode
  const modeOf = (z) => ok(z.settings) ? z.settings.ssl : null;
  const weakModeDirect = directZones.filter((z) => ['off', 'flexible'].includes(modeOf(z)));
  const fullDirect = directZones.filter((z) => modeOf(z) === 'full');
  const fullNoDirect = withSettings.filter((z) => modeOf(z) === 'full' && !directZones.includes(z) && ok(z.dns) && z.dns.proxiedWeb > 0);
  if (weakModeDirect.length) add({ area: 3, id: 'O1', status: 'Red', finding: {
    evidence: 'Configured', zones: weakModeDirect.map((z) => z.name),
    finding: t(`${zn(weakModeDirect)} use the encryption mode ${list(uniq(weakModeDirect.map((z) => z.settings.ssl === 'off' ? 'Off' : 'Flexible')))} with direct origins.`, `${zn(weakModeDirect)} nutzen den Verschlüsselungsmodus ${list(uniq(weakModeDirect.map((z) => z.settings.ssl === 'off' ? 'Off' : 'Flexible')))} mit direkten Origins.`),
    why: t('Cloudflare connects to these origins without TLS, so there is no key agreement at all.', 'Cloudflare verbindet sich ohne TLS mit diesen Origins, es gibt also gar keinen Schlüsselaustausch.'),
    fix: t('Give each origin a valid certificate, then switch to Full (strict) under SSL/TLS, Overview.', 'Geben Sie jedem Origin ein gültiges Zertifikat und wechseln Sie dann unter SSL/TLS, Übersicht zu Full (strict).'),
    owner: 'customer', service: 'Origin PQ upgrade', sources: ['S17'],
    action: { tier: 'week', text: t(`Move ${zn(weakModeDirect)} to Full (strict).`, `Stellen Sie ${zn(weakModeDirect)} auf Full (strict) um.`) } } });
  if (fullDirect.length) add({ area: 3, id: weakModeDirect.length ? 'O1b' : 'O1', status: 'Amber', finding: {
    evidence: 'Configured', zones: fullDirect.map((z) => z.name),
    finding: t(`${zn(fullDirect)} use the encryption mode Full with direct origins.`, `${zn(fullDirect)} nutzen den Verschlüsselungsmodus Full mit direkten Origins.`),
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
  if (directZones.length && !weakModeDirect.length && !fullDirect.length) add({ area: 3, id: 'O1x', status: 'Green' });

  // O2 Automatic key exchange
  const kexZones = zones.filter((z) => typeof z.autoOriginKex === 'boolean' && ok(z.dns) && z.dns.proxiedWeb > 0);
  const kexOffEnt = kexZones.filter((z) => z.autoOriginKex === false && isEnterprise(z.plan));
  const kexOffOther = kexZones.filter((z) => z.autoOriginKex === false && !isEnterprise(z.plan));
  const workerZones = dnsZones.filter((z) => cnt(z, 'originless') > 0 || (typeof z.workerRoutes === 'number' && z.workerRoutes > 0));
  if (kexOffEnt.length) {
    const latent = !kexOffEnt.some((z) => cnt(z, 'direct') + cnt(z, 'otherZone') > 0 || workerZones.includes(z));
    add({ area: 3, id: 'O2', status: 'Amber', finding: {
      evidence: 'Configured', zones: kexOffEnt.map((z) => z.name),
      finding: t(`Automatic key exchange is off on ${zn(kexOffEnt)}. ${kexOffEnt.length === 1 ? 'It is an Enterprise zone.' : kexOffEnt.length === 2 ? 'Both are Enterprise zones.' : `All ${word(kexOffEnt.length)} are Enterprise zones.`}`, `Automatic Key Exchange ist auf ${zn(kexOffEnt)} ausgeschaltet. ${kexOffEnt.length === 1 ? 'Es ist eine Enterprise-Zone.' : `Alle sind Enterprise-Zonen.`}`),
      why: t(`With the setting off, Cloudflare doesn't scan the origins for post-quantum support. On Enterprise zones without a saved preference, Cloudflare then offers origins only classical key agreement. Worker \`fetch()\` calls follow the same setting.${latent ? ' These zones have no direct origin today, so the gap shows only when one is added.' : ''}`, `Mit ausgeschalteter Einstellung prüft Cloudflare die Origins nicht auf Post-Quanten-Unterstützung. Auf Enterprise-Zonen ohne gespeicherte Präferenz bietet Cloudflare Origins dann nur klassischen Schlüsselaustausch an. Worker-\`fetch()\`-Aufrufe folgen derselben Einstellung.${latent ? ' Diese Zonen haben heute keinen direkten Origin, die Lücke zeigt sich erst, wenn einer dazukommt.' : ''}`),
      fix: t('Turn on Automatic key exchange in each zone under SSL/TLS, Overview, Configure. Cloudflare first tries a new preference on 1% of traffic and rolls it back if errors appear.', 'Schalten Sie Automatic Key Exchange in jeder Zone unter SSL/TLS, Übersicht, Konfigurieren ein. Cloudflare testet eine neue Präferenz zuerst mit 1 % des Verkehrs und nimmt sie bei Fehlern zurück.'),
      owner: 'customer', service: 'Origin PQ upgrade', sources: ['S3'],
      action: { tier: 'week', lead: t('Turning it on is the first step.', 'Das Einschalten ist der erste Schritt.'), text: t(`Turn on Automatic key exchange on ${zn(kexOffEnt)}.`, `Schalten Sie Automatic Key Exchange auf ${zn(kexOffEnt)} ein.`) } } });
  }
  if (kexOffOther.length) add({ area: 3, id: kexOffEnt.length ? 'O2b' : 'O2', status: 'Info', finding: {
    evidence: 'Configured', zones: kexOffOther.map((z) => z.name),
    finding: t(`Automatic key exchange is off on ${zn(kexOffOther)}, which ${kexOffOther.length === 1 ? 'is not an Enterprise zone' : 'are not Enterprise zones'}.`, `Automatic Key Exchange ist auf ${zn(kexOffOther)} ausgeschaltet, ${kexOffOther.length === 1 ? 'die keine Enterprise-Zone ist' : 'die keine Enterprise-Zonen sind'}.`),
    why: t('On Free, Pro and Business zones Cloudflare already offers origins X25519MLKEM768, after an X25519 key share. The scan would let Cloudflare lead with the post-quantum key share where the origin supports it.', 'Auf Free-, Pro- und Business-Zonen bietet Cloudflare Origins bereits X25519MLKEM768 an, nach einem X25519-Schlüsselanteil. Mit dem Scan beginnt Cloudflare dort, wo der Origin es unterstützt, direkt mit dem Post-Quanten-Schlüsselanteil.'),
    fix: t('Turn on Automatic key exchange under SSL/TLS, Overview, Configure.', 'Schalten Sie Automatic Key Exchange unter SSL/TLS, Übersicht, Konfigurieren ein.'),
    owner: 'customer', service: 'Origin PQ upgrade', sources: ['S3'],
    action: { tier: 'quarter', text: t(`Turn on Automatic key exchange on ${zn(kexOffOther)}.`, `Schalten Sie Automatic Key Exchange auf ${zn(kexOffOther)} ein.`) } } });
  if (kexZones.length && kexZones.every((z) => z.autoOriginKex === true)) add({ area: 3, id: 'O2', status: 'Green', inPlace: t('Automatic key exchange is on in every zone, so Cloudflare learns which origins support post-quantum key agreement.', 'Automatic Key Exchange ist in jeder Zone eingeschaltet, Cloudflare lernt also, welche Origins Post-Quanten-Schlüsselaustausch unterstützen.') });
  const kexUnread = zones.filter((z) => isErr(z.autoOriginKex));
  if (kexUnread.length) coverage.push(t(`Automatic key exchange couldn't be read on ${zn(kexUnread)}.`, `Automatic Key Exchange konnte auf ${zn(kexUnread)} nicht gelesen werden.`));

  // O3 measured origin groups
  const bad = (h) => ['direct', 'otherZone'].includes(h.cls);
  const noneDirect = originHosts.filter((h) => h.group === 'NONE' && bad(h));
  const classicalHosts = originHosts.filter((h) => h.group !== 'NONE' && !isPQ(h.group) && !/Kyber/i.test(h.group) && (bad(h) || h.cls === 'notInDns'));
  const noneUnknown = originHosts.filter((h) => h.group === 'NONE' && h.cls === 'notInDns');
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
    add({ area: 3, id: noneDirect.length ? 'O3b' : 'O3', status: 'Amber', finding: {
      evidence: 'Measured', zones: uniq(hs.map((h) => h.zone)),
      finding: t(`${list(hs.slice(0, 6).map((h) => `${h.host} (${h.group})`))} reached the origin with classical or unknown key agreement.`, `${list(hs.slice(0, 6).map((h) => `${h.host} (${h.group})`))} erreichten den Origin mit klassischem oder unbekanntem Schlüsselaustausch.`),
      why: t('The origin or a device in front of it doesn\'t negotiate X25519MLKEM768, or Automatic key exchange is off.', 'Der Origin oder ein Gerät davor handelt X25519MLKEM768 nicht aus, oder Automatic Key Exchange ist aus.'),
      fix: t('Upgrade the origin TLS stack, for example to OpenSSL 3.5 or later, Go 1.24 or later, or NGINX built with OpenSSL 3.5. Confirm with the origin test.', 'Aktualisieren Sie den TLS-Stack des Origins, etwa auf OpenSSL 3.5 oder neuer, Go 1.24 oder neuer oder NGINX mit OpenSSL 3.5. Bestätigen Sie es mit dem Origin-Test.'),
      owner: 'customer', service: 'Origin PQ upgrade', sources: ['S3', 'S10', 'S21'],
      action: { tier: 'quarter', text: t(`Upgrade the TLS stack of ${list(hs.slice(0, 4).map((h) => h.host))} and run the origin test.`, `Aktualisieren Sie den TLS-Stack von ${list(hs.slice(0, 4).map((h) => h.host))} und führen Sie den Origin-Test aus.`) } } });
  }
  if (!noneDirect.length && !classicalHosts.length && !noneUnknown.length && noneExpected.length) add({ area: 3, id: 'O3', status: 'Info', finding: {
    evidence: 'Measured', zones: uniq(noneExpected.map((h) => h.zone)),
    finding: t(`${nf(noneTotal)} origin requests show the key exchange group \`NONE\`. All of them went to Tunnel, Worker or Cloudflare product hostnames. The other origin requests show \`UNK\`${pqOriginHosts.length ? ' or X25519MLKEM768' : ''}.`, `${nf(noneTotal)} Origin-Anfragen zeigen die Gruppe \`NONE\`. Alle gingen an Tunnel-, Worker- oder Cloudflare-Produkt-Hostnamen. Die übrigen Origin-Anfragen zeigen \`UNK\`${pqOriginHosts.length ? ' oder X25519MLKEM768' : ''}.`),
    why: t('`NONE` means static RSA or no TLS. Requests to these hostnames don\'t open a TLS connection from the zone to an origin, so `NONE` is expected. No direct origin is affected.', '`NONE` bedeutet statisches RSA oder kein TLS. Anfragen an diese Hostnamen öffnen keine TLS-Verbindung von der Zone zu einem Origin, `NONE` ist also zu erwarten. Kein direkter Origin ist betroffen.'),
    fix: t('No action needed.', 'Keine Maßnahme nötig.'),
    owner: 'none', service: 'None', sources: ['S10'] } });
  if (pqOriginHosts.length && !noneDirect.length && !classicalHosts.length) add({ area: 3, id: 'O3x', status: 'Green', inPlace: t(`${list(pqOriginHosts.slice(0, 5))} reached ${pqOriginHosts.length === 1 ? 'its origin' : 'their origins'} with X25519MLKEM768.`, `${list(pqOriginHosts.slice(0, 5))} erreichten ${pqOriginHosts.length === 1 ? 'den Origin' : 'die Origins'} mit X25519MLKEM768.`) });

  // O4 compliance mode
  const pqh = zones.filter((z) => Array.isArray(z.originComplianceModes) && z.originComplianceModes.includes('pqh'));
  const cmplRead = zones.filter((z) => Array.isArray(z.originComplianceModes));
  if (pqh.length) {
    const risky = pqh.filter((z) => originHosts.some((h) => h.zone === z.name && !isPQ(h.group) && bad(h)) || cnt(z, 'direct') > 0 || workerZones.includes(z));
    add({ area: 3, id: 'O4', status: risky.length ? 'Red' : 'Info', finding: {
      evidence: 'Configured', zones: pqh.map((z) => z.name),
      finding: t(`${zn(pqh)} require post-quantum key agreement to origins (compliance mode \`pqh\`).`, `${zn(pqh)} verlangen Post-Quanten-Schlüsselaustausch zu Origins (Compliance-Modus \`pqh\`).`),
      why: risky.length ? t('Any origin or Worker `fetch()` target without post-quantum support on TLS 1.3 then fails with error 525. These zones have origins or Worker targets that the assessment couldn\'t confirm.', 'Jeder Origin oder Worker-`fetch()`-Endpunkt ohne Post-Quanten-Unterstützung auf TLS 1.3 scheitert dann mit Fehler 525. Diese Zonen haben Origins oder Worker-Ziele, die das Assessment nicht bestätigen konnte.') : t('Cloudflare offers origins only hybrid groups on TLS 1.3. The measured origins support it.', 'Cloudflare bietet Origins nur hybride Gruppen auf TLS 1.3 an. Die gemessenen Origins unterstützen das.'),
      fix: risky.length ? t('Clear `pqh` until every origin and Worker target passes the origin test.', 'Nehmen Sie `pqh` zurück, bis jeder Origin und jedes Worker-Ziel den Origin-Test besteht.') : t('No action needed. Test every new origin before you add it.', 'Keine Maßnahme nötig. Testen Sie jeden neuen Origin, bevor Sie ihn hinzufügen.'),
      owner: 'customer', service: 'Origin PQ upgrade', sources: ['S3', 'S4'],
      action: risky.length ? { tier: 'week', text: t(`Clear the \`pqh\` compliance mode on ${zn(risky)} until the origin tests pass.`, `Nehmen Sie den Compliance-Modus \`pqh\` auf ${zn(risky)} zurück, bis die Origin-Tests bestanden sind.`) } : null } });
  } else if (cmplRead.length) checks.push({ area: 3, id: 'O4x', status: 'Info', inPlace: t('No zone requires post-quantum key agreement to origins, so no origin can fail with error 525.', 'Keine Zone verlangt Post-Quanten-Schlüsselaustausch zu Origins, daher kann kein Origin mit Fehler 525 scheitern.') });

  // O6 unscanned paths
  const lbs = zones.filter((z) => ok(z.loadBalancers) && z.loadBalancers.length);
  const spec = zones.filter((z) => ok(z.spectrum) && z.spectrum.length);
  const originRules = zones.filter((z) => z.rules && ok(z.rules.http_request_origin) && typeof z.rules.http_request_origin === 'object' && arr(z.rules.http_request_origin.relevant).length);
  const chOrigins = zones.filter((z) => ok(z.customHostnames) && z.customHostnames.customOriginServer > 0);
  const parts = [];
  if (originless) parts.push(t(`${nf(originless)} hostnames point to Workers through \`100::\` records${workerZones.length > 1 ? ', ' + list(workerZones.filter((z) => cnt(z, 'originless')).map((z) => `${cnt(z, 'originless')} on ${z.name}`)) : ''}`, `${nf(originless)} Hostnamen zeigen über \`100::\`-Einträge auf Workers${workerZones.length > 1 ? ', ' + list(workerZones.filter((z) => cnt(z, 'originless')).map((z) => `${cnt(z, 'originless')} auf ${z.name}`)) : ''}`));
  const routes = sum(zones.map((z) => (typeof z.workerRoutes === 'number' ? z.workerRoutes : 0)));
  if (routes) parts.push(t(`${nf(routes)} Worker routes run on the zones`, `${nf(routes)} Worker-Routen laufen auf den Zonen`));
  if (lbs.length) parts.push(t(`${nf(sum(lbs.map((z) => z.loadBalancers.length)))} load balancers send traffic to pool endpoints`, `${nf(sum(lbs.map((z) => z.loadBalancers.length)))} Load Balancer leiten Verkehr an Pool-Endpunkte`));
  if (spec.length) parts.push(t(`${nf(sum(spec.map((z) => z.spectrum.length)))} Spectrum applications forward traffic`, `${nf(sum(spec.map((z) => z.spectrum.length)))} Spectrum-Anwendungen leiten Verkehr weiter`));
  if (originRules.length) parts.push(t(`Origin Rules on ${zn(originRules)} change the origin, port or SNI`, `Origin Rules auf ${zn(originRules)} ändern Origin, Port oder SNI`));
  if (chOrigins.length) parts.push(t('custom hostnames use their own origin servers', 'Custom Hostnames nutzen eigene Origin-Server'));
  if (otherZone) parts.push(t(`${nf(otherZone)} records point to origins in another zone`, `${nf(otherZone)} Einträge zeigen auf Origins in einer anderen Zone`));
  if (privateIp) parts.push(t(`${nf(privateIp)} records point to private addresses`, `${nf(privateIp)} Einträge zeigen auf private Adressen`));
  if (parts.length) {
    const sentences = parts.map((p) => p[0].toUpperCase() + p.slice(1) + '.').join(' ');
    add({ area: 3, id: 'O6', status: 'Amber', finding: {
      evidence: 'Configured', zones: uniq([...workerZones, ...lbs, ...spec, ...originRules, ...chOrigins].map((z) => z.name)),
      finding: sentences + (originless || routes ? t(' The API doesn\'t show which outside services these Workers call.', ' Die API zeigt nicht, welche externen Dienste diese Workers aufrufen.') : ''),
      why: t('Automatic key exchange doesn\'t scan these paths, or scans them with a different SNI. Worker `fetch()` calls follow the zone setting in O2.', 'Automatic Key Exchange prüft diese Wege nicht oder mit einem anderen SNI. Worker-`fetch()`-Aufrufe folgen der Zoneneinstellung aus O2.'),
      fix: t('List each pool endpoint, override target and outside API that the Workers call, and run the origin test against each one.', 'Listen Sie jeden Pool-Endpunkt, jedes Override-Ziel und jede externe API auf, die die Workers aufrufen, und führen Sie den Origin-Test gegen jedes Ziel aus.'),
      owner: 'customer', service: 'Origin PQ upgrade', sources: ['S3'],
      action: { tier: 'quarter', text: originless || routes ? t('List the outside APIs that the Workers call, and run the origin test against them.', 'Listen Sie die externen APIs auf, die die Workers aufrufen, und führen Sie den Origin-Test dagegen aus.') : t('Run the origin test against every endpoint that the scan can\'t see.', 'Führen Sie den Origin-Test gegen jeden Endpunkt aus, den der Scan nicht sieht.') } } });
  }
  // O7 origin tests
  for (const [i, o] of tests.entries()) {
    const id = 'O7' + (tests.length > 1 ? String.fromCharCode(97 + i) : '');
    if (o.result === 'PASS') add({ area: 3, id, status: 'Green', finding: {
      evidence: 'Measured', zones: [],
      finding: t(`The origin test against ${o.target} (SNI ${o.sni}) negotiated X25519MLKEM768.${o.classical === 'no' ? ' The origin accepts only post-quantum groups.' : ''}`, `Der Origin-Test gegen ${o.target} (SNI ${o.sni}) handelte X25519MLKEM768 aus.${o.classical === 'no' ? ' Der Origin akzeptiert nur Post-Quanten-Gruppen.' : ''}`),
      why: o.classical === 'no' ? t('Without Automatic key exchange, Cloudflare may start with a classical key share and get error 525.', 'Ohne Automatic Key Exchange beginnt Cloudflare eventuell mit einem klassischen Schlüsselanteil und erhält Fehler 525.') : t('The origin supports post-quantum key agreement.', 'Der Origin unterstützt Post-Quanten-Schlüsselaustausch.'),
      fix: o.classical === 'no' ? t('Keep Automatic key exchange on and watch for error 525.', 'Lassen Sie Automatic Key Exchange an und achten Sie auf Fehler 525.') : t('No action needed.', 'Keine Maßnahme nötig.'),
      owner: 'customer', service: 'Origin PQ upgrade', sources: ['S4'] } });
    else if (o.result === 'FAIL') add({ area: 3, id, status: 'Amber', finding: {
      evidence: 'Measured', zones: [],
      finding: t(`The origin test against ${o.target} (SNI ${o.sni}) didn't negotiate X25519MLKEM768.${o.preferred ? ` The server picked ${o.preferred.replace(/^.*?:\s*/, '')}.` : ''}`, `Der Origin-Test gegen ${o.target} (SNI ${o.sni}) handelte X25519MLKEM768 nicht aus.${o.preferred ? ` Der Server wählte ${o.preferred.replace(/^.*?:\s*/, '')}.` : ''}`),
      why: t('This origin gets only classical key agreement from Cloudflare.', 'Dieser Origin bekommt von Cloudflare nur klassischen Schlüsselaustausch.'),
      fix: t('Upgrade the origin TLS stack or the device in front of it, then repeat the test.', 'Aktualisieren Sie den TLS-Stack des Origins oder das Gerät davor und wiederholen Sie den Test.'),
      owner: 'customer', service: 'Origin PQ upgrade', sources: ['S4', 'S21'],
      action: { tier: 'quarter', text: t(`Upgrade the TLS stack of ${o.target}.`, `Aktualisieren Sie den TLS-Stack von ${o.target}.`) } } });
    else coverage.push(t(`The origin test against ${o.target} gave ${o.result}. Rerun it from a network without TLS inspection that can reach the origin.`, `Der Origin-Test gegen ${o.target} ergab ${o.result}. Wiederholen Sie ihn aus einem Netz ohne TLS-Inspektion, das den Origin erreicht.`));
  }
  if (!tests.length) coverage.push(direct + otherZone
    ? t(`No origin test ran. Run \`scripts/origin-test.sh\` against the ${nf(direct + otherZone)} direct origins from a network that reaches them.`, `Es lief kein Origin-Test. Führen Sie \`scripts/origin-test.sh\` gegen die ${nf(direct + otherZone)} direkten Origins aus einem Netz aus, das sie erreicht.`)
    : t('No origin test ran, because the zones have no direct origins.', 'Es lief kein Origin-Test, weil die Zonen keine direkten Origins haben.'));

  // ===== Area 4. Origin authentication =====
  const aopOn = zones.filter((z) => z.aop && z.aop.zoneEnabled === true);
  const cotsZones = zones.filter((z) => ok(z.customOriginTrustStore) && z.customOriginTrustStore.length);
  const aopRead = zones.filter((z) => z.aop && typeof z.aop.zoneEnabled === 'boolean');
  if (aopRead.length) add({ area: 4, id: 'A1', status: 'Info', finding: {
    evidence: 'Configured', zones: aopOn.map((z) => z.name),
    finding: aopOn.length ? t(`Authenticated Origin Pulls is on for ${zn(aopOn)}.`, `Authenticated Origin Pulls ist für ${zn(aopOn)} eingeschaltet.`) : t('Authenticated Origin Pulls is off on every zone.', 'Authenticated Origin Pulls ist auf keiner Zone eingeschaltet.'),
    why: aopOn.length ? t('The origin can tell Cloudflare from anyone else by its client certificate. Cloudflare supports ML-DSA client certificates for this.', 'Der Origin erkennt Cloudflare am Client-Zertifikat. Cloudflare unterstützt dafür ML-DSA-Client-Zertifikate.') : direct + otherZone ? t('Without it, an origin can\'t tell Cloudflare from anyone else by TLS alone.', 'Ohne diese Funktion kann ein Origin Cloudflare allein per TLS nicht von anderen unterscheiden.') : t('All origins are Tunnel or Cloudflare products, so it isn\'t needed today.', 'Alle Origins sind Tunnel oder Cloudflare-Produkte, daher ist es heute nicht nötig.'),
    fix: direct + otherZone ? t('Plan Authenticated Origin Pulls with an ML-DSA client certificate in the post-quantum programme.', 'Planen Sie Authenticated Origin Pulls mit einem ML-DSA-Client-Zertifikat im Post-Quanten-Programm.') : t('No action needed.', 'Keine Maßnahme nötig.'),
    owner: 'customer', service: 'Crypto inventory and PQ roadmap', sources: ['S12'],
    action: direct + otherZone ? { tier: 'programme', text: t('Plan post-quantum origin authentication with ML-DSA certificates for Authenticated Origin Pulls and the Custom Origin Trust Store.', 'Planen Sie Post-Quanten-Origin-Authentifizierung mit ML-DSA-Zertifikaten für Authenticated Origin Pulls und den Custom Origin Trust Store.') } : null } });
  coverage.push(t('Origin CA certificates (check A3) weren\'t checked, because zone permissions can\'t read them.', 'Origin-CA-Zertifikate (Prüfung A3) wurden nicht geprüft, weil Zonenberechtigungen sie nicht lesen können.'));

  // ===== Area 5. Cloudflare One =====
  const tunnels = ok(acct.tunnels) ? acct.tunnels.map(parseTunnel).filter(Boolean) : null;
  if (tunnels && tunnels.length) {
    const live = tunnels.filter((x) => x.conns > 0);
    const old = live.filter((x) => x.versions.some((v) => verCmp(parseVer(v), CLOUDFLARED_PQ_DEFAULT) < 0));
    if (old.length) add({ area: 5, id: 'Z1', status: 'Amber', finding: {
      evidence: 'Configured', zones: [],
      finding: t(`${list(old.map((x) => `\`${x.name}\` runs cloudflared ${x.versions.join(', ')}`))}.`, `${list(old.map((x) => `\`${x.name}\` nutzt cloudflared ${x.versions.join(', ')}`))}.`),
      why: t('Versions before 2026.5.0 use post-quantum key agreement only over QUIC. The API doesn\'t show which protocol a connector uses.', 'Versionen vor 2026.5.0 nutzen Post-Quanten-Schlüsselaustausch nur über QUIC. Die API zeigt nicht, welches Protokoll ein Connector nutzt.'),
      fix: t('Upgrade cloudflared to 2026.5.0 or later.', 'Aktualisieren Sie cloudflared auf 2026.5.0 oder neuer.'),
      owner: 'customer', service: 'Cloudflare One hardening', sources: ['S5'],
      action: { tier: 'quarter', text: t('Upgrade cloudflared to 2026.5.0 or later on every connector.', 'Aktualisieren Sie cloudflared auf jedem Connector auf 2026.5.0 oder neuer.') } } });
    else if (live.length) add({ area: 5, id: 'Z1', status: 'Green', inPlace: t(`${live.length === 1 ? `The tunnel \`${live[0].name}\` runs` : `${word(live.length)[0].toUpperCase() + word(live.length).slice(1)} tunnels run`} cloudflared ${list(uniq(live.flatMap((x) => x.versions)))} with ${nf(sum(live.map((x) => x.conns)))} connections. This version uses post-quantum key agreement by default.`, `${live.length === 1 ? `Der Tunnel \`${live[0].name}\` nutzt` : `${live.length} Tunnel nutzen`} cloudflared ${list(uniq(live.flatMap((x) => x.versions)))} mit ${nf(sum(live.map((x) => x.conns)))} Verbindungen. Diese Version nutzt standardmäßig Post-Quanten-Schlüsselaustausch.`), finding: {
      evidence: 'Configured', zones: [],
      finding: t(`${list(live.map((x) => `The tunnel \`${x.name}\` is ${x.status}, with ${x.conns} connections on cloudflared ${x.versions.join(', ')}`))}.`, `${list(live.map((x) => `Der Tunnel \`${x.name}\` ist ${{ healthy: 'betriebsbereit', degraded: 'eingeschränkt', down: 'ausgefallen', inactive: 'inaktiv' }[x.status] || x.status}, mit ${x.conns} Verbindungen auf cloudflared ${x.versions.join(', ')}`))}.`),
      why: t('This version uses post-quantum key agreement by default over QUIC and HTTP/2, and falls back to classical key agreement if needed.', 'Diese Version nutzt standardmäßig Post-Quanten-Schlüsselaustausch über QUIC und HTTP/2 und fällt bei Bedarf auf klassischen Schlüsselaustausch zurück.'),
      fix: t('Upgrade to cloudflared 2026.12.2 or later and add `--pq` (or `--post-quantum`) to turn on ML-DSA-44 certificates in beta and remove the classical fallback.', 'Aktualisieren Sie auf cloudflared 2026.12.2 oder neuer und ergänzen Sie `--pq` (oder `--post-quantum`), um ML-DSA-44-Zertifikate in der Beta einzuschalten und den klassischen Rückfall abzuschalten.'),
      owner: 'customer', service: 'Cloudflare One hardening', sources: ['S5', 'S26'],
      action: { tier: 'quarter', text: t('Add `--pq` on cloudflared 2026.12.2+ to test ML-DSA-44 certificates in beta and remove the classical fallback.', 'Ergänzen Sie `--pq` ab cloudflared 2026.12.2+, um ML-DSA-44-Zertifikate in der Beta zu testen und den klassischen Rückfall abzuschalten.') } } });
  }
  const profiles = ok(acct.deviceProfiles) ? acct.deviceProfiles.map(parseProfile).filter((p) => !p.disabled) : null;
  const defProto = ok(acct.deviceDefaultProfile) ? acct.deviceDefaultProfile.tunnelProtocol : null;
  if (profiles || defProto) {
    const all = [...(profiles || []).map((p) => p.proto), ...(defProto ? [defProto] : [])];
    const wg = (profiles || []).filter((p) => p.proto === 'wireguard');
    if (wg.length || defProto === 'wireguard') add({ area: 5, id: 'Z2', status: 'Red', finding: {
      evidence: 'Configured', zones: [],
      finding: t(`${defProto === 'wireguard' ? 'The default device profile' : ''}${defProto === 'wireguard' && wg.length ? ' and ' : ''}${wg.length ? `${wg.length} device ${wg.length === 1 ? 'profile' : 'profiles'} (${list(wg.map((p) => p.name).slice(0, 5))})` : ''} use WireGuard.`, `${defProto === 'wireguard' ? 'Das Standard-Geräteprofil' : ''}${defProto === 'wireguard' && wg.length ? ' und ' : ''}${wg.length ? `${wg.length} Geräteprofile (${list(wg.map((p) => p.name).slice(0, 5))})` : ''} nutzen WireGuard.`),
      why: t('WireGuard in the Cloudflare One Client has no post-quantum key agreement. MASQUE has.', 'WireGuard im Cloudflare One Client hat keinen Post-Quanten-Schlüsselaustausch. MASQUE hat ihn.'),
      fix: t('Switch the device profiles to MASQUE under Team & Resources, Devices, Device profiles.', 'Stellen Sie die Geräteprofile unter Team & Resources, Geräte, Geräteprofile auf MASQUE um.'),
      owner: 'customer', service: 'Cloudflare One hardening', sources: ['S6', 'S15'],
      action: { tier: 'week', text: t('Switch the WireGuard device profiles to MASQUE.', 'Stellen Sie die WireGuard-Geräteprofile auf MASQUE um.') } } });
    else if (all.length && all.every((p) => p === 'masque')) add({ area: 5, id: 'Z2', status: 'Green', inPlace: t('Every device profile uses MASQUE, the post-quantum tunnel protocol of the Cloudflare One Client.', 'Jedes Geräteprofil nutzt MASQUE, das Post-Quanten-Tunnelprotokoll des Cloudflare One Client.') });
  }
  const ipsec = ok(acct.ipsecTunnels) ? acct.ipsecTunnels : null;
  const gre = typeof acct.greTunnels === 'number' ? acct.greTunnels : 0;
  if (ipsec && ipsec.length) {
    const ext = ipsec.filter((x) => !x.applianceSite);
    if (ext.length) add({ area: 5, id: 'Z3', status: 'Amber', finding: {
      evidence: 'Configured', zones: [],
      finding: t(`The IPsec ${ext.length === 1 ? 'tunnel' : 'tunnels'} ${list(ext.map((x) => x.name).sort())} ${ext.length === 1 ? 'connects' : 'connect'} to devices that aren't Cloudflare One Appliances. The API doesn't show which key agreement IKE uses.`, `${ext.length === 1 ? 'Der IPsec-Tunnel' : 'Die IPsec-Tunnel'} ${list(ext.map((x) => x.name).sort())} ${ext.length === 1 ? 'verbindet' : 'verbinden'} zu Geräten, die keine Cloudflare One Appliances sind. Die API zeigt nicht, welchen Schlüsselaustausch IKE nutzt.`),
      why: t('IPsec uses ML-KEM only when the branch device and its firmware support it.', 'IPsec nutzt ML-KEM nur, wenn das Filialgerät und seine Firmware es unterstützen.'),
      fix: t('Compare each device model and firmware with Cloudflare\'s list of tested vendors. Then check the IPsec logs for ML-KEM.', 'Vergleichen Sie Modell und Firmware jedes Geräts mit Cloudflares Liste getesteter Hersteller. Prüfen Sie danach die IPsec-Logs auf ML-KEM.'),
      owner: 'customer', service: 'Cloudflare One hardening', sources: ['S2', 'S16'],
      action: { tier: 'quarter', text: t(`Confirm that the devices behind ${list(ext.map((x) => x.name).sort())} negotiate ML-KEM.`, `Prüfen Sie, dass die Geräte hinter ${list(ext.map((x) => x.name).sort())} ML-KEM aushandeln.`) } } });
    else add({ area: 5, id: 'Z3', status: 'Green', inPlace: t('Every IPsec tunnel ends on a Cloudflare One Appliance, which uses ML-KEM from version 2026.2.0.', 'Jeder IPsec-Tunnel endet auf einer Cloudflare One Appliance, die ab Version 2026.2.0 ML-KEM nutzt.') });
  }
  if (gre > 0) add({ area: 5, id: ipsec && ipsec.some((x) => !x.applianceSite) ? 'Z3b' : 'Z3', status: 'Amber', finding: {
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
  if (tunnels && !tunnels.length && profiles && !profiles.length && ipsec && !ipsec.length && !gre) checks.push({ area: 5, id: 'Z0', status: 'Info' });

  // ===== Area 6. Visibility =====
  const lpRead = zones.filter((z) => Array.isArray(z.logpush));
  const lpDenied = zones.filter((z) => isErr(z.logpush));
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
    else add({ area: 6, id: 'L1', status: 'Green', inPlace: t('The Logpush jobs send both key exchange fields, so the SIEM can prove post-quantum coverage per request.', 'Die Logpush-Jobs senden beide Felder zum Schlüsselaustausch, das SIEM kann den Post-Quanten-Anteil also pro Anfrage belegen.') });
  } else if (lpRead.length && !lpDenied.length) add({ area: 6, id: 'L1', status: 'Info', finding: {
    evidence: 'Configured', zones: [],
    finding: t('No zone has a Logpush job for HTTP requests.', 'Keine Zone hat einen Logpush-Job für HTTP-Anfragen.'),
    why: t('Without logs, only the dashboard analytics show the share of post-quantum requests.', 'Ohne Logs zeigt nur die Dashboard-Analyse den Anteil der Post-Quanten-Anfragen.'),
    fix: t('If you send logs to a SIEM, include `ClientTLSKeyExchangeGroup` and `OriginTLSKeyExchangeGroup`.', 'Wenn Sie Logs an ein SIEM senden, nehmen Sie `ClientTLSKeyExchangeGroup` und `OriginTLSKeyExchangeGroup` auf.'),
    owner: 'customer', service: 'Visibility setup', sources: ['S10'] } });
  if (lpDenied.length) coverage.push(t(`Logpush jobs ${lpDenied.length === zones.length ? 'weren\'t readable on any zone' : `on ${zn(lpDenied)} weren't readable`}. Reading them needs Logs Write in a token, or the Super Administrator, Administrator or Log Share role. Ask the customer for the field list of their \`http_requests\` jobs.`, `Logpush-Jobs ${lpDenied.length === zones.length ? 'waren auf keiner Zone lesbar' : `auf ${zn(lpDenied)} waren nicht lesbar`}. Dafür braucht ein Token Logs Write, oder die Rolle Super Administrator, Administrator oder Log Share. Fragen Sie den Kunden nach der Feldliste seiner \`http_requests\`-Jobs.`));
  const pqRules = zones.flatMap((z) => Object.values(z.rules || {}).filter((r) => r && typeof r === 'object' && Array.isArray(r.relevant)).flatMap((r) => r.relevant.filter((x) => /tls_client_key_exchange_group/.test(x.expr || '')).map((x) => ({ ...x, zone: z.name }))));
  const rulesRead = zones.some((z) => Object.values(z.rules || {}).some((r) => r === 'none' || (r && typeof r === 'object')));
  if (rulesRead) add({ area: 6, id: 'L2', status: 'Info', finding: {
    evidence: 'Configured', zones: uniq(pqRules.map((r) => r.zone)),
    finding: pqRules.length ? t(`${pqRules.length} ${pqRules.length === 1 ? 'rule uses' : 'rules use'} the field \`cf.tls_client_key_exchange_group\` on ${list(uniq(pqRules.map((r) => r.zone)))}.`, `${pqRules.length} ${pqRules.length === 1 ? 'Regel nutzt' : 'Regeln nutzen'} das Feld \`cf.tls_client_key_exchange_group\` auf ${list(uniq(pqRules.map((r) => r.zone)))}.`) : t('No rule uses the field `cf.tls_client_key_exchange_group`.', 'Keine Regel nutzt das Feld `cf.tls_client_key_exchange_group`.'),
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
  const deniedAll = (a) => {
    const map = { 1: (z) => !ok(z.settings), 2: (z) => !ok(z.edgeCerts), 3: (z) => !ok(z.dns), 4: (z) => !(z.aop && typeof z.aop.zoneEnabled === 'boolean'), 6: (z) => !Array.isArray(z.logpush), 7: (z) => !ok(z.dnssec) };
    if (a === 5) return !ok(acct.tunnels) && !ok(acct.deviceProfiles) && !ok(acct.ipsecTunnels);
    return zones.length === 0 || zones.every(map[a]);
  };
  const areaStatus = (a) => {
    const cs = checks.filter((c) => c.area === a);
    const ranked = cs.map((c) => c.status).filter((s) => ['Red', 'Amber', 'Green'].includes(s)).sort((x, y) => RANK[x] - RANK[y]);
    if (ranked.length) return ranked[0];
    if (!cs.length && deniedAll(a)) return 'Not checked';
    return cs.length ? 'Info' : 'Not checked';
  };
  const st = Object.fromEntries([1, 2, 3, 4, 5, 6, 7].map((a) => [a, areaStatus(a)]));

  // ===== area stat and why =====
  const shares = withTraffic.map((z) => z.analytics.visitorPqShare);
  const lo = Math.round(Math.min(...shares)), hi = Math.round(Math.max(...shares));
  const areas = [];
  {
    const why = [];
    if (tls13Off.length) why.push(t(`TLS 1.3 is off on ${zn(tls13Off)}.`, `TLS 1.3 ist auf ${zn(tls13Off)} aus.`));
    else if (withSettings.length) why.push(t('Every zone supports TLS 1.3.', 'Jede Zone unterstützt TLS 1.3.'));
    if (withTraffic.length) why.push(t(`In the last ${hours} hours, ${list(withTraffic.map((z) => `${pct(z.analytics.visitorPqShare)} of TLS requests on ${z.name}`))} used X25519MLKEM768.`, `In den letzten ${hours} Stunden nutzten ${list(withTraffic.map((z) => `${pct(z.analytics.visitorPqShare)} der TLS-Anfragen auf ${z.name}`))} X25519MLKEM768.`));
    if (radarTested.length) why.push(radarNoPq.length ? t(`Radar found no post-quantum support on ${radarNoPq.length} of ${radarTested.length} tested hostnames.`, `Radar fand auf ${radarNoPq.length} von ${radarTested.length} getesteten Hostnamen keine Post-Quanten-Unterstützung.`) : t(`Radar found post-quantum support on all ${radarTested.length} hostnames it tested.`, `Radar fand Post-Quanten-Unterstützung auf allen ${radarTested.length} getesteten Hostnamen.`));
    const stat = tls13Off.length ? t(`TLS 1.3 off on ${tls13Off.length} ${tls13Off.length === 1 ? 'zone' : 'zones'}`, `TLS 1.3 aus auf ${tls13Off.length} ${tls13Off.length === 1 ? 'Zone' : 'Zonen'}`)
      : withTraffic.length ? (lo === hi ? t(`${pct(lo)} post-quantum`, `${pct(lo)} Post-Quanten`) : t(`${lo} to ${pct(hi)} post-quantum per zone`, `${lo} bis ${pct(hi)} Post-Quanten pro Zone`))
      : t('No visitor traffic measured', 'Kein Besucherverkehr gemessen');
    areas.push({ id: 1, status: st[1], stat, why: why.join(' ') || t('The visitor settings couldn\'t be read.', 'Die Besuchereinstellungen konnten nicht gelesen werden.') });
  }
  {
    const why = [];
    if (up256.length) why.push(t(`${up256.length} uploaded ${up256.length === 1 ? 'certificate' : 'certificates'} probably ${up256.length === 1 ? 'has' : 'have'} a P-256 CA and must be replaced before ${date(DEADLINE_WINDOWS)}.`, `${up256.length} hochgeladene Zertifikate haben wahrscheinlich eine P-256-CA und müssen vor dem ${date(DEADLINE_WINDOWS)} ersetzt werden.`));
    else if (!uploaded.length && !keylessZones.length) why.push(t('The zones have no uploaded or Keyless certificates.', 'Die Zonen haben keine hochgeladenen oder Keyless-Zertifikate.'));
    if (n256) why.push(asOf < DEADLINE_MANAGED ? t(`Cloudflare plans to reissue the ${nf(n256)} managed ECDSAWithSHA256 certificates on P-384 by ${date(DEADLINE_MANAGED)}.`, `Cloudflare plant, die ${nf(n256)} verwalteten ECDSAWithSHA256-Zertifikate bis zum ${date(DEADLINE_MANAGED)} auf P-384 neu auszustellen.`) : t(`${nf(n256)} managed certificates still use ECDSAWithSHA256 after ${date(DEADLINE_MANAGED)}.`, `${nf(n256)} verwaltete Zertifikate nutzen nach dem ${date(DEADLINE_MANAGED)} noch ECDSAWithSHA256.`));
    else if (certZones.length) why.push(t('The managed certificates use P-384 or RSA chains.', 'Die verwalteten Zertifikate nutzen P-384- oder RSA-Ketten.'));
    const stat = up256.length ? t(`${up256.length} uploaded P-256 chain ${up256.length === 1 ? 'certificate' : 'certificates'}`, `${up256.length} hochgeladene P-256-Zertifikate`) : n256 ? (asOf < DEADLINE_MANAGED ? t(`${nf(n256)} certificates to reissue by ${date(DEADLINE_MANAGED).replace(/ \d{4}$/, '')}`, `${nf(n256)} Zertifikate neu bis ${date(DEADLINE_MANAGED).replace(/ \d{4}$/, '')}`) : t(`${nf(n256)} certificates still on P-256`, `${nf(n256)} Zertifikate noch P-256`)) : t('Managed certificates on P-384 or RSA', 'Verwaltete Zertifikate auf P-384 oder RSA');
    areas.push({ id: 2, status: st[2], stat, why: why.join(' ') || t('The certificates couldn\'t be read.', 'Die Zertifikate konnten nicht gelesen werden.') });
  }
  {
    const why = [];
    if (noneDirect.length) why.push(t(`${noneDirect.length} direct ${noneDirect.length === 1 ? 'origin gets' : 'origins get'} no TLS or static RSA.`, `${noneDirect.length} direkte Origins bekommen kein TLS oder statisches RSA.`));
    if (kexOffEnt.length) why.push(t(`Automatic key exchange is off on ${kexOffEnt.length === zones.filter((z) => isEnterprise(z.plan)).length && kexOffEnt.length > 1 ? `the ${word(kexOffEnt.length)} Enterprise zones` : zn(kexOffEnt)}.`, `Automatic Key Exchange ist auf ${zn(kexOffEnt)} aus.`));
    if (originless) why.push(t(`Outbound calls from ${nf(originless)} Worker hostnames follow this setting.`, `Ausgehende Aufrufe von ${nf(originless)} Worker-Hostnamen folgen dieser Einstellung.`));
    if (!direct && !otherZone && (tunnelRecs || product || originless)) why.push(t('All proxied hostnames go to Cloudflare Tunnel, Workers or other Cloudflare products.', 'Alle Hostnamen hinter dem Proxy gehen an Cloudflare Tunnel, Workers oder andere Cloudflare-Produkte.'));
    else if (direct + otherZone) why.push(t(`${nf(direct + otherZone)} proxied records point to direct origins.`, `${nf(direct + otherZone)} Einträge hinter dem Proxy zeigen auf direkte Origins.`));
    const stat = noneDirect.length ? t(`${noneDirect.length} origins without TLS or with RSA`, `${noneDirect.length} Origins ohne TLS oder mit RSA`)
      : kexOffEnt.length ? t(`Automatic key exchange off on ${kexOffEnt.length} ${kexOffEnt.length === 1 ? 'zone' : 'zones'}`, `Automatic Key Exchange aus auf ${kexOffEnt.length} ${kexOffEnt.length === 1 ? 'Zone' : 'Zonen'}`)
      : classicalHosts.length ? t(`${classicalHosts.length} origins without post-quantum`, `${classicalHosts.length} Origins ohne Post-Quanten`)
      : parts.length ? t('Unscanned origin paths to test', 'Ungeprüfte Origin-Wege testen')
      : !direct && !otherZone ? t('No direct origins', 'Keine direkten Origins') : t('Origins use post-quantum', 'Origins nutzen Post-Quanten');
    areas.push({ id: 3, status: st[3], stat, why: why.join(' ') || t('The origin settings couldn\'t be read.', 'Die Origin-Einstellungen konnten nicht gelesen werden.') });
  }
  {
    const why = [aopOn.length ? t(`Authenticated Origin Pulls is on for ${zn(aopOn)}.`, `Authenticated Origin Pulls ist für ${zn(aopOn)} an.`) : t('Authenticated Origin Pulls is off', 'Authenticated Origin Pulls ist aus')];
    if (!aopOn.length) why[0] += cotsZones.length ? t('.', '.') : t(' and the Custom Origin Trust Store is empty.', ' und der Custom Origin Trust Store ist leer.');
    if (cotsZones.length) why.push(t(`${zn(cotsZones)} use the Custom Origin Trust Store.`, `${zn(cotsZones)} nutzen den Custom Origin Trust Store.`));
    if (!direct && !otherZone) why.push(t('All origins are Tunnel or Cloudflare products, so neither is needed today.', 'Alle Origins sind Tunnel oder Cloudflare-Produkte, daher ist beides heute nicht nötig.'));
    const stat = !direct && !otherZone ? t('Not needed for today\'s origins', 'Für heutige Origins nicht nötig') : aopOn.length ? t(`Origin Pulls on ${aopOn.length} ${aopOn.length === 1 ? 'zone' : 'zones'}`, `Origin Pulls auf ${aopOn.length} ${aopOn.length === 1 ? 'Zone' : 'Zonen'}`) : t('No origin authentication yet', 'Noch keine Origin-Authentifizierung');
    areas.push({ id: 4, status: st[4], stat, why: why.join(' ') });
  }
  {
    const why = [];
    const live = (tunnels || []).filter((x) => x.conns > 0);
    if (live.length) why.push(t(`${live.length === 1 ? 'The tunnel runs' : `${word(live.length)[0].toUpperCase() + word(live.length).slice(1)} tunnels run`} cloudflared ${list(uniq(live.flatMap((x) => x.versions)))}.`, `${live.length === 1 ? 'Der Tunnel nutzt' : `${live.length} Tunnel nutzen`} cloudflared ${list(uniq(live.flatMap((x) => x.versions)))}.`));
    const masqueAll = checks.some((c) => c.id === 'Z2' && c.status === 'Green');
    if (masqueAll) why.push(t('Every device profile uses MASQUE.', 'Jedes Geräteprofil nutzt MASQUE.'));
    const z2red = checks.some((c) => c.id === 'Z2' && c.status === 'Red');
    if (z2red) why.push(t('Some device profiles use WireGuard.', 'Einige Geräteprofile nutzen WireGuard.'));
    const ext = (ipsec || []).filter((x) => !x.applianceSite);
    if (ext.length) why.push(t(`The branch devices behind ${ext.length} IPsec ${ext.length === 1 ? 'tunnel' : 'tunnels'} still need a check.`, `Die Filialgeräte hinter ${ext.length} IPsec-Tunneln müssen noch geprüft werden.`));
    if (gre) why.push(t(`${nf(gre)} GRE ${gre === 1 ? 'tunnel carries' : 'tunnels carry'} unencrypted traffic.`, `${nf(gre)} GRE-Tunnel übertragen unverschlüsselt.`));
    const bitsEn = [masqueAll ? 'MASQUE everywhere' : z2red ? 'WireGuard profiles' : null, ext.length ? `${ext.length} IPsec ${ext.length === 1 ? 'tunnel' : 'tunnels'} to check` : null].filter(Boolean);
    const bitsDe = [masqueAll ? 'Überall MASQUE' : z2red ? 'WireGuard-Profile' : null, ext.length ? `${ext.length} IPsec-Tunnel prüfen` : null].filter(Boolean);
    const stat = (t(bitsEn, bitsDe).join(', ')) || (live.length ? t(`${live.length} healthy ${live.length === 1 ? 'tunnel' : 'tunnels'}`, `${live.length} aktive Tunnel`) : t('Cloudflare One not in use', 'Cloudflare One nicht genutzt'));
    areas.push({ id: 5, status: st[5], stat, why: why.join(' ') || (st[5] === 'Not checked' ? t('The Cloudflare One settings couldn\'t be read.', 'Die Cloudflare-One-Einstellungen konnten nicht gelesen werden.') : t('The account has no tunnels, device profiles or IPsec tunnels.', 'Der Account hat keine Tunnel, Geräteprofile oder IPsec-Tunnel.')) });
  }
  {
    const l1 = checks.find((c) => c.id === 'L1');
    const why = l1 && l1.finding ? l1.finding.finding : l1 && l1.status === 'Green' ? l1.inPlace : lpDenied.length ? t('The Logpush jobs couldn\'t be read, so the key exchange fields weren\'t checked.', 'Die Logpush-Jobs waren nicht lesbar, daher wurden die Felder zum Schlüsselaustausch nicht geprüft.') : '';
    const pqR = pqRules.length ? t(` ${pqRules.length} ${pqRules.length === 1 ? 'rule uses' : 'rules use'} the key exchange field.`, ` ${pqRules.length} ${pqRules.length === 1 ? 'Regel nutzt' : 'Regeln nutzen'} das Feld zum Schlüsselaustausch.`) : t(' No rule uses the key exchange field yet.', ' Noch keine Regel nutzt das Feld zum Schlüsselaustausch.');
    const stat = l1 && l1.status === 'Amber' ? t('Key exchange fields missing in Logpush', 'Felder fehlen in Logpush') : l1 && l1.status === 'Green' ? t('Both key exchange fields logged', 'Beide Felder werden geloggt') : lpDenied.length ? t('Logpush jobs not readable', 'Logpush-Jobs nicht lesbar') : t('No HTTP request logs', 'Keine HTTP-Logs');
    areas.push({ id: 6, status: st[6], stat, why: ((why || '') + (rulesRead ? pqR : '')).trim() || t('The logging settings couldn\'t be read.', 'Die Logging-Einstellungen konnten nicht gelesen werden.') });
  }
  {
    const d1 = checks.find((c) => c.id === 'D1');
    areas.push({ id: 7, status: st[7], stat: dnssecZones.length ? t(`DNSSEC on ${signed.length} of ${dnssecZones.length} zones`, `DNSSEC auf ${signed.length} von ${dnssecZones.length} Zonen`) : t('DNSSEC not readable', 'DNSSEC nicht lesbar'), why: d1 ? d1.finding.finding : t('DNSSEC couldn\'t be read.', 'DNSSEC konnte nicht gelesen werden.') });
  }

  // ===== findings, actions =====
  const findings = checks.filter((c) => c.finding).map((c) => {
    const f = { id: c.id, status: c.status, ...c.finding };
    delete f.action;
    if (!f.zones || !f.zones.length) delete f.zones;
    return f;
  });
  const byTier = { week: [], quarter: [], programme: [] };
  const tierOrder = (c) => (c.dated ? 0 : c.status === 'Red' ? 1 : c.status === 'Amber' ? 2 : 3);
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
    const offShare = totalVisitorTls ? sum(tls13Off.concat(zones.filter((z) => arr(z.radar).some((r) => /pq=false/.test(r)))).filter((z) => z.analytics && z.analytics.visitorTlsRequests).map((z) => z.analytics.visitorTlsRequests)) / totalVisitorTls : 0;
    const originTotal = sum(zones.flatMap((z) => parseGroups(z.analytics && z.analytics.originGroups).filter((g) => g.g !== 'UNK').map((g) => g.n)));
    const redOrigin = originTotal ? sum(noneDirect.map((h) => h.n)) / originTotal : 0;
    scoring.redCoversMostTraffic = (redArea1 && offShare > 0.5) || (redArea3 && redOrigin > 0.5);
  }
  const { score, label, scoredCount, infoCount } = computeScore(areas, scoring);
  const labelWord = { 'Ready': t('ready', 'bereit'), 'Mostly ready': t('mostly ready', 'weitgehend bereit'), 'Partly ready': t('partly ready', 'teilweise bereit'), 'Not ready': t('not ready', 'nicht bereit') }[label];
  const overall = totalVisitorTls ? Math.round((sum(withTraffic.map((z) => z.analytics.visitorPqShare * z.analytics.visitorTlsRequests)) / totalVisitorTls) * 10) / 10 : null;
  const prev = opts.previousReport && opts.previousReport.meta ? opts.previousReport : null;
  let delta = null;
  let history = [{ date: collection.collectedAt, score, label, runNumber: 1 }];
  if (prev) {
    const prevScore = prev.facts && typeof prev.facts.score === 'number' ? prev.facts.score : null;
    const prevPrio = (prev.findings || []).filter((f) => f.status === 'Red' || f.status === 'Amber');
    const curPrio = findings.filter((f) => f.status === 'Red' || f.status === 'Amber');
    const prevIds = new Set(prevPrio.map((f) => f.id));
    const curIds = new Set(curPrio.map((f) => f.id));
    const resolved = prevPrio.filter((f) => !curIds.has(f.id)).map((f) => f.id);
    const stillOpen = curPrio.filter((f) => prevIds.has(f.id)).map((f) => f.id);
    const newFindings = curPrio.filter((f) => !prevIds.has(f.id)).map((f) => f.id);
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
    };
  }

  const sum1 = t(`${customer} scores ${score ?? 'no score'} of 100 and is ${labelWord} for post-quantum encryption.`, `${customer} erreicht ${score ?? 'keinen Wert'} von 100 Punkten und ist ${labelWord} für Post-Quanten-Verschlüsselung.`);
  const sum2 = withTraffic.length
    ? (radarTested.length && !radarNoPq.length
      ? (lo === hi ? t(`Every tested hostname offers X25519MLKEM768, and ${pct(lo)} of TLS requests used it in the last ${hours} hours.`, `Jeder getestete Hostname bietet X25519MLKEM768 an, und ${pct(lo)} der TLS-Anfragen nutzten es in den letzten ${hours} Stunden.`)
        : t(`Every tested hostname offers X25519MLKEM768, and ${lo} to ${pct(hi)} of TLS requests per zone used it in the last ${hours} hours.`, `Jeder getestete Hostname bietet X25519MLKEM768 an, und ${lo} bis ${pct(hi)} der TLS-Anfragen pro Zone nutzten es in den letzten ${hours} Stunden.`))
      : t(`${pct(overall)} of TLS requests used X25519MLKEM768 in the last ${hours} hours.`, `${pct(overall)} der TLS-Anfragen nutzten in den letzten ${hours} Stunden X25519MLKEM768.`))
    : '';
  const firstWeek = checks.filter((c) => c.finding && c.finding.action && c.finding.action.tier === 'week').sort((a, b) => tierOrder(a) - tierOrder(b))[0];
  const sum3 = firstWeek ? firstWeek.finding.finding.split(/(?<=\.)\s/)[0] : '';
  const sum4 = firstWeek ? (firstWeek.finding.action.lead || t('This is the first step in the action plan.', 'Das ist der erste Schritt im Maßnahmenplan.')) : t('No action is due this week.', 'Diese Woche ist keine Maßnahme fällig.');
  const sumDelta = delta && typeof delta.scoreDelta === 'number'
    ? (delta.scoreDelta > 0
      ? t(` That is up ${delta.scoreDelta} points from ${delta.previousScore} on ${date(delta.previousDate.slice(0, 10))}${delta.resolved.length ? `, with ${delta.resolved.join(', ')} resolved` : ''}.`, ` Das sind ${delta.scoreDelta} Punkte mehr als die ${delta.previousScore} Punkte vom ${date(delta.previousDate.slice(0, 10))}${delta.resolved.length ? `, nachdem ${delta.resolved.join(', ')} behoben wurde` : ''}.`)
      : delta.scoreDelta < 0
        ? t(` That is down ${Math.abs(delta.scoreDelta)} points from ${delta.previousScore} on ${date(delta.previousDate.slice(0, 10))}.`, ` Das sind ${Math.abs(delta.scoreDelta)} Punkte weniger als die ${delta.previousScore} Punkte vom ${date(delta.previousDate.slice(0, 10))}.`)
        : t(` The score is unchanged from ${date(delta.previousDate.slice(0, 10))}.`, ` Der Score ist unverändert gegenüber dem ${date(delta.previousDate.slice(0, 10))}.`))
    : '';
  const summary = [sum1 + sumDelta, sum2, sum3, sum4].filter(Boolean).join(' ');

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
  const method = [
    route,
    t(`The collector \`scripts/collect.js\`, version ${collection.collectorVersion}, ran ${collection.batches || 1} ${(collection.batches || 1) === 1 ? 'time' : 'times'} through the Cloudflare API MCP server and read ${zones.length} ${zones.length === 1 ? 'zone' : 'zones'} plus the account. It made ${nf(s.ok || 0)} successful reads. The API denied ${nf(s.denied || 0)} reads, found nothing for ${nf(s.notFound || 0)} and refused ${nf(s.notOnPlan || 0)} as not available on the plan. The rules version is ${RULES_VERSION}.`,
      `Der Collector \`scripts/collect.js\`, Version ${collection.collectorVersion}, lief ${collection.batches || 1}-mal über den Cloudflare-API-MCP-Server und las ${zones.length} Zonen und den Account. Er machte ${nf(s.ok || 0)} erfolgreiche Abfragen. Die API verweigerte ${nf(s.denied || 0)} Abfragen, fand für ${nf(s.notFound || 0)} nichts und lehnte ${nf(s.notOnPlan || 0)} als nicht im Plan enthalten ab. Die Regelversion ist ${RULES_VERSION}.`),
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
        [F('Minimum TLS / TLS 1.3 / ECH', 'Mindest-TLS / TLS 1.3 / ECH')]: ok(z.settings) ? `${ss.min_tls_version} / ${ss.tls_1_3 === 'zrt' ? F('on with 0-RTT', 'an mit 0-RTT') : ss.tls_1_3} / ${ss.ech}` : '?',
        [F('TLS 1.2 ciphers', 'TLS-1.2-Cipher')]: ok(z.settings) ? (arr(ss.ciphers).length ? `${ss.ciphers.length} ${arr(ss.ciphers).some(cipherIsStaticRsa) ? F('incl. static RSA', 'inkl. statischem RSA') : 'ECDHE'}` : F('Cloudflare default', 'Cloudflare-Standard')) : '?',
        [F('Automatic key exchange', 'Automatic Key Exchange')]: typeof z.autoOriginKex === 'boolean' ? (z.autoOriginKex ? F('on', 'an') : F('off', 'aus')) : '?',
        [F('Compliance mode', 'Compliance-Modus')]: Array.isArray(z.originComplianceModes) ? (z.originComplianceModes.join(', ') || F('none', 'keiner')) : '?',
        [F('Certificates (active)', 'Zertifikate (aktiv)')]: ec ? `${ca ? ca[0].toUpperCase() + ca.slice(1) + ' ' : ''}${ec.activeEcdsaSha256} ECDSAWithSHA256, ${ec.activeEcdsaSha384} ECDSAWithSHA384, ${ec.activeRsa} RSA` : '?',
        [F('Proxied web records', 'Web-Einträge hinter dem Proxy')]: counts || F('none', 'keine'),
        [F(`Origin groups (${hours} h)`, `Origin-Gruppen (${hours} h)`)]: og,
        [F('Logpush TLS fields', 'Logpush-TLS-Felder')]: lp,
        DNSSEC: ok(z.dnssec) ? (z.dnssec.status === 'active' ? z.dnssec.keyType || z.dnssec.algorithm : F('off', 'aus')) : '?',
        HSTS: ok(z.settings) ? (ss.hsts === 'off' ? F('off', 'aus') : ss.hsts.replace(/^on max_age=(\d+).*/, (m0, s0) => (+s0 >= 86400 ? `${Math.round(+s0 / 86400)} ${+s0 >= 172800 ? F('days', 'Tage') : F('day', 'Tag')}` : `${s0} s`))) : '?',
      },
    };
  });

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
    method,
    methodSources: radarTested.length ? ['S11'] : [],
    ...(Object.keys(scoring).length ? { scoring } : {}),
    zones: zoneRows,
    facts: { score, label, scoredCount, infoCount, overallVisitorPq: overall },
    history,
    ...(delta ? { delta } : {}),
  };
  return report;
}
