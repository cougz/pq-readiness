import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { evaluate } from '../scripts/lib/evaluate.mjs';
import { validateReport, renderHtml, renderMarkdown } from '../scripts/lib/render.mjs';
import { RULES_VERSION, computeScore } from '../scripts/lib/score.mjs';
import { readEvidence } from '../scripts/lib/evidence.mjs';
import { merge, zone, account, collection, run, statusOf, areaOf, textOf, originTest, classical, UNMEASURED } from './fixtures.mjs';

const read = (p) => fs.readFileSync(new URL('../' + p, import.meta.url), 'utf8');
const checksMd = read('references/checks.md'), css = read('scripts/report.css');
const WORKER = { proxiedWeb: 2, counts: { direct: 1, originless: 1 } };

test('a setup with evidence for every check is Ready with 100', () => {
  const R = run(collection());
  assert.deepEqual([R.facts.score, R.facts.label, R.facts.verifiedCount, R.facts.unverifiedCount], [100, 'Ready', R.facts.scoredCount, 0]);
});

test('1: direct origins with only UNK groups and no test are Unverified, never Green', () => {
  const R = run(collection([zone({ analytics: UNMEASURED })]));
  assert.equal(statusOf(R, 'O3u'), 'Unverified');
  assert.equal(areaOf(R, 3), 'Unverified');
  assert.ok(R.facts.score < 100);
  assert.equal(R.facts.label, 'Not confirmed');
  assert.doesNotMatch(textOf(R), /Origins use post-quantum/);
  assert.deepEqual(R.facts.directOrigins, { total: 1, withEvidence: 0 });
});

test('2: an unreadable IPsec list does not raise the score', () => {
  const ipsec = [{ name: 'branch-1', applianceSite: false }];
  const before = run(collection([zone()], account({ ipsecTunnels: ipsec })));
  const after = run(collection([zone()], account({ ipsecTunnels: 'NO_PERMISSION' })));
  assert.ok(after.facts.score <= before.facts.score);
  assert.equal(statusOf(after, 'Z0'), 'Unverified');
  assert.notEqual(after.facts.label, 'Ready');
});

test('3: pqh is Red only for a target that is known to lack a hybrid group', () => {
  const pqh = { originComplianceModes: ['pqh'] };
  const good = run(collection([zone(pqh)]));
  assert.deepEqual([statusOf(good, 'O4'), good.facts.score], ['Green', 100]);
  assert.equal(statusOf(run(collection([zone({ ...pqh, analytics: UNMEASURED })])), 'O4'), 'Amber');
  assert.equal(statusOf(run(collection([zone({ ...pqh, analytics: classical() })])), 'O4'), 'Red');
  assert.equal(statusOf(run(collection([zone({ ...pqh, dns: WORKER })])), 'O4'), 'Amber');
  assert.equal(statusOf(run(collection([zone({ ...pqh, analytics: UNMEASURED })]), { originTests: [originTest('FAIL')] }), 'O4'), 'Red');
});

test('3: pqh alone never lowers the score without a failing target', () => {
  for (const over of [{}, { analytics: UNMEASURED }, { dns: WORKER }, { dns: WORKER, analytics: UNMEASURED }, { analytics: classical(undefined, 'X25519Kyber768Draft00') }]) for (const plan of ['Enterprise Website', 'Free Website']) {
    const off = run(collection([zone({ ...over, plan })])), on = run(collection([zone({ ...over, plan, originComplianceModes: ['pqh'] })]));
    assert.ok(on.facts.score >= off.facts.score, `${JSON.stringify(over)} ${plan}: ${off.facts.score} to ${on.facts.score}`);
  }
});

test('4: passed origin tests clear O4 and, when they cover every target, O6', () => {
  const c = collection([zone({ originComplianceModes: ['pqh'], dns: WORKER, analytics: UNMEASURED })]);
  const tests = [originTest('PASS'), originTest('PASS', { target: 'api.partner.example:443', sni: 'api.partner.example' })];
  const open = run(c, { originTests: tests });
  assert.deepEqual([statusOf(open, 'O4'), statusOf(open, 'O6')], ['Amber', 'Unverified']);
  const done = run(c, { originTests: tests, originTestsComplete: true });
  assert.deepEqual([statusOf(done, 'O4'), statusOf(done, 'O6'), areaOf(done, 3)], ['Green', 'Green', 'Green']);
  const failed = run(c, { originTests: [tests[0], originTest('FAIL', { target: 'api.partner.example:443', sni: 'api.partner.example' })], originTestsComplete: true });
  assert.deepEqual([statusOf(failed, 'O4'), statusOf(failed, 'O7f')], ['Red', 'Amber']);
});

test('4: a test through the Cloudflare edge, with another SNI or without a result does not count', () => {
  const c = collection([zone({ analytics: UNMEASURED })]);
  for (const t of [originTest('PASS', { target: 'www.example.com:443' }), originTest('PASS', { sni: 'other.example.net' }), originTest('INVALID'), originTest('NO_TLS_ANSWER')]) {
    assert.equal(statusOf(run(c, { originTests: [t] }), 'O3u'), 'Unverified', t.text.split('\n')[0]);
  }
  assert.equal(statusOf(run(c, { originTests: [originTest('PASS')] }), 'O3u'), undefined);
});

test('4: a later test replaces an earlier one', () => {
  const c = collection([zone({ originComplianceModes: ['pqh'], analytics: UNMEASURED })]);
  const R = run(c, { originTests: [originTest('PASS', { date: '2026-12-22T09:00:00Z' }), originTest('FAIL', { date: '2026-12-20T09:00:00Z' })] });
  assert.equal(statusOf(R, 'O4'), 'Green');
});

test('4: evidence stored in the collection gives the same report as evidence in the options', () => {
  const c = collection([zone({ analytics: UNMEASURED })]);
  const e = readEvidence({ originTests: originTest('PASS').text, ipsecProofs: '' });
  assert.deepEqual(evaluate({ ...c, evidence: e }, { customer: 'Example AG' }), run(c, { lang: undefined, ...e }));
});

test('5: X25519Kyber768Draft00 is not ready', () => {
  const R = run(collection([zone({ plan: 'Free Website', analytics: classical(undefined, 'X25519Kyber768Draft00') })]));
  assert.equal(statusOf(R, 'O3d'), 'Amber');
  assert.equal(areaOf(R, 3), 'Amber');
});

test('6: labels', () => {
  const label = (statuses, scoring) => computeScore(statuses.map((s, i) => (s ? { id: i + 1, status: s, points: 5 } : { id: i + 1, status: 'Info' })), scoring).label;
  assert.equal(label(['Amber']), 'Partly ready');
  assert.equal(label(['Green', 'Green', 'Green']), 'Ready');
  assert.equal(label(['Green', 'Amber', 'Green']), 'Mostly ready');
  assert.equal(label(['Green', 'Green', 'Unverified']), 'Not confirmed');
  assert.equal(label(['Green', 'Red', 'Green']), 'Partly ready');
  assert.equal(label(['Red', 'Green', 'Green'], { redCoversMostTraffic: true }), 'Not ready');
  assert.equal(label([]), 'Not confirmed');
});

test('7: Automatic key exchange names the zones it covers and the ones it skips', () => {
  const empty = zone({ name: 'example.org', id: '2'.repeat(32), dns: { proxiedWeb: 0, counts: {}, directOrigins: [] }, analytics: { visitorTlsRequests: 0, visitorPqShare: null, originGroups: [], originPqHosts: [] }, radar: [], autoOriginKex: false });
  const text = run(collection([zone(), empty])).inPlace.join(' ');
  assert.doesNotMatch(text, /key exchange is on in every zone/i);
  assert.match(text, /Automatic key exchange is on for example\.com\..*example\.org has no proxied web records/);
});

test('8: an Enterprise zone without a measured offer is Unverified, also with the setting on', () => {
  const dns = { proxiedWeb: 1, counts: { originless: 1 }, directOrigins: [] };
  const on = run(collection([zone({ dns, analytics: UNMEASURED })])), off = run(collection([zone({ dns, analytics: UNMEASURED, autoOriginKex: false })]));
  assert.equal(statusOf(on, 'O8'), 'Unverified');
  assert.notEqual(statusOf(on, 'O2'), 'Green');
  assert.ok(on.facts.score >= off.facts.score);
  assert.equal(statusOf(run(collection([zone({ plan: 'Free Website', dns, analytics: UNMEASURED })])), 'O8'), undefined);
  assert.equal(statusOf(run(collection()), 'O8'), undefined);
});

test('9: rules that turn off TLS to an origin are Red, rules for other hostnames are not', () => {
  const page = (host, mode) => run(collection([zone({ pageRuleTlsOverrides: [`${host}/* ssl="${mode}"`] })]));
  assert.equal(statusOf(page('www.example.com', 'flexible'), 'O1r'), 'Red');
  assert.equal(statusOf(page('*.example.com', 'off'), 'O1r'), 'Red');
  assert.equal(statusOf(page('www.example.com', 'full'), 'O1p'), 'Amber');
  assert.equal(statusOf(page('shop.example.com', 'flexible'), 'O1r'), undefined);
  assert.equal(statusOf(page('www.example.com', 'strict'), 'O1p'), undefined);
  const cfg = (x) => run(collection([zone({ rules: { http_config_settings: { total: 1, relevant: [{ desc: 'Legacy app', enabled: true, action: 'set_config', ...x }] } } })]));
  assert.equal(statusOf(cfg({ expr: '(http.host eq "www.example.com")', ssl: 'flexible' }), 'O1r'), 'Red');
  assert.equal(statusOf(cfg({ expr: '(http.host in {"shop.example.com" "www.example.com"})', ssl: 'off' }), 'O1r'), 'Red');
  assert.equal(statusOf(cfg({ expr: '(http.host eq "shop.example.com")', ssl: 'off' }), 'O1r'), undefined);
  assert.equal(statusOf(cfg({ expr: 'true', ssl: 'off' }), 'O1r'), 'Red');
  assert.equal(statusOf(cfg({ expr: 'true', ssl: 'off', enabled: false }), 'O1r'), undefined);
});

test('9: the default cipher list and hostname lists with static RSA are Amber', () => {
  const v6 = (over) => run(collection([zone(over)]));
  assert.equal(statusOf(v6({ settings: { ciphers: [] } }), 'V6'), 'Amber');
  assert.equal(statusOf(v6({ settings: { ciphers: ['AES128-GCM-SHA256'] } }), 'V6'), 'Amber');
  assert.equal(statusOf(v6({ hostnameTlsOverrides: { ciphers: ['www.example.com=["AES256-SHA"]'] } }), 'V6'), 'Amber');
  assert.notEqual(statusOf(v6({ settings: { ciphers: [], min_tls_version: '1.3' } }), 'V6'), 'Amber');
  assert.notEqual(statusOf(v6({ settings: { ciphers: ['ECDHE-RSA-AES128-GCM-SHA256', 'AEAD-AES128-GCM-SHA256'] } }), 'V6'), 'Amber');
});

test('10: C6 reports the client key, not the signature of the issuer', () => {
  const c6 = (over) => run(collection([zone({ clientMtlsCerts: { count: 1, sampled: false, signatures: { SHA256WithRSA: 1 }, cas: { x: 1 }, ...over } })])).findings.find((f) => f.id === 'C6').finding;
  assert.match(c6({ keys: { 'ECDSA P-256': 1 } }), /ECDSA P-256/);
  assert.doesNotMatch(c6({ keys: { 'ECDSA P-256': 1 } }), /RSA/);
  assert.match(c6({ keys: { 'RSA 2048': 1 } }), /RSA 2048|2048/);
  const old = zone({ clientMtlsCerts: { count: 1, sampled: false, signatures: { SHA256WithRSA: 1 }, cas: { x: 1 } } });
  delete old.clientMtlsCerts.keys;
  assert.doesNotMatch(run(collection([old])).findings.find((f) => f.id === 'C6').finding, /key.{0,20}\bRSA\b/i);
});

test('11: blocked and automated requests lead to no client update', () => {
  const old = (o) => run(collection([zone({ analytics: { visitorTls12OrOlderShare: 1, visitorDraftKyberRequests: 10, legacyTlsHosts: ['www.example.com TLSv1.2 10'], oldTlsClients: { ...o, hosts: [`www.example.com TLSv1.2 10 blocked=${o.blocked} automated=${o.automated}`] }, draftKyberClients: o } })]));
  const bots = old({ total: 10, blocked: 7, automated: 3 });
  for (const id of ['V3', 'V4']) assert.equal(Object.values(bots.actions).flat().some((a) => (a.refs || []).includes(id)), false, id);
  assert.match(bots.findings.find((f) => f.id === 'V3').finding, /blocked or challenged 7 of 10/);
  const real = old({ total: 10, blocked: 7, automated: 1 });
  assert.match(real.findings.find((f) => f.id === 'V3').fix, /other 2 requests/);
});

test('12: IPsec proof from the device, and only from an established tunnel', () => {
  const acct = account({ ipsecTunnels: [{ name: 'branch-1', applianceSite: false }] });
  const z3 = (text) => run(collection([zone()], acct), text ? { ipsecProofs: [{ name: 'branch-1', text }] } : {});
  assert.equal(statusOf(z3(), 'Z3'), 'Unverified');
  assert.equal(areaOf(z3('IKEv2 SA status: ESTABLISHED\nECP_384 KE1_ML_KEM_768'), 5), 'Green');
  assert.equal(statusOf(z3('IKEv2 SA status: ESTABLISHED\nAES_GCM_16_256/PRF_HMAC_SHA2_384/ECP_384'), 'Z3c'), 'Amber');
  assert.equal(statusOf(z3('proposal aes256gcm-ecp384-ke1_mlkem768'), 'Z3'), 'Unverified');
  const appliance = (v) => run(collection([zone()], account({ ipsecTunnels: [{ name: 'hq', applianceSite: true, applianceVersions: v }] })));
  assert.equal(areaOf(appliance(['2026.2.0']), 5), 'Green');
  assert.equal(statusOf(appliance(['2025.9.1']), 'Z3c'), 'Amber');
  assert.equal(statusOf(appliance(['unknown']), 'Z3'), 'Unverified');
  assert.equal(statusOf(appliance(undefined), 'Z3'), 'Unverified');
});

test('13: unreadable Logpush jobs are Unverified and the report never asks for a write permission', () => {
  for (const lang of ['en', 'de']) for (const logpush of ['NO_PERMISSION', [{ name: 'siem', dataset: 'http_requests', enabled: true, tlsFields: [], fieldsKnown: false }]]) {
    const R = run(collection([zone({ logpush })]), { lang });
    assert.equal(statusOf(R, 'L1u'), 'Unverified');
    assert.doesNotMatch(textOf(R), /Logs: ?(Write|Edit)|Logs Write/i);
  }
});

test('14: a lower score names the findings behind it and a different rules version', () => {
  const free = { plan: 'Free Website' };
  const before = run(collection([zone(free)]));
  const after = run(collection([zone({ ...free, analytics: classical() })]), { previousReport: before });
  assert.ok(after.delta.scoreDelta < 0);
  assert.deepEqual(after.delta.causes, ['O3']);
  assert.equal(after.delta.rulesChanged, false);
  assert.match(after.summary, /because of O3 \(Origin connection\)/);
  const old = { ...before, meta: { ...before.meta, rulesVersion: '2026-12-17' } };
  const R = run(collection([zone({ ...free, analytics: classical() })]), { previousReport: old });
  assert.equal(R.delta.rulesChanged, true);
  assert.match(R.summary, /used other rules \(2026-12-17 instead of/);
  assert.match(run(collection([zone(free)]), { previousReport: old, lang: 'de' }).summary, /nutzte andere Regeln/);
});

test('14: a finding that can no longer be read is not resolved', () => {
  const before = run(collection([zone({ analytics: classical() })]));
  const after = run(collection([zone({ analytics: { error: 'NO_PERMISSION' } })]), { previousReport: before });
  assert.ok(!after.delta.resolved.includes('O3'));
});

// ---- Properties ----
const FAILS = ['NO_PERMISSION', 'ERROR 500', 'NO_PERMISSION_OR_NOT_ENTITLED', undefined];
const setAt = (o, path, v) => { const c = structuredClone(o); let x = c; path.slice(0, -1).forEach((k) => { x = x[k]; }); x[path.at(-1)] = v; return c; };
const ZONE_READS = [['settings'], ['settings', 'tls_1_3'], ['settings', 'min_tls_version'], ['settings', 'ciphers'], ['settings', 'ssl'], ['settings', 'hsts'], ['autoOriginKex'], ['originComplianceModes'], ['edgeCerts'], ['customCerts'], ['keyless'], ['customHostnames'], ['clientMtlsCerts'], ['hostnameTlsOverrides', 'minTls'], ['hostnameTlsOverrides', 'ciphers'],
  ['dns'], ['rules', 'http_config_settings'], ['rules', 'http_request_origin'], ['pageRuleTlsOverrides'], ['loadBalancers'], ['spectrum'], ['logpush'], ['workerRoutes'], ['analytics'], ['radar'], ['universalSsl'], ['dnssec'], ['aop', 'zoneEnabled']];
const ACCT_READS = ['tunnels', 'deviceDefaultProfile', 'deviceProfiles', 'ipsecTunnels', 'greTunnels', 'gateway', 'gatewayCerts', 'accountMtlsCerts', 'accessMtlsCAs', 'securityInsights'];
const p256 = { hosts: ['www.example.com'], issuer: 'DigiCert', signature: 'ECDSAWithSHA256', bundle: 'ubiquitous', expires: '2027-06-01T00:00:00Z', status: 'active', keyless: false };
const ZONES = {
  good: {},
  tls13off: { settings: { tls_1_3: 'off' } },
  weakTls: { settings: { ciphers: [], min_tls_version: '1.0', ssl: 'flexible' } },
  full: { settings: { ssl: 'full' }, autoOriginKex: false },
  unmeasured: { analytics: UNMEASURED },
  classical: { analytics: classical() },
  pqh: { originComplianceModes: ['pqh'], analytics: classical() },
  workers: { dns: WORKER, workerRoutes: 2, loadBalancers: ['lb.example.com'], spectrum: ['ssh.example.com tcp/22 tls=off'] },
  overrides: { pageRuleTlsOverrides: ['www.example.com/* ssl="off"'], hostnameTlsOverrides: { minTls: ['www.example.com=1.0'], ciphers: ['www.example.com=["AES256-SHA"]'] } },
  certs: { customCerts: [p256], keyless: [{ name: 'k', host: 'h', status: 'active', enabled: true }] },
  logs: { logpush: [{ name: 'siem', dataset: 'http_requests', enabled: true, tlsFields: [], fieldsKnown: true }] },
  nothing: { dns: { proxiedWeb: 0, counts: {}, directOrigins: [] }, analytics: { visitorTlsRequests: 0, visitorPqShare: null, originGroups: [], originPqHosts: [] }, radar: [], logpush: [] },
};
const ACCOUNTS = {
  good: {},
  bad: { tunnels: ['old healthy conns=1 versions=2024.1.0'], deviceDefaultProfile: { tunnelProtocol: 'wireguard' }, deviceProfiles: ['a:wireguard'], ipsecTunnels: [{ name: 'b', applianceSite: false }], greTunnels: 1 },
  unused: { tunnels: [], deviceDefaultProfile: 'NOT_FOUND', deviceProfiles: [], ipsecTunnels: 'NOT_ENTITLED', greTunnels: 'NOT_ENTITLED' },
};
const LEVEL = { 'Not ready': 0, 'Not confirmed': 0, 'Partly ready': 1, 'Mostly ready': 2, Ready: 3 };
const variants = Object.entries(ZONES).flatMap(([zn, zo]) => Object.entries(ACCOUNTS).map(([an, ao]) => [`${zn}/${an}`, collection([zone(zo)], account(ao))]));
const reads = [...ZONE_READS.map((p) => ['zones', 0, ...p]), ...ACCT_READS.map((k) => ['accountLevel', k]), ['accountLevel']];

test('a failed read never raises the score or the label, for one or two failed reads', () => {
  let n = 0;
  for (const [name, c] of variants) {
    const base = run(c).facts;
    const check = (x, what) => {
      const f = run(x).facts; n++;
      assert.ok((f.score ?? 0) <= (base.score ?? 0), `${name} without ${what}: ${base.score} to ${f.score}`);
      assert.ok(LEVEL[f.label] <= LEVEL[base.label], `${name} without ${what}: ${base.label} to ${f.label}`);
    };
    for (const p of reads) for (const v of p.at(-1) === 'analytics' ? [...FAILS, { error: 'NO_PERMISSION' }] : FAILS) {
      if (p.length === 1 && v !== undefined) continue;
      const one = setAt(c, p, v);
      check(one, p.join('.') + '=' + v);
      if (v !== 'NO_PERMISSION' || p.length === 1) continue;
      for (const q of reads) if (q !== p && q.length > 1 && !q.join('.').startsWith(p.join('.')) && !p.join('.').startsWith(q.join('.'))) check(setAt(one, q, v), p.join('.') + ' and ' + q.join('.'));
    }
  }
  assert.ok(n > 10000);
});

test('every report passes the validator, in both languages, with the same verdict', () => {
  for (const [name, c] of variants) for (const x of [c, setAt(c, ['zones', 0, 'settings'], 'NO_PERMISSION'), setAt(c, ['zones', 0, 'dns'], 'ERROR 500'), setAt(c, ['accountLevel'], null)]) {
    const [en, de] = ['en', 'de'].map((lang) => run(x, { lang }));
    for (const R of [en, de]) assert.deepEqual(validateReport(R, checksMd).errors, [], `${name} ${R.meta.lang}`);
    const shape = (R) => [R.facts, R.areas.map((a) => [a.id, a.status, a.points, a.maxPoints]), R.findings.map((f) => [f.id, f.status, f.evidence, f.zones, f.sources]), Object.values(R.actions).map((l) => l.map((a) => a.refs)), R.inPlace.length, R.coverage.length];
    assert.deepEqual(shape(en), shape(de), name);
  }
});

test('the report claims nothing about zones that it could not read', () => {
  const dark = zone({ name: 'dark.example', id: '2'.repeat(32) });
  for (const p of ZONE_READS) { let x = dark; p.slice(0, -1).forEach((k) => { x = x[k]; }); if (typeof x === 'object') x[p.at(-1)] = p[0] === 'analytics' ? { error: 'NO_PERMISSION' } : 'NO_PERMISSION'; }
  dark.rules = {}; dark.radar = [];
  for (const over of [{}, { dns: { proxiedWeb: 1, counts: { tunnel: 1 }, directOrigins: [] }, analytics: UNMEASURED }]) for (const [lang, re] of [['en', /\b(every|no) zone|all (proxied|origins)|^The zones|today's origins/i], ['de', /\b(jede|keine) Zone|alle (Hostnamen|Origins)|^Die Zonen|heutige Origins/i]]) {
    const R = run(collection([zone(over), dark]), { lang });
    const claims = [...R.inPlace, ...R.areas.flatMap((a) => [a.stat, a.why]), ...R.findings.map((f) => f.finding)].filter((x) => re.test(x));
    assert.deepEqual(claims, []);
  }
});

test('the same input gives the same report', () => {
  for (const [, c] of variants) assert.equal(JSON.stringify(run(c)), JSON.stringify(run(structuredClone(c))));
});

test('no source text asks for write access or says that RSA is broken', () => {
  for (const [, c] of variants) for (const lang of ['en', 'de']) assert.doesNotMatch(textOf(run(c, { lang })), /\b(Write|Edit) permission|RSA is broken|RSA ist gebrochen|undefined|NaN|\[object/);
});

test('the report shows the evidence next to the score', () => {
  const R = run(collection([zone({ analytics: UNMEASURED })]));
  const text = `Evidence for ${R.facts.verifiedCount} of ${R.facts.scoredCount} areas`;
  assert.ok(renderHtml(R, { css, checksMd }).includes(text));
  assert.ok(renderMarkdown(R, { checksMd }).includes(text));
});

test('a stored report from earlier rules keeps its score and label', () => {
  const R = run(collection());
  const old = { ...R, meta: { ...R.meta, rulesVersion: '2026-12-17' }, facts: { score: 67, label: 'Mostly ready', scoredCount: 3, infoCount: 4 } };
  assert.match(renderMarkdown(old, { checksMd }), /67 \/ 100, Mostly ready/);
});

test('checks.md documents every finding ID of the rules engine', () => {
  const ids = [...new Set([...read('scripts/lib/evaluate.mjs').matchAll(/\bid: '([A-Z]\d+[a-z]?)'|\?\s'([A-Z]\d+[a-z]?)' : '([A-Z]\d+[a-z]?)'|addGaps\(\d, '([A-Z]\d)'/g)].flatMap((m) => m.slice(1).filter(Boolean)))];
  const missing = ids.filter((id) => !new RegExp(`\\b${id}\\b`).test(checksMd) && !/[xy]$|^Z9$/.test(id));
  assert.deepEqual(missing, []);
  assert.match(RULES_VERSION, /^\d{4}-\d{2}-\d{2}$/);
});

test('evidence input has limits', () => {
  assert.throws(() => readEvidence({ originTests: 'x'.repeat(200001) }));
  assert.equal(readEvidence({ originTests: originTest('PASS').text + '\n' + originTest('FAIL').text }).originTests.length, 2);
});
