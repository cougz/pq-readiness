import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { evaluate } from '../scripts/lib/evaluate.mjs';
import { validateReport, renderHtml, renderMarkdown } from '../scripts/lib/render.mjs';
import { KIT_JS } from '../scripts/lib/wrapped-kit.mjs';
import { RULES_VERSION, computeScore } from '../scripts/lib/score.mjs';
import { readEvidence, parseIpsecProof, latestTests, parseOriginTest, splitOriginTests } from '../scripts/lib/evidence.mjs';
import { merge, zone, account, worker, collection, run, statusOf, areaOf, textOf, originTest, classical, UNMEASURED } from './fixtures.mjs';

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
  assert.notEqual(R.facts.label, 'Ready');
  assert.deepEqual([R.facts.score, R.facts.minScore, R.facts.maxScore], [90, 80, 100]);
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
  assert.equal(statusOf(run(collection([zone({ ...pqh, dns: WORKER })], worker())), 'O4'), 'Amber');
  assert.equal(statusOf(run(collection([zone({ ...pqh, analytics: UNMEASURED })]), { originTests: [originTest('FAIL')] }), 'O4'), 'Red');
});

test('3: pqh alone never lowers the score without a failing target', () => {
  for (const over of [{}, { analytics: UNMEASURED }, { dns: WORKER }, { dns: WORKER, analytics: UNMEASURED }, { analytics: classical(undefined, 'X25519Kyber768Draft00') }]) for (const plan of ['Enterprise Website', 'Free Website']) {
    const off = run(collection([zone({ ...over, plan })])), on = run(collection([zone({ ...over, plan, originComplianceModes: ['pqh'] })]));
    assert.ok(on.facts.score >= off.facts.score, `${JSON.stringify(over)} ${plan}: ${off.facts.score} to ${on.facts.score}`);
  }
});

test('4: passed origin tests clear O4 and, when they cover every target, O6', () => {
  const c = collection([zone({ originComplianceModes: ['pqh'], dns: WORKER, analytics: UNMEASURED })], worker('untested', { domains: ['example.com app', 'example.com quiet'] }));
  const tests = [originTest('PASS'), originTest('PASS', { target: 'api.partner.example:443', sni: 'api.partner.example' })];
  const open = run(c, { originTests: tests });
  assert.deepEqual([statusOf(open, 'O4'), statusOf(open, 'O6')], ['Amber', 'Unverified']);
  const done = run(c, { originTests: tests, originTestsComplete: true });
  assert.deepEqual([statusOf(done, 'O4'), statusOf(done, 'O6'), areaOf(done, 3)], ['Green', 'Green', 'Green']);
  const failed = run(c, { originTests: [tests[0], originTest('FAIL', { target: 'api.partner.example:443', sni: 'api.partner.example' })], originTestsComplete: true });
  assert.deepEqual([statusOf(failed, 'O4'), statusOf(failed, 'O6'), statusOf(failed, 'O7f')], ['Red', 'Amber', 'Amber']);
  assert.match(failed.findings.find((f) => f.id === 'O4').finding, /api\.partner\.example/);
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
  const label = (statuses, scoring) => computeScore(statuses.map((s, i) => (s ? { id: [1, 2, 3, 5, 6][i], status: s, points: 5 } : { id: i + 1, status: 'Info' })), scoring).label;
  assert.equal(label(['Amber']), 'Partly ready');
  assert.equal(label(['Green', 'Green', 'Green']), 'Ready');
  assert.equal(label(['Green', 'Amber', 'Green']), 'Ready');
  assert.equal(label(['Green', 'Amber', 'Amber', 'Green']), 'Mostly ready');
  assert.equal(label(['Green', 'Green', 'Unverified']), 'Mostly ready');
  assert.equal(label(['Green', 'Unverified']), 'Not fully verified');
  assert.equal(label(['Green', 'Green', 'Unverified', 'Unverified']), 'Not fully verified');
  assert.equal(label(['Green', 'Red', 'Green']), 'Partly ready');
  assert.equal(label(['Red', 'Green', 'Green'], { redCoversMostTraffic: true }), 'Not ready');
  assert.equal(label([]), 'Not fully verified');
});

test('6: Unverified counts half and the range shows both ends', () => {
  const f = computeScore([{ id: 1, status: 'Green' }, { id: 3, status: 'Unverified', points: 5, maxPoints: 10 }]);
  assert.deepEqual([f.score, f.minScore, f.maxScore], [75, 50, 100]);
  // A setting that couldn't be read counts zero, otherwise hiding a Red would raise the score.
  const g = computeScore([{ id: 1, status: 'Green' }, { id: 5, status: 'Not checked' }]);
  assert.deepEqual([g.score, g.minScore, g.maxScore, g.verifiedCount], [50, 50, 100, 1]);
  assert.equal(computeScore([{ id: 1, status: 'Green' }, { id: 4, status: 'Not checked' }]).scoredCount, 1);
});

test('7: Automatic key exchange names its zones and proves nothing alone', () => {
  const plain = run(collection([zone({ analytics: UNMEASURED })]));
  assert.equal(statusOf(plain, 'O2'), 'Unverified');
  assert.match(plain.findings.find((f) => f.id === 'O2').finding, /is on for example\.com/);
  assert.doesNotMatch(textOf(plain), /key exchange is on in every zone/i);
  assert.match(run(collection()).inPlace.join(' '), /on for example\.com, and measured origin connections there used X25519MLKEM768/);
  assert.equal(statusOf(run(collection([zone({ analytics: UNMEASURED, originComplianceModes: ['pqh'] })])), 'O2'), undefined);
  // A test shows what the origin can do. On Enterprise, it doesn't show what Cloudflare offers.
  const tested = (plan) => run(collection([zone({ plan, analytics: UNMEASURED })]), { originTests: [originTest('PASS')] });
  assert.deepEqual([statusOf(tested('Enterprise Website'), 'O2'), statusOf(tested('Free Website'), 'O2')], ['Unverified', undefined]);
  const dns = { proxiedWeb: 1, counts: { direct: 0, tunnel: 1 }, directOrigins: [] };
  assert.match(run(collection([zone({ dns, analytics: UNMEASURED })])).inPlace.join(' '), /no public origin to test/);
});

test('8: turning on Automatic key exchange never lowers the score', () => {
  for (const plan of ['Enterprise Website', 'Free Website']) for (const [over, acct] of [[{}, account()], [{ analytics: UNMEASURED }, account()], [{ dns: WORKER, analytics: UNMEASURED }, worker()], [{ dns: WORKER }, worker('pass')]]) {
    const f = (autoOriginKex) => run(collection([zone({ ...over, plan, autoOriginKex })], acct)).facts.score;
    assert.ok(f(true) >= f(false), `${plan} ${JSON.stringify(over)}: ${f(false)} to ${f(true)}`);
  }
});

test('F8, F10: Worker destinations are judged by their test', () => {
  const o6 = (acct, over = {}, opts) => { const R = run(collection([zone({ dns: WORKER, ...over })], acct), opts); return [statusOf(R, 'O6'), statusOf(R, 'O6u'), areaOf(R, 3)]; };
  assert.deepEqual(o6(worker('pass')), ['Green', undefined, 'Green']);
  assert.deepEqual(o6(worker('fail')), ['Amber', undefined, 'Amber']);
  assert.deepEqual(o6(worker('untested')), ['Unverified', undefined, 'Unverified']);
  assert.deepEqual(o6(worker('no answer')), ['Unverified', undefined, 'Unverified']);
  assert.deepEqual(o6(worker('pass', { calls: [], active: [] })), ['Unverified', undefined, 'Unverified'], 'a Worker without recorded traffic stays open');
  assert.deepEqual(o6(worker('pass', { calls: [], active: ['app'] })), ['Info', undefined, 'Green'], 'a Worker that calls nobody has no destination');
  assert.deepEqual(o6(worker('pass', { domains: 'NO_PERMISSION' })), ['Unverified', undefined, 'Unverified']);
  assert.deepEqual(o6(worker('pass', { cut: true })), ['Unverified', undefined, 'Unverified']);
  assert.deepEqual(o6(worker('fail', { domains: ['example.com app', 'example.com quiet'] })), ['Amber', 'Unverified', 'Amber']);
  assert.deepEqual(o6(worker('untested'), {}, { originTests: [originTest('PASS', { target: 'api.partner.example:443', sni: 'api.partner.example' })] }), ['Green', undefined, 'Green']);
  assert.equal(statusOf(run(collection([zone({ dns: WORKER, originComplianceModes: ['pqh'] })], worker('fail'))), 'O4'), 'Red');
  // A Worker on a zone outside the assessment counts like one without a route, and a route maps a script as well.
  assert.equal(o6(worker('fail', { domains: ['other.example app'] }))[0], 'Amber');
  assert.equal(o6(worker('fail', { domains: [] }), { workerRoutes: 1, workerScripts: ['app'] })[0], 'Amber');
});

test('9: rules that turn off TLS to an origin are Amber, rules for other hostnames are not', () => {
  const page = (host, mode) => run(collection([zone({ pageRuleTlsOverrides: [`${host}/* ssl="${mode}"`] })]));
  assert.equal(statusOf(page('www.example.com', 'flexible'), 'O1r'), 'Amber');
  assert.equal(statusOf(page('*.example.com', 'off'), 'O1r'), 'Amber');
  assert.equal(statusOf(page('www.example.com', 'full'), 'O1p'), 'Amber');
  assert.equal(statusOf(page('shop.example.com', 'flexible'), 'O1r'), undefined);
  assert.equal(statusOf(page('www.example.com', 'strict'), 'O1p'), undefined);
  const cfg = (x) => run(collection([zone({ rules: { http_config_settings: { total: 1, relevant: [{ desc: 'Legacy app', enabled: true, action: 'set_config', ...x }] } } })]));
  assert.equal(statusOf(cfg({ expr: '(http.host eq "www.example.com")', ssl: 'flexible' }), 'O1r'), 'Amber');
  assert.equal(statusOf(cfg({ expr: '(http.host in {"shop.example.com" "www.example.com"})', ssl: 'off' }), 'O1r'), 'Amber');
  assert.equal(statusOf(cfg({ expr: '(http.host eq "shop.example.com")', ssl: 'off' }), 'O1r'), undefined);
  assert.equal(statusOf(cfg({ expr: 'true', ssl: 'off' }), 'O1r'), 'Amber');
  assert.equal(statusOf(cfg({ expr: 'true', ssl: 'off', enabled: false }), 'O1r'), undefined);
});

test('9: the default cipher list is Info, chosen lists with static RSA are Amber', () => {
  const v6 = (over) => run(collection([zone(over)]));
  assert.equal(statusOf(v6({ settings: { ciphers: [] } }), 'V6'), 'Info');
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
  assert.equal(after.delta.causes[0], 'O3');
  assert.equal(after.delta.rulesChanged, false);
  assert.match(after.summary, /because of O3( and O2)? \(Origin connection\)/);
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
  ['dns'], ['rules', 'http_config_settings'], ['rules', 'http_request_origin'], ['pageRuleTlsOverrides'], ['loadBalancers'], ['spectrum'], ['logpush'], ['workerRoutes'], ['workerScripts'], ['analytics'], ['radar'], ['universalSsl'], ['dnssec'], ['aop', 'zoneEnabled']];
const ACCT_READS = ['tunnels', 'deviceDefaultProfile', 'deviceProfiles', 'ipsecTunnels', 'greTunnels', 'gateway', 'gatewayCerts', 'accountMtlsCerts', 'accessMtlsCAs', 'securityInsights', 'workers'];
const p256 = { hosts: ['www.example.com'], issuer: 'DigiCert', signature: 'ECDSAWithSHA256', bundle: 'ubiquitous', expires: '2027-06-01T00:00:00Z', status: 'active', keyless: false };
const ZONES = {
  good: {},
  tls13off: { settings: { tls_1_3: 'off' } },
  weakTls: { settings: { ciphers: [], min_tls_version: '1.0', ssl: 'flexible' } },
  full: { settings: { ssl: 'full' }, autoOriginKex: false },
  unmeasured: { analytics: UNMEASURED },
  classical: { analytics: classical() },
  pqh: { originComplianceModes: ['pqh'], analytics: classical() },
  workerOnly: { dns: WORKER, workerRoutes: 1, workerScripts: ['app'] },
  workerPqh: { dns: WORKER, workerRoutes: 1, workerScripts: ['app'], originComplianceModes: ['pqh'] },
  workers: { dns: WORKER, workerRoutes: 2, workerScripts: ['app'], loadBalancers: ['lb.example.com'], spectrum: ['ssh.example.com tcp/22 tls=off'] },
  overrides: { pageRuleTlsOverrides: ['www.example.com/* ssl="off"'], hostnameTlsOverrides: { minTls: ['www.example.com=1.0'], ciphers: ['www.example.com=["AES256-SHA"]'] } },
  certs: { customCerts: [p256], keyless: [{ name: 'k', host: 'h', status: 'active', enabled: true }] },
  logs: { logpush: [{ name: 'siem', dataset: 'http_requests', enabled: true, tlsFields: [], fieldsKnown: true }] },
  nothing: { dns: { proxiedWeb: 0, counts: { direct: 0 }, directOrigins: [] }, analytics: { visitorTlsRequests: 0, visitorPqShare: null, originGroups: [], originPqHosts: [] }, radar: [], logpush: [] },
};
const ACCOUNTS = {
  good: {},
  workerPass: { workers: { domains: ['example.com app'], active: [], calls: ['app api.partner.example'], tests: { 'api.partner.example': 'pass' }, cut: false } },
  workerFail: { workers: { domains: ['example.com app'], active: [], calls: ['app api.partner.example'], tests: { 'api.partner.example': 'fail' }, cut: false } },
  cron: { workers: { domains: [], active: [], calls: ['cron api.partner.example'], tests: { 'api.partner.example': 'fail' }, cut: false } },
  bad: { tunnels: ['old healthy conns=1 versions=2024.1.0'], deviceDefaultProfile: { tunnelProtocol: 'wireguard' }, deviceProfiles: ['a:wireguard'], ipsecTunnels: [{ name: 'b', applianceSite: false }], greTunnels: 1 },
  unused: { tunnels: [], deviceDefaultProfile: 'NOT_FOUND', deviceProfiles: [], ipsecTunnels: 'NOT_ENTITLED', greTunnels: 'NOT_ENTITLED' },
};
const LEVEL = { 'Not ready': 0, 'Not fully verified': 0, 'Partly ready': 1, 'Mostly ready': 2, Ready: 3 };
const variants = Object.entries(ZONES).flatMap(([zn, zo]) => Object.entries(ACCOUNTS).map(([an, ao]) => [`${zn}/${an}`, collection([zone(zo)], account(ao))]));
const reads = [...ZONE_READS.map((p) => ['zones', 0, ...p]), ...ACCT_READS.map((k) => ['accountLevel', k]), ...['domains', 'active', 'calls', 'tests'].map((k) => ['accountLevel', 'workers', k]), ['accountLevel']];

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
  for (const over of [{}, { dns: { proxiedWeb: 1, counts: { direct: 0, tunnel: 1 }, directOrigins: [] }, analytics: UNMEASURED }]) for (const [lang, re] of [['en', /\b(every|no) zone|all (proxied|origins)|^The zones|today's origins/i], ['de', /\b(jede|keine) Zone|alle (Hostnamen|Origins)|^Die Zonen|heutige Origins/i]]) {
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

// ---- Evidence that must not count ----
const READY = (R) => R.facts.label === 'Ready' || R.facts.score === 100;
const partner = (result, o = {}) => originTest(result, { target: 'api.partner.example:443', sni: 'api.partner.example', ...o });

const CISCO = 'Tunnel-id Local Remote fvrf/ivrf Status\n1  192.0.2.1/500  192.0.2.2/500  none/none  READY\n Encr: AES-GCM, keysize: 256, PRF: SHA384, Hash: None, DH Grp:20, Auth sign: PSK, Auth verify: PSK\n Life/Active Time: 86400/120 sec\n Fragmentation not configured.\n NAT-T is not detected\n';

test('IPsec output counts only for one established SA with negotiated ML-KEM', () => {
  const result = (text, others) => parseIpsecProof({ name: 'branch-1', text }, others).result;
  const up = 'branch-1: #1, ESTABLISHED, IKEv2\n';
  assert.equal(result(up + '  AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384/KE1_ML_KEM_768'), 'PASS');
  assert.equal(result(CISCO + ' AKE1: 36'), 'PASS');
  assert.equal(result('name: branch-1\nstatus: established 100-90s ago\nIKE SA: created 1/1 established 1/1\naddke1: ML-KEM-1024'), 'PASS');
  assert.equal(result(up + '  AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384'), 'FAIL');
  assert.equal(result(CISCO), 'FAIL');
  for (const text of [
    up + '  ECP_384\nConfigured proposals:\n  ECP_384/KE1_ML_KEM_768', up + 'DH Grp:20\nAdditional KE: ML-KEM-768 not negotiated', up + 'DH Grp:20\nML-KEM-768: disabled',
    'Established: no\nML-KEM-768', 'never established\nML-KEM-768', '0 established, 1 connecting\nML-KEM-768', 'SA could not be established\nML-KEM-768', 'not yet established\nML-KEM-768',
    'SA NOT READY\nML-KEM-768', 'status: down\nlast established: yesterday\nML-KEM-768', 'proposal aes256-ecp384-ke1_mlkem768', up + 'ECP_384\nbranch-2: #2, ESTABLISHED, IKEv2\n KE1_ML_KEM_768', '',
  ]) assert.equal(result(text), 'UNKNOWN', text);
  assert.equal(result('branch-2: #2, ESTABLISHED, IKEv2\n KE1_ML_KEM_768', ['branch-1', 'branch-2']), 'UNKNOWN');
});

test('a test that reaches Cloudflare is no proof, also when the DNS record names that host', () => {
  const dns = { proxiedWeb: 2, counts: { direct: 2 }, directOrigins: ['example.com A 20.50.2.1', 'www.example.com CNAME example.com'] };
  const c = collection([zone({ plan: 'Free Website', analytics: UNMEASURED, dns })]);
  const edge = run(c, { originTests: [originTest('PASS', { sni: 'example.com' }), originTest('PASS', { target: 'example.com:443' })] });
  assert.equal(READY(edge), false);
  assert.deepEqual(edge.facts.directOrigins, { total: 2, withEvidence: 1 });
  assert.equal(READY(run(c, { originTests: [originTest('PASS', { sni: 'example.com' }), originTest('PASS')] })), true);
  const other = collection([zone({ dns: { counts: { otherZone: 1 }, otherZone: ['shop.example.com CNAME shop.example.com.cdn.cloudflare.net'] } })]);
  assert.equal(statusOf(run(other, { originTestsComplete: true, originTests: [originTest('PASS', { target: 'shop.example.com.cdn.cloudflare.net:443', sni: 'shop.example.com' })] }), 'O6p'), 'Unverified');
  assert.equal(statusOf(run(other, { originTestsComplete: true, originTests: [originTest('PASS')] }), 'O6p'), 'Unverified', 'the statement never covers a listed record without a test');
  assert.equal(READY(run(other, { originTests: [originTest('PASS', { target: '20.7.7.7:443', sni: 'shop.example.com' })] })), true);
});

test('the statement that the tests cover everything needs usable tests', () => {
  const c = collection([zone({ originComplianceModes: ['pqh'], loadBalancers: ['lb.example.com'] })]);
  for (const originTests of [[], [partner('INVALID')], [partner('NO_TLS_ANSWER')], [partner('PASS'), partner('INVALID', { sni: 'b.example' })]]) {
    const R = run(c, { originTests, originTestsComplete: true });
    assert.deepEqual([statusOf(R, 'O4'), statusOf(R, 'O6p')], ['Amber', 'Unverified']);
    assert.match(R.coverage.join(' '), /statement that the origin tests cover every target doesn't count/);
  }
  assert.equal(statusOf(run(c, { originTests: [partner('PASS')], originTestsComplete: true }), 'O6p'), 'Green');
});

test('an interrupted or quoted output never takes the result of the next one', () => {
  const cut = originTest('PASS').text.split('\n').slice(0, 2).join('\n');
  const both = cut + '\n' + originTest('PASS', { target: '20.1.1.1:443' }).text;
  assert.deepEqual(splitOriginTests(both).map((x) => parseOriginTest(x.name, x.text)).map((o) => [o.addr, o.result]), [['20.50.2.1', 'UNKNOWN'], ['20.1.1.1', 'PASS']]);
  assert.deepEqual(splitOriginTests(both.replace(/^/gm, '> ')).length, 2);
  assert.equal(parseOriginTest('x', originTest('PASS').text.replace('RESULT: PASS', 'RESULT: compliant')).result, 'UNKNOWN');
});

test('a retest without a result and a test on another port replace nothing', () => {
  const pick = (...xs) => latestTests(xs.map((x) => parseOriginTest(x.name, x.text))).map((o) => o.port + o.result);
  const at = (n) => ({ date: `2026-12-22T09:0${n}:00Z` });
  assert.deepEqual(pick(originTest('FAIL', at(1)), originTest('NO_TLS_ANSWER', at(2))), ['443FAIL']);
  assert.deepEqual(pick(originTest('FAIL', at(1)), originTest('PASS', { ...at(2), target: '20.50.2.1:8443' })), ['443FAIL', '8443PASS']);
  assert.deepEqual(pick(originTest('PASS', at(1)), originTest('FAIL', at(1))), ['443FAIL']);
  const c = collection([zone({ analytics: UNMEASURED, plan: 'Free Website' })]);
  assert.equal(statusOf(run(c, { originTests: [originTest('PASS', { target: '20.50.2.1:8443' })] }), 'O3u'), 'Unverified');
});

test('a wildcard record gets no evidence from a more specific record', () => {
  const dns = { proxiedWeb: 2, counts: { direct: 2 }, directOrigins: ['www.example.com A 20.50.2.1', '*.example.com A 20.99.9.9'] };
  assert.deepEqual(run(collection([zone({ dns })])).facts.directOrigins, { total: 2, withEvidence: 1 });
  const mapped = { originPqHosts: ['www.example.com', 'app.example.com'], wildcardHosts: ['app.example.com *.example.com'] };
  assert.deepEqual(run(collection([zone({ dns, analytics: mapped })])).facts.directOrigins, { total: 2, withEvidence: 2 });
});

test('a list that is only partly read counts as unread', () => {
  assert.equal(statusOf(run(collection([zone({ dns: { partial: true } })])), 'O0'), 'Unverified');
  assert.equal(statusOf(run(collection([zone({ edgeCerts: { partial: true } })])), 'C0'), 'Unverified');
  assert.equal(statusOf(run(collection([zone()], account({ tunnelsPartial: true }))), 'Z0'), 'Unverified');
});

test('only rules that name exact hostnames are narrowed', () => {
  const rule = (expr, dns) => statusOf(run(collection([zone({ ...(dns ? { dns } : {}), rules: { http_config_settings: { total: 1, relevant: [{ desc: 'Legacy', enabled: true, action: 'set_config', expr, ssl: 'off' }] } } })])), 'O1r');
  for (const expr of ['(http.host eq "shop.example.com") or (http.request.uri.path contains "/old")', 'http.host in $hosts and http.request.uri.path eq "/app"', 'ends_with(lower(http.host), ".example.com")', 'not http.host eq "shop.example.com"', 'http.host ne "shop.example.com"', 'http.host eq "www.example.com" and http.request.uri.path contains "/x"', 'x'.repeat(160)]) assert.equal(rule(expr), 'Amber', expr);
  for (const expr of ['http.host eq "why-not-us.example.net"', '(http.host eq "a.example.com") or (http.host eq "b.example.com")', 'http.host in {"a.example.com" "b.example.com"}', '(http.host eq "a.example.com" and starts_with(http.request.uri.path, "/not"))']) assert.equal(rule(expr), undefined, expr);
  const wild = { counts: { direct: 1 }, directOrigins: ['*.example.com A 20.50.2.1'] };
  assert.equal(rule('http.host eq "api.example.com"', wild), 'Amber');
  assert.equal(statusOf(run(collection([zone({ dns: wild, pageRuleTlsOverrides: ['api.example.com/* ssl="off"'] })])), 'O1r'), 'Amber');
});

test('an account without an active zone is not ready', () => {
  const R = run(collection([zone({ status: 'pending' })]));
  assert.deepEqual([R.facts.label, READY(R)], ['Not fully verified', false]);
});

test('pqh turns Red only through a destination of the same zone', () => {
  const tunnel = zone({ name: 'example.org', id: '2'.repeat(32), originComplianceModes: ['pqh'], dns: { counts: { direct: 0, tunnel: 1 }, directOrigins: [] }, analytics: UNMEASURED, radar: [] });
  const R = run(collection([zone({ loadBalancers: ['lb.example.com'] }), tunnel]), { originTests: [originTest('FAIL', { target: '20.9.9.9:443', sni: 'lb.example.com' })] });
  assert.notEqual(statusOf(R, 'O4'), 'Red');
  const none = run(collection([zone({ originComplianceModes: ['pqh'], analytics: { originNoneHosts: ['app.example.com NONE 10 [notInDns]'] } })]));
  assert.equal(statusOf(none, 'O4'), 'Amber');
});

test('evidence in the collection and on the command line add up', () => {
  const c = collection([zone({ analytics: UNMEASURED })], undefined, { evidence: readEvidence({ originTests: originTest('FAIL').text }) });
  assert.equal(statusOf(run(c, { originTestsComplete: true }), 'O7f'), 'Amber');
  assert.equal(statusOf(run(c, { originTests: [partner('PASS')] }), 'O7f'), 'Amber');
});

test('weaker encryption never gets a better label', () => {
  const label = (ssl) => LEVEL[run(collection([zone({ settings: { ssl }, analytics: UNMEASURED })])).facts.label];
  for (const ssl of ['off', 'flexible', 'full']) assert.ok(label(ssl) <= label('strict'), ssl);
});

test('a stored report without evidence data claims none', () => {
  const R = run(collection());
  const old = { ...R, meta: { ...R.meta, rulesVersion: '2026-12-17' }, facts: { score: 67, label: 'Mostly ready', scoredCount: 3, infoCount: 4 } };
  for (const text of [renderMarkdown(old, { checksMd }), renderHtml(old, { css, checksMd })]) { assert.match(text, /Evidence not recorded/); assert.doesNotMatch(text, /Evidence for \d of/); }
});

test('odd input does not stop a run', () => {
  for (const prev of [{ meta: {} }, { meta: { collectedAt: '2026-12-01T00:00:00Z' }, findings: [null], areas: 'x' }, { meta: { collectedAt: '2026-12-01T00:00:00Z' }, findings: 'x' }]) assert.ok(run(collection(), { previousReport: prev }).facts);
  const started = Date.now();
  readEvidence({ originTests: '\n'.repeat(200000), ipsecProofs: '\n'.repeat(200000) });
  assert.ok(Date.now() - started < 1000);
  const R = run(collection([zone({ dns: { directOrigins: ['compliant.example.com A 20.50.2.1'] }, analytics: UNMEASURED })]));
  assert.deepEqual(validateReport(R, checksMd).errors, []);
});

test('an uploaded certificate from Google Trust Services names the planned revocation', () => {
  const c1 = (issuer) => run(collection([zone({ customCerts: [{ ...p256, issuer }] })])).findings.find((f) => f.id === 'C1');
  assert.match(c1('GoogleTrustServices').why, /revoke/);
  assert.doesNotMatch(c1('DigiCert').why, /revoke/);
});

test('F17: only Enterprise zones ask for a Logpush check', () => {
  const l1 = (plan) => statusOf(run(collection([zone({ plan, logpush: 'NO_PERMISSION' })])), 'L1u');
  assert.deepEqual([l1('Enterprise Website'), l1('Free Website')], ['Unverified', undefined]);
});

test('pqh never lowers the score without a failed destination, also when a read fails', () => {
  for (const zo of [{}, { analytics: UNMEASURED }, { dns: WORKER, workerRoutes: 1, workerScripts: ['app'] }]) for (const acct of [account(), worker('pass'), worker('untested')]) {
    const [off, on] = [[], ['pqh']].map((originComplianceModes) => collection([zone({ ...zo, originComplianceModes })], acct));
    for (const p of [null, ...reads.filter((x) => x.at(-1) !== 'originComplianceModes' && x.length > 1)]) {
      const [a, b] = [off, on].map((c) => run(p ? setAt(c, p, 'NO_PERMISSION') : c).facts.score);
      assert.ok(b >= a, `${JSON.stringify(zo)} ${p}: ${a} to ${b}`);
    }
  }
});

test('a finding that other rules dropped is not resolved', () => {
  const before = run(collection([zone({ analytics: classical() })]));
  assert.ok(run(collection(), { previousReport: before }).delta.resolved.includes('O3'));
  assert.deepEqual(run(collection(), { previousReport: { ...before, meta: { ...before.meta, rulesVersion: '2026-12-17' } } }).delta.resolved, []);
});

test('IPsec wordings that deny ML-KEM or the tunnel never pass', () => {
  const result = (text) => parseIpsecProof({ name: 'branch-1', text }).result;
  const up = 'branch-1: #1, ESTABLISHED, IKEv2\n';
  for (const text of ['ESTABLISHED\nML-KEM-768 rejected, fallback to ECP_384', up + 'ECP_384\nML-KEM-768 ignored by peer', 'established: false\nKE1_ML_KEM_768', 'ESTABLISHED (expired)\nKE1_ML_KEM_768',
    'established 2 days ago, deleted\nKE1_ML_KEM_768', up + 'ECP_384\nike=aes256gcm-ecp384-ke1_mlkem768', up + 'local KE: ECP_384, ML-KEM-768\nselected: ECP_384', up + 'KE1_ML_KEM_768\nECP_384', up + 'ML-KEM-768', up + 'peer says ML-KEM-768 is great',
    up + 'AKE1: 36\nAKE1: 0']) assert.equal(result(text), 'UNKNOWN', text);
});

test('a new IPsec result replaces the stored one, an unclear one does not', () => {
  const up = 'branch-1: #1, ESTABLISHED, IKEv2\n';
  const c = collection([zone()], account({ ipsecTunnels: [{ name: 'branch-1', applianceSite: false }] }), { evidence: { ipsecProofs: [{ name: 'branch-1', text: up + 'ECP_384' }] } });
  assert.equal(statusOf(run(c), 'Z3c'), 'Amber');
  assert.equal(areaOf(run(c, { ipsecProofs: [{ name: 'branch-1', text: up + 'ECP_384/KE1_ML_KEM_768' }] }), 5), 'Green');
  assert.equal(statusOf(run(c, { ipsecProofs: [{ name: 'branch-1', text: 'hello' }] }), 'Z3c'), 'Amber');
});

test('a failed Worker destination stays visible, whatever the lists hold', () => {
  const calls = (over) => worker('pass', over);
  const inZone = run(collection([zone({ dns: WORKER })], calls({ calls: ['app legacy.example.com'], tests: { 'legacy.example.com': 'fail' } })));
  assert.equal(statusOf(inZone, 'O6'), 'Amber', 'a DNS-only host that the DNS list no longer holds');
  const bound = calls({ active: ['app'], calls: ['backend api.partner.example'], tests: { 'api.partner.example': 'fail' } });
  assert.equal(statusOf(run(collection([zone({ dns: WORKER })], bound)), 'O6'), 'Amber', 'a Worker behind a service binding');
  assert.equal(statusOf(run(collection([zone({ dns: WORKER, originComplianceModes: ['pqh'] })], bound)), 'O4'), 'Amber', 'no proof that the zone uses it');
  const c = collection([zone({ dns: WORKER })], worker('fail'));
  assert.equal(statusOf(run(c, { originTests: [partner('PASS', { sni: 'www.cloudflare.com' })] }), 'O6'), 'Amber');
  assert.equal(statusOf(run(c, { originTests: [partner('PASS')] }), 'O6'), 'Green');
});

test('a host with a tunnel record says nothing about a wildcard origin', () => {
  const dns = { counts: { direct: 1, tunnel: 1 }, directOrigins: ['*.example.com A 20.99.9.9'], cloudflareNames: ['app.example.com'] };
  const analytics = { originPqHosts: [], originNoneHosts: ['app.example.com NONE 10 [tunnel]'] };
  for (const originComplianceModes of [[], ['pqh']]) {
    const R = run(collection([zone({ dns, analytics, originComplianceModes })]));
    assert.equal(statusOf(R, 'O3u'), 'Unverified');
    assert.notEqual(statusOf(R, 'O4'), 'Red');
  }
});

test('a test against a hostname that Cloudflare proxies is no proof', () => {
  const c = (over) => collection([zone({ plan: 'Free Website', analytics: UNMEASURED, dns: { counts: { direct: 1, tunnel: 1 }, directOrigins: ['www.example.com CNAME foo.example.com'], cloudflareNames: ['*.example.com'], ...over } })]);
  const originTests = [originTest('PASS', { target: 'foo.example.com:443' })];
  assert.equal(statusOf(run(c(), { originTests }), 'O3u'), 'Unverified');
  assert.equal(statusOf(run(c({ cloudflareNames: 'missing' }), { originTests }), 'O3u'), 'Unverified', 'an older collection without the names');
});

test('the statement about the tests never replaces a failed read', () => {
  const opts = { originTests: [partner('PASS')], originTestsComplete: true };
  const base = collection([zone({ dns: WORKER, originComplianceModes: ['pqh'] })], worker('fail', { calls: ['app api.partner.example', 'app old.partner.example'], tests: { 'api.partner.example': 'pass', 'old.partner.example': 'fail' } }));
  const before = run(base, opts).facts;
  assert.equal(before.label, 'Not ready');
  for (const [path, v] of [[['accountLevel', 'workers', 'calls'], 'NO_PERMISSION'], [['accountLevel', 'workers', 'domains'], 'NO_PERMISSION'], [['accountLevel', 'workers', 'cut'], true], [['zones', 0, 'loadBalancers'], 'NO_PERMISSION']]) {
    const f = run(setAt(base, path, v), opts).facts;
    assert.ok(f.score <= before.score && LEVEL[f.label] <= LEVEL[before.label], `${path}: ${before.score} to ${f.score} ${f.label}`);
  }
  assert.notEqual(run(collection([zone({ loadBalancers: 'NO_PERMISSION' })]), opts).facts.label, 'Ready');
});

test('the range covers what a later test can show', () => {
  const c = collection([zone({ originComplianceModes: ['pqh'], analytics: UNMEASURED })]);
  const f = run(c).facts;
  for (const result of ['PASS', 'FAIL']) { const s = run(c, { originTests: [originTest(result)] }).facts.score; assert.ok(s >= f.minScore && s <= f.maxScore, `${result} ${s} in ${f.minScore} to ${f.maxScore}`); }
  assert.doesNotMatch(run(c).inPlace.join(' '), /measured origin connections there used/);
});

test('turning on Automatic key exchange or pqh lowers neither score nor label without a failed destination', () => {
  const other = { dns: { counts: { direct: 0, otherZone: 1 }, directOrigins: [], otherZone: ['shop.example.com CNAME shop.example.com.cdn.cloudflare.net'] }, analytics: UNMEASURED };
  const shop = { originTests: [originTest('PASS', { target: '20.7.7.7:443', sni: 'shop.example.com' })] };
  const cases = [[{}, account(), {}], [other, account(), shop], [other, account(), {}], [{ analytics: UNMEASURED }, account(), { originTests: [originTest('PASS')] }], [{ analytics: UNMEASURED }, account(), {}], [{ dns: WORKER }, worker('pass'), {}], [{ dns: WORKER, analytics: UNMEASURED }, worker('untested'), {}]];
  for (const plan of ['Enterprise Website', 'Free Website']) for (const [zo, acct, opts] of cases) for (const [k, off, on] of [['autoOriginKex', false, true], ['originComplianceModes', [], ['pqh']]]) {
    const [a, b] = [off, on].map((v) => run(collection([zone({ ...zo, plan, [k]: v })], acct), opts).facts);
    assert.ok(b.score >= a.score && LEVEL[b.label] >= LEVEL[a.label], `${plan} ${k} ${JSON.stringify(zo)}: ${a.score} ${a.label} to ${b.score} ${b.label}`);
  }
  const fail = { originTests: [originTest('FAIL')] };
  const [a, b] = [false, true].map((autoOriginKex) => run(collection([zone({ plan: 'Free Website', analytics: UNMEASURED, autoOriginKex })]), fail).facts);
  assert.deepEqual([a.score, a.label], [b.score, b.label]);
});

test('a DNS-only host stays visible next to a proxied wildcard when the DNS list is cut', () => {
  const dns = (listed) => ({ counts: { direct: 1, tunnel: 1, originless: 1 }, cloudflareNames: ['*.example.com', 'app.example.com'], dnsOnlyWebCount: 1, dnsOnlyWeb: listed });
  const acct = worker('pass', { calls: ['app legacy.example.com'], tests: { 'legacy.example.com': 'fail' } });
  for (const listed of [[], ['legacy.example.com -> 20.8.8.8']]) {
    assert.equal(statusOf(run(collection([zone({ dns: dns(listed) })], acct)), 'O6'), 'Amber');
    assert.equal(statusOf(run(collection([zone({ dns: dns(listed), originComplianceModes: ['pqh'] })], acct)), 'O4'), 'Red');
  }
});

test('a failed Worker read never hides a Worker without a route', () => {
  const cron = (over) => run(collection([zone()], worker('fail', { domains: [], ...over })));
  const base = cron({});
  assert.equal(statusOf(base, 'O6'), 'Amber');
  assert.equal(statusOf(cron({ domains: 'NO_PERMISSION' }), 'O6'), 'Amber');
  for (const over of [{ calls: 'NO_PERMISSION' }, { calls: [], cut: true }]) {
    const R = cron(over);
    assert.equal(statusOf(R, 'O6a'), 'Unverified');
    assert.ok(R.facts.score <= base.facts.score && R.facts.label !== 'Ready');
  }
  assert.equal(statusOf(run(collection()), 'O6a'), undefined);
});

test('full device output of known vendors gives a result', () => {
  const result = (text) => parseIpsecProof({ name: 'branch-1', text }).result;
  const swan = (ke) => `branch-1: #1, ESTABLISHED, IKEv2, 1a2b_i* 3c4d_r\n  local  'a' @ 192.0.2.1[4500]\n  remote 'b' @ 192.0.2.2[4500]\n  AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384${ke}\n  established 120s ago, rekeying in 13412s\n  net: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_GCM_16-256\n    installed 120s ago, rekeying in 3305s, expires in 3840s`;
  assert.deepEqual([result(swan('/KE1_ML_KEM_768')), result(swan(''))], ['PASS', 'FAIL']);
  assert.equal(result(CISCO + ' Additional Key Exchange 1: 36'), 'PASS');
  assert.equal(result('name: branch-1\nstatus: established 100-90s ago\nproposal: aes256gcm\naddke1: ML-KEM-768'), 'PASS');
  for (const text of ['Interface state: up\nAdditional KE: ML-KEM-768', CISCO + 'AKE1: 36\nAKE1 negotiated: none', CISCO + 'Additional KE: ML-KEM-768\nPeer additional KE: none', 'status: established\nproposal: aes256gcm-mlkem768']) assert.equal(result(text), 'UNKNOWN', text);
});

test('new output that names another tunnel keeps the stored result', () => {
  const up = 'branch-1: #1, ESTABLISHED, IKEv2\n';
  const c = collection([zone()], account({ ipsecTunnels: [{ name: 'branch-1', applianceSite: false }, { name: 'branch-2', applianceSite: false }] }), { evidence: { ipsecProofs: [{ name: 'branch-1', text: up + 'ECP_384' }] } });
  assert.equal(statusOf(run(c, { ipsecProofs: [{ name: 'branch-1', text: up + 'ECP_384/KE1_ML_KEM_768\npeer branch-2' }] }), 'Z3c'), 'Amber');
});

test('a test through a chain of DNS-only names that ends at Cloudflare is no proof', () => {
  const dns = { counts: { direct: 1, tunnel: 1 }, directOrigins: ['www.example.com CNAME a.example.com'], cloudflareNames: ['t.example.com'], dnsOnlyWebCount: 2, dnsOnlyWeb: ['a.example.com -> b.example.com', 'b.example.com -> t.example.com'] };
  assert.equal(statusOf(run(collection([zone({ analytics: UNMEASURED, dns })]), { originTests: [originTest('PASS', { target: 'a.example.com:443' })] }), 'O3u'), 'Unverified');
});

test('an origin on the draft group gets the same label with a stricter setting', () => {
  const draft = { plan: 'Free Website', analytics: classical(undefined, 'X25519Kyber768Draft00') };
  for (const opts of [{}, { originTests: [originTest('PASS')] }]) for (const [k, off, on] of [['autoOriginKex', false, true], ['originComplianceModes', [], ['pqh']]]) {
    const [a, b] = [off, on].map((v) => run(collection([zone({ ...draft, [k]: v })]), opts).facts);
    assert.ok(b.score >= a.score && LEVEL[b.label] >= LEVEL[a.label], `${k}: ${a.score} ${a.label} to ${b.score} ${b.label}`);
  }
});

test('the closest DNS record decides whether a Worker call reaches an origin', () => {
  const statuses = (over, result, pqh = []) => {
    const R = run(collection([zone({ originComplianceModes: pqh, dns: { counts: { direct: 1, tunnel: 1, originless: 1 }, cloudflareNames: ['*.example.com', 'app.example.com'], ...over } })], worker('pass', { calls: ['app api.dev.example.com'], tests: { 'api.dev.example.com': result } })));
    return [statusOf(R, 'O6'), statusOf(R, 'O4'), R.facts.label === 'Ready' && R.facts.score === 100];
  };
  for (const name of ['api.dev.example.com', '*.dev.example.com']) {
    const over = { dnsOnlyWebCount: 1, dnsOnlyWeb: [`${name} -> 20.4.4.4`] };
    assert.deepEqual(statuses(over, 'fail'), ['Amber', undefined, false], name);
    assert.deepEqual(statuses(over, 'fail', ['pqh']), ['Amber', 'Red', false], name);
    assert.deepEqual(statuses(over, 'untested'), ['Unverified', undefined, false], name);
  }
  // A delegated subdomain or a record type that the collector doesn't list.
  assert.deepEqual(statuses({}, 'fail'), ['Amber', undefined, false]);
  assert.deepEqual(statuses({}, 'fail', ['pqh']), ['Amber', 'Red', false]);
  assert.deepEqual(statuses({}, 'untested'), ['Unverified', undefined, false]);
  assert.ok(!['Amber', 'Unverified'].includes(statuses({}, 'pass')[0]));
  assert.ok(!['Amber', 'Unverified'].includes(statuses({ cloudflareNames: ['*.example.com', 'api.dev.example.com'] }, 'untested')[0]), 'its own proxied record');
});

test('a test on another port clears no measured host', () => {
  const c = collection([zone({ analytics: classical('shop.example.com', 'X25519Kyber768Draft00'), originComplianceModes: ['pqh'] })]);
  const at = (port) => run(c, { originTests: [originTest('PASS', { target: '20.6.6.6:' + port, sni: 'shop.example.com' })] });
  assert.equal(statusOf(at(8443), 'O4'), 'Amber');
});

test('a DNS-only wildcard is no proof while the list of proxied names is cut', () => {
  const c = (tunnels) => collection([zone({ plan: 'Free Website', analytics: UNMEASURED, dns: { counts: { direct: 1, tunnel: tunnels }, directOrigins: ['www.example.com CNAME t9.example.com'], cloudflareNames: ['t1.example.com'], dnsOnlyWebCount: 1, dnsOnlyWeb: ['*.example.com -> 20.4.4.4'] } })]);
  const originTests = [originTest('PASS', { target: 't9.example.com:443' })];
  assert.equal(statusOf(run(c(120), { originTests }), 'O3u'), 'Unverified');
  assert.equal(statusOf(run(c(1), { originTests }), 'O3u'), undefined);
});

test('measured classical origin traffic counts on every DNS class and without a listed host', () => {
  for (const pqh of [false, true]) {
    const get = (analytics, dns) => run(collection([zone({ analytics, dns, originComplianceModes: pqh ? ['pqh'] : [] })]));
    for (const cls of ['direct', 'otherZone', 'originless', 'tunnel', 'cloudflareProduct', 'privateIp', 'notInDns']) for (const group of ['X25519', 'P-256', 'X25519Kyber768Draft00']) {
      const R = get({ originGroups: [`${group}:500`, 'X25519MLKEM768:800'], [/Kyber/.test(group) ? 'originDraftHosts' : 'originClassicalHosts']: [`app.example.com ${group} 500 [${cls}]`] });
      assert.equal(areaOf(R, 3), pqh && !/Kyber/.test(group) ? 'Red' : 'Amber', `${cls} ${group}`);
      const cut = get({ originGroups: [`${group}:40`, 'X25519MLKEM768:800'], originHostsCut: true });
      assert.equal(areaOf(cut, 3), areaOf(R, 3), `${group} only in the totals`);
      assert.match(JSON.stringify(cut.findings), /example\.com \(host not listed\)/);
    }
    assert.equal(areaOf(get({ originGroups: ['X25519MLKEM768:800', 'UNK:5', '(empty):2', 'NONE:5'] }), 3), 'Green');
    assert.equal(areaOf(get({ originNoneOpen: true }), 3), 'Amber');
  }
});

test('Page Rules that change the origin need a test of their target', () => {
  const R = run(collection([zone({ pageRuleOrigins: ['www.example.com/*'] })]));
  assert.equal(statusOf(R, 'O6p'), 'Unverified');
  assert.notEqual(R.facts.label, 'Ready');
});

test('a Worker with a custom domain on a zone outside the assessment stays visible', () => {
  const R = run(collection([zone()], worker('fail', { domains: ['other.example app'] })));
  assert.equal(statusOf(R, 'O6'), 'Amber');
});

test('a failed own test of a delegated host counts', () => {
  const dns = { counts: { direct: 1, tunnel: 1, originless: 1 }, cloudflareNames: ['*.example.com', 'app.example.com'] };
  const c = collection([zone({ dns })], worker('pass', { calls: ['app api.dev.example.com'], tests: { 'api.dev.example.com': 'pass' } }));
  assert.equal(statusOf(run(c, { originTests: [originTest('FAIL', { target: 'api.dev.example.com:443', sni: 'api.dev.example.com' })] }), 'O6'), 'Amber');
});

test('a zone without direct or other-zone records does not flag cut NONE hosts', () => {
  const tunnel = { proxiedWeb: 600, counts: { direct: 0, otherZone: 0, tunnel: 600 }, directOrigins: [], cloudflareNames: [] };
  const analytics = { originGroups: ['NONE:2000', 'UNK:10'], originPqHosts: [], originNoneHosts: ['a.example.com NONE 10 [tunnel]'], originNoneOpen: true };
  const R = (over = {}) => run(collection([zone({ ...over, dns: over.dns ?? tunnel, analytics: { ...analytics, ...(over.analytics || {}) } })]));
  for (const id of ['O3', 'O3b']) assert.notEqual(statusOf(R(), id), 'Amber');
  assert.equal(areaOf(R(), 3), areaOf(R({ analytics: { originNoneOpen: false } }), 3), 'same result as a short list');
  // A custom hostname with its own origin server, or a failed DNS read, can still hide a host.
  assert.equal(statusOf(R({ customHostnames: { count: 1, sampled: false, sslCa: {}, customCert: 0, minTls: {}, customOriginServer: 1 } }), 'O3'), 'Amber');
  assert.equal(statusOf(R({ dns: 'NO_PERMISSION' }), 'O3'), 'Amber');
  const direct = run(collection([zone({ analytics, dns: { counts: { direct: 1, tunnel: 600 }, directOrigins: ['www.example.com A 20.50.2.1'] } })]));
  assert.ok(statusOf(direct, 'O3') !== undefined || statusOf(direct, 'O3b') !== undefined);
});

test('a cleared classical host stays a problem while a cut list leaves out traffic of its group', () => {
  const mk = (groups, cut = false) => collection([zone({ originComplianceModes: ['pqh'], analytics: { originGroups: groups, originPqHosts: [], originClassicalHosts: ['www.example.com X25519 100 [direct]'], originHostsCut: cut } })]);
  const opts = { originTests: [originTest('PASS')] };
  for (const cut of [false, true]) assert.equal(statusOf(run(mk(['X25519:100', 'X25519MLKEM768:800'], cut), opts), 'O4'), 'Green');
  // Sampled counts vary between queries, so a difference of one without a cut list decides nothing.
  assert.equal(statusOf(run(mk(['X25519:101', 'X25519MLKEM768:800'], false), opts), 'O4'), 'Green');
  const cut = run(mk(['X25519:400', 'X25519MLKEM768:800'], true), opts);
  assert.equal(statusOf(cut, 'O4'), 'Red');
  assert.equal(statusOf(cut, 'O3'), 'Amber');
  assert.match(JSON.stringify(cut.findings), /example\.com \(host not listed\)/);
  // A remainder that sampled counts alone could explain leaves O4 Amber, not Red.
  const small = run(mk(['X25519:101', 'X25519MLKEM768:800'], true), opts);
  assert.notEqual(statusOf(small, 'O4'), 'Red');
  assert.notEqual(statusOf(small, 'O4'), 'Green');
  assert.equal(statusOf(small, 'O3'), 'Amber');
});

test('traffic to _domainconnect gives no evidence for a wildcard or any origin', () => {
  const dns = { proxiedWeb: 1, counts: { direct: 1, tunnel: 0 }, directOrigins: ['*.example.com A 20.9.9.9'] };
  const get = (origin, pqh) => run(collection([zone({ dns, originComplianceModes: pqh ? ['pqh'] : [], analytics: { originGroups: ['UNK:100', 'X25519MLKEM768:800', ...(origin.group === 'NONE' ? ['NONE:5'] : ['X25519:5'])], originPqHosts: [], originClassicalHosts: origin.group === 'NONE' ? [] : [`_domainconnect.example.com X25519 5 [notInDns]`], originNoneHosts: origin.group === 'NONE' ? ['_domainconnect.example.com NONE 5 [notInDns]'] : [] } })]));
  for (const origin of [{ group: 'X25519' }, { group: 'NONE' }]) for (const pqh of [false, true]) {
    const R = get(origin, pqh);
    assert.equal(statusOf(R, 'O3u'), 'Unverified', `${origin.group} pqh=${pqh}: the wildcard is still untested`);
    if (pqh) assert.equal(statusOf(R, 'O4'), 'Amber', `${origin.group} with pqh is open, not Red`);
    const all = JSON.stringify(R.findings);
    assert.doesNotMatch(all, /_domainconnect/, 'no finding names the record');
    assert.doesNotMatch(all, /host not listed/, 'no count is left over');
  }
});

test('every report names what it does not cover, in its own language', () => {
  for (const lang of ['en', 'de']) {
    const R = run(collection(), { lang });
    assert.equal(R.notCovered.length, 8);
    assert.match(R.notCovered.join(' '), /Snippets, Cloud Connector/);
    assert.deepEqual(validateReport(R, checksMd).errors, [], lang + ' errors');
    assert.ok(renderMarkdown(R, { checksMd }).includes(lang === 'en' ? '### Not covered' : '### Nicht abgedeckt'));
    assert.ok(renderHtml(R, { css, checksMd }).includes(lang === 'en' ? 'Not covered' : 'Nicht abgedeckt'));
  }
});

test('the deck scales a scene that is taller than the space between header and bar', () => {
  assert.doesNotThrow(() => new Function(KIT_JS));
  for (const part of ['function fitLayer(layer)', 'lay.style.zoom', 'ctx && ctx.fit', 'window.addEventListener(\'resize\', refitAll)']) assert.ok(KIT_JS.includes(part), part);
});
