// Runs scripts/collect.js against a fake `cloudflare.request`, the way the MCP server runs it.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { collectorCode, collectAll, mergeBatches } from '../scripts/lib/collector.mjs';
import { run, statusOf } from './fixtures.mjs';

const source = fs.readFileSync(new URL('../scripts/collect.js', import.meta.url), 'utf8');
const ACC = 'a'.repeat(32), ZONE = 'b'.repeat(32), P = '/zones/' + ZONE, A = '/accounts/' + ACC;
const denied = (code = 10000) => { throw new Error(`Cloudflare API error: HTTP 403 {"errors":[{"code": ${code},"message":"x"}]}`); };
const group = (count, dimensions) => ({ count, dimensions });

const responses = (over = {}) => ({
  [A]: { name: 'Example AG', type: 'enterprise' },
  '/zones': [{ id: ZONE, name: 'example.com', status: 'active', paused: false, type: 'full', plan: { name: 'Enterprise Website' } }],
  [P + '/settings']: [{ id: 'ssl', value: 'strict' }, { id: 'tls_1_3', value: 'on' }, { id: 'min_tls_version', value: '1.2' }, { id: 'ciphers', value: [] }],
  [P + '/settings/auto_origin_tls_kex']: { enabled: true }, [P + '/settings/origin_tls_compliance_modes']: { value: [] },
  [P + '/dns_records']: [{ name: 'www.example.com', type: 'A', content: '20.50.2.1', proxied: true }],
  [P + '/pagerules']: [{ status: 'disabled', targets: [{ constraint: { value: 'www.example.com/*' } }], actions: [{ id: 'ssl', value: 'off' }] }],
  [P + '/rulesets/phases/http_config_settings/entrypoint']: { rules: [{ description: 'Legacy', enabled: true, action: 'set_config', expression: '(http.host eq "www.example.com")', action_parameters: { ssl: 'flexible' } }] },
  [P + '/workers/routes']: [], '/radar/post_quantum/tls/support': { kexName: 'X25519MLKEM768', pq: true, bugs: {} },
  [A + '/devices/policy']: { tunnel_protocol: 'masque' }, [A + '/magic/gre_tunnels']: { gre_tunnels: [] },
  [A + '/magic/ipsec_tunnels']: { ipsec_tunnels: [{ name: 'hq', cf1_site_id: 's1' }, { name: 'branch-1' }] },
  [A + '/magic/sites']: [{ id: 's1', connector_id: 'c1' }], [A + '/magic/connectors']: [{ id: 'c1', last_seen_version: '2026.2.0' }],
  [A + '/gateway/configuration']: { settings: {} }, [A + '/security-center/insights']: { count: 0, issues: [] },
  ...over,
});

async function collect(over = {}) {
  const table = responses(over), calls = [];
  const cloudflare = { request: async ({ method, path, body, query }) => {
    calls.push(method + ' ' + path);
    if (path === '/graphql') {
      if (/workersInvocationsAdaptive/.test(body.query)) return { result: null, data: { viewer: { accounts: [over.workers || { active: [], calls: [] }] } } };
      const zones = [/legacy:http/.test(body.query)
        ? { legacy: [group(6, { clientRequestHTTPHost: 'www.example.com', clientSslProtocol: 'TLSv1.2', securityAction: 'block', botManagementDecision: 'automated' }), group(3, { clientRequestHTTPHost: 'www.example.com', clientSslProtocol: 'TLSv1.2', securityAction: 'unknown', botManagementDecision: 'likely_automated' }), group(1, { clientRequestHTTPHost: 'www.example.com', clientSslProtocol: 'TLSv1.2', securityAction: 'unknown', botManagementDecision: 'likely_human' })], draft: [] }
        : { client: [group(90, { clientTlsKeyExchangeGroup: 'X25519MLKEM768', clientSslProtocol: 'TLSv1.3' }), group(10, { clientTlsKeyExchangeGroup: 'NONE', clientSslProtocol: 'TLSv1.2' })], origin: over.origin || [group(100, { originTlsKeyExchangeGroup: 'X25519Kyber768Draft00' })],
          originHosts: over.originHosts || [group(100, { clientRequestHTTPHost: 'www.example.com', originTlsKeyExchangeGroup: 'X25519Kyber768Draft00' })], legacyHosts: [group(10, { clientRequestHTTPHost: 'www.example.com', clientSslProtocol: 'TLSv1.2' })], topHosts: [] }];
      return { result: null, data: { viewer: { zones } } };
    }
    const r = table[path];
    if (typeof r === 'function') return r(query);
    if (r === undefined && /rulesets/.test(path)) throw new Error('Cloudflare API error: HTTP 404 {"errors":[]}');
    return { result: r === undefined ? [] : r, result_info: { total_pages: 1, total_count: Array.isArray(r) ? r.length : 0 } };
  } };
  const out = await new Function('cloudflare', 'return (' + collectorCode(source, { accountId: ACC }).replace(/;\s*$/, '') + ')()')(cloudflare);
  return { c: mergeBatches([out]), calls };
}

test('the collector only reads', async () => {
  const { calls } = await collect();
  assert.ok(calls.length > 40);
  assert.deepEqual([...new Set(calls.filter((x) => !x.startsWith('GET ')))], ['POST /graphql']);
});

test('a missing permission and a product that is not in use stay apart', async () => {
  const { c } = await collect({ [P + '/logpush/jobs']: () => denied(10000), [P + '/custom_hostnames']: () => denied(1404), [A + '/magic/gre_tunnels']: () => denied(9109) });
  assert.deepEqual([c.zones[0].logpush, c.zones[0].customHostnames, c.accountLevel.greTunnels], ['NO_PERMISSION', 'NOT_ENTITLED', 'NO_PERMISSION']);
  const R = run(c);
  assert.deepEqual([statusOf(R, 'L1u'), statusOf(R, 'Z0'), statusOf(R, 'C0')], ['Unverified', 'Unverified', undefined]);
});

test('the collection carries what the rules need', async () => {
  const { c } = await collect();
  const z = c.zones[0];
  assert.deepEqual(z.pageRuleTlsOverrides, []);
  assert.deepEqual([z.analytics.oldTlsClients.total, z.analytics.oldTlsClients.blocked, z.analytics.oldTlsClients.automated], [10, 6, 3]);
  assert.deepEqual(z.analytics.originPqHosts, []);
  assert.deepEqual(c.accountLevel.ipsecTunnels, [{ name: 'hq', applianceSite: true, applianceVersions: ['2026.2.0'] }, { name: 'branch-1', applianceSite: false }]);
  const R = run(c);
  assert.deepEqual(['O1r', 'O3d', 'V6', 'Z3'].map((id) => statusOf(R, id)), ['Amber', 'Amber', 'Info', 'Unverified']);
});

test('the client key type comes from the certificate', async (t) => {
  let make;
  try {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pq-test-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const o = (...a) => execFileSync('openssl', a, { cwd: dir, stdio: 'pipe' });
    o('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-subj', '/CN=ca', '-days', '30');
    make = (name, ...key) => { o('req', '-new', '-newkey', ...key, '-nodes', '-keyout', name + '.key', '-out', name + '.csr', '-subj', '/CN=' + name); o('x509', '-req', '-in', name + '.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', name + '.pem', '-days', '30'); return fs.readFileSync(dir + '/' + name + '.pem', 'utf8'); };
    make('probe', 'rsa:2048');
  } catch { return t.skip('openssl is missing'); }
  const cert = (pem) => ({ signature: 'SHA256WithRSA', certificate: pem, certificate_authority: { name: 'ca' } });
  const { c } = await collect({ [P + '/client_certificates']: [cert(make('p256', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256')), cert(make('p384', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1')), cert(make('rsa2', 'rsa:2048')), cert(make('rsa3', 'rsa:3072')), cert('no certificate')] });
  assert.deepEqual(c.zones[0].clientMtlsCerts.keys, { 'ECDSA P-256': 1, 'ECDSA P-384': 1, 'RSA 2048': 1, 'RSA 3072': 1, unknown: 1 });
});

test('F10: the collector finds and tests the hosts that Workers call', async () => {
  const dim = (scriptName, hostname) => ({ dimensions: { scriptName, hostname } });
  const { c, calls } = await collect({
    [P + '/dns_records']: [{ name: 'app.example.com', type: 'AAAA', content: '100::', proxied: true }],
    [P + '/workers/routes']: [{ pattern: 'example.com/*', script: 'router' }], [A + '/workers/domains']: [{ zone_name: 'example.com', service: 'app' }],
    '/radar/post_quantum/tls/support': ({ host }) => ({ result: { kexName: 'x', pq: host !== 'old.partner.example', bugs: {} } }),
    workers: { active: [dim('app'), dim('router'), dim('__unknown__')], calls: [dim('app', 'api.partner.example'), dim('app', 'OLD.partner.example'), dim('app', '10.0.0.1'), dim('app', 'db.internal')] },
  });
  const W = c.accountLevel.workers;
  assert.deepEqual([W.domains, W.active, W.cut], [['example.com app'], ['router'], false]);
  assert.deepEqual(W.tests, { 'api.partner.example': 'pass', 'old.partner.example': 'fail', '10.0.0.1': 'untested', 'db.internal': 'untested' });
  assert.deepEqual([...new Set(calls.filter((x) => !x.startsWith('GET ')))], ['POST /graphql']);
  const R = run(c);
  assert.deepEqual([statusOf(R, 'O6'), statusOf(R, 'O6u')], ['Amber', 'Unverified']);
  assert.match(R.findings.find((f) => f.id === 'O6').finding, /old\.partner\.example/);
});

test('F11: an account block that is too large for one zone is fetched alone', async () => {
  const zones = ['a', 'b', 'c', 'd'], asked = [];
  const mcp = (tooLarge) => ({ execute: async (code) => {
    const n = (k) => Number(new RegExp(`const ${k} = (\\d+);`).exec(code)[1]), limit = n('ZONE_LIMIT'), offset = n('ZONE_OFFSET'), skip = /const SKIP_ACCOUNT = true;/.test(code);
    asked.push([offset, limit, skip]);
    if (tooLarge(limit, skip)) throw Object.assign(new Error('truncated'), { truncated: true });
    return { collectedAt: '2026-12-22T10:00:00Z', zones: zones.slice(offset, offset + limit).map((id) => ({ id })), accountLevel: skip ? undefined : { tunnels: [] }, stats: {}, batch: { inScope: 4, inBatch: Math.min(limit, 4 - offset), nextOffset: offset + limit < 4 ? offset + limit : null } };
  } });
  const one = await collectAll(mcp((limit, skip) => !skip && limit > 0), source, { accountId: ACC });
  assert.deepEqual([one.collection.zones.map((z) => z.id), one.collection.accountLevel], [zones, { tunnels: [] }]);
  assert.deepEqual(asked, [[0, 3, false], [0, 1, false], [0, 0, false], [0, 3, true], [3, 3, true]]);
  const none = await collectAll(mcp((limit, skip) => !skip), source, { accountId: ACC });
  assert.deepEqual([none.collection.zones.length, none.collection.accountLevel], [4, null]);
});

test('F12: hosts with a real origin come first when the list is cut', async () => {
  const names = [...Array(30)].map((_, i) => `t${i}.example.com`);
  const { c } = await collect({
    [P + '/dns_records']: [...names.map((name) => ({ name, type: 'CNAME', content: 'x.cfargotunnel.com', proxied: true })), { name: 'www.example.com', type: 'A', content: '20.50.2.1', proxied: true }],
    originHosts: [...names, 'www.example.com'].map((h, i) => group(1000 - i, { clientRequestHTTPHost: h, originTlsKeyExchangeGroup: 'NONE' })),
  });
  const hosts = c.zones[0].analytics.originNoneHosts;
  assert.equal(hosts.length, 25);
  assert.equal(hosts[0], 'www.example.com NONE 970 [direct]');
  assert.equal(c.zones[0].analytics.originHostsCut, false);
  assert.equal(c.zones[0].analytics.originGroupCut, false);
});

test('a CNAME and a wildcard lead to the record that decides the origin', async () => {
  const { c } = await collect({
    [P + '/dns_records']: [{ name: 'example.com', type: 'A', content: '20.50.2.1', proxied: true }, { name: 'www.example.com', type: 'CNAME', content: 'example.com', proxied: true }, { name: '*.example.com', type: 'CNAME', content: 'x.cfargotunnel.com', proxied: true }],
    originHosts: [group(5, { clientRequestHTTPHost: 'app.example.com', originTlsKeyExchangeGroup: 'NONE' })],
  });
  assert.deepEqual(c.zones[0].dns.directOrigins, ['example.com A 20.50.2.1', 'www.example.com A 20.50.2.1']);
  assert.deepEqual(c.zones[0].analytics.originNoneHosts, ['app.example.com NONE 5 [tunnel]']);
});

test('F19: Sign out ends only the session of the tool', () => {
  const ui = fs.readFileSync(new URL('../worker/src/ui.js', import.meta.url), 'utf8');
  assert.doesNotMatch(ui, /cdn-cgi\/access\/logout/);
  assert.match(ui, /\$\('#signout'\)\.onclick=async\(\)=>\{await api\('\/api\/logout',\{method:'POST'/);
});

test('a host outside the zones that is dropped from a long list always passed', async () => {
  const calls = [...Array(200)].map((_, i) => ({ dimensions: { scriptName: 'app', hostname: `h${i}.partner.example` } }));
  const get = async (bad) => (await collect({ '/radar/post_quantum/tls/support': ({ host }) => ({ result: { kexName: 'x', pq: host !== bad, bugs: {} } }), workers: { active: [], calls } })).c.accountLevel.workers;
  const W = await get('h55.partner.example');
  assert.deepEqual([W.calls[0], W.tests['h55.partner.example'], W.calls.length], ['app h55.partner.example', 'fail', 150]);
  assert.equal(W.cut, false, '60 tested hosts and 140 open ones, the 50 dropped ones passed');
  const many = [...Array(300)].map((_, i) => ({ dimensions: { scriptName: 'app', hostname: `h${i}.partner.example` } }));
  assert.equal((await collect({ workers: { active: [], calls: many } })).c.accountLevel.workers.cut, true);
});

test('a CNAME that a wildcard answers leads to the record of the wildcard', async () => {
  const { c } = await collect({ [P + '/dns_records']: [{ name: 'www.example.com', type: 'CNAME', content: 'foo.example.com', proxied: true }, { name: '*.example.com', type: 'CNAME', content: 'x.cfargotunnel.com', proxied: true }] });
  assert.deepEqual([c.zones[0].dns.directOrigins, c.zones[0].dns.counts, c.zones[0].dns.cloudflareNames], [[], { tunnel: 2 }, ['www.example.com', '*.example.com']]);
});

test('proxied underscore names, Page Rule origins and empty analytics are not lost', async () => {
  const { c } = await collect({ workers: { active: [], calls: null },
    [P + '/dns_records']: [{ name: '_api.example.com', type: 'A', content: '20.50.2.9', proxied: true }, { name: '_acme-challenge.example.com', type: 'CNAME', content: 'x.example.net', proxied: false }, { name: '_domainconnect.example.com', type: 'CNAME', content: '_domainconnect.gd.domaincontrol.com', proxied: true }],
    [P + '/pagerules']: [{ status: 'active', targets: [{ constraint: { value: 'www.example.com/*' } }], actions: [{ id: 'resolve_override', value: 'old.example.net' }] }] });
  assert.deepEqual(c.zones[0].dns.directOrigins, ['_api.example.com A 20.50.2.9']);
  assert.deepEqual(c.zones[0].dns.counts, { direct: 1 });
  assert.equal(c.zones[0].dns.dnsOnlyWebCount, 0);
  assert.deepEqual(c.zones[0].pageRuleOrigins, ['www.example.com/*']);
  assert.equal(c.accountLevel.workers.calls, 'ERROR GraphQL');
});

test('a cut list of classical hosts is flagged even when they point to Cloudflare', async () => {
  const names = [...Array(25)].map((_, i) => `t${i}.example.com`);
  const { c } = await collect({ [P + '/dns_records']: names.map((name) => ({ name, type: 'CNAME', content: 'x.cfargotunnel.com', proxied: true })),
    originHosts: names.map((h, i) => group(100 - i, { clientRequestHTTPHost: h, originTlsKeyExchangeGroup: 'X25519' })), origin: [group(2000, { originTlsKeyExchangeGroup: 'X25519' })] });
  assert.equal(c.zones[0].analytics.originClassicalHosts.length, 20);
  assert.equal(c.zones[0].analytics.originGroupCut, true);
});

test('traffic to _domainconnect probes no wildcard origin', async () => {
  const { c } = await collect({
    [P + '/dns_records']: [{ name: '*.example.com', type: 'A', content: '20.9.9.9', proxied: true }, { name: '_domainconnect.example.com', type: 'CNAME', content: '_domainconnect.gd.domaincontrol.com', proxied: true }],
    originHosts: [group(5, { clientRequestHTTPHost: '_domainconnect.example.com', originTlsKeyExchangeGroup: 'X25519MLKEM768' })],
    origin: [group(5, { originTlsKeyExchangeGroup: 'X25519MLKEM768' })],
  });
  assert.deepEqual(c.zones[0].analytics.wildcardHosts, []);
  const R = run(c);
  assert.notEqual(statusOf(R, 'O3u'), undefined, 'the wildcard origin is still untested');
  assert.notEqual(R.facts.label, 'Ready');
});

test('hosts without TLS beyond the query limit are flagged', async () => {
  const hosts = (n) => [...Array(n)].map((_, i) => group(1, { clientRequestHTTPHost: `h${i}.example.com`, originTlsKeyExchangeGroup: 'X25519MLKEM768' }));
  const flag = async (n) => (await collect({ originHosts: hosts(n), origin: [group(500, { originTlsKeyExchangeGroup: 'X25519MLKEM768' }), group(9, { originTlsKeyExchangeGroup: 'NONE' })] })).c.zones[0].analytics.originNoneOpen;
  assert.deepEqual([await flag(500), await flag(10)], [true, false]);
});
