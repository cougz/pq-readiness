// Runs scripts/collect.js against a fake `cloudflare.request`, the way the MCP server runs it.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { collectorCode, mergeBatches } from '../scripts/lib/collector.mjs';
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
  const cloudflare = { request: async ({ method, path, body }) => {
    calls.push(method + ' ' + path);
    if (path === '/graphql') {
      const zones = [/legacy:http/.test(body.query)
        ? { legacy: [group(6, { clientRequestHTTPHost: 'www.example.com', clientSslProtocol: 'TLSv1.2', securityAction: 'block', botManagementDecision: 'automated' }), group(3, { clientRequestHTTPHost: 'www.example.com', clientSslProtocol: 'TLSv1.2', securityAction: 'unknown', botManagementDecision: 'likely_automated' }), group(1, { clientRequestHTTPHost: 'www.example.com', clientSslProtocol: 'TLSv1.2', securityAction: 'unknown', botManagementDecision: 'likely_human' })], draft: [] }
        : { client: [group(90, { clientTlsKeyExchangeGroup: 'X25519MLKEM768', clientSslProtocol: 'TLSv1.3' }), group(10, { clientTlsKeyExchangeGroup: 'NONE', clientSslProtocol: 'TLSv1.2' })], origin: [group(100, { originTlsKeyExchangeGroup: 'X25519Kyber768Draft00' })],
          originHosts: [group(100, { clientRequestHTTPHost: 'www.example.com', originTlsKeyExchangeGroup: 'X25519Kyber768Draft00' })], legacyHosts: [group(10, { clientRequestHTTPHost: 'www.example.com', clientSslProtocol: 'TLSv1.2' })], topHosts: [] }];
      return { result: null, data: { viewer: { zones } } };
    }
    const r = table[path];
    if (typeof r === 'function') return r();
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
  assert.deepEqual(['O1r', 'O3d', 'V6', 'Z3'].map((id) => statusOf(R, id)), ['Red', 'Amber', 'Amber', 'Unverified']);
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
