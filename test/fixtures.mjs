// Synthetic collections. The names are examples and no data comes from a real account.
import { evaluate } from '../scripts/lib/evaluate.mjs';

const merge = (base, over) => {
  if (over === undefined) return base;
  if (!base || !over || typeof base !== 'object' || typeof over !== 'object' || Array.isArray(base) || Array.isArray(over)) return over;
  return Object.fromEntries([...new Set([...Object.keys(base), ...Object.keys(over)])].map((k) => [k, k in over ? merge(base[k], over[k]) : base[k]]));
};
export { merge };

// A zone where every check has evidence and passes, with one direct origin measured on X25519MLKEM768.
export const zone = (over = {}) => merge({
  name: 'example.com', id: '1'.repeat(32), plan: 'Enterprise Website', status: 'active', paused: false, type: 'full',
  settings: { ssl: 'strict', tls_1_3: 'on', min_tls_version: '1.2', ciphers: ['ECDHE-ECDSA-AES128-GCM-SHA256'], ech: 'on', '0rtt': 'off', hsts: 'on max_age=31536000', always_use_https: 'on', tls_client_auth: 'off' },
  autoOriginKex: true, originComplianceModes: [], originPqeDeprecated: 'supported', sslAutomaticMode: 'custom',
  universalSsl: { enabled: true, ca: 'google' }, totalTls: { enabled: false }, dnssec: { status: 'active', algorithm: '13', keyType: 'ECDSA' },
  edgeCerts: { packs: 1, partial: false, active: ['universal|GoogleTrustServices|ECDSAWithSHA384:1'], activeEcdsaSha256: 0, activeEcdsaSha384: 1, activeRsa: 0, nonActivePacks: [], earliestExpiry: '2027-03-01T00:00:00Z' },
  customCerts: [], keyless: [], aop: { zoneEnabled: false, zoneCerts: [], hostnameCerts: [] }, customOriginTrustStore: [],
  clientMtlsCerts: { count: 0, sampled: false, signatures: {}, keys: {}, cas: {} }, customHostnames: 'NOT_ENTITLED',
  hostnameTlsOverrides: { minTls: [], ciphers: [] },
  dns: { total: 3, partial: false, proxiedWeb: 1, counts: { direct: 1 }, directOrigins: ['www.example.com A 20.50.2.1'], otherZone: [], privateIp: [], cloudflareNames: [], dnsOnlyWebCount: 0, dnsOnlyWeb: [] },
  rules: { http_config_settings: 'none', http_request_origin: 'none', http_request_firewall_custom: 'none', http_request_late_transform: 'none', http_request_transform: 'none' },
  pageRuleTlsOverrides: [], pageRuleOrigins: [], loadBalancers: [], spectrum: [], workerRoutes: 0, workerScripts: [],
  logpush: [{ name: 'siem', dataset: 'http_requests', enabled: true, tlsFields: ['ClientTLSKeyExchangeGroup', 'OriginTLSKeyExchangeGroup'], fieldsKnown: true }],
  analytics: { hours: 24, visitorTlsRequests: 1000, visitorPqShare: 90, visitorDraftKyberRequests: 0, visitorTls12OrOlderShare: 0, visitorGroups: ['X25519MLKEM768/TLSv1.3:900', 'X25519/TLSv1.3:100'],
    originGroups: ['X25519MLKEM768:800', 'UNK:200'], originPqHosts: ['www.example.com'], originClassicalHosts: [], originDraftHosts: [], originNoneHosts: [], legacyTlsHosts: [], originHostsCut: false },
  radar: ['www.example.com X25519MLKEM768 pq=true bugs=none'],
}, over);

export const account = (over = {}) => merge({
  tunnels: ['office healthy conns=4 versions=2026.10.3'], deviceDefaultProfile: { tunnelProtocol: 'masque', mode: 'warp' }, deviceProfiles: [],
  ipsecTunnels: [], greTunnels: 0, gateway: { tlsDecrypt: false, fipsTls: false }, gatewayCerts: [], accountMtlsCerts: [], accessMtlsCAs: 0, securityInsights: { total: 0, relevant: {}, subjects: [] },
  workers: { domains: [], active: [], calls: [], tests: {}, cut: false },
}, over);

export const collection = (zones = [zone()], acct = account(), over = {}) => ({
  collectedAt: '2026-12-22T10:00:00.000Z', collectorVersion: 'test', accountId: 'a'.repeat(32), account: { name: 'Example AG', type: 'enterprise' },
  zoneCountTotal: zones.length, inScope: zones.length, batches: 1, zones, accountLevel: acct,
  stats: { ok: 10, denied: 0, notFound: 0, notOnPlan: 0, error: 0, deniedPaths: [], errorPaths: [], partial: [] }, ...over,
});

export const run = (c, opts = {}) => evaluate(c, { lang: 'en', customer: 'Example AG', ...opts });
export const statusOf = (R, id) => (R.findings.find((f) => f.id === id) || {}).status;
export const areaOf = (R, id) => R.areas.find((a) => a.id === id).status;
export const textOf = (R) => JSON.stringify([R.summary, R.areas, R.findings, R.inPlace, R.coverage, R.actions]);

// A Worker on example.com that called one outside host. `state` is the result of the Radar test for it.
export const worker = (state = 'untested', over = {}) => account({ workers: { domains: ['example.com app'], active: [], calls: ['app api.partner.example'], tests: { 'api.partner.example': state }, cut: false, ...over } });

// Origin analytics without a measured group, as for cached answers.
export const UNMEASURED = { originGroups: ['UNK:1000'], originPqHosts: [] };
export const classical = (host = 'www.example.com', group = 'X25519') => ({ originGroups: [group + ':1000'], originPqHosts: [], ...(/Kyber/.test(group) ? { originDraftHosts: [`${host} ${group} 1000 [direct]`] } : { originClassicalHosts: [`${host} ${group} 1000 [direct]`] }) });

export const originTest = (result, { target = '20.50.2.1:443', sni = 'www.example.com', date = '2026-12-22T09:00:00Z' } = {}) => ({ name: 'test', text: `Origin PQ test  target=${target}  sni=${sni}  date=${date}\nPQ only (X25519MLKEM768):       ${result}\nPreferred group (PQ+classical): Negotiated TLS1.3 group: ${result === 'PASS' ? 'X25519MLKEM768' : 'X25519'}\nClassical groups accepted:      yes\nRESULT: ${result}, example` });
