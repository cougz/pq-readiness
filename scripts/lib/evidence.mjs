// Evidence that the collector can't get: the output of scripts/origin-test.sh and the IKE status of
// third-party IPsec devices. The CLI reads it from files, the Worker from the start page. Both use this parser.
// Output that isn't clear gives UNKNOWN. A wrong PASS would hide a problem, an UNKNOWN only asks again.

const MAX_TEXT = 200000;
const MAX_ITEMS = 100;
const RESULTS = ['PASS', 'FAIL', 'INVALID', 'NO_TLS_ANSWER', 'CANNOT_TEST'];
const name = (s) => String(s || '').replace(/[^\w.:*[\] -]/g, '').trim().slice(0, 253);
const host = (s) => name(s).toLowerCase().replace(/\.$/, '');
// Mail programs put ">" in front of quoted lines.
const unquote = (s) => String(s || '').replace(/^[ \t>]+/gm, '');

export function parseOriginTest(label, text) {
  const t = unquote(text);
  const head = (/^Origin PQ test\b.*/m.exec(t) || [])[0] || '';
  const target = name((/target=(\S+)/.exec(head) || [])[1] || label);
  const line = (re) => ((re.exec(t) || [])[1] || '').trim();
  const sni = host((/sni=(\S+)/.exec(head) || [])[1]);
  const result = line(/^RESULT: (\w+)/m);
  return {
    name: label, target, sni,
    addr: host(target.replace(/:\d+$/, '').replace(/^\[|\]$/g, '')),
    port: +((/:(\d+)$/.exec(target) || [])[1] || 443),
    date: (/date=(\d{4}-\d{2}-\d{2}T[\d:]+Z)/.exec(head) || [])[1] || '',
    result: head && sni && RESULTS.includes(result) ? result : 'UNKNOWN',
    classical: line(/^Classical groups accepted:[ \t]+(yes|no)/m) || null,
    tls12: line(/^TLS 1\.2 accepted:[ \t]+(yes|no)/m) || null,
    preferred: (/^Preferred group \(PQ\+classical\):.*?: *([A-Za-z0-9_-]{2,40})/m.exec(t) || [])[1] || '',
  };
}

// Several outputs pasted one after the other. Each one starts with its "Origin PQ test" line. A block without a
// result stays in the list, so the report can say that it doesn't count.
export function splitOriginTests(text) {
  return unquote(text).split(/^(?=Origin PQ test\b)/m).filter((x) => x.startsWith('Origin PQ test')).map((x, i) => ({ name: 'test ' + (i + 1), text: x }));
}

// One block per tunnel. Each one starts with "tunnel=<name>", then the device's IKE SA status.
export function splitIpsecProofs(text) {
  return unquote(text).split(/^(?=tunnel=)/m).map((x) => /^tunnel=([^\r\n]+)\r?\n?([\s\S]*)$/.exec(x)).filter(Boolean).map((m) => ({ name: name(m[1]), text: m[2] }));
}

// Only formats that are known to describe a running tunnel count. Everything else gives UNKNOWN, because free text
// has too many ways to say that something isn't there.
const UP = [
  /: #\d+, ESTABLISHED, IKEv2\b/, // strongSwan, swanctl --list-sas
  /\[\d+\]: ESTABLISHED \d+ \w+ ago, \S+\[.*\]\.\.\.\S+\[.*\]\s*$/, // strongSwan, ipsec statusall
  /^\s*\d+\s.*\sREADY\s*$/, // Cisco, show crypto ikev2 sa detailed
  /^\s*status: established(?: \d+-\d+s ago(?: = \d+ms)?)?\s*$/i, // Fortinet, diagnose vpn ike gateway list
  /^\s*(?:(?:ikev2|ike|sa|vpn|tunnel|gateway) ){0,3}(?:status|state)\s*[:=]\s*(?:established|up|up-active|ready)\s*$/i,
];
const STATE = /\bestablished\b(?!\s+\d+\/\d+)|\bready\b|\bup-active\b|\bstat(?:us|e)\s*[:=]?\s*up\b/i; // "established 1/1" is a counter
// Real output also says "NAT-T is not detected" or "Fragmentation not configured", so a plain "not" decides nothing here.
const NOT_UP = /\b(down|inactive|connecting|half[ _-]?open|delet\w*|expir\w*|dead|stale|reject\w*|fallback|ignored|false)\b/i;
const CONFIG = /\b(propos\w*|offer\w*|policy|policies|capab\w*|transform[ -]set|supported|allowed)\b|\bconfigur\w*[^:]*:\s*$/i;
const ALG = String.raw`(?:AES|CHACHA20|3DES|CAMELLIA|HMAC|PRF|SHA|AEAD|ECP|MODP|CURVE|X25519|X448|KE\d|ML)[A-Z0-9_-]*`;
const SUITE = new RegExp(`^\\s*${ALG}(?:[/ ]${ALG})*\\s*$`, 'i');
const LABELLED = /^\s*(?:additional (?:ke|key exchange)|addke|ake)\s*\d?\s*[:=]\s*(?:ml[-_ ]?kem[-_ ]?(768|1024)|(36|37))\s*$/i; // 36 and 37 are the IKE numbers of ML-KEM-768 and ML-KEM-1024
const KE_TOKEN = /(?:^|[/ ])\s*KE\d_ML_?KEM_?(768|1024)(?=$|[/ \r])/i;
const KEM_WORD = /ml[-_ ]?kem|kyber|\b(?:addke|ake)\s*\d?\b|\badditional (?:ke|key exchange)\b/i;
// Lines of real output that say nothing about the key exchange, the timers of strongSwan and the cipher of Fortinet.
const NEUTRAL = /^\s*(?:established|installed) \d+\w? ago(?:, (?:rekeying|reauth|expires) in \d+\w?)*\s*$|^\s*proposal: (?!.*kem)[a-z0-9-]+\s*$/i;

// Only the negotiated key exchange of one established SA is proof. A configured proposal shows what the device could do.
// `others` are the names of the other tunnels. Output that mentions one of them can't be assigned.
export function parseIpsecProof({ name: tunnel, text }, others = []) {
  const lines = String(text || '').split(/\r?\n/).filter((l) => l.trim() && !NEUTRAL.test(l));
  const states = lines.filter((l) => STATE.test(l));
  const up = states.length === 1 && UP.some((re) => re.test(states[0])) && !lines.some((l) => NOT_UP.test(l));
  const suites = lines.filter((l) => SUITE.test(l));
  const kems = lines.map((l) => (SUITE.test(l) ? KE_TOKEN : LABELLED).exec(l)).filter(Boolean).map((m) => (m[1] === '1024' || m[2] === '37' ? '1024' : '768'));
  const unclear = suites.length > 1 || kems.length > 1 || lines.some((l) => CONFIG.test(l)) || lines.filter((l) => KEM_WORD.test(l)).length !== kems.length;
  const word = (n) => new RegExp('(^|[^\\w.-])' + n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '($|[^\\w.-])', 'i');
  const mixed = others.some((n) => n && n.toLowerCase() !== name(tunnel).toLowerCase() && lines.some((l) => word(n).test(l)));
  const classical = suites.length > 0 || lines.some((l) => /\bDH[ -]?(Grp|Group)\s*[:=]?\s*\d+/i.test(l));
  const group = kems.length === 1 ? 'ML-KEM-' + kems[0] : null;
  return { tunnel: name(tunnel), group, result: !up || unclear || mixed ? 'UNKNOWN' : group ? 'PASS' : classical ? 'FAIL' : 'UNKNOWN' };
}

// Accepts pasted text or lists of { name, text } and returns the lists. Throws on input that is too large.
export function readEvidence({ originTests, originTestsComplete, ipsecProofs } = {}) {
  const list = (v, split) => (typeof v === 'string' ? split(v) : Array.isArray(v) ? v.filter((x) => x && typeof x.text === 'string') : []);
  const size = (v) => (typeof v === 'string' ? v.length : Array.isArray(v) ? v.reduce((s, x) => s + String(x && x.text || '').length, 0) : 0);
  if (size(originTests) > MAX_TEXT || size(ipsecProofs) > MAX_TEXT) throw new Error('The test output is too long.');
  const o = list(originTests, splitOriginTests), i = list(ipsecProofs, splitIpsecProofs);
  if (o.length > MAX_ITEMS || i.length > MAX_ITEMS) throw new Error(`At most ${MAX_ITEMS} test outputs per assessment.`);
  return { originTests: o, originTestsComplete: originTestsComplete === true, ipsecProofs: i };
}

// Evidence from the command line adds to the evidence that is stored in the collection.
export function mergeEvidence(a, b, tunnels = []) {
  const x = readEvidence(a || {}), y = readEvidence(b || {});
  const join = (p, q) => [...p, ...q.filter((n) => !p.some((o) => o.text === n.text && (o.name === n.name || /^Origin PQ test\b/m.test(n.text))))];
  // The device output has no date, so a new clear result for a tunnel replaces the stored one.
  const renewed = new Set(y.ipsecProofs.filter((q) => parseIpsecProof(q, tunnels).result !== 'UNKNOWN').map((q) => name(q.name).toLowerCase()));
  return { originTests: join(x.originTests, y.originTests), originTestsComplete: x.originTestsComplete || y.originTestsComplete, ipsecProofs: join(x.ipsecProofs.filter((q) => !renewed.has(name(q.name).toLowerCase())), y.ipsecProofs) };
}

// The latest result per target, port and SNI wins, so a test repeated after an upgrade replaces the first one.
// A test without a usable result never replaces one that has it, and with equal dates the worse result wins.
export function latestTests(tests) {
  const by = new Map(), usable = (x) => ['PASS', 'FAIL'].includes(x.result);
  for (const x of tests) {
    const k = x.addr + '|' + x.port + '|' + x.sni, old = by.get(k);
    const wins = !old || (usable(x) !== usable(old) ? usable(x) : x.date !== old.date ? x.date > old.date : x.result === 'FAIL');
    if (wins) by.set(k, x);
  }
  return [...by.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map((x) => x[1]);
}
