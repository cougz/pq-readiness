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

const NEGATED = /\b(not|no|never|none|last|yet|could|cannot|failed|disabled|off|unsupported|n\/a)\b|\b0\s+established|n't\b/i;
const NOT_UP = /\b(down|inactive|connecting|not[ _-]?ready|half[ _-]?open|deleting|failed)\b/i;
const CONFIG = /\b(configur\w*|propos\w*|offer\w*|support\w*|available|policy|policies|capab\w*|transform[ -]set|allowed)\b/i;
const KEM = /ml[-_ ]?kem[-_ ]?(768|1024)|\b(?:AKE|KE|ADDKE|ADD[-_ ]?KE)[-_ ]?\d\W{1,3}(36|37)\b/i; // 36 and 37 are the IKE numbers of ML-KEM-768 and ML-KEM-1024

// Only the negotiated key exchange of one established SA is proof. A configured proposal shows what the device could do.
// `others` are the names of the other tunnels. Output that mentions one of them can't be assigned.
export function parseIpsecProof({ name: tunnel, text }, others = []) {
  const lines = String(text || '').split(/\r?\n/).filter((l) => l.trim());
  // Counters such as "created 1/1 established 1/1" say nothing about the current state.
  const isUp = (l) => /\bestablished\b(?!\s+\d+\/\d+)|\bREADY\b|\bUP-ACTIVE\b|\bstatus:?\s+up\b/i.test(l);
  const ups = lines.filter(isUp);
  const up = ups.length === 1 && !NEGATED.test(ups[0]) && !lines.some((l) => NOT_UP.test(l));
  let section = false, group = null, unclear = false;
  for (const l of lines) {
    if (isUp(l)) section = false;
    else if (/:\s*$/.test(l)) section = CONFIG.test(l);
    const kem = KEM.exec(l);
    if (!kem) continue;
    if (section || CONFIG.test(l) || NEGATED.test(l)) unclear = true;
    else group = group || 'ML-KEM-' + (kem[1] || (kem[2] === '37' ? '1024' : '768'));
  }
  const word = (n) => new RegExp('(^|[^\\w.-])' + n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '($|[^\\w.-])', 'i');
  const mixed = others.some((n) => n && n.toLowerCase() !== name(tunnel).toLowerCase() && lines.some((l) => word(n).test(l)));
  const classical = lines.some((l) => !CONFIG.test(l) && /\b(ECP|MODP|CURVE_?25519|DH[ -]?(Grp|Group)|Grp)[_: -]*\d*/i.test(l));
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
export function mergeEvidence(a, b) {
  const x = readEvidence(a || {}), y = readEvidence(b || {});
  const join = (p, q) => [...p, ...q.filter((n) => !p.some((o) => o.text === n.text && (o.name === n.name || /^Origin PQ test\b/m.test(n.text))))];
  return { originTests: join(x.originTests, y.originTests), originTestsComplete: x.originTestsComplete || y.originTestsComplete, ipsecProofs: join(x.ipsecProofs, y.ipsecProofs) };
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
