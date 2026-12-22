// Evidence that the collector can't get: the output of scripts/origin-test.sh and the IKE status of
// third-party IPsec devices. The CLI reads it from files, the Worker from the start page. Both use this parser.

const MAX_TEXT = 200000;
const MAX_ITEMS = 100;
const name = (s) => String(s || '').replace(/[^\w.:*[\] -]/g, '').trim().slice(0, 253);
const host = (s) => name(s).toLowerCase().replace(/\.$/, '');

export function parseOriginTest(label, text) {
  const t = String(text || '');
  const target = name((/target=(\S+)/.exec(t) || [])[1] || label);
  const line = (re) => ((re.exec(t) || [])[1] || '').trim();
  return {
    name: label, target,
    addr: host(target.replace(/:\d+$/, '').replace(/^\[|\]$/g, '')),
    sni: host((/sni=(\S+)/.exec(t) || [])[1]),
    date: line(/date=(\d{4}-\d{2}-\d{2}T[\d:]+Z)/),
    result: line(/RESULT: (\w+)/) || 'UNKNOWN',
    classical: line(/Classical groups accepted:\s+(yes|no)/) || null,
    tls12: line(/TLS 1\.2 accepted:\s+(yes|no)/) || null,
    preferred: name(line(/Preferred group \(PQ\+classical\):\s+(.*)/).replace(/^.*?:\s*/, '')).slice(0, 60),
  };
}

// Several outputs pasted one after the other. Each one starts with its "Origin PQ test" line.
export function splitOriginTests(text) {
  return String(text || '').split(/^(?=\s*Origin PQ test\b)/m).filter((x) => /RESULT: /.test(x)).map((x, i) => ({ name: 'test ' + (i + 1), text: x }));
}

// One block per tunnel. Each one starts with "tunnel=<name>", then the device's IKE SA status.
export function splitIpsecProofs(text) {
  return String(text || '').split(/^(?=\s*tunnel=)/m).map((x) => /^\s*tunnel=([^\r\n]+)\r?\n?([\s\S]*)$/.exec(x)).filter(Boolean).map((m) => ({ name: name(m[1]), text: m[2] }));
}

// Only an established SA is proof. A configured proposal shows what the device could do, not what it did.
export function parseIpsecProof({ name: tunnel, text }) {
  const t = String(text || '');
  const up = /\bestablished\b|\bREADY\b|\bUP-ACTIVE\b|\bstatus:?\s+up\b/i.test(t) && !/\bnot established\b/i.test(t);
  const kem = /ml[-_ ]?kem[-_ ]?(768|1024)/i.exec(t);
  const classical = /\b(ECP|MODP|CURVE_?25519|DH[ -]?(Grp|Group)|Grp)[_: -]*\d*/i.test(t);
  return { tunnel: name(tunnel), group: kem ? 'ML-KEM-' + kem[1] : null, result: !up ? 'UNKNOWN' : kem ? 'PASS' : classical ? 'FAIL' : 'UNKNOWN' };
}

// Accepts pasted text or lists of { name, text } and returns the lists. Throws on input that is too large.
export function readEvidence({ originTests, originTestsComplete, ipsecProofs } = {}) {
  const list = (v, split) => (typeof v === 'string' ? split(v) : Array.isArray(v) ? v : []);
  const size = (v) => (typeof v === 'string' ? v.length : Array.isArray(v) ? v.reduce((s, x) => s + String(x && x.text || '').length, 0) : 0);
  if (size(originTests) > MAX_TEXT || size(ipsecProofs) > MAX_TEXT) throw new Error('The test output is too long.');
  const o = list(originTests, splitOriginTests), i = list(ipsecProofs, splitIpsecProofs);
  if (o.length > MAX_ITEMS || i.length > MAX_ITEMS) throw new Error(`At most ${MAX_ITEMS} test outputs per assessment.`);
  return { originTests: o, originTestsComplete: originTestsComplete === true, ipsecProofs: i };
}

// The latest result per target and SNI wins, so a test repeated after an upgrade replaces the first one.
export function latestTests(tests) {
  const by = new Map();
  for (const x of tests) {
    const k = x.addr + '|' + x.sni, old = by.get(k);
    if (!old || x.date >= old.date) by.set(k, x);
  }
  return [...by.values()].sort((a, b) => (a.addr + a.sni < b.addr + b.sni ? -1 : 1));
}
