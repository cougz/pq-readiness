// Cloudflare Access token check, used when ACCESS_TEAM_DOMAIN and ACCESS_AUD pin the Worker to one Access app.
// Access protects the hostname at the edge; the Worker verifies the token again (signature, issuer, audience,
// expiry) and fails closed when one of the two is missing.
const enc = new TextEncoder();
const dec = new TextDecoder();
const JWKS_TTL_MS = 10 * 60 * 1000;
let jwks = { at: 0, keys: [], domain: '' };

async function fetchKeys(teamDomain) {
  const res = await fetch(`${teamDomain}/cdn-cgi/access/certs`);
  if (!res.ok) throw new Error(`JWKS fetch failed: ${res.status}`);
  const { keys } = await res.json();
  if (!Array.isArray(keys)) throw new Error('JWKS without keys');
  jwks = { at: Date.now(), keys, domain: teamDomain };
  return keys;
}

async function keyFor(kid, teamDomain) {
  const fresh = jwks.domain === teamDomain && Date.now() - jwks.at < JWKS_TTL_MS && jwks.keys.length;
  const keys = fresh ? jwks.keys : await fetchKeys(teamDomain);
  let jwk = keys.find((k) => k.kid === kid);
  if (!jwk && fresh) jwk = (await fetchKeys(teamDomain)).find((k) => k.kid === kid);
  return jwk || null;
}

function b64url(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(atob(s + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
}

// Returns the verified payload, or null. Never throws.
export async function verifyAccessJwt(token, { teamDomain, aud }) {
  if (!token || !teamDomain || !aud) return null;
  try {
    const [h, p, s, extra] = token.split('.');
    if (!h || !p || !s || extra !== undefined) return null;
    const header = JSON.parse(dec.decode(b64url(h)));
    const payload = JSON.parse(dec.decode(b64url(p)));
    if (header.alg !== 'RS256') return null;
    const jwk = await keyFor(header.kid, teamDomain);
    if (!jwk) return null;
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    if (!(await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64url(s), enc.encode(`${h}.${p}`)))) return null;
    const auds = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!auds.includes(aud)) return null;
    if (payload.iss !== teamDomain) return null;
    if (!(typeof payload.exp === 'number' && payload.exp > Date.now() / 1000)) return null;
    if (typeof payload.email !== 'string' || !payload.email.includes('@')) return null;
    return payload;
  } catch {
    return null;
  }
}
