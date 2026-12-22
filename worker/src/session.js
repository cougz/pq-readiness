// Customer credentials live in KV, encrypted with AES-GCM under SESSION_KEY, keyed by a hash of the
// cookie value and bound to the Access email that created them. They expire after SESSION_TTL seconds.
import { refresh, randomString } from '../../scripts/lib/oauth.mjs';

export const SESSION_TTL = 60 * 60;
const COOKIE = '__Host-pqs';
const enc = new TextEncoder();
const dec = new TextDecoder();

export async function sha256hex(text) {
  const d = await crypto.subtle.digest('SHA-256', enc.encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

let keyCache = null;
async function aesKey(env) {
  if (!env.SESSION_KEY) throw new Error('SESSION_KEY is not set');
  if (keyCache && keyCache.src === env.SESSION_KEY) return keyCache.key;
  const raw = Uint8Array.from(atob(env.SESSION_KEY), (c) => c.charCodeAt(0));
  if (raw.length !== 32) throw new Error('SESSION_KEY must be 32 bytes, base64');
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
  keyCache = { src: env.SESSION_KEY, key };
  return key;
}

export const sessionKeyOk = (env) => aesKey(env).then(() => true, () => false);

export async function seal(env, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await aesKey(env), enc.encode(JSON.stringify(obj))));
  const all = new Uint8Array(12 + ct.length);
  all.set(iv); all.set(ct, 12);
  return btoa(String.fromCharCode(...all));
}

export async function unseal(env, text) {
  const all = Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: all.slice(0, 12) }, await aesKey(env), all.slice(12));
  return JSON.parse(dec.decode(pt));
}

const cookieId = (request) => {
  const m = (request.headers.get('cookie') || '').match(new RegExp(`(?:^|;\\s*)${COOKIE}=([A-Za-z0-9_-]{20,})`));
  return m ? m[1] : null;
};
const kvKey = async (id) => 's:' + (await sha256hex('session:' + id));

export async function createSession(env, email, creds) {
  const id = randomString(32);
  await env.KV.put(await kvKey(id), await seal(env, { ...creds, email, createdAt: Date.now() }), { expirationTtl: SESSION_TTL });
  return `${COOKIE}=${id}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${SESSION_TTL}`;
}

export const clearCookie = () => `${COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0`;

// Returns { id, creds } for the caller, or null. A session made under another Access email is ignored.
export async function getSession(env, request, email) {
  const id = cookieId(request);
  if (!id) return null;
  const raw = await env.KV.get(await kvKey(id));
  if (!raw) return null;
  let creds;
  try { creds = await unseal(env, raw); } catch { return null; }
  if (creds.email !== email) return null;
  return { id, creds };
}

export async function saveSession(env, id, creds) {
  const left = Math.max(60, Math.floor((creds.createdAt + SESSION_TTL * 1000 - Date.now()) / 1000));
  await env.KV.put(await kvKey(id), await seal(env, creds), { expirationTtl: left });
}

export async function deleteSession(env, id) {
  await env.KV.delete(await kvKey(id));
}

// A bearer token for the MCP server, refreshed first when the OAuth access token is about to expire.
export async function bearer(env, session) {
  const c = session.creds;
  if (c.kind === 'oauth' && c.expiresAt && c.expiresAt < Date.now() + 120000 && c.refreshToken) {
    const t = await refresh({ clientId: c.clientId, refreshToken: c.refreshToken });
    Object.assign(c, { accessToken: t.accessToken, refreshToken: t.refreshToken || c.refreshToken, expiresAt: t.expiresAt });
    await saveSession(env, session.id, c);
  }
  return c.accessToken;
}
