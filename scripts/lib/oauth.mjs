// OAuth 2.1 for the Cloudflare API MCP server: dynamic client registration, PKCE, code exchange
// and refresh. Only read scopes are requested, so the token can't change anything in the account.
// Shared by the local login (scripts/assess.mjs --login) and the Worker.

export const AUTH_SERVER = 'https://mcp.cloudflare.com';

// Read scopes the collector needs. The consent page lets the user untick any of them; a missing
// scope only turns the matching checks into Unverified.
export const READ_SCOPES = [
  'offline_access', 'user:read', 'user-details.read', 'account:read', 'account-settings.read', 'account-analytics.read',
  'account-ssl-and-certificates.read', 'account-security-center-insights.read', 'argotunnel.read', 'teams.read',
  'teams-connector-cloudflared.read', 'access-certificate.read', 'magic-wan.read', 'magic-transit.read',
  'zone.read', 'zone-settings.read', 'ssl-and-certificates.read', 'dns.read', 'analytics.read', 'config-settings.read',
  'origin.read', 'transform-rules.read', 'zone-transform-rules.read', 'zone-waf.read', 'page-rules.read',
  'load-balancers.read', 'workers-routes.read', 'workers-scripts.metadata_read', 'logs.read', 'cache-settings.read', 'radar.read',
];

const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

export function randomString(bytes = 32) {
  return b64url(crypto.getRandomValues(new Uint8Array(bytes)));
}

export async function pkcePair() {
  const verifier = randomString(48);
  const challenge = b64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
  return { verifier, challenge };
}

export async function metadata(fetchImpl = fetch) {
  const r = await fetchImpl(AUTH_SERVER + '/.well-known/oauth-authorization-server');
  if (!r.ok) throw new Error('OAuth metadata HTTP ' + r.status);
  return r.json();
}

export async function registerClient({ redirectUri, clientName = 'PQ readiness assessment', fetchImpl = fetch }) {
  const md = await metadata(fetchImpl);
  const r = await fetchImpl(md.registration_endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      client_name: clientName,
      redirect_uris: [redirectUri],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    }),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.client_id) throw new Error('OAuth client registration failed: HTTP ' + r.status + ' ' + JSON.stringify(j).slice(0, 200));
  return { clientId: j.client_id, redirectUri };
}

export function authorizeUrl({ clientId, redirectUri, state, challenge, scopes = READ_SCOPES }) {
  const u = new URL(AUTH_SERVER + '/authorize');
  u.search = new URLSearchParams({
    response_type: 'code', client_id: clientId, redirect_uri: redirectUri, state,
    code_challenge: challenge, code_challenge_method: 'S256', scope: scopes.join(' '),
    resource: AUTH_SERVER + '/mcp',
  }).toString();
  return u.toString();
}

async function tokenRequest(params, fetchImpl) {
  const r = await fetchImpl(AUTH_SERVER + '/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
    body: new URLSearchParams(params).toString(),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.access_token) throw new Error('OAuth token request failed: HTTP ' + r.status + ' ' + (j.error_description || j.error || ''));
  return {
    accessToken: j.access_token,
    refreshToken: j.refresh_token || null,
    expiresAt: j.expires_in ? Date.now() + j.expires_in * 1000 : null,
    scope: j.scope || '',
  };
}

export function exchangeCode({ clientId, redirectUri, code, verifier, fetchImpl = fetch }) {
  return tokenRequest({ grant_type: 'authorization_code', client_id: clientId, redirect_uri: redirectUri, code, code_verifier: verifier, resource: AUTH_SERVER + '/mcp' }, fetchImpl);
}

export function refresh({ clientId, refreshToken, fetchImpl = fetch }) {
  return tokenRequest({ grant_type: 'refresh_token', client_id: clientId, refresh_token: refreshToken, resource: AUTH_SERVER + '/mcp' }, fetchImpl);
}

export async function revoke({ clientId, token, fetchImpl = fetch }) {
  try {
    await fetchImpl(AUTH_SERVER + '/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ token, client_id: clientId, token_type_hint: 'refresh_token' }).toString() });
  } catch {}
}
