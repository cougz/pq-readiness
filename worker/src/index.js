// PQ readiness assessment as a service. Same pipeline as scripts/assess.mjs.
// Cloudflare Access gates the site; the customer account is connected with Cloudflare sign-in (MCP OAuth)
// or a pasted read-only API token, and both reach the same MCP `execute` path.
import { verifyAccessJwt } from './access.js';
import { createSession, getSession, deleteSession, clearCookie, bearer, sha256hex, sessionKeyOk } from './session.js';
import { appPage, messagePage, setupPage } from './ui.js';
import { renderHtml, renderMarkdown, RENDER_VERSION } from '../../scripts/lib/render.mjs';
import reportCss from '../../scripts/report.css';
import checksMd from '../../references/checks.md';
import { McpClient } from '../../scripts/lib/mcp.mjs';
import { readEvidence } from '../../scripts/lib/evidence.mjs';
import { registerClient, pkcePair, randomString, authorizeUrl, exchangeCode, revoke } from '../../scripts/lib/oauth.mjs';

export { AssessmentRun } from './run.js';

const SEC = {
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Robots-Tag': 'noindex, nofollow',
  'Cache-Control': 'no-store',
};
const CSP_APP = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
const CSP_REPORT = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; frame-ancestors 'none'";

const html = (body, status = 200, extra = {}) => new Response(body, { status, headers: { ...SEC, 'content-type': 'text/html; charset=utf-8', 'content-security-policy': CSP_APP, ...extra } });
const json = (obj, status = 200, extra = {}) => new Response(JSON.stringify(obj), { status, headers: { ...SEC, 'content-type': 'application/json', ...extra } });
const redirect = (to, extra = {}) => new Response(null, { status: 302, headers: { ...SEC, location: to, ...extra } });
const err = (status, error) => json({ error }, status);

const ID = /^[A-Za-z0-9_-]{24}$/;
const ACCOUNT = /^[0-9a-f]{32}$/;
const ZONE = /^[a-z0-9.-]{1,253}$/i;
const REPORT_DAYS = 30;

async function identity(request, env, ctx) {
  // Local `wrangler dev` only: DEV_EMAIL comes from .dev.vars, which is never deployed.
  if (env.DEV_EMAIL && String(env.PUBLIC_URL).startsWith('http://localhost:')) return env.DEV_EMAIL.toLowerCase();
  if (!env.ACCESS_AUD && !env.ACCESS_TEAM_DOMAIN) {
    // ctx.access is set by the runtime, and only when Access authenticated this request.
    const who = ctx.access && await ctx.access.getIdentity();
    return who && typeof who.email === 'string' && who.email.includes('@') ? who.email.trim().toLowerCase() : null;
  }
  // Both are needed to check the token; verifyAccessJwt refuses when one is missing.
  const p = await verifyAccessJwt(request.headers.get('Cf-Access-Jwt-Assertion'), { teamDomain: env.ACCESS_TEAM_DOMAIN, aud: env.ACCESS_AUD });
  return p ? p.email.trim().toLowerCase() : null;
}

const ownerKey = (email) => sha256hex('owner:' + email).then((h) => h.slice(0, 32));

// State-changing calls must come from our own page.
function sameOrigin(request, env) {
  const o = request.headers.get('origin');
  return (o === env.PUBLIC_URL || o === new URL(request.url).origin) && (request.headers.get('content-type') || '').startsWith('application/json');
}

async function mcpFor(env, session) {
  return new McpClient({ token: await bearer(env, session), clientName: 'pq-readiness-worker' });
}

const callbackUri = (env, url) => (env.PUBLIC_URL || url.origin) + '/auth/cloudflare/callback';

async function dcrClient(env, redirectUri) {
  const cached = await env.KV.get('dcr:' + redirectUri, 'json');
  if (cached && cached.clientId) return cached;
  const c = await registerClient({ redirectUri, clientName: 'PQ readiness check' });
  await env.KV.put('dcr:' + redirectUri, JSON.stringify(c));
  return c;
}

const LIST_ACCOUNTS = 'async () => { const out = []; for (let page = 1; page <= 5; page++) { const r = await cloudflare.request({ method: "GET", path: "/accounts", query: { per_page: 50, page } }); out.push(...r.result.map((a) => ({ id: a.id, name: a.name, type: a.type }))); if (r.result.length < 50) break; } return out; }';
const listZones = (accountId) => `async () => { const out = []; for (let page = 1; page <= 10; page++) { const r = await cloudflare.request({ method: "GET", path: "/zones", query: { "account.id": ${JSON.stringify(accountId)}, per_page: 50, page } }); out.push(...r.result.map((z) => ({ name: z.name, plan: (z.plan && z.plan.name || "").replace(/ Website$/, ""), status: z.status }))); if (r.result.length < 50) break; } return out; }`;

async function handle(request, env, ctx) {
  const url = new URL(request.url);
  const path = url.pathname;
  const email = await identity(request, env, ctx);
  if (!email) return html(setupPage('access'), 403);
  if (!(await sessionKeyOk(env))) return html(setupPage('key'), 503);
  const owner = await ownerKey(email);

  if (path === '/' && request.method === 'GET') return html(appPage({ email, error: url.searchParams.get('error') }));
  if (path === '/favicon.ico') return new Response(null, { status: 204 });

  // ----- Cloudflare sign-in (OAuth 2.1 with PKCE against mcp.cloudflare.com) -----
  if (path === '/auth/cloudflare/start') {
    const client = await dcrClient(env, callbackUri(env, url));
    const state = randomString(24);
    const { verifier, challenge } = await pkcePair();
    await env.KV.put('oauth:' + state, JSON.stringify({ verifier, email, clientId: client.clientId }), { expirationTtl: 600 });
    return redirect(authorizeUrl({ clientId: client.clientId, redirectUri: client.redirectUri, state, challenge }));
  }
  if (path === '/auth/cloudflare/callback') {
    const state = url.searchParams.get('state') || '';
    const pending = state && (await env.KV.get('oauth:' + state, 'json'));
    if (state) await env.KV.delete('oauth:' + state);
    if (url.searchParams.get('error')) return redirect('/?error=' + encodeURIComponent('Cloudflare sign-in was cancelled: ' + url.searchParams.get('error')));
    if (!pending || pending.email !== email) return html(messagePage('Sign-in expired', 'The sign-in link is no longer valid. Start the sign-in again.'), 400);
    try {
      const t = await exchangeCode({ clientId: pending.clientId, redirectUri: callbackUri(env, url), code: url.searchParams.get('code'), verifier: pending.verifier });
      const cookie = await createSession(env, email, { kind: 'oauth', clientId: pending.clientId, ...t });
      return redirect('/#scope', { 'set-cookie': cookie });
    } catch (e) {
      return redirect('/?error=' + encodeURIComponent('Cloudflare sign-in failed. ' + String(e.message || e).slice(0, 200)));
    }
  }
  if (path === '/auth/token' && request.method === 'POST') {
    if (!sameOrigin(request, env)) return err(403, 'Cross-site request refused');
    const { token } = await request.json().catch(() => ({}));
    if (typeof token !== 'string' || !/^[A-Za-z0-9_:.-]{30,400}$/.test(token)) return err(400, 'That does not look like a Cloudflare API token.');
    try {
      const accounts = await new McpClient({ token, clientName: 'pq-readiness-worker' }).execute(LIST_ACCOUNTS);
      if (!Array.isArray(accounts) || !accounts.length) return err(400, 'The token works but can read no account. Add Account Settings Read for the account.');
    } catch (e) {
      return err(400, 'The token was refused. Check that it is active and has the read permissions listed.');
    }
    const cookie = await createSession(env, email, { kind: 'token', accessToken: token });
    return json({ ok: true }, 200, { 'set-cookie': cookie });
  }

  // ----- API -----
  if (path.startsWith('/api/')) {
    const session = await getSession(env, request, email);
    if (path === '/api/session') return json({ email, connected: !!session, kind: session && session.creds.kind });
    if (path === '/api/logout' && request.method === 'POST') {
      if (!sameOrigin(request, env)) return err(403, 'Cross-site request refused');
      if (session) {
        if (session.creds.kind === 'oauth' && session.creds.refreshToken) ctx.waitUntil(revoke({ clientId: session.creds.clientId, token: session.creds.refreshToken }));
        await deleteSession(env, session.id);
      }
      return json({ ok: true }, 200, { 'set-cookie': clearCookie() });
    }
    if (path === '/api/reports' && request.method === 'GET') {
      const list = await env.REPORTS.list({ prefix: `u/${owner}/`, include: ['customMetadata'], limit: 1000 });
      const reports = list.objects.filter((o) => o.key.endsWith('/report.html')).map((o) => ({ ...o.customMetadata, uploaded: o.uploaded }))
        .sort((a, b) => String(b.collectedAt).localeCompare(String(a.collectedAt)));
      return json({ reports });
    }
    const del = path.match(/^\/api\/reports\/([A-Za-z0-9_-]{24})$/);
    if (del && request.method === 'DELETE') {
      if (![env.PUBLIC_URL, url.origin].includes(request.headers.get('origin'))) return err(403, 'Cross-site request refused');
      await env.REPORTS.delete(['report.html', 'report.md', 'report.json', 'collection.json'].map((f) => `u/${owner}/${del[1]}/${f}`));
      return json({ ok: true });
    }
    const st = path.match(/^\/api\/runs\/([A-Za-z0-9_-]{24})$/);
    if (st && request.method === 'GET') {
      const s = await env.RUNS.get(env.RUNS.idFromName(st[1])).status(owner);
      if (!s) return err(404, 'No such run.');
      const { owner: _o, ...pub } = s;
      return json(pub);
    }
    if (!session) return err(401, 'Connect an account first.');
    if (path === '/api/accounts') {
      const accounts = await (await mcpFor(env, session)).execute(LIST_ACCOUNTS);
      return json({ accounts });
    }
    if (path === '/api/zones') {
      const a = url.searchParams.get('account') || '';
      if (!ACCOUNT.test(a)) return err(400, 'Bad account ID.');
      const zones = await (await mcpFor(env, session)).execute(listZones(a), a);
      return json({ zones });
    }
    if (path === '/api/runs' && request.method === 'POST') {
      if (!sameOrigin(request, env)) return err(403, 'Cross-site request refused');
      const b = await request.json().catch(() => ({}));
      if (!ACCOUNT.test(b.accountId || '')) return err(400, 'Bad account ID.');
      const zones = Array.isArray(b.zones) ? b.zones.filter((z) => typeof z === 'string' && ZONE.test(z)).slice(0, 50) : [];
      let evidence = null;
      try {
        const e = readEvidence({ originTests: String(b.originTests || ''), ipsecProofs: String(b.ipsecProofs || ''), originTestsComplete: b.originTestsComplete === true });
        if (e.originTests.length || e.ipsecProofs.length || e.originTestsComplete) evidence = e;
        if (String(b.originTests || '').trim() && !e.originTests.length) return err(400, 'The origin test output has no RESULT line. Paste the full output of scripts/origin-test.sh.');
        if (String(b.ipsecProofs || '').trim() && !e.ipsecProofs.length) return err(400, 'Start each IPsec status with a line tunnel=<name of the tunnel>.');
      } catch (e) { return err(400, e.message); }
      const id = randomString(18);
      let previousRunId = typeof b.previousRunId === 'string' && ID.test(b.previousRunId) ? b.previousRunId : null;
      if (!previousRunId) {
        const list = await env.REPORTS.list({ prefix: `u/${owner}/`, include: ['customMetadata'], limit: 1000 });
        const match = list.objects
          .filter((o) => o.key.endsWith('/report.html') && o.customMetadata && o.customMetadata.accountId === b.accountId)
          .map((o) => o.customMetadata)
          .sort((x, y) => String(y.collectedAt || '').localeCompare(String(x.collectedAt || '')))[0];
        if (match && match.id && ID.test(match.id)) previousRunId = match.id;
      }
      const job = {
        id, owner, email, token: await bearer(env, session), route: session.creds.kind === 'oauth' ? 'oauth' : 'token',
        accountId: b.accountId, zones, hours: 24, lang: b.lang === 'de' ? 'de' : 'en',
        customer: String(b.customer || '').slice(0, 80) || undefined, preparedBy: String(b.preparedBy || '').slice(0, 80) || undefined,
        previousRunId, evidence,
      };
      await env.RUNS.get(env.RUNS.idFromName(id)).start(job);
      return json({ id }, 202);
    }
    return err(404, 'Not found.');
  }

  // ----- Reports -----
  const r = path.match(/^\/r\/([A-Za-z0-9_-]{24})(?:\/(report\.json|report\.md|collection\.json))?\/?$/);
  if (r && request.method === 'GET') {
    const file = r[2] || 'report.html';
    let obj = await env.REPORTS.get(`u/${owner}/${r[1]}/${file}`);
    // Reports saved before the Markdown export existed have no report.md; build it from report.json.
    if (!obj && file === 'report.md') {
      const rj = await env.REPORTS.get(`u/${owner}/${r[1]}/report.json`);
      if (rj) {
        const md = renderMarkdown(JSON.parse(await rj.text()), { checksMd });
        obj = { body: md, httpMetadata: { contentType: 'text/plain; charset=utf-8' } };
      }
    }
    // Reports stored by an older renderer get the current page (Export button, slides) from their report.json.
    if (obj && file === 'report.html' && obj.customMetadata.renderVersion !== RENDER_VERSION) {
      const rj = await env.REPORTS.get(`u/${owner}/${r[1]}/report.json`);
      if (rj) {
        const repObj = JSON.parse(await rj.text());
        const page = renderHtml(repObj, { css: reportCss, checksMd, links: { json: `/r/${r[1]}/report.json`, retest: `/?retest=${repObj.meta && repObj.meta.accountId || ''}&prev=${r[1]}` } });
        const meta = { ...(obj.customMetadata || {}), renderVersion: RENDER_VERSION };
        await env.REPORTS.put(`u/${owner}/${r[1]}/report.html`, page, { httpMetadata: { contentType: 'text/html; charset=utf-8' }, customMetadata: meta });
        obj = { body: page, httpMetadata: { contentType: 'text/html; charset=utf-8' } };
      }
    }
    if (!obj) return html(messagePage('Report not found', 'This report does not exist, was deleted, or belongs to someone else. Reports are kept for 30 days.'), 404);
    const headers = { ...SEC, 'content-type': obj.httpMetadata && obj.httpMetadata.contentType || 'application/octet-stream' };
    if (file === 'report.html') headers['content-security-policy'] = CSP_REPORT;
    else headers['content-disposition'] = `attachment; filename="pq-readiness-${r[1].slice(0, 8)}-${file}"`;
    return new Response(obj.body, { headers });
  }
  if (path === '/r' || path === '/r/') return redirect('/#reports');
  return html(messagePage('Not found', 'This page does not exist.'), 404);
}

// Age counts from the assessment, because a report rendered again gets a new upload date.
async function deleteOldReports(env) {
  const cutoff = Date.now() - REPORT_DAYS * 24 * 60 * 60 * 1000;
  let cursor;
  do {
    const list = await env.REPORTS.list({ prefix: 'u/', include: ['customMetadata'], cursor });
    const old = list.objects.filter((o) => (Date.parse(o.customMetadata && o.customMetadata.collectedAt) || o.uploaded.getTime()) < cutoff).map((o) => o.key);
    if (old.length) await env.REPORTS.delete(old);
    cursor = list.truncated ? list.cursor : undefined;
  } while (cursor);
}

export default {
  async scheduled(event, env) {
    await deleteOldReports(env);
  },
  async fetch(request, env, ctx) {
    try {
      return await handle(request, env, ctx);
    } catch (e) {
      console.error(e && e.stack || e);
      const msg = String(e && e.message || e).slice(0, 300);
      return new URL(request.url).pathname.startsWith('/api/') ? err(500, msg) : html(messagePage('Something went wrong', msg), 500);
    }
  },
};
