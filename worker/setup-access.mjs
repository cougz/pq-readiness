// Creates or updates the Cloudflare Access app in front of your Worker hostname and writes its
// team domain and AUD into wrangler.jsonc. Idempotent. Uses the Cloudflare CLI (`cf auth login`), whose
// OAuth login carries the Access scopes that the wrangler login lacks. No API token needed.
// Login methods: `cloudflare` is the Cloudflare login (dashboard account) identity provider, `onetimepin` the email PIN.
//   node setup-access.mjs [--domains cloudflare.com,partner.com] [--emails a@b.com] [--idps cloudflare,onetimepin]
import fs from 'fs';
import { execFileSync } from 'child_process';
import path from 'path';
import { fileURLToPath } from 'url';

const ACCOUNT = opt('account', process.env.CLOUDFLARE_ACCOUNT_ID || '');
if (!ACCOUNT) { console.error('--account <32-hex-id> or CLOUDFLARE_ACCOUNT_ID is required'); process.exit(1); }
const HOST = opt('host', '');
if (!HOST) { console.error('--host <hostname> is required'); process.exit(1); }
const APP_NAME = 'PQ readiness check';
const HERE = path.dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf('--' + n); return i >= 0 ? argv[i + 1] : d; };
const domains = opt('domains', '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
const idpTypes = opt('idps', 'cloudflare').split(',').map((s) => s.trim()).filter(Boolean);
const emails = opt('emails', '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);

// Maps the REST calls this script needs onto `cf` commands; --body sends the raw JSON.
const CMD = {
  'GET /access/organizations': ['zero-trust', 'organization', 'get'],
  'GET /access/identity_providers': ['zero-trust', 'identity-providers', 'list'],
  'POST /access/identity_providers': ['zero-trust', 'identity-providers', 'create'],
  'GET /access/apps?per_page=100': ['zero-trust', 'access', 'applications', 'list'],
  'POST /access/apps': ['zero-trust', 'access', 'applications', 'create'],
};
async function cf(method, p, body) {
  let args = CMD[`${method} ${p}`];
  const put = method === 'PUT' && p.match(/^\/access\/apps\/([\w-]+)$/);
  if (put) args = ['zero-trust', 'access', 'applications', 'update', put[1]];
  if (!args) throw new Error('No cf command for ' + method + ' ' + p);
  if (body) args = [...args, '--body', JSON.stringify(body)];
  const out = execFileSync('cf', args, { encoding: 'utf8', env: { ...process.env, CLOUDFLARE_ACCOUNT_ID: ACCOUNT } });
  return JSON.parse(out.replace(/^result_info:.*\n/, ''));
}

let org;
try { org = await cf('GET', '/access/organizations'); } catch (e) {
  console.error('No Zero Trust organization readable on account Tim. ' + e.message);
  console.error('Open Zero Trust in the dashboard for account Tim once to pick a team name, then run this again.');
  process.exit(2);
}
const teamDomain = 'https://' + org.auth_domain;
console.log('TEAM   ' + teamDomain);

const idps = await cf('GET', '/access/identity_providers');
const allowed = [];
for (const type of idpTypes) {
  let idp = idps.find((i) => i.type === type);
  if (!idp && type === 'onetimepin') { idp = await cf('POST', '/access/identity_providers', { name: 'One-time PIN', type, config: {} }); console.log('IDP    created One-time PIN'); }
  if (!idp) { console.error(`No identity provider of type ${type} on the account. Add it under Zero Trust, Settings, Authentication first.`); process.exit(3); }
  console.log(`IDP    ${type} ${idp.id}`);
  allowed.push(idp.id);
}

const include = [...domains.map((d) => ({ email_domain: { domain: d } })), ...emails.map((e) => ({ email: { email: e } }))];
const policy = { name: 'Allowed users', decision: 'allow', include, session_duration: '24h' };
const appBody = {
  name: APP_NAME, type: 'self_hosted', domain: HOST, destinations: [{ type: 'public', uri: HOST }],
  session_duration: '24h', allowed_idps: allowed, auto_redirect_to_identity: allowed.length === 1,
  app_launcher_visible: false, http_only_cookie_attribute: true, same_site_cookie_attribute: 'lax',
  policies: [policy],
};
const apps = await cf('GET', '/access/apps?per_page=100');
let app = apps.find((a) => a.domain === HOST || (a.destinations || []).some((d) => d.uri === HOST));
if (app) { app = await cf('PUT', `/access/apps/${app.id}`, appBody); console.log('APP    updated ' + app.id); }
else { app = await cf('POST', '/access/apps', appBody); console.log('APP    created ' + app.id); }
console.log('AUD    ' + app.aud);
console.log('ALLOW  ' + [...domains.map((d) => '@' + d), ...emails].join(', '));

const wf = path.join(HERE, 'wrangler.jsonc');
let w = fs.readFileSync(wf, 'utf8');
w = w.replace(/"ACCESS_TEAM_DOMAIN": "[^"]*"/, `"ACCESS_TEAM_DOMAIN": "${teamDomain}"`).replace(/"ACCESS_AUD": "[^"]*"/, `"ACCESS_AUD": "${app.aud}"`);
fs.writeFileSync(wf, w);
console.log('WROTE  wrangler.jsonc vars; deploy next');
