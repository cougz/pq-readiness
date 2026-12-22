// The start page: connect an account, pick the scope, follow the run, list earlier reports.
// One HTML page with inline CSS and JS in the Kumo look of the report.
import { CLOUD, loadingMark } from '../../scripts/lib/brand.mjs';
import { READ_SCOPES } from '../../scripts/lib/oauth.mjs';

const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

const TOKEN_PERMS = [
  ['Account', 'Account Settings Read, Account Analytics Read, Account: SSL and Certificates Read, Cloudflare Tunnel Read, Zero Trust Read, Magic WAN Read, Account Security Center Insights Read, Workers Metadata Read-Only'],
  ['Zone', 'Zone Read, Zone Settings Read, SSL and Certificates Read, DNS Read, Analytics Read, Config Settings Read, Origin Read, Transform Rules Read, Zone WAF Read, Load Balancers Read, Workers Routes Read'],
  ['User', 'User Details Read, for the Radar post-quantum test'],
];

const CSS = `
:root{--orange:#FF5E1F;--orange-hi:#FF7038;--orange-text:#B33806;--bg:#fff;--gutter:#FAFAFA;--border:#EFEFEF;--border-strong:#E3E3E3;--dash:#DCDCDC;--text:#292929;--text-default:#5C5C5C;--muted:#8F8F8F;--rec:#F7F7F7;--ok:#16A34A;--ok-bg:#EAF7EF;--err:#DC2626;--err-bg:#FDECEC;--warn:#C2610C;--warn-bg:#FFF3E6;
--sans:Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;--display:"Inter Display",Inter,system-ui,sans-serif;--mono:"Paper Mono","DM Mono","JetBrains Mono",ui-monospace,Menlo,Consolas,monospace;
--dots:radial-gradient(circle,rgb(255 255 255/.2) 1px,transparent 1.3px) 0 0/9px 9px;--pill:0 4px 8px -2px rgb(0 0 0/3%),0 1px 1px -.5px rgb(0 0 0/3%),0 0 0 1px rgb(0 0 0/7%);--ease:cubic-bezier(.16,1,.3,1)}
*{box-sizing:border-box}
body{margin:0;color:var(--text);font:400 15px/1.6 var(--sans);-webkit-font-smoothing:antialiased;background:var(--gutter) radial-gradient(rgb(0 0 0/.09) 1px,transparent 1.3px) 0 0/14px 14px}
a{color:var(--orange-text);text-underline-offset:4px;text-decoration-style:dotted}
button,input,select,textarea{font:inherit;color:inherit}
.page{max-width:1080px;margin:0 auto;min-height:100vh;background:var(--bg);border-left:1px dashed var(--dash);border-right:1px dashed var(--dash)}
.top{display:flex;align-items:center;gap:14px;height:56px;padding:0 24px;border-bottom:1px solid var(--border)}
.cf-cloud{width:57px;height:26px}.cf-cloud .a{fill:#FF5F08}.cf-cloud .b{fill:#FF9910}
.brand{display:flex;align-items:center;gap:14px;font:400 15px/1 var(--display)}.brand i{width:1px;height:20px;background:var(--border-strong)}
.who{margin-left:auto;display:flex;align-items:center;gap:12px;font:400 12px/1 var(--mono);color:var(--muted)}
.hero{position:relative;overflow:hidden;background:var(--dots),var(--orange);color:#fff;padding:48px 48px 52px;display:grid;grid-template-columns:1.2fr .8fr;gap:40px;align-items:center}
.eyebrow{display:inline-flex;align-items:center;gap:9px;font:500 12px/1 var(--mono);letter-spacing:.14em;text-transform:uppercase}
.eyebrow::before{content:"";width:7px;height:7px;border:1.5px solid currentColor;transform:rotate(45deg)}
h1{margin:18px 0 0;font:400 clamp(38px,5vw,60px)/1 var(--display);letter-spacing:-.045em}
.hero p{margin:16px 0 0;font-size:17px;line-height:1.5;max-width:50ch;opacity:.92}
.hero .lm{width:100%;height:auto;color:#fff;overflow:visible}
.lm-guides{stroke-width:.3px;stroke-dasharray:.65 .9}.lm-flare{stroke-width:.32px;stroke-linecap:round}.lm-ring{stroke-width:.3px;stroke-dasharray:1 1.5;stroke-linecap:round;animation:d 6.4s linear infinite}
@keyframes d{to{stroke-dashoffset:-100}}
.sec{position:relative;padding:40px 48px;border-bottom:1px solid var(--border)}
.sh{display:flex;align-items:baseline;gap:14px;margin-bottom:22px}
.sn{font:400 11.5px/1 var(--mono);color:var(--orange-text);padding:5px 7px;border:1px solid currentColor}
h2{margin:0;font:400 clamp(24px,2.6vw,32px)/1.1 var(--display);letter-spacing:-.035em}
.sub{margin:6px 0 0;color:var(--text-default);max-width:70ch}
.cards{display:grid;grid-template-columns:1fr 1fr;border:1px solid var(--border)}
.card{padding:26px 26px 24px}.card+.card{border-left:1px solid var(--border)}
.cap-k{display:block;font:400 11.5px/1.3 var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--muted)}
.card h3{margin:10px 0 6px;font:400 22px/1.2 var(--display);letter-spacing:-.02em}
.card p{margin:0 0 16px;color:var(--text-default);font-size:14px}
.btn{display:inline-flex;align-items:center;gap:8px;height:42px;padding:0 20px;border:0;border-radius:999px;background:var(--orange);color:#fff;font:500 14px/1 var(--sans);text-decoration:none;cursor:pointer;box-shadow:inset 0 -1px 3px rgb(254 189 129/.25),0 6px 14px -4px rgb(235 87 41/.4)}
.btn:hover{background:var(--orange-hi)}.btn:disabled{opacity:.5;cursor:default}
.btn.ghost{background:#fff;color:var(--text);box-shadow:var(--pill)}.btn.ghost:hover{background:var(--rec)}
.btn.small{height:32px;padding:0 14px;font-size:13px}
.in{width:100%;height:42px;padding:0 12px;border:1px solid var(--border-strong);border-radius:8px;background:#fff}
textarea.in{height:130px;padding:10px 12px;font:400 12px/1.5 var(--mono);resize:vertical}
.in:focus{outline:2px solid var(--orange);outline-offset:1px}
label.f{display:grid;gap:6px;font-size:13px;color:var(--text-default)}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
details{margin-top:14px;font-size:13px;color:var(--text-default)}details summary{cursor:pointer}
details ul{margin:8px 0 0;padding-left:18px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px 20px}
.zones{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:8px;margin-top:8px;max-height:320px;overflow:auto}
.z{display:flex;align-items:center;gap:10px;padding:10px 12px;border:1px solid var(--border-strong);background:#fff;font-size:14px;cursor:pointer}
.z small{margin-left:auto;font:400 11px/1 var(--mono);color:var(--muted);text-transform:uppercase}
.z input{accent-color:var(--orange)}
.seg{display:flex;gap:6px}.seg button{height:32px;padding:0 14px;border:0;border-radius:999px;background:#fff;box-shadow:var(--pill);cursor:pointer;font-size:13px}
.seg button[aria-pressed=true]{background:var(--text);color:#fff}
.steps{list-style:none;margin:0;padding:0;border:1px solid var(--border)}
.steps li{display:flex;align-items:center;gap:14px;padding:16px 18px;border-top:1px solid var(--border);color:var(--muted)}
.steps li:first-child{border-top:0}
.steps li b{font:400 11.5px/1 var(--mono);width:22px}
.steps li[data-s=current]{color:var(--text);background:var(--rec)}
.steps li[data-s=current]::after{content:"";margin-left:auto;width:14px;height:14px;border-radius:50%;border:2px solid var(--orange);border-right-color:transparent;animation:spin .8s linear infinite}
.steps li[data-s=done]{color:var(--text)}.steps li[data-s=done]::after{content:"✓";margin-left:auto;color:var(--ok);font-weight:600}
@keyframes spin{to{transform:rotate(360deg)}}
.note{padding:12px 14px;border-left:3px solid var(--c,var(--orange));background:var(--cb,var(--warn-bg));font-size:14px;margin-top:14px}
.note.err{--c:var(--err);--cb:var(--err-bg)}.note.ok{--c:var(--ok);--cb:var(--ok-bg)}
.quote{margin:0;padding:22px 26px;border-left:3px solid var(--orange);background:var(--rec);font:400 21px/1.45 var(--display);letter-spacing:-.01em;max-width:78ch}
.quote footer{margin-top:12px;font:400 12px/1.4 var(--mono);letter-spacing:0;color:var(--muted)}
.quote footer a{color:var(--muted)}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--border)}
th{font:500 11.5px/1.3 var(--mono);letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}
.score{font:400 20px/1 var(--display)}
.foot{padding:26px 48px;font-size:12.5px;color:var(--muted)}
[hidden]{display:none!important}
@media (max-width:820px){.hero{grid-template-columns:1fr;padding:32px 24px}.hero .lm{display:none}.sec{padding:30px 22px}.cards,.grid2{grid-template-columns:1fr}.card+.card{border-left:0;border-top:1px solid var(--border)}}
`;

export function appPage({ email, error }) {
  const perms = TOKEN_PERMS.map(([k, v]) => `<li><b>${k}</b> ${esc(v)}</li>`).join('');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Post-quantum readiness check</title><meta name="robots" content="noindex"><style>${CSS}</style></head>
<body><div class="page">
<header class="top"><span class="brand">${CLOUD}<i></i>PQ readiness</span><span class="who"><span>${esc(email)}</span><a href="#reports">My reports</a><button type="button" class="lnk" id="signout">Sign out</button></span></header>
<section class="hero"><div><span class="eyebrow">Read-only assessment</span><h1>How ready is your account for post-quantum encryption?</h1>
<p>Connect a Cloudflare account. The check reads your settings, certificates and traffic, changes nothing, and shows what already works and what to do next.</p></div>${loadingMark('ap')}</section>
${error ? `<div class="sec"><div class="note err">${esc(error)}</div></div>` : ''}
<section class="sec" id="why"><div class="sh"><span class="sn">01</span><div><h2>Why should I care?</h2></div></div>
  <blockquote class="quote">"Someone can record encrypted traffic today and store it until they find a way to break it, so traffic that has to stay private for years needs post-quantum encryption now."
    <footer><a href="https://blog.cloudflare.com/project-quantum-leap/" target="_blank" rel="noopener">Cloudflare, Project Quantum Leap, 3 Dec 2026</a></footer></blockquote>
</section>
<section class="sec" id="connect"><div class="sh"><span class="sn">02</span><div><h2>Connect an account</h2><p class="sub">Both ways give the same result. The check only asks for read access.</p></div></div>
  <div id="connected" class="note ok" hidden></div>
  <div class="cards" id="connectCards">
    <div class="card"><span class="cap-k">Recommended</span><h3>Sign in with Cloudflare</h3><p>You approve read-only scopes on the Cloudflare consent page. You can untick any of them, and the matching checks then show as Unverified.</p>
      <a class="btn" href="/auth/cloudflare/start">Sign in with Cloudflare</a>
      <details><summary>Scopes this asks for</summary><p style="margin-top:8px">${READ_SCOPES.map((s) => `<code>${esc(s)}</code>`).join(' ')}</p></details></div>
    <div class="card"><span class="cap-k">Alternative</span><h3>Paste a read-only API token</h3><p>Create a token under My Profile, API Tokens, with the read permissions below for the account and its zones.</p>
      <form id="tokenForm" class="row"><input class="in" id="token" type="password" autocomplete="off" placeholder="API token" style="flex:1;min-width:200px" required><button class="btn">Connect</button></form>
      <details><summary>Permissions to grant (all Read)</summary><ul>${perms}</ul><p style="margin-top:8px"><a href="https://dash.cloudflare.com/profile/api-tokens" target="_blank" rel="noopener">Create a token in the dashboard</a></p></details></div>
  </div>
</section>
<section class="sec" id="scope" hidden><div class="sh"><span class="sn">03</span><div><h2>Choose what to check</h2><p class="sub">Up to 50 zones per run. Each zone takes a few seconds.</p></div></div>
  <div id="prevBanner" class="note" hidden style="margin:0 0 18px"></div>
  <div class="grid2">
    <label class="f">Account<select class="in" id="account"></select></label>
    <label class="f">Customer name on the report<input class="in" id="customer" maxlength="80"></label>
    <label class="f">Prepared by<input class="in" id="preparedBy" maxlength="80"></label>
    <div class="f"><span class="cap-k" style="margin-bottom:4px">Report language</span><div class="seg" id="lang"><button type="button" data-v="en" aria-pressed="true">English</button><button type="button" data-v="de" aria-pressed="false">Deutsch</button></div></div>
  </div>
  <div style="margin-top:20px"><div class="row"><span class="cap-k">Zones</span><button type="button" class="btn ghost small" id="all">Select all</button><button type="button" class="btn ghost small" id="none">Clear</button></div><div class="zones" id="zones"></div></div>
  <details id="evidence"><summary>Add test results (optional)</summary>
    <p>The check can't reach your origin servers or branch devices. Without test results, those parts show as Unverified.</p>
    <div class="grid2">
      <div><label class="f">Origin tests<textarea class="in" id="originTests" spellcheck="false" placeholder="Origin PQ test  target=203.0.113.10:443  sni=www.example.com ..."></textarea></label>
        <p>Run <a href="https://github.com/cougz/pq-readiness/blob/main/scripts/origin-test.sh" target="_blank" rel="noopener"><code>scripts/origin-test.sh</code></a> with the content of the DNS record and the hostname. Paste one or more full outputs.</p>
        <label class="row" style="flex-wrap:nowrap"><input type="checkbox" id="originTestsComplete"><span>I listed every target that Workers, load balancers, Spectrum and Origin Rules reach, and these tests cover all of them. This counts only if every test has a result.</span></label></div>
      <div><label class="f">IPsec status<textarea class="in" id="ipsecProofs" spellcheck="false" placeholder="tunnel=branch-1"></textarea></label>
        <p>For each tunnel, write <code>tunnel=&lt;name&gt;</code> and paste the status of that one established IKE tunnel from the device below it. Remove keys and passwords first.</p></div>
    </div></details>
  <div class="row" style="margin-top:22px"><button class="btn" id="run">Run the assessment</button><button class="btn ghost" id="disconnect" type="button">Disconnect account</button></div>
</section>
<section class="sec" id="progress" hidden><div class="sh"><span class="sn">04</span><div><h2>Running the assessment</h2><p class="sub" id="progSub">This usually takes one to three minutes. You can leave the page. The report appears under My reports.</p></div></div>
  <ol class="steps"><li data-k="collect"><b>01</b><span id="collectLabel">Read settings, certificates and traffic</span></li><li data-k="evaluate"><b>02</b>Score every area with the rules</li><li data-k="narrate"><b>03</b>Write the summary</li><li data-k="render"><b>04</b>Build the report</li></ol>
  <div id="progMsg"></div>
</section>
<section class="sec" id="reports"><div class="sh"><span class="sn">05</span><div><h2>My reports</h2><p class="sub">Only you can see these. They are deleted after 30 days.</p></div></div><div id="reportList"><p class="sub">Loading…</p></div></section>
<footer class="foot">The assessment only reads settings and uses public sources. It is not a certification, and product dates are Cloudflare's current targets. The report lists what it does not cover, including Snippets, Cloud Connector, DNS-only hostnames and untested origin paths.</footer>
</div>
<script>
const $=s=>document.querySelector(s);
const api=async(p,o={})=>{const r=await fetch(p,{...o,headers:{'content-type':'application/json',...(o.headers||{})}});const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error||('HTTP '+r.status));return j};
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
let accounts=[],reportsCache=[],lang='en',retestAcc=new URLSearchParams(location.search).get('retest')||'',retestPrev=new URLSearchParams(location.search).get('prev')||'';
function setLang(v){lang=v==='de'?'de':'en';document.querySelectorAll('#lang button').forEach(x=>x.setAttribute('aria-pressed',x.dataset.v===lang))}
function showPrevBanner(id){const prev=reportsCache.find(r=>r.accountId===id);const b=$('#prevBanner');if(!prev){b.hidden=true;return}
 b.hidden=false;b.innerHTML='Last tested <b>'+esc((prev.collectedAt||'').slice(0,10))+'</b>: <b>'+esc(prev.score)+' / 100</b> ('+esc(prev.label)+'). This run compares against it and updates the summary.';
 if(prev.lang)setLang(prev.lang);if(prev.customer&&!$('#customer').dataset.edited)$('#customer').value=prev.customer}
async function loadSession(){const s=await api('/api/session');if(!s.connected){$('#connectCards').hidden=false;$('#connected').hidden=true;$('#scope').hidden=true;return}
 $('#connectCards').hidden=true;$('#connected').hidden=false;$('#connected').textContent=(s.kind==='oauth'?'Signed in with Cloudflare':'Connected with an API token')+'. The connection ends after one hour.';
 $('#scope').hidden=false;accounts=(await api('/api/accounts')).accounts;try{reportsCache=(await api('/api/reports')).reports}catch{}
 $('#account').innerHTML=accounts.map(a=>'<option value="'+a.id+'">'+esc(a.name)+'</option>').join('');
 if(retestAcc&&accounts.some(a=>a.id===retestAcc))$('#account').value=retestAcc;
 if(!$('#preparedBy').value)$('#preparedBy').value=${JSON.stringify(email)};await loadZones()}
async function loadZones(){const id=$('#account').value;const a=accounts.find(x=>x.id===id);$('#customer').value=a?a.name:'';showPrevBanner(id);$('#zones').innerHTML='<p class="sub">Loading zones…</p>';
 const z=(await api('/api/zones?account='+id)).zones;$('#zones').innerHTML=z.length?z.map((x,i)=>'<label class="z"><input type="checkbox" value="'+esc(x.name)+'"'+(i<50?' checked':'')+'>'+esc(x.name)+'<small>'+esc(x.plan)+'</small></label>').join(''):'<p class="sub">This account has no zones. The account checks still run.</p>'}
$('#account').addEventListener('change',()=>loadZones().catch(e=>alert(e.message)));
$('#customer').addEventListener('input',()=>{$('#customer').dataset.edited='1'});
$('#all').onclick=()=>document.querySelectorAll('#zones input').forEach((c,i)=>c.checked=i<50);$('#none').onclick=()=>document.querySelectorAll('#zones input').forEach(c=>c.checked=false);
document.querySelectorAll('#lang button').forEach(b=>b.onclick=()=>setLang(b.dataset.v));
$('#tokenForm').addEventListener('submit',async e=>{e.preventDefault();const b=e.submitter;b.disabled=true;try{await api('/auth/token',{method:'POST',body:JSON.stringify({token:$('#token').value.trim()})});$('#token').value='';await loadSession()}catch(err){alert(err.message)}b.disabled=false});
// Ends only the session of this tool. The Cloudflare Access session also covers other apps, so it stays.
$('#disconnect').onclick=$('#signout').onclick=async()=>{await api('/api/logout',{method:'POST',body:'{}'});location.href='/'};
$('#run').onclick=async()=>{const zones=[...document.querySelectorAll('#zones input:checked')].map(c=>c.value);if(zones.length>50){alert('Pick at most 50 zones.');return}
 $('#run').disabled=true;const prev=reportsCache.find(r=>r.accountId===$('#account').value);try{const r=await api('/api/runs',{method:'POST',body:JSON.stringify({accountId:$('#account').value,zones,lang,customer:$('#customer').value,preparedBy:$('#preparedBy').value,originTests:$('#originTests').value,ipsecProofs:$('#ipsecProofs').value,originTestsComplete:$('#originTestsComplete').checked,previousRunId:(retestPrev||(prev&&prev.id)||undefined)})});follow(r.id)}catch(e){alert(e.message);$('#run').disabled=false}};
const ORDER=['collect','evaluate','narrate','render','done'];
async function follow(id){$('#progress').hidden=false;$('#progress').scrollIntoView({behavior:'smooth'});history.replaceState(null,'','/?run='+id);
 for(;;){let s;try{s=await api('/api/runs/'+id)}catch(e){$('#progMsg').innerHTML='<div class="note err">'+esc(e.message)+'</div>';return}
  const k=ORDER.indexOf(s.step);document.querySelectorAll('.steps li').forEach(li=>{const i=ORDER.indexOf(li.dataset.k);li.dataset.s=s.state==='failed'?(i<k?'done':''):i<k||s.state==='done'?'done':i===k?'current':''});
  if(s.zonesTotal)$('#collectLabel').textContent='Read settings, certificates and traffic, '+s.zonesDone+' of '+s.zonesTotal+' zones';
  if(s.state==='done'){$('#progMsg').innerHTML='<div class="note ok">The report is ready. Score '+esc(s.score)+' of 100, '+esc(s.label)+', with evidence for '+esc(s.verifiedCount)+' of '+esc(s.scoredCount)+' areas. <a href="/r/'+id+'">Open the report</a></div>';$('#run').disabled=false;loadReports();return}
  if(s.state==='failed'){$('#progMsg').innerHTML='<div class="note err">'+esc(s.error)+'</div>';$('#run').disabled=false;return}
  await new Promise(r=>setTimeout(r,2500))}}
async function loadReports(){try{const r=(await api('/api/reports')).reports;reportsCache=r;$('#reportList').innerHTML=r.length?'<table><thead><tr><th>Date</th><th>Customer</th><th>Zones</th><th>Score</th><th></th></tr></thead><tbody>'+r.map(x=>{const d=x.scoreDelta!==undefined&&x.scoreDelta!==''?Number(x.scoreDelta):null;const dStr=d===null?'':(d>0?' (+'+d+')':d<0?' ('+d+')':' (0)');const rn=Number(x.runNumber||1)>1?' · Run #'+x.runNumber:'';return '<tr><td>'+esc((x.collectedAt||'').slice(0,10))+esc(rn)+'</td><td>'+esc(x.customer)+'</td><td>'+esc(x.zoneCount)+'</td><td><span class="score">'+esc(x.score)+'</span> '+esc(x.label)+esc(dStr)+(x.evidence?'<br><small>Evidence '+esc(x.evidence)+' areas</small>':'')+'</td><td class="row"><a class="btn ghost small" href="/r/'+x.id+'">Open</a><button class="btn ghost small" data-del="'+x.id+'">Delete</button></td></tr>'}).join('')+'</tbody></table>':'<p class="sub">No reports yet.</p>';
 document.querySelectorAll('[data-del]').forEach(b=>b.onclick=async()=>{if(!confirm('Delete this report?'))return;await api('/api/reports/'+b.dataset.del,{method:'DELETE'});loadReports()})}catch(e){$('#reportList').innerHTML='<div class="note err">'+esc(e.message)+'</div>'}}
loadSession().catch(e=>{$('#connected').hidden=false;$('#connected').className='note err';$('#connected').textContent=e.message});loadReports();
const run=new URLSearchParams(location.search).get('run');if(run)follow(run);
</script></body></html>`;
}

export function messagePage(title, text) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>${CSS}</style></head>
<body><div class="page"><header class="top"><span class="brand">${CLOUD}<i></i>PQ readiness</span></header><section class="sec"><h2>${esc(title)}</h2><p class="sub">${esc(text)}</p><p style="margin-top:20px"><a class="btn" href="/">Back to the start</a></p></section></div></body></html>`;
}

const SETUP = {
  access: ['Sign in through Cloudflare Access', 'This site only answers requests that Cloudflare Access has authenticated.',
    'If you run this Worker, turn on Access for it:',
    ['In the Cloudflare dashboard, open Workers &amp; Pages and select this Worker.', 'Open the Access tab and select <b>Protect this Worker behind Access</b>.', 'Choose <b>All traffic</b>, pick who may sign in, and select <b>Apply Access</b>.', 'Reload this page.']],
  key: ['One setting is missing', 'The secret SESSION_KEY is not set or is not 32 bytes in base64. It encrypts the Cloudflare sign-ins of your visitors.',
    'To set it:',
    ['Generate a value with <code>openssl rand -base64 32</code>.', 'In the Cloudflare dashboard, open this Worker, then Settings, Variables and Secrets.', 'Add SESSION_KEY with the type Secret and deploy.', 'Reload this page.']],
};
export function setupPage(kind) {
  const [title, text, lead, steps] = SETUP[kind];
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title><style>${CSS}</style></head>
<body><div class="page"><header class="top"><span class="brand">${CLOUD}<i></i>PQ readiness</span></header><section class="sec"><h2>${title}</h2><p class="sub">${text}</p><p class="sub" style="margin-top:20px">${lead}</p><ol class="sub">${steps.map((s) => `<li>${s}</li>`).join('')}</ol><p style="margin-top:20px"><a class="btn" href="/">Reload</a></p></section></div></body></html>`;
}
