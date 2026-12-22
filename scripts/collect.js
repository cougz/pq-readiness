// PQC readiness collector for the Cloudflare API MCP server (https://mcp.cloudflare.com/mcp).
// Paste the whole function as the `code` argument of the `execute` tool. Read-only: GET requests,
// plus POST /graphql for analytics queries. It never changes a setting.
// Before running, set ACCOUNT_ID. The MCP server caps each result at about 6,000 tokens, so the output is
// compact and zones run in batches: rerun with ZONE_OFFSET = batch.nextOffset and SKIP_ACCOUNT = true
// until batch.nextOffset is null. ZONE_LIMIT = 0 returns only the account block.
async () => {
  const ACCOUNT_ID = "__ACCOUNT_ID__";
  const ZONE_NAMES = [];        // optional filter, for example ["example.com"]. Empty means all zones.
  const ZONE_OFFSET = 0;        // batch start (0, 3, 6, ...)
  const ZONE_LIMIT = 3;         // zones per batch; lower it to 1 or 2 if the output shows --- TRUNCATED ---
  const HOURS = 24;             // analytics window (24 works on every plan)
  const RADAR_PER_ZONE = 8;     // hostnames per zone to test with the Radar PQ test, busiest first
  const SKIP_ACCOUNT = false;   // set true for batches after the first

  const stats = { ok: 0, denied: 0, notFound: 0, notOnPlan: 0, error: 0, deniedPaths: [], errorPaths: [], partial: [] };
  const short = (p) => p.replace(/[0-9a-f]{32}/g, "{id}");
  const call = async (method, path, query, body) => {
    try {
      const r = await cloudflare.request({ method, path, query, body });
      stats.ok++;
      return { ok: true, result: r.result, info: r.result_info, raw: r };
    } catch (e) {
      const msg = String((e && e.message) || e);
      const m = msg.match(/HTTP (\d{3})/);
      const status = m ? Number(m[1]) : 0;
      // 10000 and 9109 mean the access lacks a permission. 1404 and similar mean the product isn't in use.
      const code = Number((msg.match(/"code":\s*(\d+)/) || [])[1] || 0);
      const why = [10000, 9109].includes(code) ? "NO_PERMISSION" : code === 1404 || /no quota|not entitled|plan level/i.test(msg) ? "NOT_ENTITLED" : "";
      if (status === 401 || status === 403) { stats.denied++; if (stats.deniedPaths.length < 40) stats.deniedPaths.push(short(path)); }
      else if (status === 404) stats.notFound++;
      else if (status === 400) stats.notOnPlan++;
      else { stats.error++; if (stats.errorPaths.length < 20) stats.errorPaths.push(status + " " + short(path) + " " + msg.slice(0, 80)); }
      return { ok: false, status, why, error: msg.slice(0, 160) };
    }
  };
  const get = (path, query) => call("GET", path, query);
  const fail = (r) => (r.why && r.status !== 404 ? r.why : r.status === 403 || r.status === 401 ? "NO_PERMISSION_OR_NOT_ENTITLED" : r.status === 404 ? "NOT_FOUND" : r.status === 400 ? "NOT_AVAILABLE_ON_PLAN_OR_INVALID" : "ERROR " + r.status);
  const val = (r, f) => {
    if (!r.ok) return fail(r);
    try { return f(r.result); } catch (e) { stats.error++; stats.errorPaths.push("PARSE " + String(e).slice(0, 80)); return "PARSE_ERROR"; }
  };
  const countBy = (arr, keyFn) => arr.reduce((o, x) => { const k = keyFn(x); o[k] = (o[k] || 0) + 1; return o; }, {});
  const pageAll = async (path, query, max = 5) => {
    let out = [], page = 1;
    for (;;) {
      const r = await get(path, { ...query, page });
      if (!r.ok) {
        if (page === 1) return r;
        stats.partial.push(short(path) + " stopped at page " + page);
        return { ok: true, result: out, partial: true };
      }
      out = out.concat(r.result || []);
      const tp = r.info && r.info.total_pages;
      if (!tp || page >= tp) return { ok: true, result: out, total: r.info && r.info.total_count };
      if (page >= max) { stats.partial.push(short(path) + " capped at " + max + " pages of " + tp); return { ok: true, result: out, partial: true, total: r.info.total_count }; }
      page++;
    }
  };

  const SKIP_DNS = /^(_|.*\._domainkey\.|.*_acme-challenge)/;
  const PRIVATE_IP = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|127\.|169\.254\.|0\.|198\.51\.100\.|203\.0\.113\.|f[cd][0-9a-f]{2}:|fe80:|2001:db8:)/i;
  const ORIGINLESS = /^(100::|192\.0\.2\.\d+|::1)$/;
  const CF_PRODUCT = /(^|\.)(workers\.dev|pages\.dev|r2\.dev|r2\.cloudflarestorage\.com|cloudflare\.com|cloudflareaccess\.com)\.?$/i;
  const OTHER_ZONE = /(^|\.)cdn\.cloudflare\.net\.?$/i;
  const isPQ = (g) => /MLKEM/i.test(g);
  const isDraft = (g) => /Kyber/i.test(g);
  const DOMAINCONNECT = /^_domainconnect(\.|$)/i; // domain-connect CNAME for a provider, never a website
  const isClassical = (g) => !!g && !isPQ(g) && !isDraft(g) && !["UNK", "NONE", "(empty)"].includes(g);
  const KEEP = ["ssl", "min_tls_version", "tls_1_3", "ciphers", "always_use_https", "automatic_https_rewrites", "security_header", "0rtt", "http3", "ech", "tls_client_auth", "opportunistic_encryption", "origin_max_http_version"];
  const hsts = (v) => { const h = (v && v.strict_transport_security) || {}; return h.enabled ? "on max_age=" + h.max_age + (h.include_subdomains ? " includeSubDomains" : "") + (h.preload ? " preload" : "") : "off"; };
  // Key type and size from a certificate PEM. The signature field of the API describes the issuing CA instead.
  const keyOf = (pem) => {
    try {
      const b = Uint8Array.from(atob(String(pem).replace(/-----[^-]+-----|\s/g, "")), (c) => c.charCodeAt(0));
      const tlv = (o) => { let l = b[o + 1], h = 2; if (l & 0x80) { const n = l & 0x7f; l = 0; for (let i = 0; i < n; i++) l = l * 256 + b[o + 2 + i]; h += n; } return { tag: b[o], start: o + h, end: o + h + l }; };
      const kids = (n) => { const a = []; for (let o = n.start; o < n.end;) { const t = tlv(o); a.push(t); o = t.end; } return a; };
      const hex = (n) => Array.from(b.slice(n.start, n.end), (x) => x.toString(16).padStart(2, "0")).join("");
      const tbs = kids(kids(tlv(0))[0]);
      const spki = kids(tbs[tbs[0].tag === 0xa0 ? 6 : 5]);
      const alg = kids(spki[0]), oid = hex(alg[0]);
      if (oid === "2a864886f70d010101") {
        const mod = kids(tlv(spki[1].start + 1))[0];
        const at = b[mod.start] === 0 ? mod.start + 1 : mod.start;
        return "RSA " + ((mod.end - at) * 8 - Math.clz32(b[at]) + 24);
      }
      if (oid === "2a8648ce3d0201") return "ECDSA " + ({ "2a8648ce3d030107": "P-256", "2b81040022": "P-384", "2b81040023": "P-521" }[hex(alg[1])] || "other curve");
      return { "2b6570": "Ed25519", "608648016503040311": "ML-DSA-44", "608648016503040312": "ML-DSA-65", "608648016503040313": "ML-DSA-87" }[oid] || "unknown";
    } catch (e) { return "unknown"; }
  };
  const gqlData = (raw) => (raw && (raw.data || (raw.result && raw.result.data))) || null;

  const out = { collectedAt: new Date().toISOString(), collectorVersion: "2026-12-22f", accountId: ACCOUNT_ID, account: null, zones: [], stats };

  // Account
  const acct = await get("/accounts/" + ACCOUNT_ID);
  out.account = acct.ok ? { name: acct.result.name, type: acct.result.type } : { error: fail(acct) };

  // Zones
  const zl = await pageAll("/zones", { "account.id": ACCOUNT_ID, per_page: 50 }, 20);
  if (!zl.ok) return { ...out, fatal: "Cannot list zones: " + fail(zl) };
  let zones = zl.result;
  out.zoneCountTotal = zones.length;
  if (ZONE_NAMES.length) {
    out.zoneNamesNotFound = ZONE_NAMES.filter((n) => !zones.some((z) => z.name === n));
    zones = zones.filter((z) => ZONE_NAMES.includes(z.name));
  }
  const inScope = zones.length;
  zones = zones.slice(ZONE_OFFSET, ZONE_OFFSET + ZONE_LIMIT);
  out.batch = { offset: ZONE_OFFSET, limit: ZONE_LIMIT, inScope, inBatch: zones.length, nextOffset: ZONE_OFFSET + ZONE_LIMIT < inScope ? ZONE_OFFSET + ZONE_LIMIT : null };

  const end = new Date();
  const start = new Date(end.getTime() - HOURS * 3600 * 1000);
  const W = "filter:{datetime_geq:$s,datetime_lt:$e";
  const GQL = [
    "query($z:String!,$s:Time!,$e:Time!){viewer{zones(filter:{zoneTag:$z}){",
    "client:httpRequestsAdaptiveGroups(limit:30," + W + "},orderBy:[count_DESC]){count dimensions{clientTlsKeyExchangeGroup clientSslProtocol}}",
    "origin:httpRequestsAdaptiveGroups(limit:30," + W + "},orderBy:[count_DESC]){count dimensions{originTlsKeyExchangeGroup}}",
    "originHosts:httpRequestsAdaptiveGroups(limit:500," + W + ",originTlsKeyExchangeGroup_neq:\"UNK\"},orderBy:[count_DESC]){count dimensions{clientRequestHTTPHost originTlsKeyExchangeGroup}}",
    "legacyHosts:httpRequestsAdaptiveGroups(limit:20," + W + ",clientSslProtocol_in:[\"TLSv1\",\"TLSv1.1\",\"TLSv1.2\"]},orderBy:[count_DESC]){count dimensions{clientRequestHTTPHost clientSslProtocol}}",
    "topHosts:httpRequestsAdaptiveGroups(limit:50," + W + "},orderBy:[count_DESC]){count dimensions{clientRequestHTTPHost}}",
    "}}}",
  ].join("");
  // Old clients, split by what Cloudflare did with the request and by the bot decision.
  const oldClients = (bots) => {
    const D = "securityAction" + (bots ? " botManagementDecision" : "");
    return "query($z:String!,$s:Time!,$e:Time!){viewer{zones(filter:{zoneTag:$z}){"
      + "legacy:httpRequestsAdaptiveGroups(limit:500," + W + ",clientSslProtocol_in:[\"TLSv1\",\"TLSv1.1\",\"TLSv1.2\"]},orderBy:[count_DESC]){count dimensions{clientRequestHTTPHost clientSslProtocol " + D + "}}"
      + "draft:httpRequestsAdaptiveGroups(limit:200," + W + ",clientTlsKeyExchangeGroup_like:\"%Kyber%\"},orderBy:[count_DESC]){count dimensions{" + D + "}}"
      + "}}}";
  };
  const isBlocked = (a) => /block|challenge|drop|close/i.test(a || "") && !/solved|bypass/i.test(a || "");
  const isBot = (d) => /^(automated|likely_automated|verified_bot)$/i.test(d || "");
  const split = (groups) => {
    const o = { total: 0, blocked: 0, automated: 0 };
    for (const g of groups) { o.total += g.count; if (isBlocked(g.dimensions.securityAction)) o.blocked += g.count; else if (isBot(g.dimensions.botManagementDecision)) o.automated += g.count; }
    return o;
  };

  for (const z of zones) {
    const id = z.id, P = "/zones/" + id;
    const Z = { name: z.name, id, plan: z.plan && z.plan.name, status: z.status, paused: z.paused, type: z.type };
    try {
      const [settings, kex, cmpl, pqeDep, sslAuto, universal, totalTls, dnssec] = await Promise.all([
        get(P + "/settings"), get(P + "/settings/auto_origin_tls_kex"), get(P + "/settings/origin_tls_compliance_modes"),
        get(P + "/cache/origin_post_quantum_encryption"), get(P + "/settings/ssl_automatic_mode"), get(P + "/ssl/universal/settings"),
        get(P + "/acm/total_tls"), get(P + "/dnssec"),
      ]);
      Z.settings = val(settings, (r) => Object.fromEntries(r.filter((s) => KEEP.includes(s.id)).map((s) => [s.id === "security_header" ? "hsts" : s.id, s.id === "security_header" ? hsts(s.value) : s.value])));
      Z.autoOriginKex = val(kex, (r) => r.enabled);
      Z.originComplianceModes = val(cmpl, (r) => r.value);
      Z.originPqeDeprecated = val(pqeDep, (r) => r.value);
      Z.sslAutomaticMode = val(sslAuto, (r) => r.value);
      Z.universalSsl = val(universal, (r) => ({ enabled: r.enabled, ca: r.certificate_authority }));
      Z.totalTls = val(totalTls, (r) => ({ enabled: r.enabled, ca: r.certificate_authority }));
      Z.dnssec = val(dnssec, (r) => ({ status: r.status, algorithm: r.algorithm, keyType: r.key_type }));

      // Edge certificates
      const packs = await pageAll(P + "/ssl/certificate_packs", { status: "all", per_page: 100 }, 5);
      if (packs.ok) {
        const certs = [];
        for (const p of packs.result) for (const c of p.certificates || []) certs.push({ type: p.type, issuer: c.issuer, sig: c.signature, status: c.status, expires: c.expires_on });
        const active = certs.filter((c) => c.status === "active");
        Z.edgeCerts = {
          packs: packs.result.length, partial: !!packs.partial,
          active: Object.entries(countBy(active, (c) => [c.type, c.issuer, c.sig].join("|"))).map(([k, v]) => k + ":" + v),
          activeEcdsaSha256: active.filter((c) => c.sig === "ECDSAWithSHA256").length,
          activeEcdsaSha384: active.filter((c) => c.sig === "ECDSAWithSHA384").length,
          activeRsa: active.filter((c) => /RSA/i.test(c.sig || "")).length,
          nonActivePacks: packs.result.filter((p) => !["active", "backup_issued"].includes(p.status)).map((p) => p.type + " " + p.status + " " + (p.hosts || []).slice(0, 2).join(",")).slice(0, 10),
          earliestExpiry: active.map((c) => c.expires).sort()[0] || null,
        };
      } else Z.edgeCerts = fail(packs);

      const [custom, keyless, aopSet, aopZone, aopHost, cots, clientCerts, chList, hsMin, hsCiph] = await Promise.all([
        pageAll(P + "/custom_certificates", { per_page: 50 }, 5), get(P + "/keyless_certificates"), get(P + "/origin_tls_client_auth/settings"),
        get(P + "/origin_tls_client_auth"), get(P + "/origin_tls_client_auth/hostnames/certificates"), get(P + "/acm/custom_trust_store", { per_page: 50 }),
        get(P + "/client_certificates", { per_page: 50, status: "active" }), get(P + "/custom_hostnames", { per_page: 50 }),
        get(P + "/hostnames/settings/min_tls_version"), get(P + "/hostnames/settings/ciphers"),
      ]);
      const certInfo = (c) => ({ issuer: c.issuer, signature: c.signature, status: c.status, expires: c.expires_on });
      Z.customCerts = val(custom, (r) => r.map((c) => ({ hosts: (c.hosts || []).slice(0, 5), issuer: c.issuer, signature: c.signature, bundle: c.bundle_method, expires: c.expires_on, status: c.status, keyless: !!c.keyless_server })));
      if (custom.partial) Z.customCertsPartial = true;
      Z.keyless = val(keyless, (r) => r.map((k) => ({ name: k.name, host: k.host, status: k.status, enabled: k.enabled })));
      Z.aop = { zoneEnabled: val(aopSet, (r) => r.enabled), zoneCerts: val(aopZone, (r) => r.map(certInfo)), hostnameCerts: val(aopHost, (r) => r.map(certInfo)) };
      Z.customOriginTrustStore = val(cots, (r) => r.map(certInfo));
      Z.clientMtlsCerts = val(clientCerts, (r) => ({ count: r.length, sampled: (clientCerts.info && clientCerts.info.total_count) > r.length, signatures: countBy(r, (c) => c.signature), keys: countBy(r, (c) => keyOf(c.certificate)), cas: countBy(r, (c) => (c.certificate_authority && c.certificate_authority.name) || "?") }));
      Z.customHostnames = val(chList, (r) => ({
        count: chList.info && chList.info.total_count, sampled: (chList.info && chList.info.total_count) > r.length,
        sslCa: countBy(r, (h) => (h.ssl && h.ssl.certificate_authority) || "none"),
        customCert: r.filter((h) => h.ssl && h.ssl.type === "custom").length,
        minTls: countBy(r, (h) => (h.ssl && h.ssl.settings && h.ssl.settings.min_tls_version) || "zone default"),
        customOriginServer: r.filter((h) => h.custom_origin_server).length,
      }));
      Z.hostnameTlsOverrides = { minTls: val(hsMin, (r) => r.map((h) => h.hostname + "=" + h.value)), ciphers: val(hsCiph, (r) => r.map((h) => h.hostname + "=" + JSON.stringify(h.value))) };

      // DNS: classify every proxied web record by origin type
      const hostClass = {};
      // DNS uses the most specific record, so a hostname without its own record belongs to the closest wildcard.
      const recordOf = (h) => { h = String(h).toLowerCase().replace(/:\d+$/, ""); if (DOMAINCONNECT.test(h)) return null; if (hostClass[h]) return h; const l = h.split("."); for (let i = 1; i < l.length - 1; i++) { const w = "*." + l.slice(i).join("."); if (hostClass[w]) return w; } return null; };
      let radarCandidates = [];
      const dns = await pageAll(P + "/dns_records", { per_page: 500 }, 40);
      if (dns.ok) {
        const recs = dns.result;
        const web = recs.filter((d) => ["A", "AAAA", "CNAME"].includes(d.type) && !DOMAINCONNECT.test(d.name) && (d.proxied || !SKIP_DNS.test(d.name)));
        const proxied = web.filter((d) => d.proxied);
        // A CNAME to another proxied record of the zone leads to the origin of that record.
        const byName = Object.fromEntries(proxied.map((d) => [d.name, d]));
        const has = new Set(recs.map((d) => d.name));
        const lookup = (h) => { if (has.has(h)) return byName[h]; const l = h.split("."); for (let i = 1; i < l.length - 1; i++) { const w = "*." + l.slice(i).join("."); if (has.has(w)) return byName[w]; } return undefined; };
        const end = (d) => { let e = d; for (let i = 0; i < 8 && e.type === "CNAME"; i++) { const n = lookup(String(e.content).toLowerCase().replace(/\.$/, "")); if (!n || n === e) break; e = n; } return e; };
        const classOf = (d) => {
          if (d.type === "CNAME" && /cfargotunnel\.com\.?$/i.test(d.content)) return "tunnel";
          if (d.type !== "CNAME" && ORIGINLESS.test(d.content)) return "originless";
          if (d.type !== "CNAME" && PRIVATE_IP.test(d.content)) return "privateIp";
          if (d.type === "CNAME" && OTHER_ZONE.test(d.content)) return "otherZone";
          if (d.type === "CNAME" && CF_PRODUCT.test(d.content)) return "cloudflareProduct";
          return "direct";
        };
        const byClass = {};
        for (const d0 of proxied) { const e = end(d0), d = { name: d0.name, type: e.type, content: e.content }; const c = classOf(d); hostClass[d.name] = c; (byClass[c] = byClass[c] || []).push(d); }
        const list = (c, n) => (byClass[c] || []).map((d) => d.name + " " + d.type + " " + d.content).slice(0, n);
        Z.dns = {
          total: recs.length, partial: !!dns.partial, proxiedWeb: proxied.length,
          counts: Object.fromEntries(Object.entries(byClass).map(([k, v]) => [k, v.length])),
          directOrigins: list("direct", 40), otherZone: list("otherZone", 20), privateIp: list("privateIp", 10),
          // Names that lead to Cloudflare products. A test against one of them reaches Cloudflare, not an origin.
          cloudflareNames: ["tunnel", "originless", "cloudflareProduct"].flatMap((c) => (byClass[c] || []).map((d) => d.name)).slice(0, 100),
          dnsOnlyWebCount: web.filter((d) => !d.proxied).length, dnsOnlyWeb: web.filter((d) => !d.proxied).map((d) => d.name + " -> " + d.content).slice(0, 20),
        };
        radarCandidates = [...new Set(proxied.filter((d) => !d.name.includes("*")).map((d) => d.name))];
      } else Z.dns = fail(dns);

      // Rules that change TLS behaviour, or use the PQ fields
      const phases = ["http_config_settings", "http_request_origin", "http_request_firewall_custom", "http_request_late_transform", "http_request_transform"];
      Z.rules = {};
      await Promise.all(phases.map(async (ph) => {
        const r = await get(P + "/rulesets/phases/" + ph + "/entrypoint");
        if (!r.ok) { Z.rules[ph] = r.status === 404 ? "none" : fail(r); return; }
        Z.rules[ph] = val(r, (rs) => {
          const rules = rs.rules || [];
          const pick = rules.filter((x) => {
            const s = (x.expression || "") + JSON.stringify(x.action_parameters || {});
            if (ph === "http_config_settings") return /"ssl"|min_tls|automatic_https_rewrites|"hsts"/.test(s);
            if (ph === "http_request_origin") return /origin|sni|host_header/.test(s);
            return /tls_client_key_exchange_group|ssl\.protocol|cf\.tls_version|tls_cipher/.test(s);
          }).map((x) => ({ desc: x.description, enabled: x.enabled, action: x.action, expr: (x.expression || "").slice(0, 160), exprCut: (x.expression || "").length > 160 || undefined, ssl: x.action_parameters && x.action_parameters.ssl, params: x.action_parameters ? JSON.stringify(x.action_parameters).slice(0, 120) : undefined }));
          return { total: rules.length, relevant: pick };
        });
      }));
      const pr = await get(P + "/pagerules");
      Z.pageRuleTlsOverrides = val(pr, (r) => r.filter((p) => p.status !== "disabled" && (p.actions || []).some((a) => ["ssl", "always_use_https", "automatic_https_rewrites"].includes(a.id))).map((p) => ((p.targets && p.targets[0] && p.targets[0].constraint && p.targets[0].constraint.value) || "?") + " " + p.actions.map((a) => a.id + "=" + JSON.stringify(a.value)).join(" ")));

      // Page Rules that send requests to another origin or with another host name than the DNS record says.
      Z.pageRuleOrigins = val(pr, (r) => r.filter((p) => p.status !== "disabled" && (p.actions || []).some((a) => ["resolve_override", "host_header_override"].includes(a.id))).map((p) => (p.targets && p.targets[0] && p.targets[0].constraint && p.targets[0].constraint.value) || "?"));

      // Other origin paths and logging
      const [lbs, spectrum, lp, wr] = await Promise.all([get(P + "/load_balancers"), get(P + "/spectrum/apps"), get(P + "/logpush/jobs"), get(P + "/workers/routes")]);
      Z.loadBalancers = val(lbs, (r) => r.map((l) => l.name).slice(0, 20));
      Z.spectrum = val(spectrum, (r) => r.map((a) => (a.dns && a.dns.name) + " " + a.protocol + " tls=" + a.tls));
      Z.logpush = val(lp, (r) => r.map((j) => {
        const names = (j.output_options && j.output_options.field_names) || [];
        const legacy = ((j.logpull_options || "").match(/fields=([^&]*)/) || [])[1];
        const fields = names.length ? names : legacy ? decodeURIComponent(legacy).split(",") : [];
        return { name: j.name, dataset: j.dataset, enabled: j.enabled, tlsFields: fields.filter((f) => /TLS|SSL/i.test(f)), fieldsKnown: fields.length > 0 };
      }));
      Z.workerRoutes = val(wr, (r) => r.length);
      Z.workerScripts = val(wr, (r) => [...new Set(r.map((x) => x.script).filter(Boolean))].slice(0, 50));

      // Analytics: both TLS legs, measured
      const gq = await call("POST", "/graphql", null, { query: GQL, variables: { z: id, s: start.toISOString(), e: end.toISOString() } });
      const data = gq.ok ? gqlData(gq.raw) : null;
      const gErr = gq.ok && gq.raw && (gq.raw.errors || (gq.raw.result && gq.raw.result.errors));
      if (data && data.viewer && data.viewer.zones && data.viewer.zones[0] && Array.isArray(data.viewer.zones[0].origin) && Array.isArray(data.viewer.zones[0].originHosts)) {
        const d = data.viewer.zones[0];
        const cl = (d.client || []).map((g) => ({ g: g.dimensions.clientTlsKeyExchangeGroup || "(empty)", p: g.dimensions.clientSslProtocol, n: g.count }));
        const tlsReq = cl.filter((x) => x.p && x.p !== "none");
        const totalTls = tlsReq.reduce((a, x) => a + x.n, 0);
        const sum = (f) => tlsReq.filter(f).reduce((a, x) => a + x.n, 0);
        const oh = (d.originHosts || []).map((h) => ({ host: h.dimensions.clientRequestHTTPHost, g: h.dimensions.originTlsKeyExchangeGroup || "(empty)", n: h.count, cls: hostClass[recordOf(h.dimensions.clientRequestHTTPHost)] || "notInDns" }));
        const notPq = new Set(oh.filter((h) => !isPQ(h.g)).map((h) => h.host));
        const pqHosts = [...new Set(oh.filter((h) => isPQ(h.g) && !notPq.has(h.host)).map((h) => h.host))];
        let hostsCut = oh.length >= 500, groupCut = oh.length >= 500;
        const matters = (h) => ["direct", "otherZone", "notInDns"].includes(h.cls);
        const cut = (list, n, countAll = false) => { list = [...list.filter(matters), ...list.filter((h) => !matters(h))]; const dropped = list.slice(n); if (dropped.some(matters)) hostsCut = true; if (countAll && dropped.length) groupCut = true; return list.slice(0, n).map(fmt); };
        const fmt = (h) => h.host + " " + h.g + " " + h.n + " [" + h.cls + "]";
        Z.analytics = {
          hours: HOURS, visitorTlsRequests: totalTls,
          visitorPqShare: totalTls ? Math.round((sum((x) => isPQ(x.g)) / totalTls) * 1000) / 10 : null,
          visitorDraftKyberRequests: sum((x) => isDraft(x.g)),
          visitorTls12OrOlderShare: totalTls ? Math.round((sum((x) => /TLSv1(\.[012])?$/.test(x.p)) / totalTls) * 1000) / 10 : null,
          visitorGroups: cl.slice(0, 8).map((x) => x.g + "/" + x.p + ":" + x.n),
          originGroups: (d.origin || []).map((g) => (g.dimensions.originTlsKeyExchangeGroup || "(empty)") + ":" + g.count),
          originPqHosts: pqHosts.slice(0, 40),
          originClassicalHosts: cut(oh.filter((h) => isClassical(h.g)), 20, true),
          originDraftHosts: cut(oh.filter((h) => isDraft(h.g)), 10, true),
          originNoneHosts: cut(oh.filter((h) => h.g === "NONE"), 25),
          legacyTlsHosts: (d.legacyHosts || []).slice(0, 8).map((h) => h.dimensions.clientRequestHTTPHost + " " + h.dimensions.clientSslProtocol + " " + h.count),
        };
        const wild = [...new Set(oh.map((h) => h.host))].map((h) => [h, recordOf(h)]).filter(([, w]) => w && w[0] === "*" && ["direct", "otherZone"].includes(hostClass[w]));
        Z.analytics.wildcardHosts = wild.slice(0, 40).map(([h, w]) => h + " " + w);
        // More hosts without TLS than the query returns. Which record they belong to is unknown.
        const noneSum = (xs, g) => xs.filter(g).reduce((a, x) => a + (x.count ?? x.n), 0);
        Z.analytics.originNoneOpen = oh.length >= 500 && noneSum(d.origin || [], (x) => x.dimensions.originTlsKeyExchangeGroup === "NONE") > noneSum(oh, (x) => x.g === "NONE");
        Z.analytics.originGroupCut = groupCut;
        Z.analytics.originHostsCut = hostsCut || pqHosts.length > 40;
        if (sum((x) => /TLSv1(\.[012])?$/.test(x.p) || isDraft(x.g))) {
          const ask = async (bots) => {
            const q = await call("POST", "/graphql", null, { query: oldClients(bots), variables: { z: id, s: start.toISOString(), e: end.toISOString() } });
            const v = q.ok && gqlData(q.raw);
            return v && v.viewer && v.viewer.zones && v.viewer.zones[0];
          };
          // Some plans don't offer the bot decision, so ask again without it.
          const o = (await ask(true)) || (await ask(false));
          if (o) {
            const byHost = {};
            for (const g of o.legacy || []) { const k = g.dimensions.clientRequestHTTPHost + " " + g.dimensions.clientSslProtocol; (byHost[k] = byHost[k] || []).push(g); }
            Z.analytics.oldTlsClients = { ...split(o.legacy || []), hosts: Object.entries(byHost).map(([k, v]) => [k, split(v)]).sort((a, b) => b[1].total - a[1].total).slice(0, 8).map(([k, v]) => k + " " + v.total + " blocked=" + v.blocked + " automated=" + v.automated) };
            Z.analytics.draftKyberClients = split(o.draft || []);
          }
        }
        const busy = (d.topHosts || []).map((h) => h.dimensions.clientRequestHTTPHost);
        radarCandidates = [...busy.filter((h) => radarCandidates.includes(h)), ...radarCandidates.filter((h) => !busy.includes(h))];
      } else {
        Z.analytics = { error: gq.ok ? JSON.stringify(gErr || "no data").slice(0, 200) : fail(gq) };
        if (gq.ok) { stats.error++; stats.errorPaths.push("GRAPHQL " + z.name + " " + JSON.stringify(gErr || "no data").slice(0, 100)); }
      }

      // Outside-in: Radar PQ test on the busiest proxied hostnames
      Z.radar = await Promise.all(radarCandidates.slice(0, RADAR_PER_ZONE).map(async (h) => {
        const r = await get("/radar/post_quantum/tls/support", { host: h });
        return r.ok ? h + " " + r.result.kexName + " pq=" + r.result.pq + " bugs=" + (Object.entries(r.result.bugs || {}).filter(([, v]) => v).map(([k]) => k).join(",") || "none") : h + " " + (r.status === 400 ? "NO_TLS_ANSWER_OR_NO_DNS" : fail(r));
      }));
    } catch (e) {
      Z.collectError = String(e).slice(0, 200);
      stats.error++; stats.errorPaths.push("ZONE " + z.name + " " + String(e).slice(0, 80));
    }
    out.zones.push(Z);
  }

  // Account level: Cloudflare One and shared certificates
  if (!SKIP_ACCOUNT) {
    const A = "/accounts/" + ACCOUNT_ID;
    const [tun, devDef, devPol, ipsec, gre, gw, gwCerts, mtls, accessCerts, insights] = await Promise.all([
      pageAll(A + "/cfd_tunnel", { is_deleted: false, per_page: 100 }, 10), get(A + "/devices/policy"), get(A + "/devices/policies"),
      get(A + "/magic/ipsec_tunnels"), get(A + "/magic/gre_tunnels"), get(A + "/gateway/configuration"), get(A + "/gateway/certificates"),
      get(A + "/mtls_certificates"), get(A + "/access/certificates"), get(A + "/security-center/insights", { per_page: 500 }),
    ]);
    const acctOut = {};
    acctOut.tunnels = val(tun, (r) => r.map((t) => t.name + " " + t.status + " conns=" + (t.connections || []).length + " versions=" + [...new Set((t.connections || []).map((c) => c.client_version))].join(",")));
    if (tun.partial) acctOut.tunnelsPartial = true;
    acctOut.deviceDefaultProfile = val(devDef, (r) => ({ tunnelProtocol: r.tunnel_protocol, mode: r.service_mode_v2 && r.service_mode_v2.mode }));
    acctOut.deviceProfiles = val(devPol, (r) => r.map((p) => (p.name || "Default") + ":" + p.tunnel_protocol + (p.enabled === false ? ":disabled" : "")));
    acctOut.ipsecTunnels = val(ipsec, (r) => (r.ipsec_tunnels || []).map((t) => ({ name: t.name, applianceSite: !!t.cf1_site_id })));
    // Appliance tunnels: the software version decides whether they use ML-KEM.
    if (Array.isArray(acctOut.ipsecTunnels) && acctOut.ipsecTunnels.some((t) => t.applianceSite)) {
      const [sites, conns] = await Promise.all([get(A + "/magic/sites", { per_page: 100 }), get(A + "/magic/connectors")]);
      if (sites.ok && conns.ok) {
        const ver = Object.fromEntries((conns.result || []).map((c) => [c.id, c.last_seen_version]));
        const bySite = Object.fromEntries((sites.result || []).map((s) => [s.id, [s.connector_id, s.secondary_connector_id].filter(Boolean).map((c) => ver[c] || "unknown")]));
        (ipsec.result.ipsec_tunnels || []).forEach((t, i) => { if (t.cf1_site_id) acctOut.ipsecTunnels[i].applianceVersions = bySite[t.cf1_site_id] || []; });
      }
    }
    // Worker destinations: which hosts each script called in the last 7 days, and whether they support PQ.
    const WQ = "query($a:String!,$s:Time!,$e:Time!){viewer{accounts(filter:{accountTag:$a}){"
      + "active:workersInvocationsAdaptive(limit:1000,filter:{datetime_geq:$s,datetime_leq:$e},orderBy:[sum_requests_DESC]){dimensions{scriptName}}"
      + "calls:workersSubrequestsAdaptiveGroups(limit:1000,filter:{datetime_geq:$s,datetime_leq:$e,hostname_neq:\"\"},orderBy:[sum_subrequests_DESC]){dimensions{scriptName hostname}}"
      + "}}}";
    const wEnd = new Date(), wStart = new Date(wEnd.getTime() - 7 * 24 * 3600 * 1000);
    const [wDom, wq] = await Promise.all([pageAll(A + "/workers/domains", { per_page: 100 }, 5), call("POST", "/graphql", null, { query: WQ, variables: { a: ACCOUNT_ID, s: wStart.toISOString(), e: wEnd.toISOString() } })]);
    const wData = wq.ok ? gqlData(wq.raw) : null;
    const wa = wData && wData.viewer && wData.viewer.accounts && wData.viewer.accounts[0];
    const W = { domains: val(wDom, (r) => [...new Set(r.map((d) => d.zone_name + " " + d.service))]) };
    if (wa && Array.isArray(wa.active) && Array.isArray(wa.calls)) {
      const uniq = (xs) => [...new Set(xs)];
      W.active = uniq((wa.active || []).map((g) => g.dimensions.scriptName).filter((n) => n && n !== "__unknown__"));
      W.calls = uniq((wa.calls || []).map((g) => g.dimensions.scriptName + " " + String(g.dimensions.hostname).toLowerCase()));
      const isPublic = (h) => /^[a-z0-9_-]+(\.[a-z0-9_-]+)*\.[a-z][a-z0-9-]+$/.test(h) && !/\.(internal|local|localhost|lan|home|corp|test|invalid)$/.test(h);
      const hosts = uniq(W.calls.map((c) => c.split(" ")[1]));
      W.tests = Object.fromEntries(hosts.map((h) => [h, "untested"]));
      await Promise.all(hosts.filter(isPublic).slice(0, 60).map(async (h) => {
        const r = await get("/radar/post_quantum/tls/support", { host: h });
        W.tests[h] = r.ok ? (r.result.pq ? "pass" : "fail") : r.status === 400 ? "no answer" : fail(r);
      }));
      // Failed and open hosts first, so a long list loses only hosts that passed.
      const order = (c) => ({ fail: 0, pass: 2 })[W.tests[c.split(" ")[1]]] ?? 1;
      W.calls.sort((a, b) => order(a) - order(b));
      const dropped = W.calls.slice(150);
      W.cut = (wa.active || []).length >= 1000 || (wa.calls || []).length >= 1000 || dropped.some((c) => order(c) < 2) || !!wDom.partial;
      W.calls = W.calls.slice(0, 150);
      // Scripts with calls are active anyway, so the list names only the others.
      const calling = new Set(W.calls.map((c) => c.split(" ")[0]));
      W.active = W.active.filter((n) => !calling.has(n));
      if (W.active.length > 200) { W.active = W.active.slice(0, 200); W.cut = true; }
      const kept = new Set(W.calls.map((c) => c.split(" ")[1]));
      W.tests = Object.fromEntries(Object.entries(W.tests).filter(([h]) => kept.has(h)));
    } else W.active = W.calls = wq.ok ? "ERROR GraphQL" : fail(wq);
    acctOut.workers = W;
    acctOut.greTunnels = val(gre, (r) => (r.gre_tunnels || []).length);
    acctOut.gateway = val(gw, (r) => ({ tlsDecrypt: r.settings && r.settings.tls_decrypt && r.settings.tls_decrypt.enabled, fipsTls: r.settings && r.settings.fips && r.settings.fips.tls }));
    acctOut.gatewayCerts = val(gwCerts, (r) => r.map((c) => c.type + " inUse=" + c.in_use + " expires=" + c.expires_on));
    acctOut.accountMtlsCerts = val(mtls, (r) => r.map((c) => c.name + " ca=" + c.ca + " " + c.signature + " expires=" + c.expires_on));
    acctOut.accessMtlsCAs = val(accessCerts, (r) => r.length);
    acctOut.securityInsights = val(insights, (r) => {
      const issues = (r && r.issues) || [];
      const rel = issues.filter((i) => /tls|ssl|hsts|cert|cipher|dnssec|quantum|p256|kex/i.test((i.issue_class || "") + (i.issue_type || "")));
      return { total: r && r.count, relevant: countBy(rel, (i) => i.issue_class + "|" + i.severity), subjects: rel.map((i) => i.issue_class + ": " + i.subject).slice(0, 30) };
    });
    out.accountLevel = acctOut;
  }
  return out;
}
