# Check catalogue

Each check names the collector field, the rule, the evidence type, the fix, who acts and the public source. Status values: **Green** (ready), **Amber** (gap or verify), **Red** (blocks PQ or breaks on a dated deadline), **Info** (context, no verdict), **Not checked** (no data; say why).

Evidence types, write one per finding:
- **Measured**: traffic analytics or a live handshake (GraphQL, Radar test, origin test).
- **Configured**: a setting read from the API.
- **Inferred**: derived from other data (for example a CA key type from a signature algorithm). Say what would confirm it.

Rules for every check:
- A setting that returns `NO_PERMISSION_OR_NOT_ENTITLED`, `NOT_FOUND`, `NOT_AVAILABLE_ON_PLAN_OR_INVALID` or `ERROR` is **Not checked**. Never fill the gap with a default.
- `NOT_FOUND` on a rules phase means no rules in that phase. That is data, not a gap.
- A 403 on `custom_hostnames` usually means the zone has no Cloudflare for SaaS. Write "Cloudflare for SaaS not in use or no permission".
- Fixes are changes the customer makes. The assessment itself never changes anything.
- `stats.partial` lists reads that stopped early (paging cap or a failed page). Results from those reads are incomplete; say so.
- Customer data such as Security Center insights is evidence from the account, not a public source. Quote it as data.

## Area 0. Scope

| ID | Field | Rule | Fix and owner | Source |
|---|---|---|---|---|
| G1 Zone status | `status`, `paused`, `type` | `active` and not paused → in scope. `paused` → Info, Cloudflare doesn't proxy or scan it. `pending` or `initializing` → Info, not live on Cloudflare yet. `type` `partial` (CNAME setup) → note it, origins may live in another DNS | None | S3 |

Source keys used below:

| Key | Source |
|---|---|
| S1 | Blog "Ahead of the deadline, upgrading your domain's cryptography", 11 Dec 2026, https://blog.cloudflare.com/pq-your-domain/ |
| S2 | Docs "PQC in Cloudflare products", https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-cloudflare-products/ |
| S3 | Docs "Automatic key exchange to origins" (updated 15 Dec 2026), https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/ |
| S4 | Docs "Post-quantum between Cloudflare and origin servers", https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-to-origin/ |
| S5 | Docs cloudflared run parameters, https://developers.cloudflare.com/tunnel/reference/run-parameters/#post-quantum |
| S6 | Docs "PQC and Cloudflare One", https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-and-zero-trust/ |
| S7 | Docs Gateway TLS decryption, https://developers.cloudflare.com/cloudflare-one/traffic-controls/http-policies/tls-decryption/ |
| S8 | Docs Keyless SSL, https://developers.cloudflare.com/ssl/keyless-ssl/ |
| S9 | Changelog 11 Dec 2026 and field reference `cf.tls_client_key_exchange_group`, https://developers.cloudflare.com/changelog/post/2026-12-11-tls-client-key-exchange-group/ |
| S10 | Logpush HTTP requests dataset, https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/zone/http_requests/ |
| S11 | Radar post-quantum page and test, https://radar.cloudflare.com/post-quantum |
| S12 | Blog "Post-quantum authentication to origins", https://blog.cloudflare.com/post-quantum-authentication-to-origins/ |
| S13 | BSI TR-02102-1, https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html |
| S14 | Workers Request `cf` properties, https://developers.cloudflare.com/workers/runtime-apis/request/ |
| S15 | Blog "Post-quantum SASE", https://blog.cloudflare.com/post-quantum-sase/ |
| S16 | Cloudflare WAN tunnels, tested vendors, https://developers.cloudflare.com/cloudflare-wan/reference/gre-ipsec-tunnels/#tested-third-party-vendor-interoperability |
| S17 | Encryption modes, https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/ |
| S18 | Minimum TLS version, https://developers.cloudflare.com/ssl/edge-certificates/additional-options/minimum-tls/ |
| S19 | Security Center insights, https://developers.cloudflare.com/security-center/security-insights/ |
| S20 | Blog "Project Quantum Leap", 3 Dec 2026, https://blog.cloudflare.com/project-quantum-leap/ |
| S21 | Docs "PQC support" (browsers, libraries, servers), https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/ |
| S22 | BSI TR-02102-2 (TLS), same BSI page as S13 |
| S23 | RFC 8624, DNSSEC algorithm requirements, https://www.rfc-editor.org/rfc/rfc8624.html |
| S24 | EU Coordinated Implementation Roadmap for the Transition to PQC, https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography |
| S25 | Logpush permissions, https://developers.cloudflare.com/logs/logpush/permissions/ |
| S26 | Changelog 17 Dec 2026, Post-quantum ML-DSA-44 certificates available in Cloudflare Tunnel beta, https://developers.cloudflare.com/changelog/post/2026-12-17-pq-mldsa-certificates/ |

## Area 1. Visitor connection (browser or client to Cloudflare)

| ID | Field | Rule | Fix and owner | Source |
|---|---|---|---|---|
| V1 TLS 1.3 | `settings.tls_1_3` | `on` or `zrt` Green. `off` Red, no visitor of this zone gets PQ key agreement | Customer turns TLS 1.3 on (SSL/TLS, Edge Certificates) | S2 |
| V2 Measured PQ share | `analytics.visitorPqShare`, `visitorGroups` | Info. Report the share of TLS requests with `X25519MLKEM768` in the window. It depends on the visitors' clients, not on configuration. Compare with Radar for context, with its date and population | If low with TLS 1.3 on → look at the clients (API clients, apps, old SDKs, bots). Client upgrades are the fix | S11 |
| V3 Old TLS | `analytics.visitorTls12OrOlderShare`, `legacyTlsHosts` | Info. Requests on TLS 1.2 or older never get PQ key agreement. Name the hosts | Find the clients (Logpush `ClientSSLProtocol`, `ClientRequestUserAgent`) before raising the minimum TLS version or requiring PQ | S10 |
| V4 Draft Kyber | `analytics.visitorDraftKyberRequests` | Info when above 0 → old clients use the pre-standard group `X25519Kyber768Draft00`. The standard group is X25519MLKEM768 | Client update | S21 |
| V5 Minimum TLS | `settings.min_tls_version` and `hostnameTlsOverrides.minTls` | `1.2` or `1.3` Green. `1.0` or `1.1` Amber (hygiene; BSI TR-02102-2 recommends TLS 1.2 and 1.3 only). `1.3` locks out TLS 1.2 clients, say so | Customer raises it after V3 | S18, S22 |
| V6 TLS 1.2 ciphers | `settings.ciphers`, `hostnameTlsOverrides.ciphers` | Empty list means Cloudflare defaults, Green. A list with only `ECDHE-*` AEAD suites Green. Any static RSA key exchange suite (names without `ECDHE`, for example `AES128-GCM-SHA256`) Amber. Ciphers don't change TLS 1.3 key agreement | Customer removes static RSA suites | S18 |
| V7 Radar test | `radar[]` (proxied hostnames, so this tests the Cloudflare edge, not the origin) | `X25519MLKEM768 pq=true` Green. `pq=false` on a proxied host Red (check V1 and hostname overrides). Any of `splitClientHello`, `hrrFailure`, `unknownKeyshare` Amber, a middlebox or server mishandles large or split ClientHellos. `NO_TLS_ANSWER_OR_NO_DNS` is not a finding, the record doesn't resolve publicly (apex without record, internal name) | Find the device in front (WAF appliance, load balancer) | S11 |
| V8 Hygiene | `settings.hsts`, `settings.ech`, `settings.always_use_https`, `settings.0rtt` | Info, not PQ. HSTS off or short `max_age` lets a first visit downgrade to HTTP. ECH on hides the SNI. 0-RTT has replay trade-offs, unrelated to PQ | Customer decision | S18 |
| V9 Spectrum TLS | `spectrum[]` | Info when Spectrum apps are present. HTTPS Spectrum apps use the CDN TLS stack and follow zone TLS settings. TCP Spectrum apps terminate TLS independently of zone settings | Verify TCP Spectrum clients with a handshake test | S2 |

## Area 2. Edge certificates (what visitors see)

The browser root programs distrust public CA certificates with P-256 keys, Windows from 23 Feb 2027 and Chrome, Apple and Edge from 15 Mar 2027 (S1). Cloudflare plans to reissue every Cloudflare-managed edge certificate on P-384 chains and P-384 leaf keys by 15 Jan 2027 (S1). Customers act only on certificates they upload.

The API shows the signature algorithm of each certificate, not the key of the issuing CA. `ECDSAWithSHA256` very likely means a P-256 issuing CA; `ECDSAWithSHA384` a P-384 one; `SHA256WithRSA` an RSA CA, which the P-256 distrust doesn't affect. This is **Inferred**. Confirm with the customer's Security Center insight `tls_ecdsa_p256` (C5) or a chain test (`scripts/origin-test.sh <hostname> <hostname>` prints the key of every certificate in the chain).

| ID | Field | Rule | Fix and owner | Source |
|---|---|---|---|---|
| C1 Uploaded certificates | `customCerts[]` (issuer, signature, expires) | Run the chain test for every uploaded certificate; browsers reject a chain with a P-256 key in any CA certificate, not only the issuing one. A P-256 CA key anywhere in the chain → Red, dated (23 Feb 2027 Windows, 15 Mar 2027 Chrome, Apple, Edge). RSA chain → not affected by the P-256 distrust. Expiry before the deadline and the CA reissues on P-384 → Amber, verify at renewal | Customer replaces it with a certificate from a P-384 or RSA chain, or moves to a Cloudflare-managed certificate, before 23 Feb 2027 | S1 |
| C2 Managed certificates | `edgeCerts.active[]`, `activeEcdsaSha256` | `activeEcdsaSha256` above 0 before 15 Jan 2027 → Info "Cloudflare plans to reissue, verify after 15 Jan 2027". Check that legacy clients support P-384. After that date and still above 0 → Red, raise with Cloudflare support. Only `ECDSAWithSHA384` and RSA → Green | Customer checks legacy clients for P-384 support; partner reruns the assessment after 15 Jan 2027 | S1 |
| C3 Keyless SSL | `keyless[]` with `customCerts[].keyless` | Keyless with an RSA certificate → Red for PQ, those connections negotiate up to TLS 1.2 and get no PQ key agreement. Keyless with ECDSA → TLS 1.3 works, apply C1 to the chain | Customer moves the keyless certificate to ECDSA (on a P-384 or other non-P-256 chain) | S8 |
| C4 Custom hostnames (SaaS) | `customHostnames` | `customCert` above 0 → apply C1 to each. Cloudflare-managed SaaS certificates (`sslCa`) are in scope for the P-384 reissue by 15 Jan 2027 → apply C2. 403 → "Cloudflare for SaaS not in use or no permission", Not checked | As C1 or C2 | S1 |
| C5 Security insight | `accountLevel.securityInsights.relevant` `tls_ecdsa_p256` | Customer data, lists hostnames whose chain has a P-256 CA. Before 15 Jan 2027 on managed certificates → expected, Info. On uploaded certificates → confirms C1 Red | As C1 or C2 | Account data; S1 for the deadlines |
| C6 Client certificates (mTLS) | `clientMtlsCerts.signatures`, `accountLevel.accountMtlsCerts` | Info. Classical today. RSA keys → compare the key size with BSI TR-02102-1 (RSA at least 3000 bits for new systems). The API shows the signature, not the key size; read it from the certificate before you state a size | Plan rotation at the next renewal (for example ECDSA P-384 via your own CSR) | S13 |

## Area 3. Origin connection (Cloudflare to origin)

First classify the origins from `dns.counts` (the collector tags each proxied record):
- `direct`: proxied records to public IPs or external hostnames. These are the origins Automatic key exchange scans.
- `tunnel`: Cloudflare Tunnel. Key agreement on that path is set by cloudflared (Area 5), not by the zone setting (S3).
- `originless`: placeholder addresses such as `100::`, usually a Worker route. Worker `fetch()` to outside APIs follows the zone's origin key exchange settings (S3), so the Worker's targets are origins too.
- `cloudflareProduct`: Pages, R2, workers.dev, AI Gateway and other Cloudflare targets.
- `otherZone`: CNAMEs to `cdn.cloudflare.net`, origins in another zone. Automatic key exchange doesn't scan them (S3).
- `privateIp`: private or reserved IPs. Automatic key exchange doesn't scan them (S3).
- `loadBalancers`, Origin Rules port, Host or SNI overrides, Cloudflare for SaaS custom origins are not scanned, or scanned with a different SNI (S3). Test these with the origin test.

What the origin group values mean (S10):
- `UNK` → the group could not be determined, or Cloudflare did not connect to the origin (for example a cache hit). No finding on its own.
- `NONE` → RSA key exchange was used, or TLS was not used. On `tunnel` and `cloudflareProduct` hosts this is expected, because that leg is not a TLS connection from the zone (check Tunnel in Area 5). On `originless` hosts a Worker answered; its outbound `fetch()` targets are covered by O6. On a `direct` host it means plain HTTP or static RSA to the origin.
- Any other named group except ML-KEM and Kyber → classical.

The collector tags every host in `originNoneHosts`, `originClassicalHosts` and `originDraftHosts` with its DNS class. `notInDns` means the host isn't a proxied record in this zone (wildcard, custom hostname, Worker route); find out which origin serves it.

| ID | Field | Rule | Fix and owner | Source |
|---|---|---|---|---|
| O1 Encryption mode | `settings.ssl`, `sslAutomaticMode`, `pageRuleTlsOverrides`, `rules.http_config_settings.relevant` | Applies to zones with `direct` or `otherZone` origins; otherwise Info. `off` or `flexible` → Red, no TLS to the origin at all. `full` → Amber, Cloudflare doesn't validate the origin certificate, so PQ key agreement protects against recorded traffic being decrypted later, but not against someone impersonating the origin. `strict` (Full strict) or `origin_pull` (Strict, SSL-only origin pull) → Green. `sslAutomaticMode` `auto` means Cloudflare's automatic mode picks the mode; report it. Check rules that override the mode per hostname | Customer moves to Full (strict) after the origin has a valid certificate | S17 |
| O2 Automatic key exchange | `autoOriginKex`, `plan` | `true` → Green. `false` → Cloudflare stops scanning origins and keeps any saved preference. Enterprise plan with `false` → Amber; without a saved preference Cloudflare offers origins only classical groups, unless the deprecated setting (O5) changes the defaults. With no direct, otherZone or Worker targets, say the gap is latent. Free, Pro or Business with `false` → Info; their default already offers X25519MLKEM768, with an X25519 key share first | Customer turns it on (SSL/TLS, Overview, Configure, Origin connection and post-quantum encryption). It is on by default only for new zones | S3 |
| O3 Measured origin groups | `analytics.originGroups`, `originPqHosts`, `originClassicalHosts`, `originDraftHosts`, `originNoneHosts` | Host with `X25519MLKEM768` → Green. Classical group → Amber per host, the origin or a device in front doesn't negotiate PQ (or O2 is off). `NONE` on a `direct` or `otherZone` host → Red, plain HTTP or static RSA to that origin. `NONE` on `tunnel`, `cloudflareProduct` or `originless` → Info. `notInDns` host with `NONE` or a classical group → Amber, find the origin | Upgrade the origin TLS stack and devices in front. S21 lists stacks with PQ key agreement on by default, for example OpenSSL 3.5 or later, Go 1.24 or later, and NGINX built with OpenSSL 3.5. Or put the origin behind Tunnel. Confirm with the origin test | S3, S10, S21 |
| O4 Compliance mode | `originComplianceModes` | `[]` Info. `["pqh"]` or `["pqh","fips"]` → Cloudflare offers only hybrid groups on TLS 1.3. Any classical host in O3, any untested direct origin or any Worker `fetch()` target without PQ → Red, error 525 risk. `["fips"]` → Info, allowed groups P-256, P-384, P-521 and X25519MLKEM768 | Customer clears `pqh` until every origin and Worker target passes the origin test | S3, S4 |
| O5 Deprecated setting | `originPqeDeprecated` | Info. Cloudflare uses it only when the zone has no saved key share preference and no compliance mode. Report the value; don't build a verdict on it | Use Automatic key exchange (O2) instead | S3 |
| O6 Unscanned paths | `loadBalancers`, `spectrum`, `rules.http_request_origin`, `customHostnames.customOriginServer`, `dns.otherZone`, `dns.privateIp`, `workerRoutes` and `originless` records | Any present → Amber "verify with origin test", the scan can't see them or measures them with a different SNI. Worker `fetch()` targets follow the zone setting, so on an Enterprise zone with O2 off they likely start classical; list the outside APIs the Workers call | Customer runs `scripts/origin-test.sh` against each pool endpoint, override target, custom origin and Worker `fetch()` target | S3 |
| O7 Origin test | output of `scripts/origin-test.sh` | `PASS` on PQ only → Green. `FAIL` → Amber for that origin. `Classical groups accepted: no` → the origin accepts only PQ; keep O2 on and watch for 525s. `INVALID` (TLS inspection) or `NO_TLS_ANSWER` → Not checked, rerun from the right network | As O3 | S4 |

## Area 4. Origin authentication (programme)

| ID | Field | Rule | Fix and owner | Source |
|---|---|---|---|---|
| A1 Authenticated Origin Pulls | `aop.zoneEnabled`, `aop.zoneCerts`, `aop.hostnameCerts` | Info. Off → the origin can't tell Cloudflare from anyone else by TLS alone. On → report the certificate signatures. ML-DSA client certificates are possible with AOP | Programme, ML-DSA client certificate for AOP | S12 |
| A2 Custom Origin Trust Store | `customOriginTrustStore` | Info. Empty → origins use public CAs or Origin CA. A private ML-DSA CA here lets Cloudflare verify ML-DSA origin certificates under Full (strict) | Programme, private ML-DSA CA for origins | S12 |
| A3 Origin CA | not readable with zone permissions | Ask the customer whether origins use Cloudflare Origin CA certificates. Cloudflare plans ML-DSA Origin CA certificates for Jan 2027 (target) | Plan the swap when available | S20 |

## Area 5. Cloudflare One (users, sites, private apps)

| ID | Field | Rule | Fix and owner | Source |
|---|---|---|---|---|
| Z1 Tunnel | `accountLevel.tunnels` (versions) | cloudflared 2026.5.0 or later → Green, PQ key agreement by default over `quic` and `http2`, with fallback to classical. cloudflared 2026.12.2 or later also supports ML-DSA-44 certificate authentication in beta with `--pq` (or `--post-quantum`), which removes the classical fallback. Older → Amber, PQ only over `quic` and the API doesn't show which protocol the connector uses; verify `quic` or upgrade. Tunnels down or unused → Info | Customer upgrades cloudflared; tests `--pq` on 2026.12.2+ for ML-DSA-44 certificates and no fallback | S5, S26 |
| Z2 Device client | `deviceDefaultProfile.tunnelProtocol`, `deviceProfiles` | `masque` Green. `wireguard` → Red for PQ. MASQUE is the PQ path in the Cloudflare One Client; WireGuard is not listed as PQ | Customer switches profiles to MASQUE | S6, S15 |
| Z3 IPsec and GRE | `ipsecTunnels`, `greTunnels` | IPsec → Amber "verify", PQ (ML-KEM in IKEv2) depends on the branch device and its firmware; check the validated vendor list and the IPsec logs. `applianceSite: true` (Cloudflare One Appliance) → PQ from Appliance 2026.2.0. GRE above 0 → Amber, GRE doesn't encrypt | Customer checks device model and firmware against the list; moves sensitive traffic off GRE | S2, S6, S16 |
| Z4 Gateway inspection | `gateway.tlsDecrypt`, `gateway.fipsTls` | Info. Gateway supports X25519MLKEM768 on TLS 1.3; the egress leg is PQ only when the destination supports it. FIPS mode keeps PQ key agreement on TLS 1.3 | None | S7 |
| Z5 Gateway CA | `gatewayCerts`, `accountMtlsCerts` (the Gateway CA entry carries the signature) | Info. This is a private root the customer deploys to devices, outside the public root programs. Report the signature algorithm; don't claim breakage. Watch the changelog for Gateway CA guidance | None now | S7 |

## Area 6. Visibility and policy

| ID | Field | Rule | Fix and owner | Source |
|---|---|---|---|---|
| L1 Logpush fields | `logpush[].tlsFields` for `http_requests` jobs | Both `ClientTLSKeyExchangeGroup` and `OriginTLSKeyExchangeGroup` → Green. Missing → Amber, the SIEM can't prove PQ coverage per request. No `http_requests` job → Info. `NO_PERMISSION_OR_NOT_ENTITLED` → ask the customer for the field list or a screenshot; Administrator Read Only can't view Logpush jobs. `fieldsKnown: false` → ask too | Customer adds the two fields (plus `ClientSSLProtocol`) | S10, S25 |
| L2 Rules on the PQ field | `rules.*.relevant` matching `tls_client_key_exchange_group` | Info. Optional. Use → log or block sensitive paths unless `X25519MLKEM768`, or pass the group to the origin in a header. It acts after the handshake | Customer decision | S9 |
| L3 Workers field | not collected | Info. `request.cf.tlsClientKeyExchangeGroup` exposes the same value in Workers | Customer decision | S14 |
| L4 Security insights | `accountLevel.securityInsights.relevant` | Customer data. Report counts of TLS-related insights (`tls_ecdsa_p256`, `tls_version_old`, `hsts_not_enabled`). Use them to confirm C1, C2, V5, V8 | As the linked check | S19 for the feature; account data for the results |

## Area 7. DNS

| ID | Field | Rule | Fix and owner | Source |
|---|---|---|---|---|
| D1 DNSSEC | `dnssec` | Info. DNSSEC signatures are classical today (algorithm 13 is ECDSA P-256 with SHA-256). The P-256 distrust in browsers concerns Web PKI certificates, not DNSSEC. Off → hygiene note only | None for PQ | S23 |

## Area 8. Beyond Cloudflare (questions, not measured)

Ask and record the answers. No traffic light unless the customer answers.
- Identity providers: token signing algorithms, federation certificates, PQ roadmap.
- Internal PKI: root and intermediate CA key types and lifetimes, code signing, device certificates.
- Origin hosting: TLS stack and versions per platform (load balancers, WAF appliances, Kubernetes ingress).
- Vendors: PQ in procurement and renewals.
- Crypto inventory (CBOM) started? A named owner? The EU roadmap asks for first steps, including inventories, by the end of 2026 (S24).

## Partner services to name per finding

| Service | Covers |
|---|---|
| PQ readiness assessment | This report, rerun after 15 Jan 2027 and after big changes |
| Edge certificate migration | C1, C3, C4 |
| Origin PQ upgrade | O1 to O7, origin TLS stack, devices in front, Tunnel rollout |
| Visibility setup | L1, L2, dashboards on the key exchange fields |
| Cloudflare One hardening | Z1 to Z3, cloudflared upgrades, MASQUE, IPsec device validation |
| Crypto inventory and PQ roadmap | Area 4 and 8, CBOM, PKI, vendors, long-lived keys |
