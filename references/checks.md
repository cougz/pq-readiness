# Check catalogue

Each check names the collector field, the rule, the evidence type, the fix, who acts and the public source. Status values: **Green** (ready), **Amber** (gap or verify), **Red** (blocks PQ or breaks on a dated deadline), **Unverified** (the check matters for the score, but nothing measured, read or supplied answers it), **Info** (context, no verdict), **Not checked** (an unscored area without data; say why).

A status follows from evidence. Nothing measured is never Green. A stricter setting never scores worse without evidence of a problem.

One check can give two findings, for example for zones with different results. The second one has the ID with a `b`, such as O1b, O2b, O3b and O4b.

Evidence types, one per finding:
- **Measured**: traffic analytics or a live handshake (GraphQL, Radar test, origin test).
- **Configured**: a setting read from the API.
- **Inferred**: derived from other data (for example a CA key type from a signature algorithm). Say what would confirm it.
- **Missing**: no evidence yet. Used by Unverified findings.

Rules for every check:
- A read that fails with `NO_PERMISSION`, `ERROR` or `PARSE_ERROR`, or a field that is missing, is **Unverified** in the scored areas 1, 2, 3, 5 and 6. The findings V0, C0, O0 and Z0 name the settings and the read permission. Never fill the gap with a default.
- `NOT_ENTITLED`, `NOT_FOUND` and `NOT_AVAILABLE_ON_PLAN_OR_INVALID` mean that the product isn't in use. That is data, not a gap. The collector tells them apart by the API error code (10000 and 9109 for a missing permission, 1404 for a product without quota).
- An Unverified check counts like the worst result it can have, Red for a failed read and for V7u, Amber for the others.
- `NOT_FOUND` on a rules phase means no rules in that phase. That is data, not a gap.
- Collections from before 22 Dec 2026 use `NO_PERMISSION_OR_NOT_ENTITLED` for both cases. For custom hostnames, a successful read of the uploaded certificates then shows that the permission was there.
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
| S27 | Docs cipher suite security levels, https://developers.cloudflare.com/ssl/edge-certificates/additional-options/cipher-suites/recommendations/ |
| S28 | Docs Security Analytics, https://developers.cloudflare.com/waf/analytics/security-analytics/ |

## Area 1. Visitor connection (browser or client to Cloudflare)

| ID | Field | Rule | Fix and owner | Source |
|---|---|---|---|---|
| V1 TLS 1.3 | `settings.tls_1_3` | `on` or `zrt` Green. `off` Red, no visitor of this zone gets PQ key agreement | Customer turns TLS 1.3 on (SSL/TLS, Edge Certificates) | S2 |
| V2 Measured PQ share | `analytics.visitorPqShare`, `visitorGroups` | Info. Report the share of TLS requests with `X25519MLKEM768` in the window. It depends on the visitors' clients, not on configuration. Compare with Radar for context, with its date and population | If low with TLS 1.3 on → look at the clients (API clients, apps, old SDKs, bots). Client upgrades are the fix | S11 |
| V3 Old TLS | `analytics.oldTlsClients` (`total`, `blocked`, `automated`, `hosts`), before that `legacyTlsHosts` | Info. Requests on TLS 1.2 or older never get PQ key agreement. Name the hosts. Split the requests into blocked or challenged (`securityAction`), bots (`botManagementDecision`) and the rest. Only the rest can lead to an action. Without the split, say so and ask to check Security Analytics first | Find the clients of the remaining requests by user agent before raising the minimum TLS version | S10, S28 |
| V4 Draft Kyber | `analytics.visitorDraftKyberRequests`, `draftKyberClients` | Info when above 0, with the same split as V3. The standard group is X25519MLKEM768 | Client update, only for clients that are neither blocked nor bots | S21, S28 |
| V5 Minimum TLS | `settings.min_tls_version` and `hostnameTlsOverrides.minTls` | `1.2` or `1.3` Green. `1.0` or `1.1` Amber (hygiene; BSI TR-02102-2 recommends TLS 1.2 and 1.3 only). `1.3` locks out TLS 1.2 clients, say so | Customer raises it after V3 | S18, S22 |
| V6 TLS 1.2 ciphers | `settings.ciphers`, `hostnameTlsOverrides.ciphers`, `settings.min_tls_version`, `hostnameTlsOverrides.minTls` | An empty list means the Cloudflare default, which includes static RSA → Amber. A custom list or a hostname list with a static RSA suite (names without `ECDHE`, for example `AES128-GCM-SHA256`) → Amber. TLS 1.3 suites (`AEAD-*`) don't count. A list without static RSA, or a minimum TLS version of 1.3 → Green. Ciphers don't change TLS 1.3 key agreement | Customer selects Modern or Compatible (needs Advanced Certificate Manager), or raises the minimum TLS version to 1.3 | S18, S27 |
| V7 Radar test | `radar[]` (proxied hostnames, so this tests the Cloudflare edge, not the origin) | `X25519MLKEM768 pq=true` Green. `pq=false` on a proxied host Red (check V1 and hostname overrides). Any of `splitClientHello`, `hrrFailure`, `unknownKeyshare` Amber, a middlebox or server mishandles large or split ClientHellos. `NO_TLS_ANSWER_OR_NO_DNS` is not a finding, the record doesn't resolve publicly (apex without record, internal name). A zone with proxied records but no Radar result and no post-quantum traffic → V7u Unverified | Find the device in front (WAF appliance, load balancer) | S11 |
| V0 Unread settings | `settings`, `hostnameTlsOverrides`, `dns`, `radar` | A failed read → Unverified, counts like Red | Repeat with the named read permission | Account data |
| V8 Hygiene | `settings.hsts`, `settings.ech`, `settings.always_use_https`, `settings.0rtt` | Info, not PQ. HSTS off or short `max_age` lets a first visit downgrade to HTTP. ECH on hides the SNI. 0-RTT has replay trade-offs, unrelated to PQ | Customer decision | S18 |
| V9 Spectrum TLS | `spectrum[]` | Info when Spectrum apps are present. HTTPS Spectrum apps use the CDN TLS stack and follow zone TLS settings. TCP Spectrum apps terminate TLS independently of zone settings | Verify TCP Spectrum clients with a handshake test | S2 |

## Area 2. Edge certificates (what visitors see)

The browser root programs distrust public CA certificates with P-256 keys, Windows from 23 Feb 2027 and Chrome, Apple and Edge from 15 Mar 2027 (S1). Cloudflare plans to reissue every Cloudflare-managed edge certificate on P-384 chains and P-384 leaf keys by 15 Jan 2027 (S1). Customers act only on certificates they upload.

The API shows the signature algorithm of each certificate, not the key of the issuing CA. `ECDSAWithSHA256` very likely means a P-256 issuing CA; `ECDSAWithSHA384` a P-384 one; `SHA256WithRSA` an RSA CA, which the P-256 distrust doesn't affect. This is **Inferred**. Confirm with the customer's Security Center insight `tls_ecdsa_p256` (C5) or a chain test (`scripts/origin-test.sh <hostname> <hostname>` prints the key of every certificate in the chain).

| ID | Field | Rule | Fix and owner | Source |
|---|---|---|---|---|
| C1 Uploaded certificates | `customCerts[]` (issuer, signature, expires) | Run the chain test for every uploaded certificate; browsers reject a chain with a P-256 key in any CA certificate, not only the issuing one. A P-256 CA key anywhere in the chain → Red, dated (23 Feb 2027 Windows, 15 Mar 2027 Chrome, Apple, Edge). RSA chain → not affected by the P-256 distrust. Expiry before the deadline and the CA reissues on P-384 → Amber, verify at renewal | Customer replaces it with a certificate from a P-384 or RSA chain, or moves to a Cloudflare-managed certificate, before 23 Feb 2027 | S1 |
| C0 Unread certificates | `edgeCerts`, `customCerts`, `keyless`, `customHostnames` | A failed read → Unverified, counts like Red | Repeat with SSL and Certificates Read | Account data |
| C2 Managed certificates | `edgeCerts.active[]`, `activeEcdsaSha256` | `activeEcdsaSha256` above 0 before 15 Jan 2027 → Info "Cloudflare plans to reissue, verify after 15 Jan 2027". Check that legacy clients support P-384. After that date and still above 0 → Red, raise with Cloudflare support. Only `ECDSAWithSHA384` and RSA → Green | Customer checks legacy clients for P-384 support; partner reruns the assessment after 15 Jan 2027 | S1 |
| C3 Keyless SSL | `keyless[]` with `customCerts[].keyless` | Keyless with an RSA certificate → Red for PQ, those connections negotiate up to TLS 1.2 and get no PQ key agreement. Keyless with ECDSA → TLS 1.3 works, apply C1 to the chain | Customer moves the keyless certificate to ECDSA (on a P-384 or other non-P-256 chain) | S8 |
| C4 Custom hostnames (SaaS) | `customHostnames` | `customCert` above 0 → apply C1 to each. Cloudflare-managed SaaS certificates (`sslCa`) are in scope for the P-384 reissue by 15 Jan 2027 → apply C2. `NOT_ENTITLED` → Cloudflare for SaaS isn't in use. `NO_PERMISSION` → C0 | As C1 or C2 | S1 |
| C5 Security insight | `accountLevel.securityInsights.relevant` `tls_ecdsa_p256` | Customer data, lists hostnames whose chain has a P-256 CA. Before 15 Jan 2027 on managed certificates → expected, Info. On uploaded certificates → confirms C1 Red | As C1 or C2 | Account data; S1 for the deadlines |
| C6 Client certificates (mTLS) | `clientMtlsCerts.keys`, before that only `signatures` | Info. Classical today. The collector reads the key type and size from the certificate itself. `signatures` belongs to the issuing CA, so never report it as the client key. RSA keys below 3000 bits → compare with BSI TR-02102-1. An older collection without `keys` → say that the key type isn't known | Plan rotation of short RSA keys at the next renewal (for example ECDSA P-384 via your own CSR). Other keys go into the crypto inventory | S13 |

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
| O1 Encryption mode | `settings.ssl`, `sslAutomaticMode` | Applies to zones with `direct` or `otherZone` origins; otherwise Info. `off` or `flexible` → Red, no TLS to the origin at all. `full` → Amber, Cloudflare doesn't validate the origin certificate, so PQ key agreement protects against recorded traffic being decrypted later, but not against someone impersonating the origin. `strict` (Full strict) or `origin_pull` (Strict, SSL-only origin pull) → Green. `sslAutomaticMode` `auto` means Cloudflare's automatic mode picks the mode; report it | Customer moves to Full (strict) after the origin has a valid certificate | S17 |
| O1r, O1p Mode overrides | `pageRuleTlsOverrides`, `rules.http_config_settings.relevant` | An active Page Rule or Configuration Rule that reaches a `direct` or `otherZone` hostname. `off` or `flexible` → O1r Red. `full` on a stricter zone → O1p Amber. A rule for other hostnames → no finding. If the expression doesn't name exact hostnames, assume that it reaches all of them | Customer removes the override or sets it to Full (strict) | S17 |
| O2 Automatic key exchange | `autoOriginKex`, `plan` | Covers zones with proxied web records and names the others. `true` with at least one `direct` origin → Green. `true` without one → Info, the scan has nothing to test. `false` → Cloudflare stops scanning origins and keeps any saved preference. Enterprise plan with `false` → Amber. With no direct, otherZone or Worker targets, say the gap is latent. Free, Pro or Business with `false` → Info; their default already offers X25519MLKEM768, with an X25519 key share first | Customer turns it on (SSL/TLS, Overview, Configure, Origin connection and post-quantum encryption). It is on by default only for new zones | S3 |
| O8 Offer to origins | `plan`, `originComplianceModes`, `analytics.originGroups`, `originPqHosts` | Enterprise zones with direct, otherZone or Worker targets. Until Cloudflare saves a preference, it offers only classical groups, also when O2 is on, and the API doesn't show the preference. Tunnel, `100::` and other origins that the scan can't reach never produce one. A measured `X25519MLKEM768` group or `pqh` settles it. Otherwise Unverified | Wait for the first scan and check the group in the logs. Where the scan reaches no target, test every target, then select `pqh` | S3, S10 |
| O3 Measured origin groups | `analytics.originGroups`, `originPqHosts`, `originClassicalHosts`, `originDraftHosts`, `originNoneHosts` | Host with `X25519MLKEM768` → Green. Classical group → Amber per host, the origin or a device in front doesn't negotiate PQ (or O2 is off). `X25519Kyber768Draft00` → O3d Amber, the draft isn't the standard group. `NONE` on a `direct` or `otherZone` host → Red, plain HTTP or static RSA to that origin. `NONE` on `tunnel`, `cloudflareProduct` or `originless` → Info. `notInDns` host with `NONE` or a classical group → Amber, find the origin | Upgrade the origin TLS stack and devices in front. S21 lists stacks with PQ key agreement on by default, for example OpenSSL 3.5 or later, Go 1.24 or later, and NGINX built with OpenSSL 3.5. Or put the origin behind Tunnel. Confirm with the origin test | S3, S10, S21 |
| O3u Untested origins | `dns.directOrigins`, `dns.counts.direct` | A direct origin with neither a measured group nor an origin test, for example only `UNK` → Unverified. Records beyond the 40 that the collector lists count as untested unless they are listed | Run the origin test against each one | S4, S10 |
| O4 Compliance mode | `originComplianceModes` | `[]` Info. `["pqh"]` or `["pqh","fips"]` → Cloudflare offers only hybrid groups on TLS 1.3. A failed origin test or a measured classical or `NONE` group on a direct, otherZone or unknown host → Red, error 525 risk. A target without a test or measurement, including Worker `fetch()` targets, or one on the draft group → Amber. Every known target passes → Green. No target at all → Info. A passed origin test clears a target that was measured classical. `["fips"]` → Info, allowed groups P-256, P-384, P-521 and X25519MLKEM768 | Red, upgrade the target or clear `pqh`. Amber, run the origin tests | S3, S4 |
| O5 Deprecated setting | `originPqeDeprecated` | Info. Cloudflare uses it only when the zone has no saved key share preference and no compliance mode. Report the value; don't build a verdict on it | Use Automatic key exchange (O2) instead | S3 |
| O6 Unscanned paths | `loadBalancers`, `spectrum`, `rules.http_request_origin`, `customHostnames.customOriginServer`, `dns.otherZone`, `dns.privateIp`, `workerRoutes` and `originless` records | Any present → Unverified, the scan can't see them or measures them with a different SNI, and the account data doesn't list their targets. If the person who runs the assessment states that the tests cover every target → Green when all pass, Info when one fails (O7f has the detail) or when there is no further target | Customer runs `scripts/origin-test.sh` against each pool endpoint, override target, custom origin and Worker `fetch()` target | S3, S4 |
| O7, O7f Origin test | output of `scripts/origin-test.sh`, from `origin-*.txt` (CLI) or the start page (Worker) | `PASS` → O7 Green. `FAIL` → O7f Amber. A test counts for a direct origin only if the target is the content of the DNS record and the SNI is its hostname. The latest test per target wins. A test against a proxied hostname reaches the Cloudflare edge and doesn't count. `Classical groups accepted: no` → the origin accepts only PQ; keep O2 on and watch for 525s. `INVALID` (TLS inspection) or `NO_TLS_ANSWER` → doesn't count, rerun from the right network | As O3 | S4 |
| O0 Unread settings | `dns`, `settings`, `autoOriginKex`, `originComplianceModes`, `analytics`, `pageRuleTlsOverrides`, `rules`, `loadBalancers`, `spectrum`, `workerRoutes`, `customHostnames` | A failed read → Unverified, counts like Red | Repeat with the named read permission | Account data |

## Area 4. Origin authentication (programme)

| ID | Field | Rule | Fix and owner | Source |
|---|---|---|---|---|
| A1 Authenticated Origin Pulls | `aop.zoneEnabled`, `aop.zoneCerts`, `aop.hostnameCerts` | Info. Off → the origin can't tell Cloudflare from anyone else by TLS alone. On → report the certificate signatures. ML-DSA client certificates are possible with AOP | Programme, ML-DSA client certificate for AOP | S12 |
| A2 Custom Origin Trust Store | `customOriginTrustStore` | Info. Empty → origins use public CAs or Origin CA. A private ML-DSA CA here lets Cloudflare verify ML-DSA origin certificates under Full (strict) | Programme, private ML-DSA CA for origins | S12 |
| A3 Origin CA | not readable with zone permissions | Ask the customer whether origins use Cloudflare Origin CA certificates. Cloudflare plans ML-DSA Origin CA certificates for Jan 2027 (target) | Plan the swap when available | S20 |

## Area 5. Cloudflare One (users, sites, private apps)

| ID | Field | Rule | Fix and owner | Source |
|---|---|---|---|---|
| Z1 Tunnel | `accountLevel.tunnels` (versions) | cloudflared 2026.5.0 or later → Green, PQ key agreement by default over `quic` and `http2`, with fallback to classical. cloudflared 2026.12.2 or later also supports ML-DSA-44 certificate authentication in beta with `--pq` (or `--post-quantum`), which removes the classical fallback. Older → Amber, PQ only over `quic` and the API doesn't show which protocol the connector uses; verify `quic` or upgrade. No version reported → Z0. Tunnels down or unused → Info | Customer upgrades cloudflared; tests `--pq` on 2026.12.2+ for ML-DSA-44 certificates and no fallback | S5, S26 |
| Z2 Device client | `deviceDefaultProfile.tunnelProtocol`, `deviceProfiles` | `masque` on every profile Green. `wireguard` → Red for PQ. A profile without a protocol → Z0. MASQUE is the PQ path in the Cloudflare One Client; WireGuard is not listed as PQ | Customer switches profiles to MASQUE | S6, S15 |
| Z3 IPsec | `ipsecTunnels`, `ipsecTunnels[].applianceVersions`, IKE status from `ipsec-<tunnel>.txt` (CLI) or the start page (Worker) | The API doesn't show the key agreement. Status of an established tunnel that names ML-KEM-768 or ML-KEM-1024 → proven. Established with a classical group only → Z3c Amber. A configured proposal isn't proof. Cloudflare One Appliance → proven from version 2026.2.0, Amber below, unverified without a version. All tunnels proven → Green. Any other → Unverified | Customer checks device model and firmware against the list of tested vendors and supplies the IKE status | S2, S16 |
| Z3b GRE | `greTunnels` | Above 0 → Amber, GRE doesn't encrypt | Customer moves sensitive traffic off GRE | S2, S6 |
| Z0 Unread settings | `tunnels`, `deviceDefaultProfile`, `deviceProfiles`, `ipsecTunnels`, `greTunnels` | A failed read → Unverified, counts like Red. `NOT_FOUND` or `NOT_ENTITLED` → the product isn't in use | Repeat with the named read permission | Account data |
| Z4 Gateway inspection | `gateway.tlsDecrypt`, `gateway.fipsTls` | Info. Gateway supports X25519MLKEM768 on TLS 1.3; the egress leg is PQ only when the destination supports it. FIPS mode keeps PQ key agreement on TLS 1.3 | None | S7 |
| Z5 Gateway CA | `gatewayCerts`, `accountMtlsCerts` (the Gateway CA entry carries the signature) | Info. This is a private root the customer deploys to devices, outside the public root programs. Report the signature algorithm; don't claim breakage. Watch the changelog for Gateway CA guidance | None now | S7 |

## Area 6. Visibility and policy

| ID | Field | Rule | Fix and owner | Source |
|---|---|---|---|---|
| L1, L1u Logpush fields | `logpush[].tlsFields` for `http_requests` jobs | Both `ClientTLSKeyExchangeGroup` and `OriginTLSKeyExchangeGroup` → Green. Missing → Amber, the SIEM can't prove PQ coverage per request. No `http_requests` job → Info. `NO_PERMISSION` or `fieldsKnown: false` → L1u Unverified. Reading Logpush jobs needs a write permission, so a read-only sign-in always ends here. Never ask for that permission | Customer checks the jobs in the dashboard and adds the two fields (plus `ClientSSLProtocol`) | S10, S25 |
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
| Origin PQ upgrade | O1 to O8, origin TLS stack, devices in front, Tunnel rollout |
| Visibility setup | L1, L2, dashboards on the key exchange fields |
| Cloudflare One hardening | Z1 to Z3c, cloudflared upgrades, MASQUE, IPsec device validation |
| Crypto inventory and PQ roadmap | Area 4 and 8, CBOM, PKI, vendors, long-lived keys |
