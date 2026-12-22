# Post-quantum readiness of Example AG

> Read-only assessment of Cloudflare settings, collected on 22 Dec 2026. Rules version 2026-12-22. Code set every status, the score, the findings and the actions. Only the summary may be written by AI.

- **Readiness score** 50 / 100, Not confirmed. Evidence for 1 of 4 areas. Unverified checks count like the worst result they can have. With evidence for all of them, the score can reach 75.
- **Account** Example AG Production (Enterprise, Free), 4 zones
- **Collected** 22 Dec 2026, Analytics window 24 hours
- **Prepared by** Example Partner GmbH
- **Visitor post-quantum share overall** 92.5%

## Summary

Example AG scores 50 of 100, and its readiness for post-quantum encryption is not confirmed. Evidence is missing for 3 of the 4 scored areas. Every tested hostname offers X25519MLKEM768, and 65 to 93% of TLS requests per zone used it in the last 24 hours. example.org requires post-quantum key agreement to origins (compliance mode `pqh`), and some targets there have no test. Testing them is the first step.

## Status by area

| # | Area | Status | Result | Reason |
|---|---|---|---|---|
| 1 | Visitor connection | Amber | 65 to 93% post-quantum per zone | Every zone supports TLS 1.3. In the last 24 hours, 90.6% of TLS requests on example.org, 64.9% of TLS requests on example.io and 92.6% of TLS requests on example.com used X25519MLKEM768. Radar found post-quantum support on all 12 hostnames it tested. |
| 2 | Edge certificates | Info | 48 certificates to reissue by 15 Jan | The zones have no uploaded or Keyless certificates. Cloudflare plans to reissue the 48 managed ECDSAWithSHA256 certificates on P-384 by 15 Jan 2027. |
| 3 | Origin connection | Unverified | Origin paths without a test | All proxied hostnames go to Cloudflare Tunnel, Workers or other Cloudflare products. Some origin paths, such as Worker calls or load balancer pools, have no test. Nothing measured shows that Cloudflare offers post-quantum key agreement to the origins of example.io and example.com. |
| 4 | Origin authentication | Info | Not needed for today's origins | Authenticated Origin Pulls is off and the Custom Origin Trust Store is empty. All origins are Tunnel or Cloudflare products, so neither is needed today. |
| 5 | Cloudflare One | Unverified | MASQUE everywhere, 2 IPsec tunnels to check | The tunnel runs cloudflared 2026.10.3. Every device profile uses MASQUE. Nothing shows the key agreement of 2 IPsec tunnels. |
| 6 | Visibility and policy | Unverified | Logpush fields not verified | The Logpush jobs of example.org, example.io, example.com and example.net couldn't be checked with read access. No rule uses the key exchange field yet. |
| 7 | DNS | Info | DNSSEC on 2 of 4 zones | example.io and example.com sign with DNSSEC algorithm 13. example.org and example.net have DNSSEC off. |

## Measured in the last 24 hours

| Zone | Post-quantum share | TLS requests |
|---|---|---|
| example.org | 90.6% | 406 |
| example.io | 64.9% | 148 |
| example.com | 92.6% | 87,083 |

## What is already in place

- Every zone supports TLS 1.3 and Encrypted Client Hello.
- No zone accepts TLS 1.0 or 1.1.
- The zones have no uploaded or Keyless certificates, so the 2027 browser deadlines need no work there.
- Automatic key exchange is on for example.org, example.io and example.com. The scan has no public origin to test there. example.net has no proxied web records and isn't part of this check.
- The tunnel `office-tunnel` runs cloudflared 2026.10.3 with 8 connections. This version uses post-quantum key agreement by default.
- Every device profile uses MASQUE, the post-quantum tunnel protocol of the Cloudflare One Client.
- Gateway TLS decryption is on and uses post-quantum key agreement on TLS 1.3. FIPS mode would keep it.

## Action plan

### This week

1. Run the origin test against every target of example.org, because `pqh` is on. (finding O4)

### This quarter

1. Remove the static RSA cipher suites on example.net. (finding V6)
2. Confirm that Cloudflare offers X25519MLKEM768 to the origins of example.io and example.com. (finding O8)
3. List the outside APIs that the Workers call, and run the origin test against them. (finding O6)
4. Collect the IKE status of branch-1 and branch-2 and check that it shows ML-KEM. (finding Z3)
5. Check in the dashboard that the Logpush jobs send both key exchange fields. (finding L1u)
6. Find and update the clients behind 1 request with TLS 1.2 or older on example.io. (finding V3)
7. After 15 Jan 2027, rerun the assessment and confirm that the managed certificates use P-384. (finding C2)
8. Add `--pq` on cloudflared 2026.12.2+ to test ML-DSA-44 certificates in beta and remove the classical fallback. (finding Z1)

### Programme

1. Roll out post-quantum ML-DSA-44 certificates across all tunnel replicas on cloudflared 2026.12.2 or later once out of beta. Cloudflare plans them as the default in Feb 2027.
2. Check the systems outside Cloudflare, starting with the identity providers, the internal PKI and the TLS stack of each origin service. Start a crypto inventory.

## Key dates

| Date | Event |
|---|---|
| 22 Dec 2026 | Data collected |
| 15 Jan 2027 | Cloudflare plans to reissue managed certificates on P-384 |
| 18 Jan 2027 | Rerun this assessment |
| 23 Feb 2027 | Windows distrusts P-256 CA certificates |
| 15 Mar 2027 | Chrome, Apple and Edge distrust P-256 CA certificates |

## Findings

### O4 · Amber · Origin connection

example.org requires post-quantum key agreement to origins (compliance mode `pqh`), and some targets there have no test.

- **Evidence** Configured
- **Zones** example.org
- **Why it matters** No target is known to fail. A target without a hybrid group on TLS 1.3 would fail with error 525.
- **Fix** Run the origin test against every origin and every outside service that the Workers call. Watch for error 525 until then.
- **Owner** customer
- **Partner service** Origin PQ upgrade
- **Sources** [S3](https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/), [S4](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-to-origin/)

### V6 · Amber · Visitor connection

example.net uses Cloudflare's default cipher list, which includes suites with static RSA key exchange for TLS 1.2.

- **Evidence** Configured
- **Zones** example.net
- **Why it matters** Static RSA key exchange has no forward secrecy. It affects only clients on TLS 1.2 and doesn't change TLS 1.3 key agreement.
- **Fix** Set the cipher suites to Modern or Compatible, which needs Advanced Certificate Manager. Where no client needs TLS 1.2, a minimum TLS version of 1.3 has the same effect.
- **Owner** customer
- **Partner service** Edge certificate migration
- **Sources** [S18](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/minimum-tls/), [S27](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/cipher-suites/recommendations/)

### L1u · Unverified · Visibility and policy

The Logpush jobs of example.org, example.io, example.com and example.net couldn't be checked with read access.

- **Evidence** Missing
- **Zones** example.org, example.io, example.com, example.net
- **Why it matters** Cloudflare shows Logpush jobs only to access that may also change them. This assessment stays read-only and doesn't ask for that.
- **Fix** Open Logpush in the dashboard and check that each HTTP requests job sends `ClientTLSKeyExchangeGroup` and `OriginTLSKeyExchangeGroup`.
- **Owner** customer
- **Partner service** Visibility setup
- **Sources** [S10](https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/zone/http_requests/), [S25](https://developers.cloudflare.com/logs/logpush/permissions/)

### O6 · Unverified · Origin connection

9 hostnames point to Workers through `100::` records, 1 on example.org, 1 on example.io and 7 on example.com. The API doesn't show which outside services these Workers call.

- **Evidence** Missing
- **Zones** example.org, example.io, example.com
- **Why it matters** Automatic key exchange doesn't scan these paths, or scans them with a different SNI. Worker `fetch()` calls follow the zone setting in O2.
- **Fix** List each pool endpoint, override target and outside API that the Workers call, and run the origin test against each one. Add the outputs to the next assessment and confirm that the list is complete.
- **Owner** customer
- **Partner service** Origin PQ upgrade
- **Sources** [S3](https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/)

### O8 · Unverified · Origin connection

Nothing measured shows that Cloudflare offers X25519MLKEM768 to the origins of example.io and example.com. example.io and example.com have no public origin that Automatic key exchange can scan, so the scan can't save a preference there.

- **Evidence** Inferred
- **Zones** example.io, example.com
- **Why it matters** Until Cloudflare saves a preference, an Enterprise zone offers origins only classical groups, also for Worker `fetch()` calls. The API doesn't show whether a preference exists.
- **Fix** Keep Automatic key exchange on where the zone has public origins, the first scan can take several weeks. Where the scan can't reach a target, test every target and then select the compliance requirement Post-quantum hybrid.
- **Owner** customer
- **To confirm** A request to an origin that shows `X25519MLKEM768` in `OriginTLSKeyExchangeGroup` confirms the offer.
- **Partner service** Origin PQ upgrade
- **Sources** [S3](https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/), [S10](https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/zone/http_requests/)

### Z3 · Unverified · Cloudflare One

Nothing shows which key agreement the IPsec tunnels branch-1 and branch-2 use. The API doesn't return it.

- **Evidence** Missing
- **Why it matters** IPsec uses ML-KEM only when the branch device and its firmware support it.
- **Fix** Compare each device with Cloudflare's list of tested vendors. Then copy the status of the established IKE tunnel from the device and add it to the next assessment. It has to name ML-KEM-768 or ML-KEM-1024.
- **Owner** customer
- **Partner service** Cloudflare One hardening
- **Sources** [S2](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-cloudflare-products/), [S16](https://developers.cloudflare.com/cloudflare-wan/reference/gre-ipsec-tunnels/#tested-third-party-vendor-interoperability)

### Z1 · Green · Cloudflare One

The tunnel `office-tunnel` is healthy, with 8 connections on cloudflared 2026.10.3.

- **Evidence** Configured
- **Why it matters** This version uses post-quantum key agreement by default over QUIC and HTTP/2, and falls back to classical key agreement if needed.
- **Fix** Upgrade to cloudflared 2026.12.2 or later and add `--pq` (or `--post-quantum`) to turn on ML-DSA-44 certificates in beta and remove the classical fallback.
- **Owner** customer
- **Partner service** Cloudflare One hardening
- **Sources** [S5](https://developers.cloudflare.com/tunnel/reference/run-parameters/#post-quantum), [S26](https://developers.cloudflare.com/changelog/post/2026-12-17-pq-mldsa-certificates/)

### A1 · Info · Origin authentication

Authenticated Origin Pulls is off on every zone.

- **Evidence** Configured
- **Why it matters** All origins are Tunnel or Cloudflare products, so it isn't needed today.
- **Fix** No action needed.
- **Owner** customer
- **Partner service** Crypto inventory and PQ roadmap
- **Sources** [S12](https://blog.cloudflare.com/post-quantum-authentication-to-origins/)

### C2 · Info · Edge certificates

48 active managed certificates use ECDSAWithSHA256, 6 on example.org, 1 on example.io and 41 on example.com. This signature points to a P-256 issuing CA.

- **Evidence** Inferred
- **Zones** example.org, example.io, example.com
- **Why it matters** Windows distrusts P-256 CA certificates from 23 Feb 2027, and Chrome, Apple and Edge from 15 Mar 2027. Cloudflare plans to reissue managed certificates on P-384 by 15 Jan 2027.
- **Fix** No action now. After 15 Jan 2027, rerun the assessment and confirm that only ECDSAWithSHA384 and RSA certificates remain.
- **Owner** partner
- **To confirm** A chain test shows the key type of the issuing CA.
- **Partner service** PQ readiness assessment
- **Sources** [S1](https://blog.cloudflare.com/pq-your-domain/)

### C6 · Info · Edge certificates

example.com has 1 active mTLS client certificate. The client keys are ECDSA P-256 (1).

- **Evidence** Configured
- **Zones** example.com
- **Why it matters** Client certificates are classical today. They prove who the client is and don't change the key agreement.
- **Fix** Add the client certificates to the crypto inventory. No change is needed now.
- **Owner** customer
- **Partner service** Edge certificate migration
- **Sources** [S13](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html)

### D1 · Info · DNS

example.io and example.com sign with DNSSEC algorithm 13. example.org and example.net have DNSSEC off.

- **Evidence** Configured
- **Zones** example.io, example.com
- **Why it matters** DNSSEC signatures are classical today. Algorithm 13 is ECDSA P-256 with SHA-256. The P-256 distrust in browsers concerns certificates, not DNSSEC.
- **Fix** No action needed for post-quantum.
- **Owner** none
- **Sources** [S23](https://www.rfc-editor.org/rfc/rfc8624.html)

### L2 · Info · Visibility and policy

No rule uses the field `cf.tls_client_key_exchange_group`.

- **Evidence** Configured
- **Why it matters** A rule that logs this field on sensitive paths shows which visitors don't use post-quantum key agreement, without blocking them. Workers can read the same value as `request.cf.tlsClientKeyExchangeGroup`.
- **Fix** Decide whether you want such a log rule.
- **Owner** customer
- **Partner service** Visibility setup
- **Sources** [S9](https://developers.cloudflare.com/changelog/post/2026-12-11-tls-client-key-exchange-group/), [S14](https://developers.cloudflare.com/workers/runtime-apis/request/)

### O3 · Info · Origin connection

96,835 origin requests show the key exchange group `NONE`. All of them went to Tunnel, Worker or Cloudflare product hostnames. The other origin requests show `UNK`.

- **Evidence** Measured
- **Zones** example.org, example.com
- **Why it matters** `NONE` means static RSA or no TLS. Requests to these hostnames don't open a TLS connection from the zone to an origin, so `NONE` is expected. No direct origin is affected.
- **Fix** No action needed.
- **Owner** none
- **Sources** [S10](https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/zone/http_requests/)

### V3 · Info · Visitor connection

In the last 24 hours, example.io received 4 TLS 1.2 requests. Cloudflare blocked or challenged 3 of 4 requests.

- **Evidence** Measured
- **Zones** example.io
- **Why it matters** Clients on TLS 1.2 or older can't use post-quantum key agreement. They would also fail if the minimum TLS version moved to 1.3.
- **Fix** Find the client behind the remaining request by its user agent and update it.
- **Owner** customer
- **Partner service** Visibility setup
- **Sources** [S10](https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/zone/http_requests/), [S28](https://developers.cloudflare.com/waf/analytics/security-analytics/)

### V4 · Info · Visitor connection

18 requests used X25519Kyber768Draft00, the draft version of the post-quantum group. Cloudflare blocked or challenged 14 of 18 requests, and 4 more came from bots.

- **Evidence** Measured
- **Zones** example.org, example.io, example.com
- **Why it matters** Software that sends this group is old. The standard group is X25519MLKEM768.
- **Fix** No client needs an update.
- **Owner** customer
- **Sources** [S21](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/), [S28](https://developers.cloudflare.com/waf/analytics/security-analytics/)

### V8 · Info · Visitor connection

HSTS is off on example.org and example.io.

- **Evidence** Configured
- **Zones** example.org, example.io
- **Why it matters** This isn't a post-quantum issue. Without HSTS, an attacker can downgrade a first visit to HTTP.
- **Fix** Decide whether to turn on HSTS under SSL/TLS, Edge Certificates.
- **Owner** customer
- **Sources** [S18](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/minimum-tls/)

### Z5 · Info · Cloudflare One

Cloudflare manages the Gateway CA. It uses ECDSAWithSHA256 and is valid until 30 Oct 2030.

- **Evidence** Configured
- **Why it matters** This is a private root on managed devices, outside the browser root programs. Cloudflare has announced no change for it.
- **Fix** Watch the Cloudflare changelog.
- **Owner** partner
- **Sources** [S7](https://developers.cloudflare.com/cloudflare-one/traffic-controls/http-policies/tls-decryption/)

## Coverage and limits

- No origin test was supplied, and the zones have no direct origins.
- Origin CA certificates (check A3) weren't checked, because zone permissions can't read them.
- The analytics cover 24 hours. example.net had no measured TLS traffic in that window.
- The certificate signature only suggests the key type of the issuing CA (C2).

## Method

A partner engineer ran the collector through the Cloudflare API MCP server.

The collector `scripts/collect.js`, version 2026-12-22a, ran 2 times through the Cloudflare API MCP server and read 4 zones plus the account. It made 129 successful reads. The API denied 8 reads, found nothing for 15 and refused 1 as not available on the plan. The rules version is 2026-12-22.

Visitor and origin key exchange groups come from the GraphQL dataset `httpRequestsAdaptiveGroups` for 24 hours. The Radar test `post_quantum/tls/support` checked the 12 busiest proxied hostnames.

## Facts per zone

|  | example.org | example.io | example.com | example.net |
|---|---|---|---|---|
| Plan | Enterprise | Enterprise | Enterprise | Free |
| Encryption mode | Full (strict) | Full (strict), set automatically | Full (strict), set automatically | Full |
| Minimum TLS / TLS 1.3 / ECH | 1.3 / on / on | 1.2 / on / on | 1.2 / on with 0-RTT / on | 1.2 / on / on |
| TLS 1.2 ciphers | Cloudflare default, incl. static RSA | 6 ECDHE | 6 ECDHE | Cloudflare default, incl. static RSA |
| Automatic key exchange | on | on | on | off |
| Compliance mode | pqh | none | none | none |
| Certificates (active) | Google 6 ECDSAWithSHA256, 1 ECDSAWithSHA384, 7 RSA | Lets_encrypt 1 ECDSAWithSHA256, 1 ECDSAWithSHA384, 2 RSA | Google 41 ECDSAWithSHA256, 4 ECDSAWithSHA384, 45 RSA | Lets_encrypt 0 ECDSAWithSHA256, 1 ECDSAWithSHA384, 0 RSA |
| Proxied web records | 2 Cloudflare product, 1 Worker | 1 Worker | 27 Tunnel, 3 Cloudflare product, 7 Worker | none |
| Origin groups (24 h) | UNK, NONE | UNK | NONE, UNK | none |
| Logpush TLS fields | not readable | not readable | not readable | not readable |
| DNSSEC | off | ECDSAP256SHA256 | ECDSAP256SHA256 | off |
| HSTS | off | off | 1 day | off |

## Sources

- S1. Ahead of the deadline, upgrading your domain's cryptography, 11 Dec 2026, https://blog.cloudflare.com/pq-your-domain/
- S2. PQC in Cloudflare products, https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-cloudflare-products/
- S3. Automatic key exchange to origins (updated 15 Dec 2026), https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/
- S4. Post-quantum between Cloudflare and origin servers, https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-to-origin/
- S5. cloudflared run parameters, https://developers.cloudflare.com/tunnel/reference/run-parameters/#post-quantum
- S7. Gateway TLS decryption, https://developers.cloudflare.com/cloudflare-one/traffic-controls/http-policies/tls-decryption/
- S9. Changelog 11 Dec 2026 and field reference `cf.tls_client_key_exchange_group`, https://developers.cloudflare.com/changelog/post/2026-12-11-tls-client-key-exchange-group/
- S10. Logpush HTTP requests dataset, https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/zone/http_requests/
- S11. Radar post-quantum page and test, https://radar.cloudflare.com/post-quantum
- S12. Post-quantum authentication to origins, https://blog.cloudflare.com/post-quantum-authentication-to-origins/
- S13. BSI TR-02102-1, https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html
- S14. Workers Request `cf` properties, https://developers.cloudflare.com/workers/runtime-apis/request/
- S16. Cloudflare WAN tunnels, tested vendors, https://developers.cloudflare.com/cloudflare-wan/reference/gre-ipsec-tunnels/#tested-third-party-vendor-interoperability
- S18. Minimum TLS version, https://developers.cloudflare.com/ssl/edge-certificates/additional-options/minimum-tls/
- S21. PQC support (browsers, libraries, servers), https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/
- S23. RFC 8624, DNSSEC algorithm requirements, https://www.rfc-editor.org/rfc/rfc8624.html
- S25. Logpush permissions, https://developers.cloudflare.com/logs/logpush/permissions/
- S26. Changelog 17 Dec 2026, Post-quantum ML-DSA-44 certificates available in Cloudflare Tunnel beta, https://developers.cloudflare.com/changelog/post/2026-12-17-pq-mldsa-certificates/
- S27. cipher suite security levels, https://developers.cloudflare.com/ssl/edge-certificates/additional-options/cipher-suites/recommendations/
- S28. Security Analytics, https://developers.cloudflare.com/waf/analytics/security-analytics/

---

_The score shows where to start. It is not a certification. The assessment only read settings and changed nothing. Product facts link to public Cloudflare sources._
