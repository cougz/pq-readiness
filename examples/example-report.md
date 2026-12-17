# Post-quantum readiness of Example AG

> Read-only assessment of Cloudflare settings, collected on 17 Dec 2026. Rules version 2026-12-17. Code set every status, the score, the findings and the actions. Only the summary may be written by AI.

- **Readiness score** 67 / 100, Mostly ready
- **Account** Example AG Production (Enterprise, Free), 4 zones
- **Collected** 17 Dec 2026, Analytics window 24 hours
- **Prepared by** Example Partner GmbH
- **Visitor post-quantum share overall** 90.8%

## Summary

Example AG scores 67 of 100 and is mostly ready for post-quantum encryption. Every zone supports TLS 1.3 and Encrypted Client Hello, and no zone accepts TLS 1.0 or 1.1. The most important gap is that Automatic key exchange is off on example.org, example.io and example.com, all three Enterprise zones. The first action this week is to turn on Automatic key exchange on example.org, example.io and example.com.

_The summary was written by AI from the finished report and checked by a lint._

## Status by area

| # | Area | Status | Result | Reason |
|---|---|---|---|---|
| 1 | Visitor connection | Green | 68 to 91% post-quantum per zone | Every zone supports TLS 1.3. In the last 24 hours, 72.7% of TLS requests on example.org, 68.3% of TLS requests on example.io and 91.3% of TLS requests on example.com used X25519MLKEM768. Radar found post-quantum support on all 14 hostnames it tested. |
| 2 | Edge certificates | Info | 54 certificates to reissue by 15 Jan | The zones have no uploaded or Keyless certificates. Cloudflare plans to reissue the 54 managed ECDSAWithSHA256 certificates on P-384 by 15 Jan 2027. |
| 3 | Origin connection | Amber | Automatic key exchange off on 3 zones | Automatic key exchange is off on the three Enterprise zones. Outbound calls from 11 Worker hostnames follow this setting. All proxied hostnames go to Cloudflare Tunnel, Workers or other Cloudflare products. |
| 4 | Origin authentication | Info | Not needed for today's origins | Authenticated Origin Pulls is off and the Custom Origin Trust Store is empty. All origins are Tunnel or Cloudflare products, so neither is needed today. |
| 5 | Cloudflare One | Amber | MASQUE everywhere, 2 IPsec tunnels to check | The tunnel runs cloudflared 2026.10.3. Every device profile uses MASQUE. The branch devices behind 2 IPsec tunnels still need a check. |
| 6 | Visibility and policy | Info | Logpush jobs not readable | The Logpush jobs couldn't be read, so the key exchange fields weren't checked. No rule uses the key exchange field yet. |
| 7 | DNS | Info | DNSSEC on 2 of 4 zones | example.io and example.com sign with DNSSEC algorithm 13. example.org and example.net have DNSSEC off. |

## Measured in the last 24 hours

| Zone | Post-quantum share | TLS requests |
|---|---|---|
| example.org | 72.7% | 2,129 |
| example.io | 68.3% | 41 |
| example.com | 91.3% | 86,736 |

## What is already in place

- Every zone supports TLS 1.3 and Encrypted Client Hello.
- No zone accepts TLS 1.0 or 1.1. On example.io and example.com, TLS 1.2 offers only ECDHE ciphers and no static RSA.
- The zones have no uploaded or Keyless certificates, so the 2027 browser deadlines need no work there.
- No zone requires post-quantum key agreement to origins, so no origin can fail with error 525.
- The tunnel `tunnel-prod` runs cloudflared 2026.10.3 with 8 connections. This version uses post-quantum key agreement by default.
- Every device profile uses MASQUE, the post-quantum tunnel protocol of the Cloudflare One Client.
- Gateway TLS decryption is on and uses post-quantum key agreement on TLS 1.3. FIPS mode would keep it.

## Action plan

### This week

1. Turn on Automatic key exchange on example.org, example.io and example.com. (finding O2)

### This quarter

1. List the outside APIs that the Workers call, and run the origin test against them. (finding O6)
2. Confirm that the devices behind branch-1 and branch-2 negotiate ML-KEM. (finding Z3)
3. Find and update the clients that still use TLS 1.2 on example.io and example.com. (finding V3)
4. After 15 Jan 2027, rerun the assessment and confirm that the managed certificates use P-384. (finding C2)
5. Switch example.org to Full (strict). (finding O1)
6. Add `--post-quantum` to the tunnels if you want no classical fallback. (finding Z1)

### Programme

1. Issue the mTLS client certificates with ECDSA P-384 at the next rotation. (finding C6)
2. Move the tunnel connections to post-quantum certificates once Cloudflare ships them. Cloudflare plans them behind a flag in Jan 2027 and as the default in Feb 2027.
3. Check the systems outside Cloudflare, starting with the identity providers, the internal PKI and the TLS stack of each origin service. Start a crypto inventory.

## Key dates

| Date | Event |
|---|---|
| 17 Dec 2026 | Data collected |
| 15 Jan 2027 | Cloudflare plans to reissue managed certificates on P-384 |
| 18 Jan 2027 | Rerun this assessment |
| 23 Feb 2027 | Windows distrusts P-256 CA certificates |
| 15 Mar 2027 | Chrome, Apple and Edge distrust P-256 CA certificates |

## Findings

### O2 · Amber · Origin connection

Automatic key exchange is off on example.org, example.io and example.com. All three are Enterprise zones.

- **Evidence** Configured
- **Zones** example.org, example.io, example.com
- **Why it matters** With the setting off, Cloudflare doesn't scan the origins for post-quantum support. On Enterprise zones without a saved preference, Cloudflare then offers origins only classical key agreement. Worker `fetch()` calls follow the same setting.
- **Fix** Turn on Automatic key exchange in each zone under SSL/TLS, Overview, Configure. Cloudflare first tries a new preference on 1% of traffic and rolls it back if errors appear.
- **Owner** customer
- **Partner service** Origin PQ upgrade
- **Sources** [S3](https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/)

### O6 · Amber · Origin connection

11 hostnames point to Workers through `100::` records, 2 on example.org, 1 on example.io and 8 on example.com. The API doesn't show which outside services these Workers call.

- **Evidence** Configured
- **Zones** example.org, example.io, example.com
- **Why it matters** Automatic key exchange doesn't scan these paths, or scans them with a different SNI. Worker `fetch()` calls follow the zone setting in O2.
- **Fix** List each pool endpoint, override target and outside API that the Workers call, and run the origin test against each one.
- **Owner** customer
- **Partner service** Origin PQ upgrade
- **Sources** [S3](https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/)

### Z3 · Amber · Cloudflare One

The IPsec tunnels branch-1 and branch-2 connect to devices that aren't Cloudflare One Appliances. The API doesn't show which key agreement IKE uses.

- **Evidence** Configured
- **Why it matters** IPsec uses ML-KEM only when the branch device and its firmware support it.
- **Fix** Compare each device model and firmware with Cloudflare's list of tested vendors. Then check the IPsec logs for ML-KEM.
- **Owner** customer
- **Partner service** Cloudflare One hardening
- **Sources** [S2](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-cloudflare-products/), [S16](https://developers.cloudflare.com/cloudflare-wan/reference/gre-ipsec-tunnels/#tested-third-party-vendor-interoperability)

### Z1 · Green · Cloudflare One

The tunnel `tunnel-prod` is healthy, with 8 connections on cloudflared 2026.10.3.

- **Evidence** Configured
- **Why it matters** This version uses post-quantum key agreement by default over QUIC and HTTP/2, and falls back to classical key agreement if needed.
- **Fix** Add `--post-quantum` if you want to remove the classical fallback.
- **Owner** customer
- **Partner service** Cloudflare One hardening
- **Sources** [S5](https://developers.cloudflare.com/tunnel/reference/run-parameters/#post-quantum)

### A1 · Info · Origin authentication

Authenticated Origin Pulls is off on every zone.

- **Evidence** Configured
- **Why it matters** All origins are Tunnel or Cloudflare products, so it isn't needed today.
- **Fix** No action needed.
- **Owner** customer
- **Partner service** Crypto inventory and PQ roadmap
- **Sources** [S12](https://blog.cloudflare.com/post-quantum-authentication-to-origins/)

### C2 · Info · Edge certificates

54 active managed certificates use ECDSAWithSHA256, 8 on example.org, 1 on example.io and 45 on example.com. This signature points to a P-256 issuing CA.

- **Evidence** Inferred
- **Zones** example.org, example.io, example.com
- **Why it matters** Windows distrusts P-256 CA certificates from 23 Feb 2027, and Chrome, Apple and Edge from 15 Mar 2027. Cloudflare plans to reissue managed certificates on P-384 by 15 Jan 2027.
- **Fix** No action now. After 15 Jan 2027, rerun the assessment and confirm that only ECDSAWithSHA384 and RSA certificates remain.
- **Owner** partner
- **To confirm** A chain test shows the key type of the issuing CA.
- **Partner service** PQ readiness assessment
- **Sources** [S1](https://blog.cloudflare.com/pq-your-domain/)

### C6 · Info · Edge certificates

The zones issue 2 active mTLS client certificates. Both zones use SHA256WithRSA.

- **Evidence** Inferred
- **Zones** example.org, example.com
- **Why it matters** Client certificates are classical today. BSI TR-02102-1 recommends at least 3000 bits for RSA in new systems.
- **Fix** At the next rotation, issue the client certificates with ECDSA P-384 from your own CSR.
- **Owner** customer
- **To confirm** The API shows the signature, not the key size. Read the key size from one certificate.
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

### O1 · Info · Origin connection

example.org uses the encryption mode Full instead of Full (strict). The zone has no direct origin.

- **Evidence** Configured
- **Zones** example.org
- **Why it matters** Full doesn't check the origin certificate. This has no effect today, but a new external origin would inherit the mode.
- **Fix** Switch to Full (strict) before you add an external origin.
- **Owner** customer
- **Partner service** Origin PQ upgrade
- **Sources** [S17](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/)

### O3 · Info · Origin connection

39,145 origin requests show the key exchange group `NONE`. All of them went to Tunnel, Worker or Cloudflare product hostnames. The other origin requests show `UNK`.

- **Evidence** Measured
- **Zones** example.com
- **Why it matters** `NONE` means static RSA or no TLS. Requests to these hostnames don't open a TLS connection from the zone to an origin, so `NONE` is expected. No direct origin is affected.
- **Fix** No action needed.
- **Owner** none
- **Sources** [S10](https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/zone/http_requests/)

### V3 · Info · Visitor connection

In the last 24 hours, example.io received 5 TLS 1.2 requests and legacy.example.com received 29 TLS 1.2 requests.

- **Evidence** Measured
- **Zones** example.io, example.com
- **Why it matters** These clients can't use post-quantum key agreement. They would also fail if the minimum TLS version moved to 1.3.
- **Fix** Find the clients by their user agent and update them before you raise the minimum TLS version.
- **Owner** customer
- **Partner service** Visibility setup
- **Sources** [S10](https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/zone/http_requests/)

### V4 · Info · Visitor connection

25 requests used X25519Kyber768Draft00, the draft version of the post-quantum group.

- **Evidence** Measured
- **Zones** example.com
- **Why it matters** These clients run old software. The standard group is X25519MLKEM768.
- **Fix** Update the clients.
- **Owner** customer
- **Sources** [S21](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/)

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

- Custom hostnames weren't checked. The API refused the read on every zone, either because Cloudflare for SaaS isn't in use or because the access lacks permission.
- No origin test ran, because the zones have no direct origins.
- Origin CA certificates (check A3) weren't checked, because zone permissions can't read them.
- Logpush jobs weren't readable on any zone. Reading them needs Logs Write in a token, or the Super Administrator, Administrator or Log Share role. Ask the customer for the field list of their `http_requests` jobs.
- The analytics cover 24 hours. example.net had no measured TLS traffic in that window.
- The certificate signature only suggests the key type of the issuing CA (C2).

## Method

The customer signed in with Cloudflare and granted read scopes only.

The collector `scripts/collect.js`, version 2026-12-17b, ran 2 times through the Cloudflare API MCP server and read 4 zones plus the account. It made 128 successful reads. The API denied 8 reads, found nothing for 15 and refused 1 as not available on the plan. The rules version is 2026-12-17.

Visitor and origin key exchange groups come from the GraphQL dataset `httpRequestsAdaptiveGroups` for 24 hours. The Radar test `post_quantum/tls/support` checked the 14 busiest proxied hostnames.

## Facts per zone

|  | example.org | example.io | example.com | example.net |
|---|---|---|---|---|
| Plan | Enterprise | Enterprise | Enterprise | Free |
| Encryption mode | Full | Full (strict), set automatically | Full (strict), set automatically | Full |
| Minimum TLS / TLS 1.3 / ECH | 1.3 / on / on | 1.2 / on / on | 1.2 / on with 0-RTT / on | 1.2 / on / on |
| TLS 1.2 ciphers | Cloudflare default | 6 ECDHE | 6 ECDHE | Cloudflare default |
| Automatic key exchange | off | off | off | off |
| Compliance mode | none | none | none | none |
| Certificates (active) | Google 8 ECDSAWithSHA256, 0 ECDSAWithSHA384, 8 RSA | Lets_encrypt 1 ECDSAWithSHA256, 1 ECDSAWithSHA384, 2 RSA | Google 45 ECDSAWithSHA256, 0 ECDSAWithSHA384, 45 RSA | Lets_encrypt 0 ECDSAWithSHA256, 1 ECDSAWithSHA384, 0 RSA |
| Proxied web records | 3 Cloudflare product, 2 Worker | 1 Worker | 25 Tunnel, 3 Cloudflare product, 8 Worker | none |
| Origin groups (24 h) | UNK | UNK | UNK, NONE | none |
| Logpush TLS fields | not readable | not readable | not readable | not readable |
| DNSSEC | off | ECDSAP256SHA256 | ECDSAP256SHA256 | off |
| HSTS | off | off | 1 day | off |

## Sources

- S1. Ahead of the deadline, upgrading your domain's cryptography, 11 Dec 2026, https://blog.cloudflare.com/pq-your-domain/
- S2. PQC in Cloudflare products, https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-cloudflare-products/
- S3. Automatic key exchange to origins (updated 15 Dec 2026), https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/
- S5. cloudflared run parameters, https://developers.cloudflare.com/tunnel/reference/run-parameters/#post-quantum
- S7. Gateway TLS decryption, https://developers.cloudflare.com/cloudflare-one/traffic-controls/http-policies/tls-decryption/
- S9. Changelog 11 Dec 2026 and field reference `cf.tls_client_key_exchange_group`, https://developers.cloudflare.com/changelog/post/2026-12-11-tls-client-key-exchange-group/
- S10. Logpush HTTP requests dataset, https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/zone/http_requests/
- S11. Radar post-quantum page and test, https://radar.cloudflare.com/post-quantum
- S12. Post-quantum authentication to origins, https://blog.cloudflare.com/post-quantum-authentication-to-origins/
- S13. BSI TR-02102-1, https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html
- S14. Workers Request `cf` properties, https://developers.cloudflare.com/workers/runtime-apis/request/
- S16. Cloudflare WAN tunnels, tested vendors, https://developers.cloudflare.com/cloudflare-wan/reference/gre-ipsec-tunnels/#tested-third-party-vendor-interoperability
- S17. Encryption modes, https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/
- S18. Minimum TLS version, https://developers.cloudflare.com/ssl/edge-certificates/additional-options/minimum-tls/
- S21. PQC support (browsers, libraries, servers), https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/
- S23. RFC 8624, DNSSEC algorithm requirements, https://www.rfc-editor.org/rfc/rfc8624.html

---

_The score shows where to start. It is not a certification. The assessment only read settings and changed nothing. Product facts link to public Cloudflare sources._
