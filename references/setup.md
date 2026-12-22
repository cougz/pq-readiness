# Setup

The assessment runs through Cloudflare's public MCP servers. You need no Cloudflare-internal tool. Check each step below and stop if one fails. Don't guess around a failed step.

## 1. MCP servers

| Server | URL | Needed for | Required |
|---|---|---|---|
| Cloudflare API | `https://mcp.cloudflare.com/mcp` | Every API read: zones, settings, certificates, DNS, rules, Cloudflare One, GraphQL analytics, Radar PQ test. Tools `search`, `execute`, `docs`, `whoami` | Yes |
| Cloudflare Docs | `https://docs.mcp.cloudflare.com/mcp` | Checking a fact against the live docs while you write the report | Optional (the API server's `docs` tool covers most of it) |
| Browser Run | `https://browser.mcp.cloudflare.com/mcp` | Screenshots of the dashboard or Radar for the report | Optional |

Source: https://github.com/cloudflare/mcp (README of the Cloudflare API MCP server) and https://developers.cloudflare.com/agents/model-context-protocol/.

Facts about the Cloudflare API MCP server that matter here:
- It uses Code Mode. The agent writes JavaScript that calls `cloudflare.request({ method, path, query, body })` inside the `execute` tool. The collector in `scripts/collect.js` is such a function.
- Each `search` and `execute` result is capped at about 6,000 tokens. Cuts are marked `--- TRUNCATED ---`. The collector keeps its output compact and runs zones in batches for this reason.
- `execute` takes an `account_id` argument. User tokens and OAuth need it, account tokens detect it.
- API tokens with Client IP Address Filtering are not supported.

## 2. Add the server to your agent

OpenCode (V2 config, `opencode.jsonc` in the project or with `--global`):
```bash
opencode mcp add cloudflare-api --url https://mcp.cloudflare.com/mcp
opencode mcp list            # shows "needs authentication" until you sign in
opencode mcp auth cloudflare-api
```
With an API token instead of OAuth:
```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "cloudflare-api": {
        "type": "remote",
        "url": "https://mcp.cloudflare.com/mcp",
        "oauth": false,
        "headers": { "Authorization": "Bearer {env:CLOUDFLARE_API_TOKEN}" }
      }
    }
  }
}
```
Source: https://opencode.ai/docs/mcp-servers/. Older OpenCode versions (V1) put servers directly under `mcp` without `servers`; check `opencode --version` and the docs for your version. OpenCode wraps MCP tools in its own Code Mode by default, so the server's `execute` tool is called from inside OpenCode's script. That works; pass the collector as the `code` string. Set `"codemode": false` on the server entry if you prefer to call `execute` directly.

Claude Code:
```bash
claude mcp add --transport http cloudflare-api https://mcp.cloudflare.com/mcp
# token variant
claude mcp add --transport http cloudflare-api https://mcp.cloudflare.com/mcp --header "Authorization: Bearer $CLOUDFLARE_API_TOKEN"
claude mcp get cloudflare-api
```

Cursor, Windsurf, Claude Desktop and other clients with JSON config (`mcpServers` block):
```json
{
  "mcpServers": {
    "cloudflare-api": { "type": "http", "url": "https://mcp.cloudflare.com/mcp" }
  }
}
```

## 3. Access to the customer account

Pick one route and write it into the report under "Method".

| Route | How | When |
|---|---|---|
| A. Partner user with read-only role (recommended) | The customer invites the partner engineer to the account with the role **Administrator Read Only**, or the partner already has it through Organizations or the Tenant API. The partner signs in with OAuth | Normal case. Covers every check except Logpush job configuration, which this role can't view (S25 in checks); the report shows it as Unverified |
| B. Customer-created API token | The customer creates a token with the read permissions below, sends it through a secure channel, and revokes it after the assessment | No user access possible |
| C. Customer runs the agent | The customer installs the MCP server and runs this skill; the partner reviews the output | Strict customers |
| D. Domain only, no account access | Only the outside-in checks (Radar PQ test, edge certificate chain, origin test if the customer runs it). The Radar API still needs a Cloudflare login of the partner's own; without one, use the web test at https://radar.cloudflare.com/post-quantum. Mark every account-level area "not checked" | Pre-sales, first conversation |

With OAuth, the consent page lets you choose scopes. Since 22 Dec 2026 the tool also asks for `workers-scripts.metadata_read`. A sign-in from before that date lacks it, so sign in again to get the Worker destinations (O6). If a scope is missing, the server asks the client to re-authorize with that scope added, and the tool error names the scope.

## 4. API token permissions (route B)

All read. Taken from the `x-api-token-group` field of the Cloudflare OpenAPI spec on 22 Dec 2026. The token is scoped to the one customer account and its zones.

| Scope | Permission | Used by |
|---|---|---|
| Account | Account Settings Read | Account name and type. For account-owned tokens also add Account Resources Read so the server can detect the account ID |
| Account | Account Analytics Read | GraphQL analytics (account dataset access) |
| Account | Account: SSL and Certificates Read | Account mTLS certificates (Gateway CA, AOP CAs) |
| Account | Cloudflare Tunnel Read | Tunnels, connections, cloudflared versions |
| Account | Zero Trust Read | Device profiles, Gateway configuration and certificates, Access mTLS CAs |
| Account | Magic WAN Read (or Magic Transit Read) | IPsec and GRE tunnels. Skip if the customer has neither |
| Account | Account Security Center Insights Read | Security Center insights (`tls_ecdsa_p256` and others). The spec lists no group for this path; this name appears in the spec for related account reads. Confirm it in the token UI |
| Account | Workers Metadata Read-Only | Custom domains of Workers, to find the Workers of each zone. Workers Scripts Read works too, but it also shows the code. Without it, the Worker destinations (O6) stay Unverified |
| Zone | Zone Read | Zone list, Page Rules |
| Zone | Zone Settings Read | TLS settings, origin key exchange settings, Spectrum apps |
| Zone | SSL and Certificates Read | Certificate packs, custom and keyless certificates, AOP, Custom Origin Trust Store, client certificates, custom hostnames, per-hostname TLS |
| Zone | DNS Read | DNS records, DNSSEC |
| Zone | Analytics Read | GraphQL `httpRequestsAdaptiveGroups` per zone |
| Zone | Config Settings Read, Origin Read, Transform Rules Read, Zone WAF Read | Rules phase entrypoints that change TLS or use the PQ fields |
| Zone | Load Balancers Read | Load balancers (Automatic key exchange doesn't scan pool endpoints) |
| Zone | Workers Routes Read | Worker routes (Worker `fetch()` follows the origin key exchange settings) |
| Zone | None for Logpush | Reading Logpush jobs needs Logs Write, which also allows changes. Don't grant it. The report shows L1 as Unverified, and the customer checks the fields in the dashboard |

Radar: the spec lists User Details Read for `/radar/post_quantum/tls/support`. If the Radar call fails with an account token, use the web test at https://radar.cloudflare.com/post-quantum for the same hostnames.

Three paths have no group in the spec (`/settings/auto_origin_tls_kex`, `/settings/origin_tls_compliance_modes`, `/devices/policy`). Zone Settings Read and Zero Trust Read are the closest groups; confirm in the token UI. If a call returns 403 with these, the collector marks it `NO_PERMISSION_OR_NOT_ENTITLED` and the report lists it as Unverified.

## 5. Verify before you collect

1. Call `whoami`. Note the user or account it returns.
2. Run in `execute` with the customer's `account_id`:
   ```js
   async () => {
     const a = await cloudflare.request({ method: "GET", path: "/accounts/" + accountId });
     const z = await cloudflare.request({ method: "GET", path: "/zones", query: { "account.id": accountId, per_page: 50 } });
     return { account: a.result.name, type: a.result.type, zones: z.result_info.total_count, first: z.result.slice(0, 5).map(x => x.name + " " + x.plan.name) };
   }
   ```
3. Read the account name back to the customer and confirm it is the right account and the agreed scope. An empty zone list can mean a missing scope, not an empty account.

## 6. Optional local tools for the origin test

`scripts/origin-test.sh` needs bash and OpenSSL 3.5 or later (first version with ML-KEM groups on by default). Check with `openssl version`. If the local OpenSSL is older, the script uses the `alpine/openssl` container (OpenSSL 3.5) through Docker or Podman. BoringSSL works too: `bssl client -connect host:443 -server-name host -curves X25519MLKEM768`.

Run it from a network without TLS inspection. A corporate proxy (Cloudflare Gateway, Zscaler, Netskope and others) answers the handshake itself, so the result describes the proxy, not the origin. The script first runs a control handshake to www.cloudflare.com and prints `INVALID` when the network inspects TLS, or when a known inspection CA answers instead of the origin.

### Add the results to the assessment

| Evidence | CLI | Worker |
|---|---|---|
| Origin test | Save each output as `origin-<name>.txt` in the report folder, then run `evaluate`. One file can hold several outputs | Paste one or more outputs under Add test results |
| All targets covered | Add `--tests-complete` | Select the checkbox below the origin tests |
| IPsec status of a third-party device | Save it as `ipsec-<tunnel>.txt`, one tunnel per file, or start the file with `tunnel=<name>` | Paste it below a line `tunnel=<name>` |

For a proxied hostname, use the content of its DNS record as the target and the hostname as the SNI, for example `scripts/origin-test.sh 203.0.113.10 www.example.com`. A test against the proxied hostname itself reaches the Cloudflare edge and doesn't count for the origin. If the record is a CNAME to another proxied hostname, use the content of that record. The test has to use port 443, unless an Origin Rule changes the port. For a host that a Worker calls, use its hostname for both arguments.

Only confirm that all targets are covered if you listed every service that Workers call, every load balancer pool endpoint, every Spectrum origin and every Origin Rules target. The confirmation counts only if there is at least one test and every test has a result. Records that point to another zone or a private address always need their own test.

The IPsec status has to come from the device and show an established IKE tunnel with its key exchange. The report needs ML-KEM-768 or ML-KEM-1024 there. A configured proposal isn't proof. Supply the output of one tunnel at a time, because output with several tunnels or with a proposal list doesn't count. Remove pre-shared keys before you save or paste the output.

## 7. CLI and hosted Worker

`scripts/assess.mjs` talks to the same MCP server without an agent. `login` runs the Cloudflare sign-in (OAuth 2.1 with PKCE and dynamic client registration at mcp.cloudflare.com) and asks only for the read scopes listed in `scripts/lib/oauth.mjs`. The consent page lets the customer untick scopes; a missing scope turns the matching checks into Unverified and never raises the score. A read-only API token in `CLOUDFLARE_API_TOKEN` works the same way, with the permissions in section 4.

The hosted Worker runs behind a Cloudflare Access app. It offers the same two ways to connect. The customer token lives encrypted in a one-hour session and in the Durable Object of a run only while the run lasts. Reports are kept in R2 for 30 days under a prefix derived from the signed-in email, so nobody else can open them. To change who may sign in, edit the policy on the Worker's Access tab, or for a hostname-based Access app run `node worker/setup-access.mjs --account <account-id> --host <hostname> --domains example.com,partner.example` (add `--idps cloudflare,onetimepin` for partners without a Cloudflare login) with the Cloudflare CLI logged in (`cf auth login`). The Worker can't run the origin test itself. Paste the output on the start page under Add test results, or the untested origins show as Unverified.
