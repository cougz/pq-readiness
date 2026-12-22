# Post-Quantum Readiness Check

Read-only post-quantum readiness assessment for Cloudflare accounts and zones. The same collector, deterministic rules engine, optional Workers AI summary, and HTML renderer run in the CLI and in a Cloudflare Worker.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](#deploy-the-worker)

![Post-quantum readiness report overview](examples/screenshot.png)

The tool runs in two places.

- **CLI (`scripts/assess.mjs` and `scripts/render-report.mjs`).** Runs locally on Node 18 or later with zero npm runtime dependencies.
- **Cloudflare Worker (`worker/`).** Self-hosted web app behind Cloudflare Access. Visitors sign in with Cloudflare OAuth (read scopes only) or paste a read-only API token.

## Quick start with the CLI

```bash
node scripts/assess.mjs login
node scripts/assess.mjs accounts
node scripts/assess.mjs run reports/2026-12-17-example --account <32-hex-account-id> --customer "Example AG"
```

The `login` command opens the Cloudflare sign-in and requests read scopes only. You can also pass a read-only token in `CLOUDFLARE_API_TOKEN`. To add origin tests or the status of IPsec tunnels, save the outputs into the report folder and run `evaluate` again, see [Add the results to the assessment](references/setup.md#add-the-results-to-the-assessment).

Each run writes four files into `reports/<assessment>/`, which git ignores.

- `collection.json` and `collect-*.json` hold the raw collector output from `https://mcp.cloudflare.com/mcp`.
- `report.json` holds the deterministic evaluation from `scripts/lib/evaluate.mjs`.
- `report.html` is a self-contained offline report with the 3D OSI stack, score gauge, traffic bars, filterable findings, action plan, coverage, one-pager PDF export, and Markdown copy.
- `report.md` is the same report as Markdown.

## How the score works

- Every status follows from evidence, a measurement, a setting or a test output. A check without evidence is **Unverified**, never Green.
- The score always comes with the number of areas that have evidence, for example "50 of 100, evidence for 3 of 5 areas".
- An area without evidence counts half, or zero if a setting couldn't be read, so a missing permission never raises the score. The report also shows the range that the missing results leave open.
- **Ready** needs evidence for every area. If at least half of the areas have none, the label is **Not fully verified**.
- The check lists the outside hosts that your Workers called in the last 7 days and tests them. Sign-ins from before 22 Dec 2026 lack the scope for this, so sign in again.
- If the score drops, the summary names the findings behind it. It also says when the earlier report used other rules.

The rules are in [`references/checks.md`](references/checks.md) and the scoring is in [`references/report-template.md`](references/report-template.md).

## What it does not cover

Every report lists these limits under **Not covered**. The check doesn't look at:

- Snippets, Cloud Connector and other Cloudflare products that send traffic without the origin settings of the zone.
- Origins, load balancer pools and other targets without measured traffic or a supplied origin test. The check never connects to an origin itself.
- Internal traffic such as service bindings, Durable Objects, queues and other Worker bindings, and hosts outside the last 7 days of Worker analytics.
- The code and configuration of origins, Workers and client applications, and private keys of certificates.
- Services outside Cloudflare, such as identity providers and internal PKI. The questions for the customer in `references/checks.md` are not part of the report.
- Visitor connections to DNS-only hostnames. They don't pass through Cloudflare, so only their records are read.
- Edge checks of proxied hostnames beyond the 8 busiest per zone. Radar tests only those, though the analytics cover the traffic.
- Zones outside the selected scope and other accounts.

The result is a conversation aid, not an audit or a certification.

## Deploy the Worker

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/cougz/pq-readiness)

The button copies this repository to your GitHub or GitLab account, creates the KV namespace and the R2 bucket, and deploys the Worker to your `workers.dev` subdomain.

### Requirements

| What | Plan | Notes |
|---|---|---|
| Workers | **Workers Paid recommended** | The Workers AI model that writes the report summary needs Workers Paid. Without it, the report uses a built-in template summary. The Worker is tested on Workers Paid only, not on Workers Free. |
| R2 | Free tier is enough for normal use | Turn R2 on in the dashboard first. This needs a payment method. |
| Zero Trust (Cloudflare Access) | Zero Trust Free is enough | Choose a team name in the dashboard first. This needs payment details, also on the Free plan. |
| Git | GitHub or GitLab account | For the button only. Self-hosted GitHub and GitLab don't work. |

You need permission to manage Workers, KV, R2 and Access applications in the account. You don't need a domain, because the Worker runs on `workers.dev`. KV, Durable Objects and the daily cron trigger need no extra subscription.

These requirements apply to the account that hosts the Worker. The account that you assess can be a different one, and its zones don't need a paid plan. The check is tested with Free and Enterprise zones.

### Deploy with the button

1. Select the button and connect your GitHub or GitLab account. If the dashboard then shows a general import page, select the button again.
2. Fill in the setup page.
   - **Project name.** Names the Worker and the new Git repository, so choose a name that you don't use yet.
   - **KV namespace and R2 bucket.** Choose **Create new** for both.
   - **`SESSION_KEY`.** Paste a new value from `openssl rand -base64 32`.
   - **Protect with Cloudflare Access.** Turn it on, change the scope from **Previews only** to **All traffic**, and add a policy for the people who may sign in.
3. Select **Deploy**, wait for the build, then open the Worker URL and sign in.

Without Access on all traffic, the Worker refuses every request. You can turn it on later on the **Access** tab of the Worker. See [Cloudflare Access for Workers](https://developers.cloudflare.com/workers/configuration/cloudflare-access/#protect-one-worker). The Worker deletes reports after 30 days.

If the setup page says that your GitHub authorization has expired, follow Cloudflare's steps to [reinstall the GitHub app](https://developers.cloudflare.com/pages/configuration/git-integration/github-integration/#reinstall-the-cloudflare-github-app). Other Workers and Pages projects may use the same app, so check their Git connections afterwards.

### Deploy with Wrangler

1. Clone this repository and run `npm install`.
2. In `wrangler.jsonc`, remove the placeholder `id` of the KV namespace. Wrangler creates the namespace and the R2 bucket on the first deploy.
3. Deploy, then set the session encryption secret.

   ```bash
   npx wrangler deploy
   openssl rand -base64 32 | tr -d '\n' | npx wrangler secret put SESSION_KEY
   ```

4. Turn on Access for all traffic on the **Access** tab of the Worker. To protect a single hostname from the command line instead, use the `cf` CLI.

   ```bash
   node worker/setup-access.mjs --account <account-id> --host <hostname> --domains example.com --idps onetimepin
   ```

### Optional settings

- **Custom domain.** Add `"routes": [{ "pattern": "pq.example.com", "custom_domain": true }]` to `wrangler.jsonc` and set `workers_dev` to `false`.
- **`PUBLIC_URL`.** Pins the origin of the Cloudflare sign-in callback. The default is the origin of the request.
- **`ACCESS_TEAM_DOMAIN` and `ACCESS_AUD`.** Set both to accept only tokens of one specific Access application.

See [`references/setup.md`](references/setup.md) for the MCP read scopes and least-privilege API token permissions.

## Repository layout

| Path | Purpose |
|---|---|
| `scripts/assess.mjs` | CLI for `login`, `accounts`, `collect`, `evaluate`, `narrate`, and `run` |
| `scripts/collect.js` | Read-only collector executed on `https://mcp.cloudflare.com/mcp` |
| `scripts/origin-test.sh` | Origin and edge handshake test with OpenSSL 3.5 or later |
| `scripts/render-report.mjs` | CLI wrapper around `scripts/lib/render.mjs` |
| `scripts/lib/` | Shared pipeline for CLI and Worker (`mcp.mjs`, `oauth.mjs`, `collector.mjs`, `score.mjs`, `evidence.mjs`, `evaluate.mjs`, `narrate.mjs`, `render.mjs`, `wrapped-kit.mjs`, `brand.mjs`) |
| `wrangler.jsonc`, `package.json`, `.dev.vars.example` | Worker configuration, read by Wrangler and the Deploy to Cloudflare button |
| `worker/` | Cloudflare Worker (`src/index.js`, `src/run.js`, `src/ui.js`, `src/access.js`, `src/session.js`, `setup-access.mjs`, `test-local.mjs`) |
| `test/` | Regression tests for the rules, run with `npm test` |
| `references/` | Check catalogue (`checks.md`), `narrate-prompt.md`, `report-template.md`, and `setup.md` |
| `examples/` | Anonymised example (`example-report.json`, `example-report.html`, `example-report.md`, and `screenshot.png`) |
