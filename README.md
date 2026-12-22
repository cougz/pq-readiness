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

The `login` command opens the Cloudflare sign-in and requests read scopes only. You can also pass a read-only token in `CLOUDFLARE_API_TOKEN`. Each run writes four files into `reports/<assessment>/`, which git ignores.

- `collection.json` and `collect-*.json` hold the raw collector output from `https://mcp.cloudflare.com/mcp`.
- `report.json` holds the deterministic evaluation from `scripts/lib/evaluate.mjs`.
- `report.html` is a self-contained offline report with the 3D OSI stack, score gauge, traffic bars, filterable findings, action plan, coverage, one-pager PDF export, and Markdown copy.
- `report.md` is the same report as Markdown.

## Deploy the Worker

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/cougz/pq-readiness)

The button copies this repository to your GitHub or GitLab account, creates the KV namespace and the R2 bucket, and deploys the Worker to your `workers.dev` subdomain. Your account needs R2 and Zero Trust turned on.

1. Select the button. When the setup page asks for `SESSION_KEY`, paste a new value from this command.

   ```bash
   openssl rand -base64 32
   ```

2. After the deploy, open the Worker in the dashboard, select the **Access** tab, then **Protect this Worker behind Access**. Choose **All traffic** and who may sign in. See [Cloudflare Access for Workers](https://developers.cloudflare.com/workers/configuration/cloudflare-access/#protect-one-worker).
3. Open the Worker URL and sign in.

The Worker refuses every request until step 2 is done. It deletes reports after 30 days.

### Deploy with Wrangler

1. Clone this repository and run `npm install`.
2. In `wrangler.jsonc`, remove the placeholder `id` of the KV namespace. Wrangler creates the namespace and the R2 bucket on the first deploy.
3. Deploy, then set the session encryption secret.

   ```bash
   npx wrangler deploy
   openssl rand -base64 32 | tr -d '\n' | npx wrangler secret put SESSION_KEY
   ```

4. Turn on Access as in step 2 above. To protect a single hostname from the command line instead, use the `cf` CLI.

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
| `scripts/lib/` | Shared pipeline for CLI and Worker (`mcp.mjs`, `oauth.mjs`, `collector.mjs`, `score.mjs`, `evaluate.mjs`, `narrate.mjs`, `render.mjs`, `wrapped-kit.mjs`, `brand.mjs`) |
| `wrangler.jsonc`, `package.json`, `.dev.vars.example` | Worker configuration, read by Wrangler and the Deploy to Cloudflare button |
| `worker/` | Cloudflare Worker (`src/index.js`, `src/run.js`, `src/ui.js`, `src/access.js`, `src/session.js`, `setup-access.mjs`, `test-local.mjs`) |
| `references/` | Check catalogue (`checks.md`), `narrate-prompt.md`, `report-template.md`, and `setup.md` |
| `examples/` | Anonymised example (`example-report.json`, `example-report.html`, `example-report.md`, and `screenshot.png`) |
