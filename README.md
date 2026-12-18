# Post-Quantum Readiness Check

Read-only post-quantum readiness assessment for Cloudflare accounts and zones. The same collector, deterministic rules engine, optional Workers AI summary, and HTML renderer run in the CLI and in a Cloudflare Worker.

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

## Self-deploy the Worker

1. Install Wrangler and dependencies.

   ```bash
   cd worker
   npm install
   ```

2. Create the KV namespace and R2 bucket with a 30-day expiry lifecycle rule.

   ```bash
   npx wrangler kv namespace create pq-readiness
   npx wrangler r2 bucket create pq-readiness-reports
   npx wrangler r2 bucket lifecycle add pq-readiness-reports expire-30d u/ --expire-days 30 --force
   ```

3. Update `worker/wrangler.jsonc` with your `account_id`, KV namespace `id`, custom domain `pattern`, `PUBLIC_URL`, `ACCESS_TEAM_DOMAIN`, and `ACCESS_AUD`.
4. Set the session encryption secret and deploy.

   ```bash
   openssl rand -base64 32 | tr -d '\n' | npx wrangler secret put SESSION_KEY
   npx wrangler deploy
   ```

5. Optionally create or update the Cloudflare Access application in front of your hostname with the `cf` CLI.

   ```bash
   node worker/setup-access.mjs --account <account-id> --host <hostname> --domains example.com --idps onetimepin
   ```

See [`references/setup.md`](references/setup.md) for the MCP read scopes and least-privilege API token permissions.

## Repository layout

| Path | Purpose |
|---|---|
| `scripts/assess.mjs` | CLI for `login`, `accounts`, `collect`, `evaluate`, `narrate`, and `run` |
| `scripts/collect.js` | Read-only collector executed on `https://mcp.cloudflare.com/mcp` |
| `scripts/origin-test.sh` | Origin and edge handshake test with OpenSSL 3.5 or later |
| `scripts/render-report.mjs` | CLI wrapper around `scripts/lib/render.mjs` |
| `scripts/lib/` | Shared pipeline for CLI and Worker (`mcp.mjs`, `oauth.mjs`, `collector.mjs`, `score.mjs`, `evaluate.mjs`, `narrate.mjs`, `render.mjs`, `wrapped-kit.mjs`, `brand.mjs`) |
| `worker/` | Cloudflare Worker (`src/index.js`, `src/run.js`, `src/ui.js`, `src/access.js`, `src/session.js`, `setup-access.mjs`, `test-local.mjs`) |
| `references/` | Check catalogue (`checks.md`), `narrate-prompt.md`, `report-template.md`, and `setup.md` |
| `examples/` | Anonymised example (`example-report.json`, `example-report.html`, `example-report.md`, and `screenshot.png`) |
