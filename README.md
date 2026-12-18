# Post-Quantum Readiness Check

Read-only post-quantum readiness assessment for Cloudflare accounts and zones. The same collection, deterministic rules engine, optional Workers AI summary, and visual report renderer run in two places:

- **CLI:** `scripts/assess.mjs` and `scripts/render-report.mjs` (Node 18+, zero npm runtime dependencies).
- **Cloudflare Worker (`worker/`):** self-hosted web app behind Cloudflare Access; visitors sign in with Cloudflare OAuth (read scopes only) or paste a read-only API token.

## Quick start (CLI)

```bash
node scripts/assess.mjs login                       # Cloudflare sign-in (read scopes only) or set CLOUDFLARE_API_TOKEN
node scripts/assess.mjs accounts                    # list readable accounts
node scripts/assess.mjs run reports/2026-12-17-example --account <32-hex-account-id> --customer "Example AG"
```

Outputs in `reports/<assessment>/` (git-ignored):

- `collection.json` and `collect-*.json` — raw read-only collector output from `https://mcp.cloudflare.com/mcp`
- `report.json` — deterministic evaluation from `scripts/lib/evaluate.mjs`
- `report.html` — self-contained interactive report (3D OSI stack, score gauge, traffic bars, filterable findings, action plan, coverage, one-pager/PDF export, Markdown copy)
- `report.md` — clean Markdown export

## Self-deploy the Worker

1. Install Wrangler and dependencies:
   ```bash
   cd worker
   npm install
   ```
2. Create the KV namespace and R2 bucket (with a 30-day expiry lifecycle rule):
   ```bash
   npx wrangler kv namespace create pq-readiness
   npx wrangler r2 bucket create pq-readiness-reports
   npx wrangler r2 bucket lifecycle add pq-readiness-reports expire-30d u/ --expire-days 30 --force
   ```
3. Update `worker/wrangler.jsonc` with your `account_id`, KV namespace `id`, custom domain `pattern`, `PUBLIC_URL`, `ACCESS_TEAM_DOMAIN`, and `ACCESS_AUD`.
4. Set the session encryption secret and deploy:
   ```bash
   openssl rand -base64 32 | tr -d '\n' | npx wrangler secret put SESSION_KEY
   npx wrangler deploy
   ```
5. Optionally configure a Cloudflare Access application in front of your hostname using `cf` CLI:
   ```bash
   node worker/setup-access.mjs --account <account-id> --host <hostname> --domains example.com --idps onetimepin
   ```

See [`references/setup.md`](references/setup.md) for MCP read scopes and least-privilege API token permissions.

## Repository layout

| Path | Purpose |
|---|---|
| `scripts/assess.mjs` | CLI: `login`, `accounts`, `collect`, `evaluate`, `narrate`, `run` |
| `scripts/collect.js` | Read-only collector executed on `https://mcp.cloudflare.com/mcp` |
| `scripts/origin-test.sh` | Origin and edge handshake test (OpenSSL 3.5+) |
| `scripts/render-report.mjs` | CLI wrapper around `scripts/lib/render.mjs` |
| `scripts/lib/` | Shared pipeline for CLI and Worker (`mcp.mjs`, `oauth.mjs`, `collector.mjs`, `score.mjs`, `evaluate.mjs`, `narrate.mjs`, `render.mjs`, `wrapped-kit.mjs`, `brand.mjs`) |
| `worker/` | Cloudflare Worker (`src/index.js`, `src/run.js`, `src/ui.js`, `src/access.js`, `src/session.js`, `setup-access.mjs`, `test-local.mjs`) |
| `references/` | Check catalogue (`checks.md`), `narrate-prompt.md`, `report-template.md`, `setup.md` |
| `examples/` | Anonymised example (`example-report.json`, `example-report.html`, `example-report.md`) |
