# Post-Quantum Readiness Check

Read-only post-quantum readiness assessment for Cloudflare accounts and zones. The same collection, deterministic rules engine, optional Workers AI summary, and visual report renderer run in two places:

- **Hosted Worker:** https://pq-readiness.cloudemo.org (Cloudflare Access gated; sign in with Cloudflare OAuth or a read-only API token).
- **CLI:** `scripts/assess.mjs` and `scripts/render-report.mjs` (Node 18+, zero npm runtime dependencies).

The agent playbook lives in `my-skills/pqc-readiness-assessment/SKILL.md`.

## Quick start (CLI)

```bash
node scripts/assess.mjs login                       # Cloudflare sign-in (read scopes only) or set CLOUDFLARE_API_TOKEN
node scripts/assess.mjs accounts                    # list readable accounts
node scripts/assess.mjs run reports/2026-12-17-example --account <32-hex-account-id> --customer "Example AG"
```

Outputs in `reports/<assessment>/` (git-ignored):

- `collection.json` and `collect-*.json` — raw read-only collector output from `mcp.cloudflare.com`
- `report.json` — deterministic evaluation from `scripts/lib/evaluate.mjs`
- `report.html` — self-contained interactive report (3D OSI stack, score gauge, traffic bars, filterable findings, action plan, coverage, one-pager/PDF export, Markdown copy for agents)
- `report.md` — clean Markdown export

## Worker (`worker/`)

```bash
cd worker
npm install
npx wrangler deploy
```

See [`references/setup.md`](references/setup.md) for Access configuration (`worker/setup-access.mjs`), MCP read scopes, and token permissions.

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
