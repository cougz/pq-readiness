# Report template and scoring

## Scoring

1. Give each area (1 to 7 from `checks.md`) one status, the worst status of its checks, ignoring Info. An area with only Info results has status Info. An area with no data is "Not checked". Area 8 has no status unless the customer answered.
2. Points per area: Green 10, Amber 5, Red 0. Info and Not checked areas are left out of the score; list Not checked areas under coverage.
3. Readiness score = points earned / points possible × 100, rounded. Always print it with the coverage, for example "60 of 100, 5 areas scored, 2 Info".
4. Overall label:
   - **Ready**: no Red, at most one Amber area.
   - **Mostly ready**: no Red, two or more Amber areas.
   - **Partly ready**: at least one Red area.
   - **Not ready**: Red in Area 1 (visitors) or Area 3 (origins) for most traffic. When both this and "Partly ready" apply, use "Not ready".
5. A dated Red (C1 before 23 Feb 2027) goes first in "This week", whatever the score.

The score is a conversation aid, not a certification. Say so in the report.

## Report format

The deliverable is a visual HTML page, not a Markdown file. `node scripts/assess.mjs evaluate` writes `report.json` from the collection with the rules engine (`scripts/lib/evaluate.mjs`), so you normally don't write it by hand. It also carries `facts` (score, label, overall visitor share), `summarySource` (`template` or `ai`), `templateSummary` and `narration` after the AI step, and `meta.rulesVersion`. The renderer ignores fields it doesn't know. `scripts/render-report.mjs` validates the file, computes the score and the label, and renders one self-contained page (no remote assets, works offline, prints to A4). A full example is [`../examples/example-report.json`](../examples/example-report.json), rendered as [`../examples/example-report.html`](../examples/example-report.html).

```bash
node scripts/render-report.mjs reports/<assessment>/report.json            # report.html next to it
node scripts/render-report.mjs reports/<assessment>/report.json --pdf --png # plus report.pdf (A4 one-pager), report.png (the one-pager) and report-slides.png (every scene), needs Chrome or Chromium
# report.md (Markdown export, also embedded in the HTML for the copy button) is always written
node scripts/render-report.mjs reports/<assessment>/report.json --check     # validate only
```

Node 18 or later, no packages. If Chrome isn't found, set `CHROME=/path/to/chrome`, or open the HTML and use the print button.

The page follows the Kumo design of cloudflare.com and the deck hub: white canvas inside dashed rails, mono labels, hairlines with square junctions, orange as a signal. Top to bottom it shows:
- an orange hero with the Cloudflare logo, the customer and the Cloudflare dashboard loading mark, with the score and the label under it
- key numbers (zones, visitor PQ share, Red and Amber findings, next review)
- the summary
- a map of the request path, visitors to Cloudflare to origin servers. Each connection and node carries its area status as a coloured, animated line with a status glyph, and a caption below gives the area's key fact (`stat`) and reason. Cloudflare One, visibility and DNS sit in a row "around the path". Selecting an area filters the findings
- the visitor PQ share per zone as bars
- what is already in place
- the action plan with a timeline of key dates and three columns, "This week" in orange
- the findings as cards, filterable by status and area, sorted Red, Amber, Info, Green
- coverage, method, sources and the facts per zone

Status is never colour alone; each status has its own glyph (check, triangle, cross, i, dashed circle).

### Fields of report.json

| Field | Content |
|---|---|
| `meta.lang` | `en` or `de`. Sets the page labels; you write the content in that language |
| `meta.customer`, `meta.accountName`, `meta.plan`, `meta.zoneCount` | Who and what was assessed |
| `meta.collectedAt` | ISO timestamp of the collector run |
| `meta.preparedBy` | Partner company (and person) |
| `meta.windowHours` | Analytics window, default 24 |
| `meta.nextReview` | Date of the rerun, normally a few days after 15 Jan 2027 |
| `summary` | Three to five sentences with the overall label, the score with coverage, the one or two most important findings and the first action. No jargon in the first sentence |
| `areas[]` | `{id, status, stat, why}` for areas 1 to 7. `status` is Green, Amber, Red, Info or Not checked. `stat` is the key fact for the path map, at most 48 characters, with a number where there is one ("Automatic key exchange off on 3 zones"); it is the only field that may be a phrase instead of a sentence. `why` is one to three full sentences. Names come from the renderer |
| `inPlace[]` | Short sentences that credit what works |
| `findings[]` | `{id, status, evidence, zones?, finding, why, fix, owner, service, sources, confirm?}`. `id` is the check ID from `checks.md` (O2, C1 ...). `evidence` is Measured, Configured or Inferred; Inferred needs `confirm`. `owner` is customer, partner or Cloudflare. `sources` are keys from the `checks.md` table (S1 ...) or "Account data" |
| `actions.week[]`, `actions.quarter[]`, `actions.programme[]` | `{text, refs?}`; `refs` lists finding IDs and renders as links |
| `timeline[]` | `{date, label, highlight?}`. Use the public deadlines (15 Jan, 23 Feb and 15 Mar 2027) and the rerun date |
| `coverage[]` | Each Not checked item with its reason, the analytics window, origin test limits |
| `method[]` | Access route, collector version and stats, GraphQL window, Radar test, who ran origin tests and from where |
| `methodSources[]` | Extra source keys for the source list, for example `S11` for the Radar test |
| `scoring.redCoversMostTraffic` | Only when area 1 or 3 is Red. `true` gives Not ready, `false` Partly ready |
| `zones[]` | `{name, visitorPqShare?, visitorTlsRequests?, facts}`. `facts` is an object of label to value for the appendix table, for example plan, encryption mode, minimum TLS, Automatic key exchange, certificates, origins by class, origin groups, Logpush fields, DNSSEC |
| `kpis[]`, `extraSources` | Optional extra key numbers `{label, value}` and sources `{"S90": {title, url}}` |

### What the renderer checks

It stops (exit 2) on a missing field, an unknown status or evidence type, a source key that isn't in `checks.md`, an action that refers to an unknown finding, a dated C1 Red that isn't in "This week", an area status better than its worst finding, an em or en dash, and verdict or compliance words ("broken", "compliant", "quantum-proof", "guarantee"). It warns on a mid-sentence colon, an Inferred finding without `confirm`, and a summary that doesn't state the score or the label. It can't check that numbers match the collector output; that stays in the quality gate.

If the customer explicitly wants a text document as well, write it in the same order as the page, with the same headings.

## Wording rules for the report

- Every finding carries its evidence type (Measured, Configured, Inferred) and, for Inferred, what would confirm it.
- Every product fact links a public source from `checks.md`. No internal links, no internal names.
- Dates are absolute ("15 Jan 2027"), roadmap items say "Cloudflare plans" or "target".
- No "RSA is broken" or similar. For the reason behind the urgency, quote the public record (blog S20 and S1) and stop there.
- Compare key sizes against BSI TR-02102-1 only.
- No compliance claims. "Supports", "provides evidence for", never "makes compliant".
- Customer changes are written as recommendations with the dashboard path. The report never says the partner changed something.
- Style rules are no em dashes, no colons in the middle of a sentence (before a list is fine), active voice, sentence-case headings, little bold.
- For sentences, words and punctuation, follow "Writing the report text" in `SKILL.md` (Step 6).

## Worked example (anonymised)

See [`../examples/example-report.json`](../examples/example-report.json) for the full input and [`../examples/example-report.html`](../examples/example-report.html) for the rendered page. The summary reads like this:

> Example AG is mostly ready for post-quantum encryption, with a score of 63 of 100 (4 areas scored, 3 Info). Every tested proxied hostname offers X25519MLKEM768, and 73 to 90% of TLS requests per zone used it in the last 24 hours. The main gap is on the origin side. Automatic key exchange is off on the three Enterprise zones, so Worker `fetch()` calls and any new direct origin start with classical key agreement. Turning it on is the first action.
