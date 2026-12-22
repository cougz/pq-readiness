# Report template and scoring

## Scoring

1. Give each area (1 to 7 from `checks.md`) one status from its checks. Red if a check is Red. Otherwise Unverified if a failed read could hide a Red, then Amber, then Unverified if something has no test yet, then Green. Info doesn't count. An area with only Info results has status Info. Areas 4 and 7 have only Info checks. Area 8 has no status unless the customer answered.
2. Points per area: Green 10, Amber 5, Unverified 5, Red 0. An area that is Unverified because of a failed read, or Not checked in areas 1, 2, 3, 5 and 6, gets 0. With 5 points, hiding a Red behind a missing permission would raise the score. Both stay in the total. Info areas are left out.
3. Readiness score = points earned / points possible × 100, rounded. Always print it with the areas that have evidence, for example "60 of 100, evidence for 4 of 5 areas", and with the range. `minScore` counts every area without evidence as Red, `maxScore` as the best result it can still have. An Amber area whose open tests can still turn it Red or Green (O4) widens the range too.
4. Overall label, the first rule that applies:
   - **Not ready**: Red in Area 1 (visitors) or Area 3 (origins) for most traffic. Without traffic data for that zone, assume most traffic.
   - **Not fully verified**: a failed read in Area 1 or 3 could hide a Red, or nothing is scored.
   - **Partly ready**: at least one Red area.
   - **Not fully verified**: a failed read in another area could hide a Red, or at least as many areas are unverified as verified.
   - **Ready**: no Red, nothing unverified, at most one Amber area and a score of at least 75.
   - **Mostly ready**: at least half of the scored areas are Green.
   - **Partly ready**: fewer than half are Green.
5. A dated Red (C1 before 23 Feb 2027) goes first in "This week", whatever the score.

The score is a conversation aid, not a certification. Say so in the report.

Comparing two reports: `delta.causes` lists the findings that lowered the score, and the summary names them. `delta.resolved` never lists a finding that disappeared because a read failed or its evidence is missing. `delta.rulesChanged` is true when the two reports used different values of `meta.rulesVersion`. The summary then says that the scores aren't directly comparable, and `delta.resolved` is empty, because other rules can drop a finding without any change in the account.

## Report format

The deliverable is a visual HTML page, not a Markdown file. `node scripts/assess.mjs evaluate` writes `report.json` from the collection with the rules engine (`scripts/lib/evaluate.mjs`), so you normally don't write it by hand. It also carries `facts` (score, label, `minScore`, `maxScore`, `verifiedCount` and `scoredCount` for the evidence, overall visitor share), `summarySource` (`template` or `ai`), `templateSummary` and `narration` after the AI step, and `meta.rulesVersion`. The renderer ignores fields it doesn't know. `scripts/render-report.mjs` validates the file, computes the score and the label, and renders one self-contained page (no remote assets, works offline, prints to A4). A full example is [`../examples/example-report.json`](../examples/example-report.json), rendered as [`../examples/example-report.html`](../examples/example-report.html).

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
- the findings as cards, filterable by status and area, sorted Red, Amber, Unverified, Green, Info
- coverage, method, sources and the facts per zone

Status is never colour alone; each status has its own glyph (check, triangle, cross, i, dashed circle, diamond with a question mark for Unverified).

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
| `areas[]` | `{id, status, stat, why}` for areas 1 to 7. `status` is Green, Amber, Red, Unverified, Info or Not checked. An Unverified area also has `points` (0 or 5) and `maxPoints`. `stat` is the key fact for the path map, at most 48 characters, with a number where there is one ("Automatic key exchange off on 3 zones"); it is the only field that may be a phrase instead of a sentence. `why` is one to three full sentences. Names come from the renderer |
| `inPlace[]` | Short sentences that credit what works |
| `findings[]` | `{id, status, evidence, zones?, finding, why, fix, owner, service, sources, confirm?}`. `id` is the check ID from `checks.md` (O2, C1 ...). `evidence` is Measured, Configured, Inferred or Missing; Inferred needs `confirm`. `owner` is customer, partner or Cloudflare. `sources` are keys from the `checks.md` table (S1 ...) or "Account data" |
| `actions.week[]`, `actions.quarter[]`, `actions.programme[]` | `{text, refs?}`; `refs` lists finding IDs and renders as links |
| `timeline[]` | `{date, label, highlight?}`. Use the public deadlines (15 Jan, 23 Feb and 15 Mar 2027) and the rerun date |
| `coverage[]` | Evidence that doesn't count and why, the analytics window, origin test limits |
| `notCovered[]` | What the check never looks at, in the same words in every report: Snippets and Cloud Connector, untested targets, internal traffic, code and keys, services outside Cloudflare. The rules engine fills it. Keep it in step with `references/checks.md` and the README |
| `method[]` | Access route, collector version and stats, GraphQL window, Radar test, who ran origin tests and from where |
| `methodSources[]` | Extra source keys for the source list, for example `S11` for the Radar test |
| `scoring.redCoversMostTraffic` | Only when area 1 or 3 is Red. `true` gives Not ready, `false` Partly ready |
| `zones[]` | `{name, visitorPqShare?, visitorTlsRequests?, facts}`. `facts` is an object of label to value for the appendix table, for example plan, encryption mode, minimum TLS, Automatic key exchange, certificates, origins by class, origin groups, Logpush fields, DNSSEC |
| `kpis[]`, `extraSources` | Optional extra key numbers `{label, value}` and sources `{"S90": {title, url}}` |

### What the renderer checks

It stops (exit 2) on a missing field, an unknown status or evidence type, a source key that isn't in `checks.md`, an action that refers to an unknown finding, a dated C1 Red that isn't in "This week", an area status better than its worst finding, an em or en dash, and verdict or compliance words ("broken", "compliant", "quantum-proof", "guarantee"). It warns on a mid-sentence colon, an Inferred finding without `confirm`, and a summary that doesn't state the score or the label. It can't check that numbers match the collector output; that stays in the quality gate.

If the customer explicitly wants a text document as well, write it in the same order as the page, with the same headings.

## Wording rules for the report

- Every finding carries its evidence type (Measured, Configured, Inferred, Missing) and, for Inferred, what would confirm it.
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

> Example AG scores 50 of 100, and its readiness for post-quantum encryption is not confirmed. Evidence is missing for 3 of the 4 scored areas. Every tested hostname offers X25519MLKEM768, and 65 to 93% of TLS requests per zone used it in the last 24 hours. example.org requires post-quantum key agreement to origins (compliance mode `pqh`), and some targets there have no test. Testing them is the first step.
