// One Durable Object per assessment run. It holds the customer token only while the run lasts, runs the
// same pipeline as the CLI (collect, evaluate, narrate, render), writes the results to R2 under the
// owner's prefix and then forgets the token. The status stays for a day so the page can show the result.
import { DurableObject } from 'cloudflare:workers';
import { McpClient } from '../../scripts/lib/mcp.mjs';
import { collectAll } from '../../scripts/lib/collector.mjs';
import { evaluate } from '../../scripts/lib/evaluate.mjs';
import { narrate, answerText, MODEL } from '../../scripts/lib/narrate.mjs';
import { renderHtml, renderMarkdown, validateReport, RENDER_VERSION } from '../../scripts/lib/render.mjs';
import collectSource from '../../scripts/collect.js';
import reportCss from '../../scripts/report.css';
import checksMd from '../../references/checks.md';
import promptMd from '../../references/narrate-prompt.md';

const KEEP_STATUS_MS = 24 * 60 * 60 * 1000;

export class AssessmentRun extends DurableObject {
  async start(job) {
    const existing = await this.ctx.storage.get('status');
    if (existing) return existing;
    const status = { state: 'queued', step: 'queued', owner: job.owner, id: job.id, createdAt: Date.now(), zonesDone: 0, zonesTotal: null };
    await this.ctx.storage.put({ job, status });
    await this.ctx.storage.setAlarm(Date.now());
    return status;
  }

  async status(owner) {
    const s = await this.ctx.storage.get('status');
    if (!s || s.owner !== owner) return null;
    return s;
  }

  async setStatus(patch) {
    const s = { ...(await this.ctx.storage.get('status')), ...patch, updatedAt: Date.now() };
    await this.ctx.storage.put('status', s);
    return s;
  }

  async alarm() {
    const job = await this.ctx.storage.get('job');
    const status = await this.ctx.storage.get('status');
    if (!job || !status || ['done', 'failed'].includes(status.state)) {
      await this.ctx.storage.deleteAll();
      return;
    }
    if (status.state === 'running') {
      // A retry after an interrupted run. Do not run twice with the same token; report the failure.
      await this.finish(job, { state: 'failed', error: 'The run was interrupted. Start a new assessment.' });
      return;
    }
    await this.setStatus({ state: 'running', step: 'collect' });
    try {
      const mcp = new McpClient({ token: job.token, clientName: 'pq-readiness-worker' });
      const { collection } = await collectAll(mcp, collectSource, {
        accountId: job.accountId, zoneNames: job.zones, hours: job.hours,
        onProgress: (p) => this.setStatus({ zonesDone: p.done, zonesTotal: p.total }),
      });
      // Stored with the collection, so the CLI gets the same report from the downloaded file.
      if (job.evidence) collection.evidence = job.evidence;
      await this.setStatus({ step: 'evaluate' });
      let previousReport = null;
      if (job.previousRunId) {
        const prevObj = await this.env.REPORTS.get(`u/${job.owner}/${job.previousRunId}/report.json`);
        if (prevObj) { try { previousReport = JSON.parse(await prevObj.text()); } catch {} }
      }
      let report = evaluate(collection, { lang: job.lang, customer: job.customer, preparedBy: job.preparedBy, accessRoute: job.route, previousReport });
      if (job.ai !== false && this.env.AI) {
        await this.setStatus({ step: 'narrate' });
        report = await narrate(report, {
          promptMd,
          run: async ({ model = MODEL, ...input }) => answerText(await this.env.AI.run(model, input)),
        });
      }
      await this.setStatus({ step: 'render' });
      const v = validateReport(report, checksMd);
      if (v.errors.length) throw new Error('Report validation failed: ' + v.errors.join('; '));
      const html = renderHtml(report, { css: reportCss, checksMd, links: { json: `/r/${job.id}/report.json`, retest: `/?retest=${job.accountId}&prev=${job.id}` } });
      const prefix = `u/${job.owner}/${job.id}/`;
      const meta = {
        id: job.id, customer: report.meta.customer, accountName: report.meta.accountName, accountId: report.meta.accountId,
        zoneCount: String(report.meta.zoneCount), score: String(report.facts.score ?? ''), label: report.facts.label,
        evidence: `${report.facts.verifiedCount}/${report.facts.scoredCount}`,
        lang: report.meta.lang, collectedAt: report.meta.collectedAt, summarySource: report.summarySource || 'template', renderVersion: RENDER_VERSION,
        runNumber: String(report.delta ? report.delta.runNumber : 1),
        scoreDelta: report.delta && typeof report.delta.scoreDelta === 'number' ? String(report.delta.scoreDelta) : '',
      };
      await Promise.all([
        this.env.REPORTS.put(prefix + 'report.html', html, { httpMetadata: { contentType: 'text/html; charset=utf-8' }, customMetadata: meta }),
        this.env.REPORTS.put(prefix + 'report.md', renderMarkdown(report, { checksMd }), { httpMetadata: { contentType: 'text/markdown; charset=utf-8' }, customMetadata: meta }),
        this.env.REPORTS.put(prefix + 'report.json', JSON.stringify(report, null, 1), { httpMetadata: { contentType: 'application/json' }, customMetadata: meta }),
        this.env.REPORTS.put(prefix + 'collection.json', JSON.stringify(collection, null, 1), { httpMetadata: { contentType: 'application/json' }, customMetadata: meta }),
      ]);
      await this.finish(job, { state: 'done', step: 'done', zonesDone: collection.zones.length, zonesTotal: collection.zones.length, score: report.facts.score, label: report.facts.label, verifiedCount: report.facts.verifiedCount, scoredCount: report.facts.scoredCount, summarySource: report.summarySource || 'template', reads: collection.stats });
    } catch (e) {
      await this.finish(job, { state: 'failed', error: String((e && e.message) || e).slice(0, 500) });
    }
  }

  async finish(job, patch) {
    // Forget the customer token as soon as the run ends, whatever the result.
    const { token, ...rest } = job;
    await this.ctx.storage.put('job', rest);
    await this.setStatus(patch);
    await this.ctx.storage.setAlarm(Date.now() + KEEP_STATUS_MS);
  }
}
