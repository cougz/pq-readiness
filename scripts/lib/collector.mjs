// Runs scripts/collect.js on the Cloudflare API MCP server in batches and merges the batches.
// The collector source is passed in as text, so Node (fs) and the Worker (bundled text module)
// send byte-identical code to the server.

export function collectorCode(source, { accountId, zoneNames = [], offset = 0, limit = 3, hours = 24, radarPerZone = 8, skipAccount = false }) {
  if (!/^[0-9a-f]{32}$/.test(accountId)) throw new Error('accountId must be 32 hex characters');
  const set = (src, name, value) => {
    const re = new RegExp(`(const ${name} = )[^;]+;`);
    if (!re.test(src)) throw new Error('collect.js has no constant ' + name);
    return src.replace(re, `$1${value};`);
  };
  let code = source.slice(source.indexOf('async () =>'));
  code = set(code, 'ACCOUNT_ID', JSON.stringify(accountId));
  code = set(code, 'ZONE_NAMES', JSON.stringify(zoneNames));
  code = set(code, 'ZONE_OFFSET', String(offset));
  code = set(code, 'ZONE_LIMIT', String(limit));
  code = set(code, 'HOURS', String(hours));
  code = set(code, 'RADAR_PER_ZONE', String(radarPerZone));
  code = set(code, 'SKIP_ACCOUNT', String(skipAccount));
  return code;
}

// Merges collector batches into one collection: one account block, every zone once, summed stats.
export function mergeBatches(batches) {
  if (!batches.length) throw new Error('no batches');
  const first = batches.find((b) => b.accountLevel) || batches[0];
  const stats = { ok: 0, denied: 0, notFound: 0, notOnPlan: 0, error: 0, deniedPaths: [], errorPaths: [], partial: [] };
  const zones = [];
  const seen = new Set();
  for (const b of batches) {
    if (b.fatal) throw new Error(b.fatal);
    for (const k of ['ok', 'denied', 'notFound', 'notOnPlan', 'error']) stats[k] += (b.stats && b.stats[k]) || 0;
    for (const k of ['deniedPaths', 'errorPaths', 'partial']) for (const p of (b.stats && b.stats[k]) || []) if (!stats[k].includes(p)) stats[k].push(p);
    for (const z of b.zones || []) if (!seen.has(z.id)) { seen.add(z.id); zones.push(z); }
  }
  const collectedAt = batches.map((b) => b.collectedAt).filter(Boolean).sort()[0];
  return {
    collectedAt,
    collectorVersion: first.collectorVersion,
    accountId: first.accountId,
    account: first.account,
    zoneCountTotal: first.zoneCountTotal,
    zoneNamesNotFound: first.zoneNamesNotFound,
    inScope: first.batch && first.batch.inScope,
    batches: batches.length,
    zones,
    accountLevel: first.accountLevel || null,
    stats,
  };
}

// Runs every batch. `onBatch(batch, index)` lets callers save each batch as it arrives.
export async function collectAll(mcp, source, { accountId, zoneNames = [], limit = 3, hours = 24, onBatch, onProgress } = {}) {
  const batches = [];
  let offset = 0;
  let skipAccount = false;
  let lim = limit;
  for (let guard = 0; guard < 200; guard++) {
    let batch;
    try {
      batch = await mcp.execute(collectorCode(source, { accountId, zoneNames, offset, limit: lim, hours, skipAccount }), accountId);
    } catch (e) {
      if (e.truncated && lim > 1) { lim = Math.max(1, Math.floor(lim / 2)); continue; }
      // One zone plus the account block is still too large, so fetch the account block alone.
      if (e.truncated && lim === 1 && !skipAccount) { lim = 0; continue; }
      // Without the account block, the rules report Area 5 as Unverified. The zones still count.
      if (e.truncated && lim === 0) { lim = limit; skipAccount = true; continue; }
      throw e;
    }
    if (batch.fatal) throw new Error(batch.fatal);
    batches.push(batch);
    if (onBatch) await onBatch(batch, batches.length);
    if (onProgress) onProgress({ done: Math.min(batch.batch.inScope, offset + batch.batch.inBatch), total: batch.batch.inScope });
    if (batch.batch.nextOffset == null) break;
    offset = batch.batch.nextOffset;
    if (lim === 0) lim = limit;
    skipAccount = true;
  }
  return { batches, collection: mergeBatches(batches) };
}
