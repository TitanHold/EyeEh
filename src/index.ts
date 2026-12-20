/**
 * EyeEh Route-less Single-Cron Poller Worker entry point.
 *
 * Enforces:
 * - E2: route-less (workersDev: false, previewUrls: false, fetch() always returns 404)
 * - E3: deterministic 3-shard polling, max 4 concurrent fetches, zero Workflows
 * - E4: RFC 9111 Cache-Control headers on all 39 R2 artifacts
 * - E5: coalesced D1 writes, delta-gated R2 puts, shared-account quota_ledger circuit breaker
 */

import { pollPlatformProbe } from "./adapters/platform-probe.ts";
import { buildAtomFeedXml } from "./artifacts/atom.ts";
import {
  CACHE_CONTROL_FAST,
  CACHE_CONTROL_SLOW,
  buildCatalogJson,
  buildHistory24hJson,
  buildHistory90dJson,
  buildIncidentsJson,
  buildStatusJson,
} from "./artifacts/json.ts";
import { buildBadgeSvg } from "./artifacts/svg.ts";
import { CATALOG, SERVICES, getShardServices } from "./catalog.ts";
import {
  adjustQuotaDelta,
  loadAllServiceStates,
  loadArtifactDigests,
  loadDailyRollups90d,
  loadHourlyRollups24h,
  loadRecentIncidents,
  persistShardResults,
  pruneRetentionTick,
  refreshDailyRollups,
  reserveQuota,
  seedMissingServices,
  toUtcDay,
  upsertArtifactDigests,
} from "./d1-ledger.ts";
import { MAX_CONCURRENCY, mapWithConcurrency } from "./quarantine-fetch.ts";
import { computeR2Key, publishArtifactsDelta } from "./r2-publisher.ts";
import type { PublishArtifactItem } from "./r2-publisher.ts";
import type {
  ArtifactDigestRow,
  CanonicalStatus,
  Env,
  ExecutionContextLike,
  FetchLike,
  PollResult,
  ScheduledEventController,
  ServiceConfig,
  ServiceStateRow,
} from "./types.ts";

export { computeR2Key };

const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;
const SHARD_INTERVAL_MS = 120_000;
const EST_TICK_READS = 600;
const EST_TICK_WRITES = 30;
const EST_TICK_R2_A = 6;
const CONTENT_TYPE_JSON = "application/json; charset=utf-8";
const CONTENT_TYPE_ATOM = "application/atom+xml; charset=utf-8";
const CONTENT_TYPE_SVG = "image/svg+xml; charset=utf-8";

export interface PollTickSummary {
  skipped: boolean;
  reason?: string;
  shard: number;
  utcDay: string;
  polled: number;
  failed: number;
  backoffSkipped: number;
  uploadedCount: number;
  skippedCount: number;
  r2ClassA: number;
  d1Reads: number;
  d1Writes: number;
  prunedRows: number;
}

function pollByAdapter(
  service: ServiceConfig,
  prevState: ServiceStateRow | undefined,
  nowMs: number,
  fetchImpl: FetchLike | undefined,
): Promise<PollResult> {
  const opts = { prevState: prevState ?? null, nowMs, fetchImpl };
  switch (service.adapter) {
    case "platform_probe":
      return pollPlatformProbe(service, opts);
    case "official_link_only":
      return Promise.resolve({
        slug: service.slug,
        shard: service.shard,
        status: "link_only",
        status_detail: "See official vendor portal (BGP/network metadata tracked)",
        region_summary: {},
        incidents: [],
        etag: null,
        last_modified: null,
        content_sha256: null,
        checked_at_ms: 0,
        latency_ms: null,
        http_status: null,
        not_modified: false,
        failed: false,
        consecutive_failures: 0,
        backoff_until_ms: 0,
        incidents_authoritative: false,
      });
  }
}

function toUpdatedStateRow(prev: ServiceStateRow | undefined, result: PollResult): ServiceStateRow {
  const isLinkOnly = result.status === "link_only";
  const lastCheckedAtMs = isLinkOnly ? 0 : Math.trunc(result.checked_at_ms);
  const lastChangedAtMs = isLinkOnly
    ? 0
    : prev && prev.status === result.status
      ? Math.trunc(prev.last_changed_at_ms)
      : lastCheckedAtMs;
  return {
    slug: result.slug,
    shard: result.shard,
    status: result.status,
    status_detail: result.status_detail,
    region_summary_json: JSON.stringify(result.region_summary),
    etag: result.etag,
    last_modified: result.last_modified,
    content_sha256: result.content_sha256,
    last_checked_at_ms: lastCheckedAtMs,
    last_changed_at_ms: lastChangedAtMs,
    consecutive_failures: Math.max(0, Math.trunc(result.consecutive_failures)),
    backoff_until_ms: Math.max(0, Math.trunc(result.backoff_until_ms)),
    last_latency_ms: isLinkOnly ? null : result.latency_ms,
    last_http_status: isLinkOnly ? null : result.http_status,
  };
}

/**
 * Runs a single deterministic cron poll tick: quota reservation, shard polling,
 * coalesced D1 persistence, delta-gated R2 publication, retention drain, and
 * quota reconciliation.
 */
export async function runPollTick(
  env: Env,
  scheduledTimeMs: number,
  fetchImpl?: FetchLike,
): Promise<PollTickSummary> {
  const nowMs = Math.trunc(scheduledTimeMs);
  const utcDay = toUtcDay(nowMs);
  const shardCount = Math.max(1, Number.parseInt(env.SHARD_COUNT || "3", 10) || 3);
  const shard = Math.floor(nowMs / SHARD_INTERVAL_MS) % shardCount;

  const reservation = await reserveQuota(
    env.EYEEH_DB,
    utcDay,
    EST_TICK_READS,
    EST_TICK_WRITES,
    EST_TICK_R2_A,
    nowMs,
  );
  if (!reservation.allowed) {
    const summary: PollTickSummary = {
      skipped: true,
      reason: "quota_exceeded",
      shard,
      utcDay,
      polled: 0,
      failed: 0,
      backoffSkipped: 0,
      uploadedCount: 0,
      skippedCount: 0,
      r2ClassA: 0,
      d1Reads: reservation.rowsRead,
      d1Writes: reservation.rowsWritten,
      prunedRows: 0,
    };
    console.log(JSON.stringify({ event: "poll_tick_skipped", ...summary }));
    return summary;
  }

  let actualReads = reservation.rowsRead;
  let actualWrites = reservation.rowsWritten;

  const statesRes = await loadAllServiceStates(env.EYEEH_DB);
  actualReads += statesRes.rowsRead;
  actualWrites += statesRes.rowsWritten;
  const statesMap = new Map<string, ServiceStateRow>(
    statesRes.rows.map((row) => [row.slug, row]),
  );

  const digestsRes = await loadArtifactDigests(env.EYEEH_DB);
  actualReads += digestsRes.rowsRead;
  actualWrites += digestsRes.rowsWritten;
  const existingDigests = new Map<string, ArtifactDigestRow>(
    digestsRes.rows.map((row) => [row.artifact_key, row]),
  );

  const seedRes = await seedMissingServices(env.EYEEH_DB, SERVICES, statesMap, nowMs);
  actualReads += seedRes.rowsRead;
  actualWrites += seedRes.rowsWritten;
  for (const svc of SERVICES) {
    if (svc.adapter === "official_link_only" && !statesMap.has(svc.slug)) {
      statesMap.set(svc.slug, {
        slug: svc.slug,
        shard: svc.shard,
        status: "link_only",
        status_detail: "See official vendor portal",
        region_summary_json: "{}",
        etag: null,
        last_modified: null,
        content_sha256: null,
        last_checked_at_ms: 0,
        last_changed_at_ms: 0,
        consecutive_failures: 0,
        backoff_until_ms: 0,
        last_latency_ms: null,
        last_http_status: null,
      });
    }
  }

  const shardServices = getShardServices(shard);
  const dueServices: ServiceConfig[] = [];
  let backoffSkipped = 0;

  for (const svc of shardServices) {
    if (svc.adapter === "official_link_only") {
      continue;
    }
    const prev = statesMap.get(svc.slug);
    if (prev && prev.backoff_until_ms > nowMs) {
      backoffSkipped += 1;
      continue;
    }
    dueServices.push(svc);
  }

  const pollResults = await mapWithConcurrency(
    dueServices,
    MAX_CONCURRENCY,
    (svc) => pollByAdapter(svc, statesMap.get(svc.slug), nowMs, fetchImpl),
  );

  const persistRes = await persistShardResults(env.EYEEH_DB, statesMap, pollResults, nowMs);
  actualReads += persistRes.rowsRead;
  actualWrites += persistRes.rowsWritten;

  let failedCount = 0;
  for (const result of pollResults) {
    if (result.failed) {
      failedCount += 1;
    }
    statesMap.set(result.slug, toUpdatedStateRow(statesMap.get(result.slug), result));
  }

  const nowDate = new Date(nowMs);
  const minuteOfHour = nowDate.getUTCMinutes();
  const hourOfDay = nowDate.getUTCHours();
  const isQuarterHour = minuteOfHour % 15 <= 1;
  const isTopOfHour = minuteOfHour <= 1;

  const incidentsRes = await loadRecentIncidents(env.EYEEH_DB, nowMs - 90 * DAY_MS, 200);
  actualReads += incidentsRes.rowsRead;
  actualWrites += incidentsRes.rowsWritten;

  const hourlyRes = await loadHourlyRollups24h(env.EYEEH_DB, nowMs - 24 * HOUR_MS);
  actualReads += hourlyRes.rowsRead;
  actualWrites += hourlyRes.rowsWritten;

  const needHistory24h =
    isQuarterHour ||
    persistRes.statusChanged ||
    !existingDigests.has(computeR2Key("/v1/history-24h.json"));
  const needHistory90d =
    isTopOfHour || !existingDigests.has(computeR2Key("/v1/history-90d.json"));

  let dailyRows = [] as Awaited<ReturnType<typeof loadDailyRollups90d>>["rows"];
  if (needHistory90d) {
    // At 00:00-00:01 UTC, also fold the final 23:02-23:58 UTC checks into yesterday's rollup.
    if (hourOfDay === 0 && isTopOfHour) {
      const prevRefreshRes = await refreshDailyRollups(
        env.EYEEH_DB,
        toUtcDay(nowMs - DAY_MS),
        nowMs,
      );
      actualReads += prevRefreshRes.rowsRead;
      actualWrites += prevRefreshRes.rowsWritten;
    }

    const refreshRes = await refreshDailyRollups(env.EYEEH_DB, utcDay, nowMs);
    actualReads += refreshRes.rowsRead;
    actualWrites += refreshRes.rowsWritten;

    const dailyRes = await loadDailyRollups90d(env.EYEEH_DB, toUtcDay(nowMs - 90 * DAY_MS));
    actualReads += dailyRes.rowsRead;
    actualWrites += dailyRes.rowsWritten;
    dailyRows = dailyRes.rows;
  }

  const artifacts: PublishArtifactItem[] = [
    {
      key: computeR2Key("/v1/status.json"),
      body: JSON.stringify(
        buildStatusJson({
          catalog: CATALOG,
          states: statesMap,
          incidents: incidentsRes.rows,
          hourly24h: hourlyRes.rows,
          generatedAtMs: nowMs,
        }),
      ),
      contentType: CONTENT_TYPE_JSON,
      cacheControl: CACHE_CONTROL_FAST,
    },
    {
      key: computeR2Key("/v1/incidents.json"),
      body: JSON.stringify(
        buildIncidentsJson({
          catalog: CATALOG,
          incidents: incidentsRes.rows,
        }),
      ),
      contentType: CONTENT_TYPE_JSON,
      cacheControl: CACHE_CONTROL_SLOW,
    },
    {
      key: computeR2Key("/feed.xml"),
      body: buildAtomFeedXml({
        catalog: CATALOG,
        incidents: incidentsRes.rows,
        dataOrigin: env.PUBLIC_DATA_ORIGIN,
        siteOrigin: env.PUBLIC_SITE_ORIGIN,
      }),
      contentType: CONTENT_TYPE_ATOM,
      cacheControl: CACHE_CONTROL_FAST,
    },
    {
      key: computeR2Key("/v1/catalog.json"),
      body: JSON.stringify(buildCatalogJson({ catalog: CATALOG })),
      contentType: CONTENT_TYPE_JSON,
      cacheControl: CACHE_CONTROL_SLOW,
    },
  ];

  if (needHistory24h) {
    artifacts.push({
      key: computeR2Key("/v1/history-24h.json"),
      body: JSON.stringify(
        buildHistory24hJson({
          catalog: CATALOG,
          hourly24h: hourlyRes.rows,
          generatedAtMs: nowMs,
        }),
      ),
      contentType: CONTENT_TYPE_JSON,
      cacheControl: CACHE_CONTROL_SLOW,
    });
  }

  if (needHistory90d) {
    artifacts.push({
      key: computeR2Key("/v1/history-90d.json"),
      body: JSON.stringify(
        buildHistory90dJson({
          catalog: CATALOG,
          daily90d: dailyRows,
          generatedAtMs: nowMs,
        }),
      ),
      contentType: CONTENT_TYPE_JSON,
      cacheControl: CACHE_CONTROL_SLOW,
    });
  }

  for (const svc of SERVICES) {
    const status: CanonicalStatus =
      svc.adapter === "official_link_only"
        ? "link_only"
        : (statesMap.get(svc.slug)?.status ?? "unknown");
    artifacts.push({
      key: computeR2Key(`/badges/${svc.slug}.svg`),
      body: buildBadgeSvg(svc, status),
      contentType: CONTENT_TYPE_SVG,
      cacheControl: CACHE_CONTROL_SLOW,
    });
  }

  const pub = await publishArtifactsDelta(env.EYEEH_SNAPSHOTS, existingDigests, artifacts, nowMs);

  const digestUpsertRes = await upsertArtifactDigests(env.EYEEH_DB, pub.updatedDigests);
  actualReads += digestUpsertRes.rowsRead;
  actualWrites += digestUpsertRes.rowsWritten;

  let prunedRows = 0;
  if (isTopOfHour) {
    const pruneRes = await pruneRetentionTick(env.EYEEH_DB, nowMs);
    actualReads += pruneRes.rowsRead;
    actualWrites += pruneRes.rowsWritten;
    prunedRows = pruneRes.deleted;
  }

  // Include Step B's own single-row self-write (+1 write, +1 read) when reconciling.
  const adjustRes = await adjustQuotaDelta(
    env.EYEEH_DB,
    utcDay,
    actualReads + 1 - EST_TICK_READS,
    actualWrites + 1 - EST_TICK_WRITES,
    pub.r2ClassA - EST_TICK_R2_A,
    nowMs,
  );
  actualReads += adjustRes.rowsRead;
  actualWrites += adjustRes.rowsWritten;

  const summary: PollTickSummary = {
    skipped: false,
    shard,
    utcDay,
    polled: pollResults.length,
    failed: failedCount,
    backoffSkipped,
    uploadedCount: pub.uploaded.length,
    skippedCount: pub.skipped.length,
    r2ClassA: pub.r2ClassA,
    d1Reads: actualReads,
    d1Writes: actualWrites,
    prunedRows,
  };
  console.log(JSON.stringify({ event: "poll_tick", ...summary }));
  return summary;
}

export default {
  async fetch(_request: Request, _env: Env, _ctx: ExecutionContextLike): Promise<Response> {
    // Defense-in-depth: eyeeh-poller is route-less (workersDev: false, previewUrls: false).
    return new Response("Not Found", {
      status: 404,
      headers: {
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox",
        "Cache-Control": "no-store",
      },
    });
  },

  async scheduled(
    controller: ScheduledEventController,
    env: Env,
    _ctx: ExecutionContextLike,
  ): Promise<void> {
    await runPollTick(env, controller.scheduledTime);
  },
};
