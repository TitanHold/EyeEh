/**
 * EyeEh Route-less Single-Cron Poller Worker entry point.
 *
 * Enforces:
 * - E2: route-less (workersDev: false, previewUrls: false, fetch() always returns 404)
 * - E3: deterministic 3-shard polling, max 4 concurrent fetches, zero Workflows
 * - E4: RFC 9111 Cache-Control headers on all 44 R2 artifacts
 * - E5: coalesced D1 writes, delta-gated R2 puts, shared-account quota_ledger circuit breaker
 */

import { fetchDueCanadianBreachFeeds } from "./adapters/breach-feeds.ts";
import { fetchDueCanadianNetworkHealth } from "./adapters/network-health.ts";
import { fetchRadarCaSummary } from "./adapters/radar-ca.ts";
import { pollPlatformProbe } from "./adapters/platform-probe.ts";
import { pollVendorAdvisory } from "./adapters/vendor-advisories.ts";
import { VENDOR_DNS_META_KEY, probeDueVendorDnsBatch } from "./adapters/vendor-doh.ts";
import {
  MAX_AI_CALLS_PER_TICK,
  analyzeBreachWithAi,
  analyzeIncidentWithAi,
  computeIncidentSourceHash,
} from "./ai-analyzer.ts";
import { buildAtomFeedXml } from "./artifacts/atom.ts";
import {
  CACHE_CONTROL_FAST,
  CACHE_CONTROL_SLOW,
  buildBreachesJson,
  buildCatalogJson,
  buildHistory24hJson,
  buildHistory90dJson,
  buildIncidentsJson,
  buildNetworkCaJson,
  buildStatusJson,
} from "./artifacts/json.ts";
import {
  buildBreachesRssXml,
  buildNetworkRssXml,
  buildStatusRssXml,
} from "./artifacts/rss.ts";
import { buildBadgeSvg } from "./artifacts/svg.ts";
import { CATALOG, SERVICES, SERVICES_BY_SLUG, getShardServices } from "./catalog.ts";
import {
  adjustQuotaDelta,
  loadAllServiceStates,
  loadArtifactDigests,
  loadDailyRollups90d,
  loadEnrichedRansomLookIds,
  loadFeedSyncStates,
  loadHourlyRollups24h,
  loadHourlyRollupsForBucket,
  loadNetworkDnsStates,
  loadNetworkIspStates,
  loadNetworkMeta,
  loadPollCache,
  loadRecentBreaches,
  loadRecentIncidents,
  loadRecentNetworkEvents,
  loadTodayQuotaUsage,
  persistShardResults,
  persistVendorAdvisories,
  pruneRetentionTick,
  refreshDailyRollups,
  reserveAiQuota,
  reserveQuota,
  seedMissingServices,
  toHourBucketMs,
  toUtcDay,
  updateBreachAiSummary,
  updateIncidentAiAnalysis,
  upsertArtifactDigests,
  upsertBreaches,
  upsertFeedSyncStates,
  upsertNetworkDnsStates,
  upsertNetworkEvents,
  upsertNetworkIspStates,
  upsertNetworkMeta,
  upsertPollCache,
} from "./d1-ledger.ts";
import { MAX_CONCURRENCY, mapWithConcurrency } from "./quarantine-fetch.ts";
import { computeR2Key, publishArtifactsDelta } from "./r2-publisher.ts";
import type { PublishArtifactItem } from "./r2-publisher.ts";
import type {
  ArtifactDigestRow,
  CanonicalStatus,
  Env,
  ExecutionContextLike,
  FeedSyncStateRow,
  FetchLike,
  IncidentRow,
  NetworkMetaRow,
  PollResult,
  ScheduledEventController,
  ServiceConfig,
  ServiceStateRow,
} from "./types.ts";

export { computeR2Key };

const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;
const SHARD_INTERVAL_MS = 120_000;
const EST_TICK_READS = 200;
const EST_TICK_WRITES = 26;
const EST_TICK_R2_A = 6;
const HOURLY_CACHE_KEY = "hourly_prev_23h";
const CONTENT_TYPE_JSON = "application/json; charset=utf-8";
const CONTENT_TYPE_ATOM = "application/atom+xml; charset=utf-8";
const CONTENT_TYPE_RSS = "application/rss+xml; charset=utf-8";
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
  openProbeInc?: IncidentRow,
): Promise<PollResult> {
  const opts = {
    prevState: prevState ?? null,
    nowMs,
    fetchImpl,
    openProbeIncident: openProbeInc
      ? {
          incident_id: openProbeInc.incident_id,
          vendor_incident_id: openProbeInc.vendor_incident_id,
          started_at_ms: openProbeInc.started_at_ms,
        }
      : null,
  };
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
  let r2ClassA = 0;
  let reconciledQuota = false;

  try {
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

    // Load active/recent incidents before polling so openProbeBySlug preserves platform_probe incident IDs across severity shifts.
    let incidentsRes = await loadRecentIncidents(env.EYEEH_DB, nowMs - 90 * DAY_MS, 200);
    actualReads += incidentsRes.rowsRead;
    actualWrites += incidentsRes.rowsWritten;
    const openProbeBySlug = new Map<string, IncidentRow>();
    const openAdvisorySlugs = new Set<string>();
    for (const inc of incidentsRes.rows) {
      if (inc.resolved_at_ms !== null) continue;
      if (inc.source === "vendor_advisory") {
        openAdvisorySlugs.add(inc.slug);
      } else {
        const prev = openProbeBySlug.get(inc.slug);
        if (!prev || inc.started_at_ms < prev.started_at_ms) {
          openProbeBySlug.set(inc.slug, inc);
        }
      }
    }
    const openProbeSlugs = new Set<string>(openProbeBySlug.keys());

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
      (svc) => pollByAdapter(svc, statesMap.get(svc.slug), nowMs, fetchImpl, openProbeBySlug.get(svc.slug)),
    );

    const persistRes = await persistShardResults(
      env.EYEEH_DB,
      statesMap,
      pollResults,
      nowMs,
      openProbeSlugs,
    );
    actualReads += persistRes.rowsRead;
    actualWrites += persistRes.rowsWritten;

    // Load shared sync state once for vendor advisories, breach feeds, and network collectors.
    const syncRes = await loadFeedSyncStates(env.EYEEH_DB);
    actualReads += syncRes.rowsRead;
    actualWrites += syncRes.rowsWritten;
    const syncMap = new Map(syncRes.rows.map((r) => [r.feed_key, r]));

    // Dual-signal vendor status-page advisories (strictly isolated from direct probe status; conditional GET + SHA-256 skip).
    const advisoryServices = shardServices.filter((svc) => svc.advisory_config !== null);
    const advisoryResults = await mapWithConcurrency(
      advisoryServices,
      MAX_CONCURRENCY,
      (svc) => {
        const prevAdv = syncMap.get(`adv:${svc.slug}`);
        return pollVendorAdvisory(svc, {
          etag: prevAdv?.etag ?? null,
          lastModified: prevAdv?.last_modified ?? null,
          contentSha256: prevAdv?.content_sha256 ?? null,
          nowMs,
          fetchImpl,
        });
      },
    );
    const advSyncUpdates: FeedSyncStateRow[] = [];
    for (const advRes of advisoryResults) {
      if (!advRes.fetched || advRes.failed) continue;
      const feedKey = `adv:${advRes.slug}`;
      const prevAdv = syncMap.get(feedKey);
      const nextRow: FeedSyncStateRow = {
        feed_key: feedKey,
        etag: advRes.etag ?? prevAdv?.etag ?? null,
        last_modified: advRes.lastModified ?? prevAdv?.last_modified ?? null,
        content_sha256: advRes.contentSha256 ?? prevAdv?.content_sha256 ?? null,
        last_synced_at_ms: nowMs,
        last_status: advRes.httpStatus ?? prevAdv?.last_status ?? 200,
      };
      if (
        !prevAdv ||
        prevAdv.etag !== nextRow.etag ||
        prevAdv.last_modified !== nextRow.last_modified ||
        prevAdv.content_sha256 !== nextRow.content_sha256 ||
        prevAdv.last_status !== nextRow.last_status
      ) {
        advSyncUpdates.push(nextRow);
        syncMap.set(feedKey, nextRow);
      }
    }
    if (advSyncUpdates.length > 0) {
      const advSyncUp = await upsertFeedSyncStates(env.EYEEH_DB, advSyncUpdates);
      actualReads += advSyncUp.rowsRead;
      actualWrites += advSyncUp.rowsWritten;
    }

    const advPersistRes = await persistVendorAdvisories(
      env.EYEEH_DB,
      advisoryResults,
      nowMs,
      openAdvisorySlugs,
    );
    actualReads += advPersistRes.rowsRead;
    actualWrites += advPersistRes.rowsWritten;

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

    if (persistRes.incidentsMutated || advPersistRes.incidentsMutated) {
      incidentsRes = await loadRecentIncidents(env.EYEEH_DB, nowMs - 90 * DAY_MS, 200);
      actualReads += incidentsRes.rowsRead;
      actualWrites += incidentsRes.rowsWritten;
    }

    // Event-driven Cloudflare Workers AI outage analysis (0 neurons on quiet ticks, <=25/day).
    if (env.AI) {
      let aiDoneThisTick = 0;
      for (const inc of incidentsRes.rows) {
        if (aiDoneThisTick >= MAX_AI_CALLS_PER_TICK) break;
        if (inc.resolved_at_ms !== null) continue;
        const sourceHash = await computeIncidentSourceHash(inc);
        let existingHash: string | null = null;
        if (inc.ai_analysis_json) {
          try {
            existingHash = (JSON.parse(inc.ai_analysis_json) as { source_hash?: string }).source_hash ?? null;
          } catch {
            existingHash = null;
          }
        }
        if (existingHash === sourceHash) continue;
        const aiQuota = await reserveAiQuota(env.EYEEH_DB, utcDay, 1, nowMs);
        actualReads += aiQuota.rowsRead;
        actualWrites += aiQuota.rowsWritten;
        if (!aiQuota.allowed) break;
        aiDoneThisTick += 1;
        const analysis = await analyzeIncidentWithAi(
          env.AI,
          SERVICES_BY_SLUG.get(inc.slug),
          inc,
          sourceHash,
          nowMs,
        );
        if (analysis) {
          const jsonStr = JSON.stringify(analysis);
          const upd = await updateIncidentAiAnalysis(env.EYEEH_DB, inc.incident_id, jsonStr, nowMs);
          actualReads += upd.rowsRead;
          actualWrites += upd.rowsWritten;
          inc.ai_analysis_json = jsonStr;
          inc.ai_analyzed_at_ms = nowMs;
        }
      }
    }

    // Scheduled Canadian & global breach / cyber advisory sync (<=3 feeds/tick at :00-:05 or cold start).
    const hasBreachDigests =
      existingDigests.has(computeR2Key("/v1/breaches.json")) &&
      existingDigests.has(computeR2Key("/breaches.xml"));
    const needBreaches = minuteOfHour <= 5 || !hasBreachDigests;
    let needBreachPublish = !hasBreachDigests;
    let breachRows = [] as Awaited<ReturnType<typeof loadRecentBreaches>>["rows"];
    let feedSyncRows: FeedSyncStateRow[] = [...syncMap.values()];
    if (needBreaches) {
      // Keep worst-case external subrequests comfortably under Workers Free 50/invocation
      // (Shard 0 worst-case 29 + 2 feeds x 2 + 3 details x 2 = 39/50; Shard 1: 26 + 3 x 2 + 3 x 2 = 38/50).
      const maxBreachBatch = minuteOfHour === 0 ? 2 : 3;
      const prevRl = syncMap.get("ransomlook_leaks");
      let enrichedRlIds: Set<string> | undefined;
      if (!prevRl || nowMs - prevRl.last_synced_at_ms >= 60 * 60_000) {
        const enrichedRes = await loadEnrichedRansomLookIds(env.EYEEH_DB);
        actualReads += enrichedRes.rowsRead;
        actualWrites += enrichedRes.rowsWritten;
        enrichedRlIds = new Set(enrichedRes.rows.map((r) => r.breach_id));
      }
      const fetchedBreaches = await fetchDueCanadianBreachFeeds(
        syncMap,
        nowMs,
        fetchImpl,
        maxBreachBatch,
        enrichedRlIds,
      );
      if (fetchedBreaches.breaches.length > 0) {
        const bUp = await upsertBreaches(env.EYEEH_DB, fetchedBreaches.breaches);
        actualReads += bUp.rowsRead;
        actualWrites += bUp.rowsWritten;
      }
      if (fetchedBreaches.syncUpdates.length > 0) {
        const sUp = await upsertFeedSyncStates(env.EYEEH_DB, fetchedBreaches.syncUpdates);
        actualReads += sUp.rowsRead;
        actualWrites += sUp.rowsWritten;
        for (const upd of fetchedBreaches.syncUpdates) {
          syncMap.set(upd.feed_key, upd);
        }
      }
      feedSyncRows = [...syncMap.values()];
      needBreachPublish =
        !hasBreachDigests ||
        fetchedBreaches.breaches.length > 0 ||
        fetchedBreaches.syncUpdates.length > 0;

      if (needBreachPublish) {
        const loadedBreaches = await loadRecentBreaches(env.EYEEH_DB, 250);
        actualReads += loadedBreaches.rowsRead;
        actualWrites += loadedBreaches.rowsWritten;
        breachRows = loadedBreaches.rows;

        if (env.AI && breachRows.length > 0) {
          const candidate = breachRows.find(
            (b) =>
              !b.ai_summary &&
              b.is_canadian === 1 &&
              (b.source === "hibp" ||
                b.source === "xposedornot" ||
                b.source === "ransomfeed" ||
                b.source === "ransomware_live" ||
                b.source === "ransomlook_leaks" ||
                b.source === "databreaches"),
          );
          if (candidate) {
            const aiQuota = await reserveAiQuota(env.EYEEH_DB, utcDay, 1, nowMs);
            actualReads += aiQuota.rowsRead;
            actualWrites += aiQuota.rowsWritten;
            if (aiQuota.allowed) {
              const summary = await analyzeBreachWithAi(env.AI, candidate);
              if (summary) {
                const upd = await updateBreachAiSummary(env.EYEEH_DB, candidate.breach_id, summary, nowMs);
                actualReads += upd.rowsRead;
                actualWrites += upd.rowsWritten;
                candidate.ai_summary = summary;
              }
            }
          }
        }
      }
    }

    // Scheduled Canadian ISP BGP, DNS/DNSSEC, IXP & outage telemetry sync (staggered away from :00-:05 and quarter-hour ticks).
    const isNetworkWindow =
      !needBreaches &&
      minuteOfHour >= 12 &&
      !isQuarterHour;
    const hasNetworkDigests =
      existingDigests.has(computeR2Key("/v1/network-ca.json")) &&
      existingDigests.has(computeR2Key("/network.xml"));
    let networkDidWork = !hasNetworkDigests;
    let needNetworkPublish = !hasNetworkDigests;
    let networkIsps = [] as Awaited<ReturnType<typeof loadNetworkIspStates>>["rows"];
    let networkDns = [] as Awaited<ReturnType<typeof loadNetworkDnsStates>>["rows"];
    let networkEvents = [] as Awaited<ReturnType<typeof loadRecentNetworkEvents>>["rows"];
    let networkMeta = [] as Awaited<ReturnType<typeof loadNetworkMeta>>["rows"];
    let networkSyncRows: FeedSyncStateRow[] = feedSyncRows;
    if (isNetworkWindow || !hasNetworkDigests) {
      const ispLoad = await loadNetworkIspStates(env.EYEEH_DB);
      actualReads += ispLoad.rowsRead;
      actualWrites += ispLoad.rowsWritten;
      const ispMap = new Map(ispLoad.rows.map((r) => [r.asn, r]));

      let metaMap: Map<string, NetworkMetaRow> | null = null;
      if (isNetworkWindow) {
        const preMetaLoad = await loadNetworkMeta(env.EYEEH_DB);
        actualReads += preMetaLoad.rowsRead;
        actualWrites += preMetaLoad.rowsWritten;
        metaMap = new Map(preMetaLoad.rows.map((m) => [m.meta_key, m]));

        const fetchedNet = await fetchDueCanadianNetworkHealth(syncMap, ispMap, nowMs, fetchImpl, metaMap);
        if (fetchedNet.ispUpdates.length > 0) {
          const up = await upsertNetworkIspStates(env.EYEEH_DB, fetchedNet.ispUpdates);
          actualReads += up.rowsRead;
          actualWrites += up.rowsWritten;
          for (const r of fetchedNet.ispUpdates) ispMap.set(r.asn, r);
          networkDidWork = true;
        }
        if (fetchedNet.dnsUpdates.length > 0) {
          const up = await upsertNetworkDnsStates(env.EYEEH_DB, fetchedNet.dnsUpdates);
          actualReads += up.rowsRead;
          actualWrites += up.rowsWritten;
          networkDidWork = true;
        }
        if (fetchedNet.eventUpdates.length > 0) {
          const up = await upsertNetworkEvents(env.EYEEH_DB, fetchedNet.eventUpdates);
          actualReads += up.rowsRead;
          actualWrites += up.rowsWritten;
          networkDidWork = true;
        }
        if (fetchedNet.metaUpdates.length > 0) {
          const up = await upsertNetworkMeta(env.EYEEH_DB, fetchedNet.metaUpdates);
          actualReads += up.rowsRead;
          actualWrites += up.rowsWritten;
          for (const m of fetchedNet.metaUpdates) metaMap.set(m.meta_key, m);
          networkDidWork = true;
        }
        if (fetchedNet.syncUpdates.length > 0) {
          const up = await upsertFeedSyncStates(env.EYEEH_DB, fetchedNet.syncUpdates);
          actualReads += up.rowsRead;
          actualWrites += up.rowsWritten;
          for (const s of fetchedNet.syncUpdates) {
            syncMap.set(s.feed_key, s);
          }
          networkDidWork = true;
        }

        // Optional Cloudflare Radar CA sync (runs hourly only when RADAR_API_TOKEN is provisioned and network batch was idle).
        const prevRadar = syncMap.get("net_radar_ca");
        const radarDue = !prevRadar || nowMs - prevRadar.last_synced_at_ms >= 60 * 60_000;
        if (env.RADAR_API_TOKEN && fetchedNet.fetchCount === 0 && radarDue) {
          const radarRes = await fetchRadarCaSummary(env.RADAR_API_TOKEN, nowMs, fetchImpl);
          const radarMetaRow: NetworkMetaRow = {
            meta_key: "radar_ca_summary",
            payload_json: JSON.stringify(radarRes.summary),
            updated_at_ms: nowMs,
          };
          const rmUp = await upsertNetworkMeta(env.EYEEH_DB, [radarMetaRow]);
          actualReads += rmUp.rowsRead;
          actualWrites += rmUp.rowsWritten;
          metaMap.set(radarMetaRow.meta_key, radarMetaRow);
          if (radarRes.events.length > 0) {
            const reUp = await upsertNetworkEvents(env.EYEEH_DB, radarRes.events);
            actualReads += reUp.rowsRead;
            actualWrites += reUp.rowsWritten;
          }
          const radarSyncRow: FeedSyncStateRow = {
            feed_key: "net_radar_ca",
            etag: null,
            last_modified: null,
            content_sha256: null,
            last_synced_at_ms: nowMs,
            last_status: radarRes.summary.status === "active" ? 200 : 0,
          };
          const rsUp = await upsertFeedSyncStates(env.EYEEH_DB, [radarSyncRow]);
          actualReads += rsUp.rowsRead;
          actualWrites += rsUp.rowsWritten;
          syncMap.set("net_radar_ca", radarSyncRow);
          networkDidWork = true;
        } else if (fetchedNet.fetchCount === 0) {
          // Staggered idle-slot DoH + DNSSEC validation across 4 vendor hostnames when core network batch is idle.
          const quotaCheck = await loadTodayQuotaUsage(env.EYEEH_DB, utcDay);
          actualReads += quotaCheck.rowsRead;
          actualWrites += quotaCheck.rowsWritten;
          if (quotaCheck.d1Writes < 23_000) {
            const dohRes = await probeDueVendorDnsBatch(metaMap.get(VENDOR_DNS_META_KEY), nowMs, fetchImpl);
            if (dohRes.updatedMeta !== null) {
              const vmUp = await upsertNetworkMeta(env.EYEEH_DB, [dohRes.updatedMeta]);
              actualReads += vmUp.rowsRead;
              actualWrites += vmUp.rowsWritten;
              metaMap.set(dohRes.updatedMeta.meta_key, dohRes.updatedMeta);
              networkDidWork = true;
            }
          }
        }
      }

      if (networkDidWork) {
        needNetworkPublish = true;
        networkSyncRows = [...syncMap.values()];
        networkIsps = [...ispMap.values()].sort((a, b) => a.asn - b.asn);
        const [freshDns, freshEvents] = await Promise.all([
          loadNetworkDnsStates(env.EYEEH_DB),
          loadRecentNetworkEvents(env.EYEEH_DB, 60),
        ]);
        for (const r of [freshDns, freshEvents]) {
          actualReads += r.rowsRead;
          actualWrites += r.rowsWritten;
        }
        networkDns = freshDns.rows;
        networkEvents = freshEvents.rows;
        if (metaMap) {
          networkMeta = [...metaMap.values()];
        } else {
          const freshMeta = await loadNetworkMeta(env.EYEEH_DB);
          actualReads += freshMeta.rowsRead;
          actualWrites += freshMeta.rowsWritten;
          networkMeta = freshMeta.rows;
        }
      }
    }

  // Use poll_cache (compact v2 tuples) for immutable past 23 hours so normal ticks only read the current hour (~33 rows vs ~792).
  const currentBucketMs = toHourBucketMs(nowMs);
  let hourlyRows: Awaited<ReturnType<typeof loadHourlyRollups24h>>["rows"];
  const cacheLoad = await loadPollCache(env.EYEEH_DB, HOURLY_CACHE_KEY);
  actualReads += cacheLoad.rowsRead;
  actualWrites += cacheLoad.rowsWritten;
  let cachedPastRows: typeof hourlyRows | null = null;
  if (cacheLoad.row) {
    try {
      const parsed = JSON.parse(cacheLoad.row.payload_json) as {
        v?: unknown;
        end_bucket_ms?: unknown;
        tuples?: unknown;
      };
      if (parsed.v === 2 && parsed.end_bucket_ms === currentBucketMs && Array.isArray(parsed.tuples)) {
        cachedPastRows = (parsed.tuples as Array<[string, number, number, number, number, number, number, number, CanonicalStatus]>).map(
          (t) => ({
            slug: t[0],
            hour_bucket_ms: t[1],
            checks_total: t[2],
            checks_operational: t[3],
            checks_degraded: t[4],
            checks_outage: t[5],
            checks_maintenance: t[6],
            checks_unknown: t[7],
            worst_status: t[8],
          }),
        );
      }
    } catch {
      cachedPastRows = null;
    }
  }
  if (cachedPastRows !== null) {
    const curRes = await loadHourlyRollupsForBucket(env.EYEEH_DB, currentBucketMs);
    actualReads += curRes.rowsRead;
    actualWrites += curRes.rowsWritten;
    hourlyRows = [...cachedPastRows, ...curRes.rows];
  } else {
    const hourlyRes = await loadHourlyRollups24h(env.EYEEH_DB, currentBucketMs - 23 * HOUR_MS);
    actualReads += hourlyRes.rowsRead;
    actualWrites += hourlyRes.rowsWritten;
    hourlyRows = hourlyRes.rows;
    if (cacheLoad.available) {
      const tuples = hourlyRows
        .filter((row) => row.hour_bucket_ms < currentBucketMs)
        .map((r) => [
          r.slug,
          r.hour_bucket_ms,
          r.checks_total,
          r.checks_operational,
          r.checks_degraded,
          r.checks_outage,
          r.checks_maintenance,
          r.checks_unknown,
          r.worst_status,
        ]);
      const cacheSave = await upsertPollCache(
        env.EYEEH_DB,
        HOURLY_CACHE_KEY,
        JSON.stringify({ v: 2, end_bucket_ms: currentBucketMs, tuples }),
        nowMs,
      );
      actualReads += cacheSave.rowsRead;
      actualWrites += cacheSave.rowsWritten;
    }
  }
  const hourlyRes = { rows: hourlyRows };

  const needHistory24h =
    isQuarterHour ||
    persistRes.statusChanged ||
    !existingDigests.has(computeR2Key("/v1/history-24h.json"));
  // Refresh daily rollups & 90d snapshot every 3 hours (plus 00:00 UTC fold & cold start) to keep D1 writes well under 25k/day.
  const needHistory90d =
    (isTopOfHour && hourOfDay % 3 === 0) ||
    !existingDigests.has(computeR2Key("/v1/history-90d.json"));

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
      key: computeR2Key("/rss.xml"),
      body: buildStatusRssXml({
        catalog: CATALOG,
        incidents: incidentsRes.rows,
        dataOrigin: env.PUBLIC_DATA_ORIGIN,
        siteOrigin: env.PUBLIC_SITE_ORIGIN,
      }),
      contentType: CONTENT_TYPE_RSS,
      cacheControl: CACHE_CONTROL_FAST,
    },
    {
      key: computeR2Key("/v1/catalog.json"),
      body: JSON.stringify(buildCatalogJson({ catalog: CATALOG })),
      contentType: CONTENT_TYPE_JSON,
      cacheControl: CACHE_CONTROL_SLOW,
    },
  ];

  if (needBreachPublish) {
    artifacts.push(
      {
        key: computeR2Key("/v1/breaches.json"),
        body: JSON.stringify(
          buildBreachesJson({ breaches: breachRows, feedSyncStates: feedSyncRows }),
        ),
        contentType: CONTENT_TYPE_JSON,
        cacheControl: CACHE_CONTROL_SLOW,
      },
      {
        key: computeR2Key("/breaches.xml"),
        body: buildBreachesRssXml({
          breaches: breachRows,
          dataOrigin: env.PUBLIC_DATA_ORIGIN,
          siteOrigin: env.PUBLIC_SITE_ORIGIN,
        }),
        contentType: CONTENT_TYPE_RSS,
        cacheControl: CACHE_CONTROL_SLOW,
      },
    );
  }

  if (needNetworkPublish) {
    artifacts.push(
      {
        key: computeR2Key("/v1/network-ca.json"),
        body: JSON.stringify(
          buildNetworkCaJson({
            isps: networkIsps,
            dns: networkDns,
            events: networkEvents,
            meta: networkMeta,
            feedSyncStates: networkSyncRows,
          }),
        ),
        contentType: CONTENT_TYPE_JSON,
        cacheControl: CACHE_CONTROL_SLOW,
      },
      {
        key: computeR2Key("/network.xml"),
        body: buildNetworkRssXml({
          events: networkEvents,
          dataOrigin: env.PUBLIC_DATA_ORIGIN,
          siteOrigin: env.PUBLIC_SITE_ORIGIN,
        }),
        contentType: CONTENT_TYPE_RSS,
        cacheControl: CACHE_CONTROL_SLOW,
      },
    );
  }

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
    r2ClassA = pub.r2ClassA;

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
    reconciledQuota = true;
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
  } finally {
    if (!reconciledQuota) {
      try {
        await adjustQuotaDelta(
          env.EYEEH_DB,
          utcDay,
          actualReads + 1 - EST_TICK_READS,
          actualWrites + 1 - EST_TICK_WRITES,
          r2ClassA - EST_TICK_R2_A,
          nowMs,
        );
      } catch {
        // Best-effort quota reconciliation on aborted tick.
      }
    }
  }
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
